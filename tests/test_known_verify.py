"""Tests for dnsid.known_verify (Known Verifier Extension)."""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import dnsid
from dnsid import (
    AgentState,
    ArgumentError,
    DnsidConfig,
    DnsIdTxtRecord,
    DNSSECMode,
    DNSSECState,
    HttpRequest,
    HttpSignatureProfile,
    IdentityManager,
    IdentityManagerDependencies,
    LogRegistry,
    TLSCertificate,
    ValidationError,
    VerificationConfig,
    VerificationError,
    VerifiedDomain,
    verification_budget,
)
from dnsid._utils import b64url_encode
from dnsid.enums import LifecycleErrorCategory, VerificationCode
from dnsid.interfaces import DNSResolver, HTTPSFetcher
from dnsid.known_verify import (
    REGISTRATION_URL,
    GateMode,
    KnownVerifier,
    KnownVerifierConfig,
    UnregisteredError,
    UnregisteredEvent,
    UnregisteredReason,
    VerifierStatus,
    create_known_verifier,
)
from dnsid.models import TXTRecord

_DEFAULT_PUBLISH_PROFILE = "dnsid-draft-01"

VECTORS_PATH = pathlib.Path(__file__).resolve().parent / "vectors" / "known-verifier.json"


def _fake_verified(domain: str = "agent.example.com") -> VerifiedDomain:
    ts = datetime.datetime(2026, 4, 1, tzinfo=datetime.UTC)
    return VerifiedDomain(
        domain=domain,
        record=None,  # type: ignore[arg-type]
        jwks=None,  # type: ignore[arg-type]
        signing_key=None,  # type: ignore[arg-type]
        tls_cert=None,  # type: ignore[arg-type]
        registry_status=None,  # type: ignore[arg-type]
        verified_at=ts,
        dns_ttl=60,
        key_bound_at=ts,
        last_status_check_at=ts,
        dnssec_state=DNSSECState.UNSIGNED,
        log_reader=None,  # type: ignore[arg-type]
    )


class _StubResolver:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def verify_domain(
        self, domain: str, *, peer_cert: TLSCertificate | None = None
    ) -> VerifiedDomain:
        return self._fn(domain, peer_cert)

    async def async_verify_domain(
        self, domain: str, *, peer_cert: TLSCertificate | None = None
    ) -> VerifiedDomain:
        return self._fn(domain, peer_cert)


class _SyncOnlyResolver:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def verify_domain(self, domain: str) -> VerifiedDomain:
        return self._fn(domain)


class _AsyncOnlyResolver:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    async def async_verify_domain(
        self, domain: str, *, peer_cert: TLSCertificate | None = None
    ) -> VerifiedDomain:
        return self._fn(domain, peer_cert)


class _StubHttpVerifier:
    def __init__(self, fn: Any) -> None:
        self.calls = 0
        self._fn = fn

    def verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: Any = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        self.calls += 1
        return self._fn(req, opts, peer_cert)

    async def async_verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: Any = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        self.calls += 1
        return self._fn(req, opts, peer_cert)


class _SyncOnlyHttpVerifier:
    def __init__(self, fn: Any) -> None:
        self.calls = 0
        self._fn = fn

    def verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: Any = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        self.calls += 1
        return self._fn(req, opts, peer_cert)


class _InMemoryKeyProvider:
    def __init__(self, kid: str, priv: Ed25519PrivateKey) -> None:
        self._kid = kid
        self._priv = priv
        raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._jwk = {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "kid": kid,
            "x": base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii"),
        }

    def signing_key(self) -> Any:
        from dnsid import JWK

        return JWK.from_dict(self._jwk)

    def sign(self, payload: bytes) -> bytes:
        return self._priv.sign(payload)

    def sign_key(self, kid: str, payload: bytes) -> bytes:
        assert kid == self._kid
        return self._priv.sign(payload)

    def list_key_ids(self) -> list[str]:
        return [self._kid]

    def generate_key(self, alg: str = "EdDSA") -> str:  # pragma: no cover
        raise NotImplementedError

    def activate(self, kid: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def supersede(self, kid: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def purge(self, kid: str) -> None:  # pragma: no cover
        raise NotImplementedError


def _build_real_published_fixture(domain: str) -> dict[str, Any]:
    entity_priv = Ed25519PrivateKey.generate()
    op_priv = Ed25519PrivateKey.generate()
    entity_pub_raw = entity_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    op_pub_raw = op_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entity_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": "ek-1",
        "x": b64url_encode(entity_pub_raw),
    }
    op_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": "ku-1",
        "x": b64url_encode(op_pub_raw),
    }
    gi = "example.com"
    ek = f"https://{gi}/.well-known/dnsid-ek.json"
    ku = f"https://{domain}/.well-known/jwks.json"
    su = f"https://{domain}/status"
    lr = "c2sp-tlog:public:https://log.example.com#stream-1"
    record = DnsIdTxtRecord(
        v=_DEFAULT_PUBLISH_PROFILE,
        gi=gi,
        ek=ek,
        ku=ku,
        lr=lr,
        su=su,
        identity_fqdn=domain,
    )
    record.sg = b64url_encode(entity_priv.sign(record.canonical().encode("ascii")))
    txt_value = record.serialize()

    now = datetime.datetime.now(datetime.UTC)
    tls_cert = TLSCertificate(
        not_after=now + datetime.timedelta(days=365),
        san_dns_names=[domain, gi],
    )
    payloads: dict[str, dict[str, Any]] = {
        ek: {"keys": [entity_jwk]},
        ku: {"keys": [op_jwk]},
        su: {"state": "ACTIVE", "lastTransitionAt": "2026-04-01T00:00:00Z"},
    }

    class _FixtureFetcher(HTTPSFetcher):
        def fetch_strict_json(
            self,
            url: str,
            allowed_host: str | None = None,
            domain_boundary: bool = False,
            *,
            revalidate: bool = False,
        ) -> tuple[dict[str, Any], TLSCertificate]:
            if url not in payloads:
                raise VerificationError(VerificationCode.STATUS_UNAVAILABLE, "missing", transient=True)
            return payloads[url], tls_cert

    class _AcceptAllLogReader:
        def verify_bilateral_binding(self, _record: Any, entity_key: Any, operational_key: Any) -> Any:
            from types import SimpleNamespace

            return SimpleNamespace(
                initial_entity_thumbprint=entity_key.thumbprint(),
                initial_operational_thumbprint=operational_key.thumbprint(),
                timestamp=datetime.datetime(2026, 4, 1, tzinfo=datetime.UTC),
            )

        def verify_operational_continuity(self, *_args: Any, **_kwargs: Any) -> None:
            return None

    logs = LogRegistry()
    logs.register("c2sp-tlog", lambda _ref: _AcceptAllLogReader())  # type: ignore[arg-type,return-value]
    return {
        "txt_value": txt_value,
        "fetcher": _FixtureFetcher(),
        "logs": logs,
        "op_key": _InMemoryKeyProvider("ku-1", op_priv),
    }


def test_core_package_does_not_reexport_or_import_known_verify() -> None:
    import dnsid.known_verify as kv_mod

    for name in kv_mod.__all__:
        assert not hasattr(dnsid, name), f"core dnsid must not re-export {name}"
    assert set(kv_mod.__all__) >= {
        "REGISTRATION_URL",
        "GateMode",
        "VerifierStatus",
        "UnregisteredReason",
        "HttpRequestVerifier",
        "AsyncHttpRequestVerifier",
        "UnregisteredEvent",
        "KnownVerifierConfig",
        "VerificationOutcome",
        "UnregisteredError",
        "KnownVerifier",
        "create_known_verifier",
    }
    # Confirm leaf verify-only module pulls no foundry or cloud KMS modules in a fresh interpreter.
    proc = subprocess.run(  # noqa: S603 -- fixed Python interpreter with constant isolation script
        [
            sys.executable,
            "-c",
            (
                "import sys, dnsid.known_verify; "
                "forbidden = ('dnsid.foundry', 'boto3', 'botocore', 'google.cloud'); "
                "leaked = [m for m in sys.modules if any(m == f or m.startswith(f + '.') for f in forbidden)]; "
                "assert not leaked, f'unexpected modules loaded: {leaked}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"import isolation failed: {proc.stderr}"


def test_constructor_validation_async_hook_rejection_and_config_snapshot() -> None:
    stub = _StubResolver(
        lambda _d, _p: (_ for _ in ()).throw(
            VerificationError(VerificationCode.RECORD_NOT_FOUND, "missing", transient=False)
        )
    )

    with pytest.raises(ArgumentError):
        create_known_verifier(None)  # type: ignore[arg-type]
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, config="invalid")  # type: ignore[arg-type]
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, mode="permissive")
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, mode="STRICT")
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, KnownVerifierConfig(mode=None))  # type: ignore[arg-type]
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, on_unregistered="not-callable")  # type: ignore[arg-type]
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, http_verifier=object())  # type: ignore[arg-type]

    # Async def coroutine hook and async callable object MUST be rejected at construction.
    async def _async_hook(_ev: UnregisteredEvent) -> None:
        return None

    class _AsyncCallable:
        async def __call__(self, _ev: UnregisteredEvent) -> None:
            return None

    with pytest.raises(ArgumentError):
        create_known_verifier(stub, on_unregistered=_async_hook)  # type: ignore[arg-type]
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, on_unregistered=_AsyncCallable())  # type: ignore[arg-type]

    # Lambda returning a coroutine at runtime fails closed (never silently dropped).
    def _sneaky_hook(_ev: UnregisteredEvent) -> Any:
        async def _inner() -> None:
            return None

        return _inner()

    kv_sneaky = create_known_verifier(stub, mode=GateMode.OPTIONAL, on_unregistered=_sneaky_hook)
    with pytest.raises(ArgumentError, match="must not return an awaitable"):
        kv_sneaky.verify_domain("missing.example.com")

    # Default omitted config and omitted mode MUST select GateMode.STRICT.
    kv_default = create_known_verifier(stub)
    assert kv_default.mode is GateMode.STRICT
    with pytest.raises(UnregisteredError) as default_exc:
        kv_default.verify_domain("default-strict.example.com")
    assert default_exc.value.registration_url == REGISTRATION_URL
    assert default_exc.value.reason is UnregisteredReason.RECORD_NOT_FOUND
    assert default_exc.value.__cause__ is not None

    # Config snapshot prevents post-construction mutation.
    cfg = KnownVerifierConfig(mode=GateMode.STRICT)
    kv = create_known_verifier(stub, cfg)
    assert kv.mode is GateMode.STRICT
    cfg.mode = GateMode.OPTIONAL
    cfg.http_verifier = _StubHttpVerifier(lambda *_: _fake_verified())
    cfg.on_unregistered = lambda _ev: (_ for _ in ()).throw(AssertionError("mutated hook ran"))

    with pytest.raises(UnregisteredError) as exc_info:
        kv.verify_domain("missing.example.com")
    assert exc_info.value.registration_url == REGISTRATION_URL
    assert exc_info.value.reason is UnregisteredReason.RECORD_NOT_FOUND
    assert exc_info.value.transient is False
    with pytest.raises(ArgumentError):
        kv.verify_http_request(HttpRequest(method="GET", url="https://partner.example/data"))


@pytest.mark.asyncio
async def test_verify_domain_sync_async_peer_cert_hook_errors_and_budget() -> None:
    # 1. VERIFIED outcome, peer_cert forwarding, and minimal sync-only resolver without peer_cert kwarg.
    seen_peer: list[Any] = []
    vd = _fake_verified("agent.example.com")
    resolver = _StubResolver(lambda d, p: (seen_peer.append((d, p)), vd)[1])
    cert = TLSCertificate(
        not_after=datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365),
        san_dns_names=["agent.example.com"],
    )
    events: list[UnregisteredEvent] = []
    kv = create_known_verifier(resolver, mode=GateMode.STRICT, on_unregistered=events.append)

    out_sync = kv.verify_domain("agent.example.com", peer_cert=cert)
    out_async = await kv.async_verify_domain("agent.example.com", peer_cert=cert)
    for out in (out_sync, out_async):
        assert out.status is VerifierStatus.VERIFIED
        assert out.allowed is True
        assert out.verified_domain is vd
        assert out.registration_url is None
        assert out.reason is None
        assert out.subject is None
    assert seen_peer == [("agent.example.com", cert), ("agent.example.com", cert)]
    assert events == []

    # Minimal sync-only resolver works in both sync and async (offloaded to worker thread).
    minimal_sync = _SyncOnlyResolver(lambda _d: vd)
    kv_min = create_known_verifier(minimal_sync)
    assert kv_min.verify_domain("agent.example.com").status is VerifierStatus.VERIFIED
    assert (await kv_min.async_verify_domain("agent.example.com")).status is VerifierStatus.VERIFIED

    # Async-only resolver rejects sync verify_domain with ArgumentError.
    kv_async_only = create_known_verifier(_AsyncOnlyResolver(lambda _d, _p: vd))
    with pytest.raises(ArgumentError):
        kv_async_only.verify_domain("agent.example.com")
    assert (await kv_async_only.async_verify_domain("agent.example.com")).status is VerifierStatus.VERIFIED

    # 2. Unnormalizable or non-string domain omits subject; None return fails closed.
    rnf_stub = _StubResolver(
        lambda _d, _p: (_ for _ in ()).throw(
            VerificationError(VerificationCode.RECORD_NOT_FOUND, "nx", transient=False)
        )
    )
    kv_opt = create_known_verifier(rnf_stub, mode=GateMode.OPTIONAL)
    assert kv_opt.verify_domain("bad\r\nnewline").subject is None
    assert kv_opt.verify_domain(None).subject is None  # type: ignore[arg-type]

    kv_none = create_known_verifier(_StubResolver(lambda _d, _p: None), mode=GateMode.OPTIONAL)
    with pytest.raises(VerificationError) as none_exc:
        kv_none.verify_domain("agent.example.com")
    assert none_exc.value.code == VerificationCode.RECORD_INVALID

    # 3. Raising on_unregistered propagates in both STRICT and OPTIONAL modes.
    for mode in (GateMode.STRICT, GateMode.OPTIONAL):
        kv_boom = create_known_verifier(
            rnf_stub,
            mode=mode,
            on_unregistered=lambda _ev: (_ for _ in ()).throw(RuntimeError("observer boom")),
        )
        with pytest.raises(RuntimeError, match="observer boom"):
            kv_boom.verify_domain("missing.example.com")
        with pytest.raises(RuntimeError, match="observer boom"):
            await kv_boom.async_verify_domain("missing.example.com")

    # 4. verification_budget bounds sync-only resolver in async_verify_domain and never invokes on_unregistered after expiry.
    unblock = threading.Event()

    def _slow_rnf(_d: str) -> VerifiedDomain:
        unblock.wait(timeout=0.4)
        raise VerificationError(VerificationCode.RECORD_NOT_FOUND, "late nx", transient=False)

    hook_calls = 0

    def _record_hook(_ev: UnregisteredEvent) -> None:
        nonlocal hook_calls
        hook_calls += 1

    kv_slow = create_known_verifier(
        _SyncOnlyResolver(_slow_rnf),
        mode=GateMode.OPTIONAL,
        on_unregistered=_record_hook,
    )
    start = time.monotonic()
    try:
        with pytest.raises(VerificationError) as budget_exc:
            with verification_budget(0.05):
                await kv_slow.async_verify_domain("slow.example.com")
        elapsed = time.monotonic() - start
        assert budget_exc.value.code == VerificationCode.DEADLINE_EXCEEDED
        assert budget_exc.value.transient is True
        assert elapsed < 0.25
        assert hook_calls == 0
    finally:
        unblock.set()

    # 5. asyncio.CancelledError propagates without invoking on_unregistered.
    class _CancellableAsyncResolver:
        async def async_verify_domain(self, _d: str, *, peer_cert: Any = None) -> VerifiedDomain:
            raise asyncio.CancelledError()

    cancel_events: list[UnregisteredEvent] = []
    kv_cancel = create_known_verifier(
        _CancellableAsyncResolver(),
        mode=GateMode.OPTIONAL,
        on_unregistered=cancel_events.append,
    )
    with pytest.raises(asyncio.CancelledError):
        await kv_cancel.async_verify_domain("cancel.example.com")
    assert cancel_events == []


@pytest.mark.asyncio
async def test_http_header_edge_cases_and_real_profiles() -> None:
    stub = _StubResolver(lambda _d, _p: _fake_verified())
    http_stub = _StubHttpVerifier(lambda *_: _fake_verified())
    kv_opt = create_known_verifier(stub, mode=GateMode.OPTIONAL, http_verifier=http_stub)

    # 1. Duplicate case-variant blank headers, Sequence[(k, v)] blank headers, and None header values -> UNREGISTERED.
    for req in (
        HttpRequest(method="GET", url="https://partner.example/data", headers={}),
        HttpRequest(
            method="GET",
            url="https://partner.example/data",
            headers={"Signature": " ", "signature": "\t", "Signature-Input": "\t", "signature-input": " "},
        ),
        HttpRequest(
            method="GET",
            url="https://partner.example/data",
            headers={"Signature": None, "Signature-Input": None},  # type: ignore[dict-item]
        ),
    ):
        out = kv_opt.verify_http_request(req)
        assert out.status is VerifierStatus.UNREGISTERED
        assert out.reason is UnregisteredReason.MISSING_HTTP_SIGNATURE
        out_a = await kv_opt.async_verify_http_request(req)
        assert out_a.status is VerifierStatus.UNREGISTERED
        assert out_a.reason is UnregisteredReason.MISSING_HTTP_SIGNATURE
    assert http_stub.calls == 0

    class _TupleHeadersReq:
        def __init__(self, headers: list[tuple[str, str]]) -> None:
            self.headers = headers

        def get_header(self, name: str) -> str | None:
            vals = [v for k, v in self.headers if k.lower() == name.lower()]
            return ", ".join(vals) if vals else None

    tuple_blank = _TupleHeadersReq([("Signature", ""), ("signature", "  \t ")])
    assert kv_opt.verify_http_request(tuple_blank).reason is UnregisteredReason.MISSING_HTTP_SIGNATURE  # type: ignore[arg-type]
    assert http_stub.calls == 0

    # 2. Non-OWS whitespace (\r, \n, \v, \f, \x85, \xa0, \ufeff) and oversized blank header delegate and fail closed.
    for bad_val in ("\r", "\n", "\v", "\f", "\x85", "\xa0", "\ufeff", " " * 17_000):
        fail_http = _StubHttpVerifier(
            lambda *_: (_ for _ in ()).throw(
                VerificationError(VerificationCode.SIGNATURE_INVALID, "bad header", transient=False)
            )
        )
        kv_bad = create_known_verifier(stub, mode=GateMode.OPTIONAL, http_verifier=fail_http)
        req = HttpRequest(method="GET", url="https://partner.example/data", headers={"Signature": bad_val})
        with pytest.raises(VerificationError) as exc_info:
            kv_bad.verify_http_request(req)
        assert not isinstance(exc_info.value, UnregisteredError)
        assert exc_info.value.code == VerificationCode.SIGNATURE_INVALID
        assert fail_http.calls == 1

    # 3. Partial header with buggy custom verifier returning success still fails closed.
    buggy_http = _StubHttpVerifier(lambda *_: _fake_verified())
    kv_buggy = create_known_verifier(stub, mode=GateMode.OPTIONAL, http_verifier=buggy_http)
    with pytest.raises(VerificationError) as partial_exc:
        kv_buggy.verify_http_request(
            HttpRequest(method="GET", url="https://partner.example/data", headers={"Signature": "sig1=:AAAA:"})
        )
    assert partial_exc.value.code == VerificationCode.SIGNATURE_INVALID

    # 4. Sync-only HTTP verifier works under async_verify_http_request and honors verification_budget.
    sync_http = _SyncOnlyHttpVerifier(lambda *_: _fake_verified("sync-http.example.com"))
    kv_sync_http = create_known_verifier(stub, http_verifier=sync_http)
    req_signed = HttpRequest(
        method="GET",
        url="https://partner.example/data",
        headers={"Signature": "sig1=:AAAA:", "Signature-Input": 'sig1=("@method");keyid="a.example.com#k1"'},
    )
    assert (await kv_sync_http.async_verify_http_request(req_signed)).status is VerifierStatus.VERIFIED

    # 5. Real IdentityManager + HttpSignatureProfile E2E (DNSSEC required, valid signed, RecordNotFound,
    # partial, forged, multi-signature non-masking, and no negative caching).
    domain = "agent.example.com"
    fix = _build_real_published_fixture(domain)
    published = False

    class _SwitchableDNS(DNSResolver):
        def fetch_txt(self, name: str) -> tuple[list[TXTRecord], DNSSECState]:
            if published and name == f"_dnsid.{domain}":
                return ([TXTRecord(strings=[fix["txt_value"].encode("ascii")], ttl=60)], DNSSECState.UNSIGNED)
            return ([], DNSSECState.UNSIGNED)

    # DNSSECMode.REQUIRED on unsigned NXDOMAIN -> DNSSEC_FAILED (never UNREGISTERED).
    dnssec_mgr = IdentityManager(
        DnsidConfig(verification=VerificationConfig(dnssec_mode=DNSSECMode.REQUIRED)),
        deps=IdentityManagerDependencies(
            dns_resolver=_SwitchableDNS(),
            https_fetcher=fix["fetcher"],
            log_registry=fix["logs"],
        ),
    )
    kv_dnssec = create_known_verifier(dnssec_mgr, mode=GateMode.OPTIONAL)
    with pytest.raises(VerificationError) as dnssec_exc:
        kv_dnssec.verify_domain(domain)
    assert not isinstance(dnssec_exc.value, UnregisteredError)
    assert dnssec_exc.value.code == VerificationCode.DNSSEC_FAILED

    # Real no-negative-cache sequence: missing -> publish -> VERIFIED.
    mgr = IdentityManager(
        DnsidConfig(),
        deps=IdentityManagerDependencies(
            dns_resolver=_SwitchableDNS(),
            https_fetcher=fix["fetcher"],
            log_registry=fix["logs"],
        ),
    )
    kv_seq = create_known_verifier(mgr, mode=GateMode.STRICT)
    with pytest.raises(UnregisteredError) as pre_exc:
        kv_seq.verify_domain(domain)
    assert pre_exc.value.subject == domain
    published = True
    post_out = kv_seq.verify_domain(domain)
    assert post_out.status is VerifierStatus.VERIFIED
    assert post_out.verified_domain is not None
    assert post_out.verified_domain.domain == domain

    # Real HttpSignatureProfile signed valid, partial, forged, RecordNotFound, and multi-sig.
    signer = HttpSignatureProfile(resolver=mgr, key_provider=fix["op_key"], domain=domain)
    verifier = HttpSignatureProfile(resolver=mgr, key_provider=None, domain="")
    kv_http = create_known_verifier(mgr, mode=GateMode.OPTIONAL, http_verifier=verifier)

    valid_req = signer.create_signed_http_request(HttpRequest(method="GET", url="https://partner.example/api"))
    ok_sync = kv_http.verify_http_request(valid_req)
    ok_async = await kv_http.async_verify_http_request(valid_req)
    assert ok_sync.status is VerifierStatus.VERIFIED and ok_sync.verified_domain is not None
    assert ok_async.status is VerifierStatus.VERIFIED and ok_async.verified_domain is not None

    # Partial header -> SIGNATURE_INVALID.
    partial_req = HttpRequest(
        method="GET",
        url="https://partner.example/api",
        headers={"Signature": valid_req.get_header("Signature") or ""},
    )
    with pytest.raises(VerificationError) as real_partial:
        kv_http.verify_http_request(partial_req)
    assert real_partial.value.code == VerificationCode.SIGNATURE_INVALID

    # Real signed request from unregistered domain -> UNREGISTERED with extracted subject (sync + async).
    unreg_signer = HttpSignatureProfile(resolver=mgr, key_provider=fix["op_key"], domain="newagent.example.com")
    unreg_req = unreg_signer.create_signed_http_request(HttpRequest(method="GET", url="https://partner.example/api"))
    for res in (kv_http.verify_http_request(unreg_req), await kv_http.async_verify_http_request(unreg_req)):
        assert res.status is VerifierStatus.UNREGISTERED
        assert res.allowed is True
        assert res.reason is UnregisteredReason.RECORD_NOT_FOUND
        assert res.subject == "newagent.example.com"
        assert res.registration_url == REGISTRATION_URL

    # Multi-signature request combining forged registered sig + unregistered sig MUST fail closed,
    # including when Signature-Input is padded past 16 KiB (still under http_signatures' 64 KiB cap).
    now = int(time.time())
    for extra_param in ("", f';nonce="{"a" * 16500}"'):
        multi_req = HttpRequest(
            method="GET",
            url="https://partner.example/api",
            headers={
                "Signature": (
                    "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:, "
                    "sig2=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==:"
                ),
                "Signature-Input": (
                    f'sig1=("@method" "@authority" "@target-uri");created={now};keyid="{domain}#ku-1";alg="ed25519";tag="dnsid-http-sig-v1", '
                    f'sig2=("@method" "@authority" "@target-uri");created={now};keyid="newagent.example.com#ku-1";alg="ed25519";tag="dnsid-http-sig-v1"{extra_param}'
                ),
            },
        )
        with pytest.raises(VerificationError) as multi_exc:
            kv_http.verify_http_request(multi_req)
        assert not isinstance(multi_exc.value, UnregisteredError)

    # Multi-'#' keyid omits subject cleanly (uses parse_key_id).
    rnf_http = _StubHttpVerifier(
        lambda *_: (_ for _ in ()).throw(
            VerificationError(VerificationCode.RECORD_NOT_FOUND, "nx", transient=False)
        )
    )
    kv_mh = create_known_verifier(mgr, mode=GateMode.OPTIONAL, http_verifier=rnf_http)
    mh_req = HttpRequest(
        method="GET",
        url="https://partner.example/api",
        headers={
            "Signature": "sig1=:AAAA:",
            "Signature-Input": 'sig1=("@method");keyid="agent.example.com#k1#extra"',
        },
    )
    mh_out = kv_mh.verify_http_request(mh_req)
    assert mh_out.status is VerifierStatus.UNREGISTERED
    assert mh_out.subject is None


@pytest.mark.asyncio
async def test_all_57_vendored_conformance_vectors_sync_and_async() -> None:
    vectors_path = pathlib.Path(os.environ.get("KNOWN_VERIFIER_VECTORS_PATH") or str(VECTORS_PATH))
    fixture = json.loads(vectors_path.read_text(encoding="utf-8"))
    assert fixture["registrationUrl"] == REGISTRATION_URL

    code_map = {
        "RecordNotFound": VerificationCode.RECORD_NOT_FOUND,
        "DNSResolution": VerificationCode.DNS_RESOLUTION,
        "DNSSECFailed": VerificationCode.DNSSEC_FAILED,
        "RecordInvalid": VerificationCode.RECORD_INVALID,
        "SignatureInvalid": VerificationCode.SIGNATURE_INVALID,
        "KeyNotFound": VerificationCode.KEY_NOT_FOUND,
        "JWKSUnavailable": VerificationCode.JWKS_UNAVAILABLE,
        "StatusUnavailable": VerificationCode.STATUS_UNAVAILABLE,
        "StatusNotActive": VerificationCode.STATUS_NOT_ACTIVE,
        "KeyAgeExceeded": VerificationCode.KEY_AGE_EXCEEDED,
        "LogError": VerificationCode.LOG_ERROR,
        "CounterpartyNotAccepted": VerificationCode.COUNTERPARTY_NOT_ACCEPTED,
        "TLSError": VerificationCode.TLS_ERROR,
        "FetchPolicyDenied": VerificationCode.FETCH_POLICY_DENIED,
        "HTTPError": VerificationCode.HTTP_ERROR,
    }

    class _HookError(RuntimeError):
        pass

    hook_sentinel = _HookError("observer hook failed")

    def run_underlying(u: dict[str, Any]) -> VerifiedDomain:
        if u["kind"] == "verified":
            return _fake_verified(u["domain"])
        if u["kind"] == "verification_error":
            kwargs: dict[str, Any] = {
                "transient": bool(u["transient"]),
            }
            if u.get("agentState"):
                kwargs["agent_state"] = AgentState(u["agentState"])
            if u.get("errorCategory"):
                kwargs["category"] = LifecycleErrorCategory(u["errorCategory"])
            if "httpStatus" in u:
                kwargs["http_status"] = int(u["httpStatus"])
            raise VerificationError(code_map[u["code"]], u["message"], **kwargs)
        if u["kind"] == "argument_error":
            raise ArgumentError(u["message"])
        if u["kind"] == "validation_error":
            raise ValidationError(u["message"])
        if u["kind"] == "deadline_exceeded":
            raise VerificationError(VerificationCode.DEADLINE_EXCEEDED, u["message"], transient=True)
        if u["kind"] == "canceled":
            raise VerificationError(VerificationCode.DEADLINE_EXCEEDED, u["message"], transient=True)
        raise AssertionError(f"unhandled underlying kind: {u['kind']!r}")

    def assert_expectation(
        call_sync_or_res: Any,
        exp: dict[str, Any],
        events: list[UnregisteredEvent],
        want_mode: GateMode,
    ) -> None:
        kind = exp["kind"]
        if kind == "outcome":
            out = call_sync_or_res()
            assert out.status.value == exp["status"]
            assert out.allowed is exp["allowed"]
            if exp["status"] == "VERIFIED":
                assert out.verified_domain is not None
                assert out.registration_url is None
                assert out.reason is None
                assert out.subject is None
            else:
                assert out.verified_domain is None
                assert out.registration_url == exp["registrationUrl"]
                assert out.reason.value == exp["reason"]
                assert out.subject == exp.get("subject")
                last = events[-1]
                assert last.registration_url == exp["registrationUrl"]
                assert last.reason.value == exp["reason"]
                assert last.subject == exp.get("subject")
                assert last.mode is want_mode
        elif kind == "unregistered_error":
            with pytest.raises(UnregisteredError) as exc_info:
                call_sync_or_res()
            assert exc_info.value.reason.value == exp["reason"]
            assert exc_info.value.registration_url == exp["registrationUrl"]
            assert exc_info.value.transient is exp["transient"]
            assert exc_info.value.subject == exp.get("subject")
            last = events[-1]
            assert last.reason.value == exp["reason"]
            assert last.registration_url == exp["registrationUrl"]
            assert last.subject == exp.get("subject")
            assert last.mode is want_mode
        elif kind == "passthrough_error":
            with pytest.raises(VerificationError) as exc_info:
                call_sync_or_res()
            assert not isinstance(exc_info.value, UnregisteredError)
            assert exc_info.value.code == code_map[exp["code"]]
            if "transient" in exp:
                assert exc_info.value.transient is exp["transient"]
            if "agentState" in exp:
                assert exc_info.value.agent_state == AgentState(exp["agentState"])
            if "errorCategory" in exp:
                assert exc_info.value.category == LifecycleErrorCategory(exp["errorCategory"])
            if "httpStatus" in exp:
                assert exc_info.value.http_status == int(exp["httpStatus"])
        elif kind == "passthrough_argument_error":
            with pytest.raises(ArgumentError):
                call_sync_or_res()
        elif kind == "passthrough_validation_error":
            with pytest.raises(ValidationError):
                call_sync_or_res()
        elif kind in ("passthrough_deadline_error", "passthrough_canceled_error"):
            with pytest.raises(VerificationError) as exc_info:
                call_sync_or_res()
            assert not isinstance(exc_info.value, UnregisteredError)
            assert exc_info.value.code == VerificationCode.DEADLINE_EXCEEDED
        elif kind == "passthrough_hook_error":
            with pytest.raises(_HookError) as exc_info:
                call_sync_or_res()
            assert exc_info.value is hook_sentinel
        else:
            raise AssertionError(f"unhandled expect.kind: {kind!r}")

    async def assert_expectation_async(
        call_async: Any,
        exp: dict[str, Any],
        events: list[UnregisteredEvent],
        want_mode: GateMode,
    ) -> None:
        kind = exp["kind"]
        if kind == "outcome":
            out = await call_async()
            assert_expectation(lambda: out, exp, events, want_mode)
        elif kind == "unregistered_error":
            with pytest.raises(UnregisteredError) as exc_info:
                await call_async()
            assert exc_info.value.reason.value == exp["reason"]
            assert exc_info.value.registration_url == exp["registrationUrl"]
            assert exc_info.value.transient is exp["transient"]
            assert exc_info.value.subject == exp.get("subject")
            last = events[-1]
            assert last.mode is want_mode
        elif kind == "passthrough_error":
            with pytest.raises(VerificationError) as exc_info:
                await call_async()
            assert not isinstance(exc_info.value, UnregisteredError)
            assert exc_info.value.code == code_map[exp["code"]]
            if "transient" in exp:
                assert exc_info.value.transient is exp["transient"]
            if "agentState" in exp:
                assert exc_info.value.agent_state == AgentState(exp["agentState"])
            if "errorCategory" in exp:
                assert exc_info.value.category == LifecycleErrorCategory(exp["errorCategory"])
            if "httpStatus" in exp:
                assert exc_info.value.http_status == int(exp["httpStatus"])
        elif kind == "passthrough_argument_error":
            with pytest.raises(ArgumentError):
                await call_async()
        elif kind == "passthrough_validation_error":
            with pytest.raises(ValidationError):
                await call_async()
        elif kind in ("passthrough_deadline_error", "passthrough_canceled_error"):
            with pytest.raises(VerificationError) as exc_info:
                await call_async()
            assert not isinstance(exc_info.value, UnregisteredError)
            assert exc_info.value.code == VerificationCode.DEADLINE_EXCEEDED
        elif kind == "passthrough_hook_error":
            with pytest.raises(_HookError) as exc_info:
                await call_async()
            assert exc_info.value is hook_sentinel
        else:
            raise AssertionError(f"unhandled expect.kind: {kind!r}")

    def _make_observer(events: list[UnregisteredEvent], should_fail: bool) -> Any:
        def _obs(ev: UnregisteredEvent) -> None:
            events.append(ev)
            if should_fail:
                raise hook_sentinel

        return _obs

    for tc in fixture["domainCases"]:
        raw_mode = tc["mode"]
        want_mode = GateMode(raw_mode)
        should_fail_hook = bool(tc.get("onUnregisteredError"))
        is_canceled = bool(tc.get("canceled"))

        # Sync
        sync_events: list[UnregisteredEvent] = []
        kv_s = KnownVerifier(
            _StubResolver(lambda _d, _p, u=tc["underlying"]: run_underlying(u)),
            mode=raw_mode,
            on_unregistered=_make_observer(sync_events, should_fail_hook),
        )

        def _call_sync_domain(v: KnownVerifier = kv_s, dom: str = tc["domain"], c: bool = is_canceled) -> Any:
            if c:
                cancel_ev = threading.Event()
                with verification_budget(5.0, cancelled=cancel_ev):
                    cancel_ev.set()
                    return v.verify_domain(dom)
            return v.verify_domain(dom)

        assert_expectation(_call_sync_domain, tc["expect"], sync_events, want_mode)
        assert len(sync_events) == tc["expect"]["observerCalls"], tc["id"]

        # Async
        async_events: list[UnregisteredEvent] = []
        kv_a = KnownVerifier(
            _StubResolver(lambda _d, _p, u=tc["underlying"]: run_underlying(u)),
            mode=raw_mode,
            on_unregistered=_make_observer(async_events, should_fail_hook),
        )

        async def _call_async_domain(v: KnownVerifier = kv_a, dom: str = tc["domain"], c: bool = is_canceled) -> Any:
            if c:
                cancel_ev = threading.Event()
                with verification_budget(5.0, cancelled=cancel_ev):
                    cancel_ev.set()
                    return await v.async_verify_domain(dom)
            return await v.async_verify_domain(dom)

        await assert_expectation_async(_call_async_domain, tc["expect"], async_events, want_mode)
        assert len(async_events) == tc["expect"]["observerCalls"], tc["id"]

    for tc in fixture["httpCases"]:
        raw_mode = tc["mode"]
        want_mode = GateMode(raw_mode)
        should_fail_hook = bool(tc.get("onUnregisteredError"))
        is_canceled = bool(tc.get("canceled"))

        def _make_http(u: dict[str, Any], cid: str) -> _StubHttpVerifier:
            def _fn(*_args: Any) -> VerifiedDomain:
                if u["kind"] == "must_not_be_called":
                    raise AssertionError(f"http_verifier must not be called for {cid}")
                return run_underlying(u)

            return _StubHttpVerifier(_fn)

        if tc.get("headerEntries"):
            raw_headers: Any = [(k, v) for k, v in tc["headerEntries"]]
        else:
            raw_headers = dict(tc.get("headers") or {})
            for k, spec in (tc.get("headerRepeat") or {}).items():
                raw_headers[k] = f"{spec.get('prefix', '')}{spec['char'] * spec['count']}{spec.get('suffix', '')}"
        req = HttpRequest(method="GET", url="https://partner.example/data", headers=raw_headers)

        # Sync
        sync_events = []
        h_s = _make_http(tc["underlying"], tc["id"])
        kv_s = KnownVerifier(
            _StubResolver(lambda _d, _p: _fake_verified()),
            mode=raw_mode,
            http_verifier=h_s,
            on_unregistered=_make_observer(sync_events, should_fail_hook),
        )

        def _call_sync_http(v: KnownVerifier = kv_s, r: HttpRequest = req, c: bool = is_canceled) -> Any:
            if c:
                cancel_ev = threading.Event()
                with verification_budget(5.0, cancelled=cancel_ev):
                    cancel_ev.set()
                    return v.verify_http_request(r)
            return v.verify_http_request(r)

        assert_expectation(_call_sync_http, tc["expect"], sync_events, want_mode)
        if tc["underlying"]["kind"] == "must_not_be_called":
            assert h_s.calls == 0
        assert len(sync_events) == tc["expect"]["observerCalls"], tc["id"]

        # Async
        async_events = []
        h_a = _make_http(tc["underlying"], tc["id"])
        kv_a = KnownVerifier(
            _StubResolver(lambda _d, _p: _fake_verified()),
            mode=raw_mode,
            http_verifier=h_a,
            on_unregistered=_make_observer(async_events, should_fail_hook),
        )

        async def _call_async_http(v: KnownVerifier = kv_a, r: HttpRequest = req, c: bool = is_canceled) -> Any:
            if c:
                cancel_ev = threading.Event()
                with verification_budget(5.0, cancelled=cancel_ev):
                    cancel_ev.set()
                    return await v.async_verify_http_request(r)
            return await v.async_verify_http_request(r)

        await assert_expectation_async(_call_async_http, tc["expect"], async_events, want_mode)
        if tc["underlying"]["kind"] == "must_not_be_called":
            assert h_a.calls == 0
        assert len(async_events) == tc["expect"]["observerCalls"], tc["id"]

    for seq in fixture["sequenceCases"]:
        raw_mode = seq["mode"]
        want_mode = GateMode(raw_mode)
        for is_async in (False, True):
            idx = 0
            seq_events: list[UnregisteredEvent] = []
            kv = KnownVerifier(
                _StubResolver(lambda _d, _p: run_underlying(seq["steps"][idx]["underlying"])),
                mode=raw_mode,
                on_unregistered=seq_events.append,
            )
            for i, step in enumerate(seq["steps"]):
                idx = i
                before = len(seq_events)
                if is_async:
                    await assert_expectation_async(
                        lambda: kv.async_verify_domain(seq["domain"]),
                        step["expect"],
                        seq_events,
                        want_mode,
                    )
                else:
                    assert_expectation(
                        lambda: kv.verify_domain(seq["domain"]),
                        step["expect"],
                        seq_events,
                        want_mode,
                    )
                assert len(seq_events) - before == step["expect"]["observerCallsDelta"]
                assert len(seq_events) == step["expect"]["observerCallsTotal"]

    for ctor in fixture["constructorCases"]:
        assert ctor["expect"]["kind"] == "argument_error"
        raw_mode = ctor["mode"]
        resolver = _StubResolver(lambda _d, _p: _fake_verified()) if ctor["resolverPresent"] else None
        if ctor.get("operation") == "verify_http_request":
            kv = KnownVerifier(resolver, mode=raw_mode)  # type: ignore[arg-type]
            req = HttpRequest(method="GET", url="https://partner.example/data")
            with pytest.raises(ArgumentError):
                kv.verify_http_request(req)
            with pytest.raises(ArgumentError):
                await kv.async_verify_http_request(req)
        else:
            with pytest.raises(ArgumentError):
                KnownVerifier(resolver, mode=raw_mode)  # type: ignore[arg-type]
