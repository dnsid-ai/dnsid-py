"""Tests for dnsid.known_verify."""

from __future__ import annotations

import json
import pathlib
from collections.abc import Callable
from typing import Any

import pytest

import dnsid
from dnsid import (
    ArgumentError,
    DnsidConfig,
    DNSResolver,
    DNSSECMode,
    DNSSECState,
    HttpRequest,
    HttpSignatureProfile,
    IdentityManager,
    IdentityManagerDependencies,
    VerificationCode,
    VerificationConfig,
    VerificationError,
    VerifiedDomain,
)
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
from dnsid.models import HttpVerificationOptions, TLSCertificate, TXTRecord

FAKE_VERIFIED = object()


class _StubResolver:
    def __init__(self, fn: Callable[[str], Any]) -> None:
        self._fn = fn

    def verify_domain(
        self, domain: str, peer_cert: TLSCertificate | None = None
    ) -> VerifiedDomain:
        return self._fn(domain)  # type: ignore[no-any-return]

    async def async_verify_domain(
        self, domain: str, peer_cert: TLSCertificate | None = None
    ) -> VerifiedDomain:
        return self._fn(domain)  # type: ignore[no-any-return]


class _StubHttpVerifier:
    def __init__(self, fn: Callable[[HttpRequest], Any]) -> None:
        self._fn = fn
        self.calls = 0

    def verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        self.calls += 1
        return self._fn(req)  # type: ignore[no-any-return]

    async def async_verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        self.calls += 1
        return self._fn(req)  # type: ignore[no-any-return]


class _SwitchableDNS(DNSResolver):
    def __init__(self) -> None:
        self.mode = "nodata"

    def fetch_txt(self, name: str) -> tuple[list[TXTRecord], DNSSECState]:
        if self.mode == "timeout":
            raise VerificationError(
                VerificationCode.DNS_RESOLUTION, "dns timeout", transient=True
            )
        if self.mode == "dnssec_failed":
            return [], DNSSECState.FAILED
        return [], DNSSECState.UNSIGNED


def test_core_package_does_not_reexport_known_verify() -> None:
    for symbol in ("KnownVerifier", "create_known_verifier", "UnregisteredError", "REGISTRATION_URL"):
        assert symbol not in dnsid.__all__
        assert not hasattr(dnsid, symbol)


def test_constructor_validation_and_config_snapshot() -> None:
    with pytest.raises(ArgumentError):
        create_known_verifier(None)  # type: ignore[arg-type]

    stub = _StubResolver(lambda _: FAKE_VERIFIED)
    with pytest.raises(ArgumentError):
        create_known_verifier(stub, mode="permissive")

    kv_default = create_known_verifier(stub)
    assert kv_default.mode is GateMode.STRICT

    cfg = KnownVerifierConfig(mode=GateMode.STRICT)
    unreg_stub = _StubResolver(
        lambda _: (_ for _ in ()).throw(
            VerificationError(VerificationCode.RECORD_NOT_FOUND, "missing")
        )
    )
    kv = KnownVerifier(unreg_stub, cfg)

    mutated_calls = 0

    def _mutated(_ev: UnregisteredEvent) -> None:
        nonlocal mutated_calls
        mutated_calls += 1

    cfg.mode = GateMode.OPTIONAL
    cfg.on_unregistered = _mutated

    with pytest.raises(UnregisteredError):
        kv.verify_domain("agent.example.com")
    assert mutated_calls == 0


@pytest.mark.asyncio
async def test_verify_domain_strict_and_optional_sync_and_async() -> None:
    cause = VerificationError(VerificationCode.RECORD_NOT_FOUND, "no record")
    stub = _StubResolver(lambda _: (_ for _ in ()).throw(cause))

    strict_events: list[UnregisteredEvent] = []
    kv_strict = KnownVerifier(stub, mode=GateMode.STRICT, on_unregistered=strict_events.append)

    with pytest.raises(UnregisteredError) as exc_info:
        kv_strict.verify_domain("Missing.Example.COM.")
    err = exc_info.value
    assert err.registration_url == REGISTRATION_URL
    assert err.reason is UnregisteredReason.RECORD_NOT_FOUND
    assert err.subject == "missing.example.com"
    assert err.transient is False
    assert err.__cause__ is cause
    assert len(strict_events) == 1

    with pytest.raises(UnregisteredError) as async_exc:
        await kv_strict.async_verify_domain("Missing.Example.COM.")
    assert async_exc.value.registration_url == REGISTRATION_URL
    assert async_exc.value.subject == "missing.example.com"

    opt_events: list[UnregisteredEvent] = []
    kv_opt = KnownVerifier(stub, mode=GateMode.OPTIONAL, on_unregistered=opt_events.append)
    out = kv_opt.verify_domain("agent.example.com")
    assert out.status is VerifierStatus.UNREGISTERED
    assert out.allowed is True
    assert out.registration_url == REGISTRATION_URL
    assert out.reason is UnregisteredReason.RECORD_NOT_FOUND
    assert out.subject == "agent.example.com"
    assert out.verified_domain is None

    async_out = await kv_opt.async_verify_domain("agent.example.com")
    assert async_out == out
    assert len(opt_events) == 2


def test_non_record_not_found_errors_propagate_in_both_modes() -> None:
    failures: list[Exception] = [
        VerificationError(VerificationCode.DNS_RESOLUTION, "timeout", transient=True),
        VerificationError(VerificationCode.DNSSEC_FAILED, "bogus"),
        VerificationError(VerificationCode.RECORD_INVALID, "malformed"),
        VerificationError(VerificationCode.SIGNATURE_INVALID, "bad sig"),
        VerificationError(VerificationCode.TLS_ERROR, "tls"),
        VerificationError(VerificationCode.KEY_AGE_EXCEEDED, "stale"),
        VerificationError(VerificationCode.STATUS_NOT_ACTIVE, "revoked", agent_state="REVOKED"),
        VerificationError(VerificationCode.LOG_ERROR, "log"),
        VerificationError(VerificationCode.COUNTERPARTY_NOT_ACCEPTED, "denied"),
        ArgumentError("invalid domain"),
    ]
    for mode in (GateMode.STRICT, GateMode.OPTIONAL):
        for expected in failures:
            calls = 0

            def _hook(_ev: UnregisteredEvent) -> None:
                nonlocal calls
                calls += 1

            stub = _StubResolver(lambda _, e=expected: (_ for _ in ()).throw(e))  # type: ignore[misc]
            kv = KnownVerifier(stub, mode=mode, on_unregistered=_hook)
            with pytest.raises(type(expected)) as exc_info:
                kv.verify_domain("agent.example.com")
            assert exc_info.value is expected
            assert not isinstance(exc_info.value, UnregisteredError)
            assert calls == 0


def test_real_identity_manager_dns_classification_and_no_negative_caching() -> None:
    dns = _SwitchableDNS()
    idm = IdentityManager(
        DnsidConfig(verification=VerificationConfig(dnssec_mode=DNSSECMode.AUTO)),
        deps=IdentityManagerDependencies(dns_resolver=dns),
    )
    kv = KnownVerifier(idm, mode=GateMode.STRICT)

    with pytest.raises(UnregisteredError) as exc_info:
        kv.verify_domain("agent.example.com")
    assert exc_info.value.registration_url == REGISTRATION_URL
    assert exc_info.value.reason is UnregisteredReason.RECORD_NOT_FOUND

    dns.mode = "timeout"
    with pytest.raises(VerificationError) as dns_exc:
        kv.verify_domain("agent.example.com")
    assert dns_exc.value.code == VerificationCode.DNS_RESOLUTION
    assert dns_exc.value.transient is True

    dns.mode = "dnssec_failed"
    with pytest.raises(VerificationError) as sec_exc:
        kv.verify_domain("agent.example.com")
    assert sec_exc.value.code == VerificationCode.DNSSEC_FAILED

    # Sequence test: missing then published succeeds on the same KnownVerifier instance.
    published = False

    def _resolve(_domain: str) -> Any:
        if not published:
            raise VerificationError(VerificationCode.RECORD_NOT_FOUND, "missing")
        return FAKE_VERIFIED

    kv_seq = KnownVerifier(_StubResolver(_resolve), mode=GateMode.STRICT)
    with pytest.raises(UnregisteredError):
        kv_seq.verify_domain("agent.example.com")
    published = True
    out = kv_seq.verify_domain("agent.example.com")
    assert out.status is VerifierStatus.VERIFIED
    assert out.allowed is True


@pytest.mark.asyncio
async def test_http_request_unsigned_partial_and_signed() -> None:
    base_stub = _StubResolver(lambda _: FAKE_VERIFIED)
    kv_no_http = KnownVerifier(base_stub)
    req_empty = HttpRequest(method="GET", url="https://partner.example/data")
    with pytest.raises(ArgumentError):
        kv_no_http.verify_http_request(req_empty)
    with pytest.raises(ArgumentError):
        await kv_no_http.async_verify_http_request(req_empty)

    # Completely unsigned (absent or whitespace-only headers) never calls http_verifier.
    for headers in ({}, {"Signature": "  \t ", "Signature-Input": " "}):
        for mode in (GateMode.STRICT, GateMode.OPTIONAL):
            http_stub = _StubHttpVerifier(lambda _: FAKE_VERIFIED)
            events: list[UnregisteredEvent] = []
            kv = KnownVerifier(
                base_stub, mode=mode, http_verifier=http_stub, on_unregistered=events.append
            )
            req = HttpRequest(method="GET", url="https://partner.example/data", headers=dict(headers))
            if mode is GateMode.STRICT:
                with pytest.raises(UnregisteredError) as exc_info:
                    kv.verify_http_request(req)
                assert exc_info.value.reason is UnregisteredReason.MISSING_HTTP_SIGNATURE
                assert exc_info.value.registration_url == REGISTRATION_URL
                with pytest.raises(UnregisteredError):
                    await kv.async_verify_http_request(req)
            else:
                out = kv.verify_http_request(req)
                assert out.status is VerifierStatus.UNREGISTERED
                assert out.allowed is True
                assert out.reason is UnregisteredReason.MISSING_HTTP_SIGNATURE
                assert out.registration_url == REGISTRATION_URL
                assert await kv.async_verify_http_request(req) == out
            assert http_stub.calls == 0
            assert len(events) == 2

    # Partial signature headers delegate to real HttpSignatureProfile and fail closed in OPTIONAL mode.
    idm = IdentityManager()
    real_http = HttpSignatureProfile(resolver=idm, key_provider=None, domain="")
    observer_calls = 0

    def _obs(_ev: UnregisteredEvent) -> None:
        nonlocal observer_calls
        observer_calls += 1

    kv_real = KnownVerifier(
        idm, mode=GateMode.OPTIONAL, http_verifier=real_http, on_unregistered=_obs
    )
    for headers in (
        {"Signature": "sig1=:AAAA:"},
        {"Signature-Input": 'sig1=("@method");keyid="agent.example.com#k1";created=1700000000'},
    ):
        req = HttpRequest(method="GET", url="https://partner.example/data", headers=headers)
        with pytest.raises(VerificationError) as exc_info:
            kv_real.verify_http_request(req)
        assert not isinstance(exc_info.value, UnregisteredError)
    assert observer_calls == 0

    # Signed request whose domain returns RECORD_NOT_FOUND becomes UNREGISTERED with subject.
    http_not_found = _StubHttpVerifier(
        lambda _: (_ for _ in ()).throw(
            VerificationError(VerificationCode.RECORD_NOT_FOUND, "missing")
        )
    )
    kv_signed = KnownVerifier(base_stub, mode=GateMode.STRICT, http_verifier=http_not_found)
    req_signed = HttpRequest(
        method="GET",
        url="https://partner.example/data",
        headers={
            "Signature": "sig1=:AAAA:",
            "Signature-Input": 'sig1=("@method");keyid="NewAgent.Example.COM.#k1";created=1700000000',
        },
    )
    with pytest.raises(UnregisteredError) as signed_exc:
        kv_signed.verify_http_request(req_signed)
    assert signed_exc.value.reason is UnregisteredReason.RECORD_NOT_FOUND
    assert signed_exc.value.subject == "newagent.example.com"
    assert signed_exc.value.registration_url == REGISTRATION_URL


def test_conformance_vectors_when_sibling_compliance_repo_present() -> None:
    fixture_path = (
        pathlib.Path(__file__).resolve().parent.parent.parent
        / "dnsid-sdk-compliance"
        / "docs"
        / "sdk-design"
        / "conformance"
        / "known-verifier.json"
    )
    if not fixture_path.is_file():
        pytest.skip("sibling dnsid-sdk-compliance checkout not present")

    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert data["registrationUrl"] == REGISTRATION_URL

    code_map = {
        "RecordNotFound": VerificationCode.RECORD_NOT_FOUND,
        "DNSResolution": VerificationCode.DNS_RESOLUTION,
        "DNSSECFailed": VerificationCode.DNSSEC_FAILED,
        "RecordInvalid": VerificationCode.RECORD_INVALID,
        "SignatureInvalid": VerificationCode.SIGNATURE_INVALID,
        "StatusNotActive": VerificationCode.STATUS_NOT_ACTIVE,
        "TerminalState": VerificationCode.STATUS_NOT_ACTIVE,
        "KeyAgeExceeded": VerificationCode.KEY_AGE_EXCEEDED,
        "LogError": VerificationCode.LOG_ERROR,
        "CounterpartyNotAccepted": VerificationCode.COUNTERPARTY_NOT_ACCEPTED,
    }

    for case in data["domainCases"]:
        calls = 0

        def _obs(_ev: UnregisteredEvent) -> None:
            nonlocal calls
            calls += 1

        def _make_fn(ro: dict[str, Any]) -> Callable[[str], Any]:
            def _fn(_domain: str) -> Any:
                if ro["type"] == "verified":
                    return FAKE_VERIFIED
                if ro["type"] == "argument_error":
                    raise ArgumentError("bad domain")
                raise VerificationError(
                    code_map[ro["code"]],
                    "fixture",
                    transient=ro.get("transient", False),
                    agent_state=ro.get("agentState"),
                )

            return _fn

        kv = KnownVerifier(
            _StubResolver(_make_fn(case["resolverOutcome"])),
            mode=GateMode(case["mode"].lower()),
            on_unregistered=_obs,
        )
        exp = case["expect"]
        if exp["kind"] == "outcome":
            out = kv.verify_domain(case["domain"])
            assert out.status.value == exp["status"], case["id"]
            assert out.allowed == exp["allowed"], case["id"]
            if "registrationUrl" in exp:
                assert out.registration_url == exp["registrationUrl"], case["id"]
            if "reason" in exp:
                assert out.reason is not None and out.reason.value == exp["reason"], case["id"]
            if "subject" in exp:
                assert out.subject == exp["subject"], case["id"]
        elif exp["kind"] == "unregistered_error":
            with pytest.raises(UnregisteredError) as exc_info:
                kv.verify_domain(case["domain"])
            assert exc_info.value.reason.value == exp["reason"], case["id"]
            assert exc_info.value.subject == exp["subject"], case["id"]
            assert exc_info.value.registration_url == exp["registrationUrl"], case["id"]
            assert exc_info.value.transient is False, case["id"]
        elif exp["kind"] == "passthrough_error":
            with pytest.raises(VerificationError) as exc_info:
                kv.verify_domain(case["domain"])
            assert not isinstance(exc_info.value, UnregisteredError), case["id"]
            assert exc_info.value.code == code_map[exp["code"]], case["id"]
        elif exp["kind"] == "argument_error":
            with pytest.raises(ArgumentError):
                kv.verify_domain(case["domain"])
        assert calls == exp["observerCalls"], case["id"]

    for case in data["httpCases"]:
        calls = 0

        def _obs_http(_ev: UnregisteredEvent) -> None:
            nonlocal calls
            calls += 1

        def _make_http_fn(ho: dict[str, Any], cid: str) -> Callable[[HttpRequest], Any]:
            def _fn(_req: HttpRequest) -> Any:
                if ho["type"] == "must_not_be_called":
                    raise AssertionError(f"http_verifier must not be called for {cid}")
                if ho["type"] == "verified":
                    return FAKE_VERIFIED
                raise VerificationError(
                    code_map[ho["code"]],
                    "fixture",
                    transient=ho.get("transient", False),
                )

            return _fn

        kv = KnownVerifier(
            _StubResolver(lambda _: FAKE_VERIFIED),
            mode=GateMode(case["mode"].lower()),
            http_verifier=_StubHttpVerifier(_make_http_fn(case["httpVerifierOutcome"], case["id"])),
            on_unregistered=_obs_http,
        )
        req = HttpRequest(
            method="GET",
            url="https://partner.example/data",
            headers=dict(case["headers"]),
        )
        exp = case["expect"]
        if exp["kind"] == "outcome":
            out = kv.verify_http_request(req)
            assert out.status.value == exp["status"], case["id"]
            assert out.allowed == exp["allowed"], case["id"]
            if "registrationUrl" in exp:
                assert out.registration_url == exp["registrationUrl"], case["id"]
        elif exp["kind"] == "unregistered_error":
            with pytest.raises(UnregisteredError) as exc_info:
                kv.verify_http_request(req)
            assert exc_info.value.reason.value == exp["reason"], case["id"]
            assert exc_info.value.registration_url == exp["registrationUrl"], case["id"]
        elif exp["kind"] == "passthrough_error":
            with pytest.raises(VerificationError) as exc_info:
                kv.verify_http_request(req)
            assert not isinstance(exc_info.value, UnregisteredError), case["id"]
            assert exc_info.value.code == code_map[exp["code"]], case["id"]
        assert calls == exp["observerCalls"], case["id"]
