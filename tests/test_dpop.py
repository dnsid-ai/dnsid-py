import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from unittest.mock import Mock

import httpx
import pytest

from dnsid import (
    DPoPPolicy,
    DPoPTokenEvidence,
    OAuthError,
    OIDCConfig,
    OIDCDPoPOptions,
    OIDCTokenExchangeOptions,
    VerificationError,
    VerifyOIDCTokenOptions,
    attach_dpop_proof,
    create_dpop_proof,
    read_dpop_nonce,
    read_dpop_resource_response,
    verify_dpop_proof,
)
from dnsid._utils import b64url_decode, b64url_encode
from tests.test_oidc import _decode, _form, _profile

URI = "https://api.example/Case/%2F"
BASE = dict(purpose="standalone", method="GET", uri=URI)
RESOURCE = {**BASE, "purpose": "protected-resource"}


def verify(proof, **options):
    return verify_dpop_proof(
        **{**BASE, "headers": [("DPoP", proof)], "check_and_record": lambda *_: True, **options}
    )


@pytest.mark.parametrize("provider", ["ec_provider", "ed_provider"])
def test_round_trip(request, provider):
    keys = request.getfixturevalue(provider)
    original = keys.signing_key()._raw.copy()
    proof = create_dpop_proof(
        key_provider=keys,
        purpose="standalone",
        method="GET",
        uri="HTTPS://API.example:443/x/%2e%2e/%43ase/%2f?q=1#fragment",
    )
    result = verify(proof)
    assert result.jkt == keys.signing_key().thumbprint()
    assert set(result.header) == {"typ", "alg", "jwk"}
    assert result.header["typ"] == "dpop+jwt"
    assert set(result.jwk) == (
        {"kty", "crv", "x", "y"} if provider == "ec_provider" else {"kty", "crv", "x"}
    )
    assert keys.signing_key()._raw == original
    assert set(result.claims) == {"htu", "htm", "iat", "jti"}
    assert result.claims["htu"] == URI
    assert len(b64url_decode(result.claims["jti"])) == 16
    assert len(b64url_decode(proof.split(".")[2])) == 64
    for change in (
        {"method": "get"},
        {"uri": "https://api.example/Case//"},
        {"headers": [("dpop", proof), ("DPOP", proof)]},
        {"headers": [("dpop", proof), ("authorization", "")]},
        {"check_and_record": None},
        {"check_and_record": lambda *_: False},
    ):
        with pytest.raises(VerificationError):
            verify(proof, **change)


@pytest.mark.parametrize(
    "change",
    [
        {"typ": "JWT"},
        {"alg": "HS256"},
        {"alg": "none"},
        {"alg": "EdDSA"},
        {"crit": []},
        {"b64": True},
        {"jwk": {"d": "secret"}},
        {"jwk": {"alg": "EdDSA"}},
        {"jwk": {"key_ops": ["sign"]}},
        {"jwk": {"use": "enc"}},
        {"jwk": {"x": "x"}},
        {"iat": True},
        {"iat": "0"},
        {"jti": "é" * 65},
        {"ath": "unexpected"},
        {"nonce": None},
        {"htu": URI + "?"},
        {"htm": 123},
    ],
)
def test_signed_invalid_proof(ec_provider, change):
    header, claims = _decode(create_dpop_proof(**BASE, key_provider=ec_provider))
    if "jwk" in change:
        header["jwk"].update(change["jwk"])
    elif set(change) & {"typ", "alg", "crit", "b64"}:
        header.update(change)
    else:
        claims.update(change)
    payload = ".".join(b64url_encode(json.dumps(obj).encode()) for obj in (header, claims))
    with pytest.raises(VerificationError):
        verify(payload + "." + b64url_encode(ec_provider.sign(payload.encode())))


def test_strict_parsing_size_and_rotation(ec_provider, ed_provider, monkeypatch):
    proof = create_dpop_proof(**BASE, key_provider=ec_provider)
    head, body, sig = proof.split(".")
    duplicate = b64url_encode(b'{"iat":0,' + b64url_decode(body)[1:])
    for invalid in (
        proof + "=",
        proof + ", " + proof,
        f"{head}.{duplicate}.{sig}",
        f"{head}.{body}." + b64url_encode(bytes(64)),
    ):
        with pytest.raises(VerificationError):
            verify(invalid)
    assert verify(proof, policy=DPoPPolicy(max_proof_bytes=len(proof)))
    with pytest.raises(VerificationError):
        verify(proof, policy=DPoPPolicy(max_proof_bytes=len(proof) - 1))
    monkeypatch.setattr(ec_provider, "sign", ed_provider.sign)
    with pytest.raises(VerificationError, match="signing key mismatch"):
        create_dpop_proof(**BASE, key_provider=ec_provider)


def test_refresh_requires_original_key_and_preserves_client_auth(ec_provider, ed_provider):
    req = dict(purpose="token-endpoint", method="POST", uri="https://issuer.example/token")
    binding = ec_provider.signing_key().thumbprint()
    policy = DPoPPolicy(after_signature=lambda p: p.jkt == binding)
    store = Mock(return_value=True)

    def redeem(proof):
        return verify_dpop_proof(
            **req, policy=policy, check_and_record=store,
            headers=[("Authorization", "Basic YTpi"), ("DPoP", proof)],
        )

    with pytest.raises(VerificationError):
        redeem("")
    with pytest.raises(VerificationError):
        redeem(create_dpop_proof(**req, key_provider=ed_provider))
    with pytest.raises(VerificationError):
        create_dpop_proof(**req, key_provider=ed_provider, expected_jkt=binding)
    store.assert_not_called()
    assert redeem(create_dpop_proof(**req, key_provider=ec_provider)).jkt == binding
    store.assert_called_once()


def test_resource_binding_nonce_and_order(ed_provider):
    jkt = ed_provider.signing_key().thumbprint()
    token = "a.~+/=="
    proof = create_dpop_proof(**RESOURCE, key_provider=ed_provider, access_token=token, nonce="xyz")
    assert _decode(proof)[1]["ath"] == b64url_encode(hashlib.sha256(token.encode()).digest())
    validator = Mock(return_value=DPoPTokenEvidence(jkt, time.time() + 60))
    store = Mock(return_value=True)
    fields = [("dpop", proof), ("Authorization", "dPoP   " + token)]
    opts = dict(
        **RESOURCE,
        headers=fields,
        validate_token=validator,
        expected_nonce="xyz",
        check_and_record=store,
    )
    for auth in ["DPoP wrong", "Bearer " + token, "DPoP\t" + token, "DPoP a, DPoP b"]:
        with pytest.raises(VerificationError):
            verify_dpop_proof(**{**opts, "headers": [fields[0], ("authorization", auth)]})
    for change in (
        {"expected_nonce": None},
        {"expected_nonce": "old"},
        {"headers": fields + fields[1:]},
        {"validate_token": None},
    ):
        with pytest.raises(VerificationError):
            verify_dpop_proof(**{**opts, **change})
    validator.assert_not_called()
    for invalid in (
        DPoPTokenEvidence("wrong", time.time() + 60),
        DPoPTokenEvidence(jkt, time.time() - 1),
        {"jkt": jkt},
    ):
        with pytest.raises(VerificationError):
            verify_dpop_proof(**{**opts, "validate_token": lambda _: invalid})
    store.assert_not_called()
    assert verify_dpop_proof(**opts).jkt == jkt
    validator.assert_called_once_with(token)
    store.assert_called_once()


def test_profile_composition_and_atomic_replay(ec_provider):
    path = "https://api.example/../%7e"
    digest = b64url_encode(hashlib.sha256(b"").digest())
    entries = {}
    lock = threading.Lock()

    def before(proof):
        with pytest.raises(TypeError):
            proof.header["jwk"]["x"] = "altered"
        return proof.header["x5c"] == ("leaf",) and set(proof.header) == {
            "typ",
            "alg",
            "jwk",
            "x5c",
        }

    def record(key, until):
        with lock:
            if key in entries:
                return False
            entries[key] = until
            return True

    policy = DPoPPolicy(
        algorithms=("ES256",),
        raw_path=True,
        future_skew_seconds=120,
        allowed_headers=("x5c",),
        allowed_claims=("ans_content_digest", "ath"),
        before_signature=before,
        after_signature=lambda p: p.claims["ans_content_digest"] == digest,
        replay_key=lambda p: hashlib.sha256(p.claims["jti"].encode()).hexdigest(),
    )
    opts = dict(
        purpose="standalone",
        method="GET",
        uri=path,
        key_provider=ec_provider,
        policy=policy,
        extra_headers={"x5c": ["leaf"]},
    )
    with pytest.raises(VerificationError):
        create_dpop_proof(**opts, extra_claims={"ath": "override"})
    proof = create_dpop_proof(**opts, extra_claims={"ans_content_digest": digest})
    with pytest.raises(VerificationError):
        verify(proof, uri="https://api.example/~", policy=policy, check_and_record=record)
    with pytest.raises(VerificationError):
        verify(
            proof,
            uri=path,
            policy=replace(policy, after_signature=lambda _: False),
            check_and_record=record,
        )
    assert not entries

    def attempt(_):
        try:
            return verify(proof, uri=path, policy=policy, check_and_record=record)
        except VerificationError:
            return None

    with ThreadPoolExecutor(4) as pool:
        (winner,) = filter(None, pool.map(attempt, range(8)))
    assert entries == {policy.replay_key(winner): winner.claims["iat"] + 125}


def test_freshness_and_evidence_deadlines(monkeypatch, ed_provider):
    clock = Mock(return_value=1000)
    monkeypatch.setattr("dnsid.dpop.time.time", clock)
    proof = create_dpop_proof(**BASE, key_provider=ed_provider)
    for now in (970, 1120):
        clock.return_value = now
        assert verify(proof)
    for now in (969, 1121):
        clock.return_value = now
        with pytest.raises(VerificationError):
            verify(proof)
    clock.return_value = 1000

    def slow(*_):
        clock.return_value = 1001
        return True

    with pytest.raises(VerificationError):
        verify(proof, policy=DPoPPolicy(after_signature=lambda _: 1001), check_and_record=slow)


def test_attachment_challenges_and_defaults(ed_provider):
    opts = dict(
        key_provider=ed_provider,
        access_token="abc",
        expected_jkt=ed_provider.signing_key().thumbprint(),
    )
    for name in ("authorization", "DPoP"):
        with httpx.Client(headers={name: ""}) as client, pytest.raises(VerificationError):
            attach_dpop_proof(client.build_request("GET", URI), **opts)
    request = attach_dpop_proof(httpx.Request("GET", URI), **opts)
    assert request.headers["Authorization"] == "DPoP abc"
    challenge = 'Bearer error="other", DPoP realm="a,b", algs="EdDSA ES256", error="use_dpop_nonce"'
    state = read_dpop_resource_response(
        httpx.Response(
            401, request=request, headers={"WWW-Authenticate": challenge, "DPoP-Nonce": "one"}
        )
    )
    assert state.error == "use_dpop_nonce" and state.algorithms == ("EdDSA", "ES256")
    state = read_dpop_resource_response(
        httpx.Response(200, request=request, headers={"DPoP-Nonce": "two"}), state
    )
    retry = attach_dpop_proof(httpx.Request("GET", URI), state=state, **opts)
    assert _decode(retry.headers["DPoP"])[1]["nonce"] == "two"
    with pytest.raises(VerificationError):
        attach_dpop_proof(httpx.Request("GET", "https://other.example"), state=state, **opts)
    with pytest.raises(VerificationError):
        read_dpop_nonce(httpx.Headers([("dpop-nonce", "a"), ("DPoP-Nonce", "b")]))


def test_oidc_challenge_retry_binding_and_downgrade(ec_provider, ed_provider):
    issuer = "https://issuer.example"
    proofs = []
    algorithms = ["EdDSA"]

    def exchange(request):
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "token_endpoint": issuer + "/token",
                    "jwks_uri": issuer + "/keys",
                    "dpop_signing_alg_values_supported": algorithms,
                },
            )
        assert _decode(_form(request)["assertion"])[0]["alg"] == "ES256"
        result = verify_dpop_proof(
            purpose="token-endpoint",
            method="POST",
            uri=issuer + "/token",
            headers=request.headers.multi_items(),
            expected_nonce="one" if proofs else None,
            check_and_record=lambda *_: True,
        )
        proofs.append(result.claims["jti"])
        if len(proofs) == 1:
            return httpx.Response(
                400, json={"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "one"}
            )
        return httpx.Response(
            200,
            json={"access_token": "tok", "token_type": "dPoP" if len(proofs) == 2 else "Bearer"},
            headers={"DPoP-Nonce": "two"},
        )

    with httpx.Client(transport=httpx.MockTransport(exchange)) as client:
        profile = _profile(ec_provider, OIDCConfig(http_client=client, allowed_issuers=[issuer]))
        opts = OIDCTokenExchangeOptions(issuer, "api", dpop=OIDCDPoPOptions(ed_provider))
        with pytest.raises(OAuthError) as exc:
            profile.exchange_oidc_token(opts)
        assert exc.value.error == "use_dpop_nonce" and len(proofs) == 1
        opts.dpop.nonce = exc.value.dpop_nonce
        result = profile.mint_oidc_token(opts)
        assert result.dpop_jkt == ed_provider.signing_key().thumbprint()
        assert result.dpop_nonce == "two" and proofs[0] != proofs[1]
        with pytest.raises(VerificationError, match="token_type"):
            profile.exchange_oidc_token(opts)
        algorithms[:] = ["ES256"]
        with pytest.raises(VerificationError, match="algorithm"):
            profile.exchange_oidc_token(opts)
        assert len(proofs) == 3
        token = create_dpop_proof(
            **BASE,
            key_provider=ed_provider,
            policy=DPoPPolicy(allowed_claims=("cnf",)),
            extra_claims={"cnf": {"jkt": result.dpop_jkt}},
        )
        with pytest.raises(VerificationError, match="cnf"):
            profile.verify_oidc_token(token, VerifyOIDCTokenOptions(issuer, "api"))
