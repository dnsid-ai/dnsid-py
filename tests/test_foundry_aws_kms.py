"""Foundry create(), active(), sign(), and state_snapshot() reopen with AwsKmsKeyProvider."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Literal

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from dnsid import (
    AwsKmsConfig,
    AwsKmsFacade,
    AwsKmsKeyProvider,
    AwsKmsKeyState,
    FoundryConfig,
    IdentityManagerDependencies,
    JoseProfile,
    JWTOptions,
    KeySource,
    LoadedConfig,
)
from dnsid._utils import b64url_decode, b64url_encode
from dnsid.aws_kms_key_provider import AwsKmsKeySpec, AwsKmsSigningAlgorithm
from dnsid.c2sp_tlog.event_codec import signed_c2sp_entry_bytes
from dnsid.foundry import FileFoundryStore, SigningPaused, create
from tests.test_foundry import DOMAIN, ORG, FoundryServer, saved

FIRST_ARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111"
# Public RFC 8032 section 7.1 test seed; private material stays inside the fake KMS client.
FIRST_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


def _independent_ed25519_thumbprint(private_key: Ed25519PrivateKey) -> str:
    """Compute the RFC 7638 SHA-256 thumbprint directly without calling SDK helpers."""
    pub_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
    canonical = json.dumps(
        {"crv": "Ed25519", "kty": "OKP", "x": x},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")


class FakeEd25519AwsKms(AwsKmsFacade):
    """Fake AWS KMS facade backed by deterministic RFC 8032 Ed25519 key material."""

    def __init__(self, keys: dict[str, Ed25519PrivateKey]) -> None:
        self._keys = dict(keys)
        self.get_public_calls: list[str] = []
        self.sign_calls: list[dict[str, Any]] = []
        self.create_calls: list[AwsKmsKeySpec] = []

    def create_signing_key(
        self,
        key_spec: AwsKmsKeySpec,
        description: str | None = None,
        tags: dict[str, str] | None = None,
    ) -> str:
        self.create_calls.append(key_spec)
        raise AssertionError("create/active/reopen flow must not provision a new KMS key")

    def get_public_key(self, key_id: str) -> dict[str, Any]:
        self.get_public_calls.append(key_id)
        private = self._keys[key_id]
        return {
            "key_id": key_id,
            "public_key": private.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            ),
            "key_spec": "ECC_NIST_EDWARDS25519",
            "key_usage": "SIGN_VERIFY",
            "signing_algorithms": ["ED25519_SHA_512"],
        }

    def sign(
        self,
        key_id: str,
        message: bytes,
        signing_algorithm: AwsKmsSigningAlgorithm,
        message_type: Literal["RAW", "DIGEST"],
    ) -> dict[str, Any]:
        assert signing_algorithm == "ED25519_SHA_512"
        assert message_type == "RAW"
        self.sign_calls.append(
            {
                "key_id": key_id,
                "message": message,
                "signing_algorithm": signing_algorithm,
                "message_type": message_type,
            }
        )
        private = self._keys[key_id]
        return {
            "key_id": key_id,
            "signature": private.sign(message),
            "signing_algorithm": signing_algorithm,
        }


def test_foundry_aws_kms_create_active_sign_and_reopen_from_state_snapshot(tmp_path) -> None:
    """Create, activate, sign, and reopen a Foundry identity from AwsKmsKeyProvider state."""
    private_key = Ed25519PrivateKey.from_private_bytes(FIRST_SEED)
    public_key = private_key.public_key()
    expected_thumbprint = _independent_ed25519_thumbprint(private_key)
    fake_kms = FakeEd25519AwsKms({FIRST_ARN: private_key})

    provider = AwsKmsKeyProvider.load(
        fake_kms,
        AwsKmsConfig(active_key_id=FIRST_ARN, algorithm="ED25519_SHA_512"),
    )
    assert provider.state_snapshot() == AwsKmsKeyState(active_key_id=FIRST_ARN)
    assert provider.signing_key().kid == expected_thumbprint
    assert provider.signing_key().kid != FIRST_ARN

    server = FoundryServer(provider)
    store = FileFoundryStore(tmp_path / "state")
    config = LoadedConfig(foundry=FoundryConfig(ORG, "Example.COM."))
    deps = IdentityManagerDependencies(
        log_registry=server.logs,
        dns_resolver=server.dns,
        https_fetcher=server.https,
    )

    with create(
        "billing-agent",
        config=config,
        key_provider=provider,
        registry_client=server,
        store=store,
        deps=deps,
    ) as identity:
        assert identity.domain == DOMAIN and identity.state is None
        with pytest.raises(SigningPaused):
            identity.sign(b"paused before active")

        # Registration request and saved recovery document carry the RFC 7638 thumbprint kid.
        register_request = server.created[0][0]
        assert register_request.public_key_jwk.kid == expected_thumbprint
        assert register_request.public_key_jwk.kid != FIRST_ARN

        before_active = saved(store)
        assert before_active["initialPublicKey"]["kid"] == expected_thumbprint
        assert before_active["initialPublicKey"]["kid"] != FIRST_ARN
        assert before_active["creationInput"]["public_key"]["kid"] == expected_thumbprint

        assert identity.active() is identity
        assert identity.state == "ACTIVE"

        # Submitted C2SP ISSUANCE entry carries thumbprint kids and verifies independently.
        submitted_bytes = server.submitted[0][1]
        submitted_envelope = json.loads(submitted_bytes.decode("utf-8"))
        assert submitted_envelope["ku"]["kid"] == expected_thumbprint
        assert submitted_envelope["sigs"]["op"]["kid"] == expected_thumbprint
        assert submitted_envelope["sigs"]["op"]["kid"] != FIRST_ARN
        public_key.verify(
            b64url_decode(submitted_envelope["sigs"]["op"]["sig"]),
            signed_c2sp_entry_bytes(submitted_bytes),
        )

        # Provider state retains the KMS ARN, and KMS Sign calls received the ARN.
        assert provider.state_snapshot().active_key_id == FIRST_ARN
        assert fake_kms.sign_calls
        assert all(call["key_id"] == FIRST_ARN for call in fake_kms.sign_calls)

        # Raw application signing and JOSE JWT signing verify independently.
        payload = b"foundry-aws-kms-signed-payload"
        raw_sig = identity.sign(payload)
        assert len(raw_sig) == 64
        public_key.verify(raw_sig, payload)
        with pytest.raises(InvalidSignature):
            public_key.verify(raw_sig, b"tampered")

        jwt = JoseProfile.from_identity_manager(identity.identity_manager()).create_jwt(
            JWTOptions(audience=DOMAIN)
        )
        header_b64, claims_b64, sig_b64 = jwt.split(".")
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        assert header["alg"] == "EdDSA"
        assert header["kid"] == expected_thumbprint
        assert header["kid"] != FIRST_ARN
        public_key.verify(
            b64url_decode(sig_b64),
            f"{header_b64}.{claims_b64}".encode("ascii"),
        )

        complete_doc = saved(store)
        assert complete_doc["phase"] == "complete"
        assert complete_doc["initialPublicKey"]["kid"] == expected_thumbprint

    # Reopen from a fresh AwsKmsKeyProvider loaded from provider.state_snapshot().
    reopened_provider = AwsKmsKeyProvider.load(
        fake_kms,
        AwsKmsConfig(state=provider.state_snapshot(), algorithm="ED25519_SHA_512"),
    )
    assert reopened_provider.state_snapshot().active_key_id == FIRST_ARN
    assert reopened_provider.signing_key().kid == expected_thumbprint

    with create(
        "billing-agent",
        config=config,
        key_provider=reopened_provider,
        registry_client=server,
        store=store,
        deps=deps,
    ) as reopened:
        assert reopened.domain == DOMAIN
        reopened_sig = reopened.sign(payload)
        public_key.verify(reopened_sig, payload)
        assert reopened.active() is reopened
        assert reopened.state == "ACTIVE"

    assert fake_kms.create_calls == []


def test_foundry_aws_kms_config_driven_create_active_sign_and_reopen(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise config-driven keySource.provider='aws-kms' through real BotoKmsFacade."""
    pytest.importorskip("boto3")
    botocore_client = pytest.importorskip("botocore.client")
    BaseClient = botocore_client.BaseClient

    private_key = Ed25519PrivateKey.from_private_bytes(FIRST_SEED)
    public_key = private_key.public_key()
    expected_thumbprint = _independent_ed25519_thumbprint(private_key)
    spki = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    rpc_calls: list[tuple[str, dict[str, Any]]] = []

    def api_call(client: Any, operation: str, params: dict[str, Any]) -> dict[str, Any]:
        assert client.meta.service_model.service_name == "kms"
        rpc_calls.append((operation, params.copy()))
        if operation == "GetPublicKey":
            assert params == {"KeyId": FIRST_ARN}
            return {
                "KeyId": FIRST_ARN,
                "PublicKey": spki,
                "KeySpec": "ECC_NIST_EDWARDS25519",
                "KeyUsage": "SIGN_VERIFY",
                "SigningAlgorithms": ["ED25519_SHA_512"],
            }
        if operation == "Sign":
            assert params["KeyId"] == FIRST_ARN
            assert params["SigningAlgorithm"] == "ED25519_SHA_512"
            assert params["MessageType"] == "RAW"
            return {
                "KeyId": FIRST_ARN,
                "Signature": private_key.sign(params["Message"]),
                "SigningAlgorithm": "ED25519_SHA_512",
            }
        raise AssertionError(f"unexpected AWS KMS operation: {operation}")

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "foundry-test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "foundry-test")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setattr(BaseClient, "_make_api_call", api_call)

    seed_provider = AwsKmsKeyProvider.load(
        FakeEd25519AwsKms({FIRST_ARN: private_key}),
        AwsKmsConfig(active_key_id=FIRST_ARN, algorithm="ED25519_SHA_512"),
    )
    server = FoundryServer(seed_provider)
    store = FileFoundryStore(tmp_path / "state")
    config = LoadedConfig(
        foundry=FoundryConfig(ORG, "Example.COM."),
        key_source=KeySource(
            provider="aws-kms",
            key_ref=FIRST_ARN,
            settings={"region": "us-east-1", "algorithm": "EdDSA"},
        ),
    )
    deps = IdentityManagerDependencies(
        log_registry=server.logs,
        dns_resolver=server.dns,
        https_fetcher=server.https,
    )

    payload = b"foundry-config-driven-aws-kms"
    with create(
        "billing-agent",
        config=config,
        registry_client=server,
        store=store,
        deps=deps,
    ) as identity:
        identity.active()
        public_key.verify(identity.sign(payload), payload)
        doc = saved(store)
        assert doc["initialPublicKey"]["kid"] == expected_thumbprint
        assert doc["initialPublicKey"]["kid"] != FIRST_ARN
        assert doc["providerState"] == {
            "active_key_id": FIRST_ARN,
            "retained_key_ids": [],
            "pending_key_ids": [],
        }

    with create(
        "billing-agent",
        config=config,
        registry_client=server,
        store=store,
        deps=deps,
    ) as reopened:
        assert reopened.domain == DOMAIN
        public_key.verify(reopened.sign(payload), payload)
        assert b64url_encode(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)) == (
            reopened._facade.provider.signing_key().to_dict()["x"]
        )

    assert all(op in {"GetPublicKey", "Sign"} for op, _ in rpc_calls)
    assert any(op == "Sign" for op, _ in rpc_calls)
