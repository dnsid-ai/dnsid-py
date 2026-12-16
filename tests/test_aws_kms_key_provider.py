"""Tests for AwsKmsKeyProvider using a local in-process fake KMS facade."""

from __future__ import annotations

import copy
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from dnsid import (
    AwsKmsConfig,
    AwsKmsFacade,
    AwsKmsKeyProvider,
    AwsKmsKeyState,
)
from dnsid._crypto import (
    ec_public_jwk_dict,
    ed25519_public_jwk_dict,
    jwk_from_dict,
    verify_signature,
)
from dnsid.aws_kms_key_provider import (
    AwsKmsKeySpec,
    AwsKmsSigningAlgorithm,
    _spki_to_jwk,
)
from dnsid.exceptions import ArgumentError

# ---------------------------------------------------------------------------
# Fake KMS facade
# ---------------------------------------------------------------------------

_KeyPair = ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey


class FakeKmsFacade(AwsKmsFacade):
    """In-process KMS fake backed by cryptography — no AWS required."""

    def __init__(self) -> None:
        self._keys: dict[str, _KeyPair] = {}
        self._algorithms: dict[str, AwsKmsSigningAlgorithm] = {}
        self._aliases: dict[str, str] = {}
        self._deleted: list[str] = []
        self._create_inputs: list[dict[str, Any]] = []
        self._counter = 0

    def add_p256_key(self, key_id: str) -> None:
        self._keys[key_id] = ec.generate_private_key(ec.SECP256R1())
        self._algorithms[key_id] = "ECDSA_SHA_256"

    def add_ed25519_key(self, key_id: str) -> None:
        self._keys[key_id] = ed25519.Ed25519PrivateKey.generate()
        self._algorithms[key_id] = "ED25519_SHA_512"

    def add_alias(self, alias: str, key_id: str) -> None:
        self._aliases[alias] = key_id

    def clone_key_material(self, source_key_id: str, target_key_id: str) -> None:
        self._keys[target_key_id] = self._key(source_key_id)
        self._algorithms[target_key_id] = self._algorithm(source_key_id)

    def _resolve(self, key_id: str) -> str:
        return self._aliases.get(key_id, key_id)

    def _key(self, key_id: str) -> _KeyPair:
        resolved = self._resolve(key_id)
        k = self._keys.get(resolved)
        if k is None:
            raise KeyError(f"fake KMS: unknown key {key_id!r}")
        return k

    def _algorithm(self, key_id: str) -> AwsKmsSigningAlgorithm:
        resolved = self._resolve(key_id)
        return self._algorithms[resolved]

    def create_signing_key(
        self,
        key_spec: AwsKmsKeySpec,
        description: str | None = None,
        tags: dict[str, str] | None = None,
    ) -> str:
        self._counter += 1
        key_id = f"arn:aws:kms:us-east-1:111122223333:key/generated-{self._counter}"
        self._create_inputs.append({"key_spec": key_spec, "description": description, "tags": tags})
        if key_spec == "ECC_NIST_EDWARDS25519":
            self.add_ed25519_key(key_id)
        else:
            self.add_p256_key(key_id)
        return key_id

    def get_public_key(self, key_id: str) -> dict[str, Any]:
        private = self._key(key_id)
        resolved = self._resolve(key_id)
        alg = self._algorithm(key_id)

        if isinstance(private, ec.EllipticCurvePrivateKey):
            spki = private.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )
            key_spec: str = "ECC_NIST_P256"
        else:
            spki = private.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )
            key_spec = "ECC_NIST_EDWARDS25519"

        return {
            "key_id": resolved,
            "public_key": spki,
            "key_spec": key_spec,
            "key_usage": "SIGN_VERIFY",
            "signing_algorithms": [alg],
        }

    def public_kid(self, key_id: str) -> str:
        private = self._key(key_id)
        raw = (
            ec_public_jwk_dict(private, "", "ES256")
            if isinstance(private, ec.EllipticCurvePrivateKey)
            else ed25519_public_jwk_dict(private, "")
        )
        return jwk_from_dict(raw).thumbprint()

    def sign(
        self,
        key_id: str,
        message: bytes,
        signing_algorithm: AwsKmsSigningAlgorithm,
        message_type: Literal["RAW", "DIGEST"],
    ) -> dict[str, Any]:
        private = self._key(key_id)
        resolved = self._resolve(key_id)

        if isinstance(private, ec.EllipticCurvePrivateKey):
            # Sign and return DER-encoded ECDSA (what real KMS returns).
            # DIGEST mode means the message is already SHA-256 hashed.
            hash_alg = Prehashed(SHA256()) if message_type == "DIGEST" else SHA256()
            der_sig = private.sign(message, ec.ECDSA(hash_alg))
            signature = der_sig
        else:
            # Ed25519: sign the raw message and return raw bytes (what real KMS returns)
            assert isinstance(private, ed25519.Ed25519PrivateKey)
            signature = private.sign(message)

        return {
            "key_id": resolved,
            "signature": signature,
            "signing_algorithm": signing_algorithm,
        }

    def schedule_key_deletion(self, key_id: str, pending_window_in_days: int) -> None:
        self._deleted.append(key_id)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_facade_with_p256(key_id: str = "active-key") -> tuple[FakeKmsFacade, str]:
    f = FakeKmsFacade()
    f.add_p256_key(key_id)
    return f, key_id


def _make_facade_with_ed25519(key_id: str = "active-key") -> tuple[FakeKmsFacade, str]:
    f = FakeKmsFacade()
    f.add_ed25519_key(key_id)
    return f, key_id


# ---------------------------------------------------------------------------
# Construction and loading
# ---------------------------------------------------------------------------


class TestLoad:
    def test_loads_active_key_as_jwk(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=kid,
                algorithm="ECDSA_SHA_256",
            ),
        )
        jwk = provider.signing_key()
        assert jwk.kid == jwk.thumbprint() == facade.public_kid(kid)
        assert jwk.kid != kid
        assert jwk._raw["kty"] == "EC"
        assert jwk._raw["crv"] == "P-256"
        assert jwk._raw["alg"] == "ES256"
        assert jwk._raw["use"] == "sig"

    def test_loads_ed25519_key(self) -> None:
        facade, kid = _make_facade_with_ed25519()
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=kid,
                algorithm="ED25519_SHA_512",
            ),
        )
        jwk = provider.signing_key()
        assert jwk._raw["kty"] == "OKP"
        assert jwk._raw["crv"] == "Ed25519"
        assert jwk._raw["alg"] == "EdDSA"
        assert jwk.kid == jwk.thumbprint() == facade.public_kid(kid)
        assert jwk.kid != kid

    def test_loads_retained_keys(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active-key")
        facade.add_p256_key("retained-key")

        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active-key",
                retained_key_ids=["retained-key"],
                algorithm="ECDSA_SHA_256",
            ),
        )
        assert provider.list_key_ids() == [
            facade.public_kid("active-key"), facade.public_kid("retained-key"),
        ]
        retained_jwk = provider.jwk(facade.public_kid("retained-key"))
        assert retained_jwk.kid == facade.public_kid("retained-key")

    def test_active_key_is_first_in_list(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("retained")

        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                retained_key_ids=["retained"],
                algorithm="ECDSA_SHA_256",
            ),
        )
        ids = provider.list_key_ids()
        assert ids[0] == facade.public_kid("active")
        assert ids[1] == facade.public_kid("retained")

    def test_resolves_aliases_to_canonical_ids_on_load(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("canonical-key")
        facade.add_p256_key("pending-key")
        facade.add_alias("alias/current", "canonical-key")
        facade.add_alias("alias/pending", "pending-key")

        state = AwsKmsKeyState(
            active_key_id="alias/current",
            pending_key_ids=["alias/pending"],
        )
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                state=state,
                algorithm="ECDSA_SHA_256",
            ),
        )
        # state object is mutated in place with canonical IDs
        assert state.active_key_id == "canonical-key"
        assert state.pending_key_ids == ["pending-key"]
        assert provider.list_key_ids() == [facade.public_kid("canonical-key")]
        facade.add_p256_key("replacement-key")
        facade.add_alias("alias/current", "replacement-key")
        payload = b"alias retargeted"
        assert verify_signature(provider.signing_key()._raw, payload, provider.sign(payload))

    def test_state_object_takes_precedence_over_top_level_fields(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("state-key")
        facade.add_p256_key("field-key")

        state = AwsKmsKeyState(active_key_id="state-key")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                state=state,
                active_key_id="field-key",
                algorithm="ECDSA_SHA_256",
            ),
        )
        assert provider.signing_key().kid == facade.public_kid("state-key")

    def test_raises_when_no_active_key_id(self) -> None:
        with pytest.raises(ArgumentError, match="requires an active key ID"):
            AwsKmsKeyProvider.load(FakeKmsFacade(), AwsKmsConfig(algorithm="ECDSA_SHA_256"))

    def test_raises_when_kid_contains_hash(self) -> None:
        with pytest.raises(ArgumentError, match="must not contain '#'"):
            AwsKmsKeyProvider.load(
                FakeKmsFacade(),
                AwsKmsConfig(
                    active_key_id="key#bad",
                    algorithm="ECDSA_SHA_256",
                ),
            )

    def test_raises_when_key_is_not_sign_verify(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("k")

        class BadFacade(AwsKmsFacade):
            def create_signing_key(self, key_spec, description=None, tags=None):  # type: ignore[override]
                raise NotImplementedError

            def get_public_key(self, key_id):  # type: ignore[override]
                r = facade.get_public_key(key_id)
                r["key_usage"] = "ENCRYPT_DECRYPT"
                return r

            def sign(self, key_id, message, signing_algorithm, message_type):  # type: ignore[override]
                raise NotImplementedError

        with pytest.raises(ArgumentError, match="is not a SIGN_VERIFY key"):
            AwsKmsKeyProvider.load(
                BadFacade(),
                AwsKmsConfig(
                    active_key_id="k",
                    algorithm="ECDSA_SHA_256",
                ),
            )

    def test_raises_when_key_spec_mismatch(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("k")

        with pytest.raises(ArgumentError, match="spec mismatch"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(
                    active_key_id="k",
                    algorithm="ED25519_SHA_512",  # expects EDWARDS25519, got P256
                    key_spec="ECC_NIST_EDWARDS25519",
                ),
            )

    def test_raises_when_algorithm_not_supported_by_key(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("k")

        class BadFacade(AwsKmsFacade):
            def create_signing_key(self, key_spec, description=None, tags=None):  # type: ignore[override]
                raise NotImplementedError

            def get_public_key(self, key_id):  # type: ignore[override]
                r = facade.get_public_key(key_id)
                r["signing_algorithms"] = ["ECDSA_SHA_384"]
                return r

            def sign(self, key_id, message, signing_algorithm, message_type):  # type: ignore[override]
                raise NotImplementedError

        with pytest.raises(ArgumentError, match="does not support ECDSA_SHA_256"):
            AwsKmsKeyProvider.load(
                BadFacade(),
                AwsKmsConfig(
                    active_key_id="k",
                    algorithm="ECDSA_SHA_256",
                ),
            )


# ---------------------------------------------------------------------------
# jwk() lookup
# ---------------------------------------------------------------------------


class TestJwkLookup:
    def test_jwk_returns_active_key(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        public_kid = facade.public_kid(kid)
        assert provider.jwk(public_kid).kid == public_kid

    def test_jwk_returns_retained_key(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("retained")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                retained_key_ids=["retained"],
                algorithm="ECDSA_SHA_256",
            ),
        )
        kid = facade.public_kid("retained")
        assert provider.jwk(kid).kid == kid

    def test_jwk_raises_for_unknown_kid(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        with pytest.raises(ArgumentError, match="key not found"):
            provider.jwk("no-such-key")

    def test_jwk_returns_pending_kid_without_publishing_it(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("pending")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                pending_key_ids=["pending"],
                algorithm="ECDSA_SHA_256",
            ),
        )
        kid = facade.public_kid("pending")
        assert provider.jwk(kid).kid == kid
        assert provider.list_key_ids() == [facade.public_kid("active")]


# ---------------------------------------------------------------------------
# Sign + verify roundtrip
# ---------------------------------------------------------------------------


class TestSign:
    def test_p256_sign_produces_valid_signature(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        payload = b"hello, world"
        sig = provider.sign(payload)
        jwk = provider.signing_key()
        assert verify_signature(jwk._raw, payload, sig)

    def test_ed25519_sign_produces_valid_signature(self) -> None:
        facade, kid = _make_facade_with_ed25519()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ED25519_SHA_512")
        )
        payload = b"hello, world"
        sig = provider.sign(payload)
        jwk = provider.signing_key()
        assert verify_signature(jwk._raw, payload, sig)

    def test_sign_large_payload_uses_digest_mode_for_p256(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        large_payload = b"x" * 5000
        sig = provider.sign(large_payload)
        jwk = provider.signing_key()
        assert verify_signature(jwk._raw, large_payload, sig)

    def test_sign_large_payload_raises_for_ed25519(self) -> None:
        facade, kid = _make_facade_with_ed25519()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ED25519_SHA_512")
        )
        with pytest.raises(ArgumentError, match="exceeds"):
            provider.sign(b"x" * 5000)

    def test_different_payload_produces_different_signature(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        sig1 = provider.sign(b"payload-a")
        sig2 = provider.sign(b"payload-b")
        assert sig1 != sig2


# ---------------------------------------------------------------------------
# Key lifecycle: generate, activate, supersede
# ---------------------------------------------------------------------------


class TestKeyLifecycle:
    def test_generate_key_adds_to_pending(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        new_kid = provider.generate_key()
        snapshot = provider.state_snapshot()
        assert snapshot.pending_key_ids == ["arn:aws:kms:us-east-1:111122223333:key/generated-1"]
        assert new_kid == facade.public_kid(snapshot.pending_key_ids[0])
        assert new_kid not in provider.list_key_ids()

    def test_activate_promotes_pending_to_active(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        new_kid = provider.generate_key()
        provider.activate(new_kid)

        snapshot = provider.state_snapshot()
        assert facade.public_kid(snapshot.active_key_id) == new_kid
        assert kid in snapshot.retained_key_ids
        assert snapshot.pending_key_ids == []

    def test_activate_raises_for_non_pending_key(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        with pytest.raises(ArgumentError, match="no pending key"):
            provider.activate(kid)

    def test_supersede_removes_retained_key(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("retained")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                retained_key_ids=["retained"],
                algorithm="ECDSA_SHA_256",
            ),
        )
        kid = facade.public_kid("retained")
        provider.supersede(kid)
        assert kid not in provider.list_key_ids()
        with pytest.raises(ArgumentError, match="key not found"):
            provider.jwk(kid)

    def test_supersede_raises_for_active_key(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        with pytest.raises(ArgumentError, match="cannot supersede the active key"):
            provider.supersede(provider.signing_key().kid)

    def test_supersede_raises_for_unknown_key(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        with pytest.raises(ArgumentError, match="no retained key"):
            provider.supersede("nonexistent")

    def test_supersede_calls_schedule_key_deletion_when_configured(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("retained")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                retained_key_ids=["retained"],
                algorithm="ECDSA_SHA_256",
                schedule_key_deletion_on_supersede=True,
                deletion_window_in_days=7,
            ),
        )
        provider.supersede(facade.public_kid("retained"))
        assert facade._deleted == ["retained"]

    def test_supersede_raises_when_facade_lacks_schedule_deletion(self) -> None:
        """Raise ArgumentError when configured deletion is unsupported."""

        class NoDeleteFacade(FakeKmsFacade):
            def schedule_key_deletion(self, key_id: str, pending_window_in_days: int) -> None:
                raise NotImplementedError("This facade does not implement schedule_key_deletion")

        facade = NoDeleteFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("retained")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                retained_key_ids=["retained"],
                algorithm="ECDSA_SHA_256",
                schedule_key_deletion_on_supersede=True,
            ),
        )
        retained_kid = facade.public_kid("retained")
        with pytest.raises(ArgumentError, match="schedule_key_deletion"):
            provider.supersede(retained_kid)
        assert provider.state_snapshot() == AwsKmsKeyState(
            active_key_id="active",
            retained_key_ids=["retained"],
        )
        assert provider.list_key_ids() == [facade.public_kid("active"), retained_kid]
        assert provider.jwk(retained_kid).kid == retained_kid

    def test_supersede_does_not_schedule_deletion_by_default(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("active")
        facade.add_p256_key("retained")
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id="active",
                retained_key_ids=["retained"],
                algorithm="ECDSA_SHA_256",
            ),
        )
        provider.supersede(facade.public_kid("retained"))
        assert facade._deleted == []

    def test_full_rotation_roundtrip(self) -> None:
        facade, original_kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=original_kid, algorithm="ECDSA_SHA_256")
        )

        # Generate → activate → supersede old
        new_kid = provider.generate_key()
        provider.activate(new_kid)
        provider.supersede(facade.public_kid(original_kid))

        snapshot = provider.state_snapshot()
        assert facade.public_kid(snapshot.active_key_id) == new_kid
        assert original_kid not in snapshot.retained_key_ids
        assert snapshot.pending_key_ids == []

        # New active key signs correctly
        payload = b"post-rotation payload"
        sig = provider.sign(payload)
        assert verify_signature(provider.signing_key()._raw, payload, sig)


# ---------------------------------------------------------------------------
# state_snapshot
# ---------------------------------------------------------------------------


class TestStateSnapshot:
    def test_snapshot_is_a_copy(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade, AwsKmsConfig(active_key_id=kid, algorithm="ECDSA_SHA_256")
        )
        snap1 = provider.state_snapshot()
        provider.generate_key()
        snap2 = provider.state_snapshot()
        assert snap1.pending_key_ids == []
        assert len(snap2.pending_key_ids) == 1

    def test_state_object_mutated_in_place_during_load(self) -> None:
        facade = FakeKmsFacade()
        facade.add_p256_key("canonical-key")
        facade.add_alias("alias/current", "canonical-key")

        state = AwsKmsKeyState(active_key_id="alias/current")
        AwsKmsKeyProvider.load(facade, AwsKmsConfig(state=state, algorithm="ECDSA_SHA_256"))

        assert state.active_key_id == "canonical-key"


# ---------------------------------------------------------------------------
# generate_key uses configured key spec
# ---------------------------------------------------------------------------


class TestGenerateKey:
    def test_generate_passes_key_spec_to_facade(self) -> None:
        facade, kid = _make_facade_with_ed25519()
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=kid,
                algorithm="ED25519_SHA_512",
            ),
        )
        provider.generate_key()
        assert facade._create_inputs[-1]["key_spec"] == "ECC_NIST_EDWARDS25519"

    def test_generate_passes_custom_key_spec(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=kid,
                algorithm="ECDSA_SHA_256",
                key_spec="ECC_NIST_P256",
            ),
        )
        provider.generate_key()
        assert facade._create_inputs[-1]["key_spec"] == "ECC_NIST_P256"

    def test_generate_passes_description_and_tags(self) -> None:
        facade, kid = _make_facade_with_p256()
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=kid,
                algorithm="ECDSA_SHA_256",
                description="dnsid signing key",
                tags={"env": "prod"},
            ),
        )
        provider.generate_key()
        inp = facade._create_inputs[-1]
        assert inp["description"] == "dnsid signing key"
        assert inp["tags"] == {"env": "prod"}


# ---------------------------------------------------------------------------
# Hardening: duplicate state, generate_key, read-only sign_key, SPKI, copies
# ---------------------------------------------------------------------------

_ARN_A = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111"
_ARN_B = "arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222"
_ARN_C = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-4333-8333-333333333333"
_ARN_OTHER = "arn:aws:kms:us-east-1:111122223333:key/99999999-9999-4999-8999-999999999999"


class TestLoadHardening:
    @pytest.mark.parametrize(
        "state_factory",
        [
            pytest.param(
                lambda: AwsKmsKeyState(active_key_id=_ARN_A, retained_key_ids=[_ARN_A]),
                id="active-retained-direct",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(active_key_id="alias/a", retained_key_ids=[_ARN_A]),
                id="active-retained-alias-to-arn",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(active_key_id=_ARN_A, pending_key_ids=[_ARN_A]),
                id="active-pending-direct",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(active_key_id=_ARN_A, pending_key_ids=["alias/a"]),
                id="active-pending-alias-to-arn",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(
                    active_key_id=_ARN_A,
                    retained_key_ids=[_ARN_B],
                    pending_key_ids=[_ARN_B],
                ),
                id="retained-pending-direct",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(
                    active_key_id=_ARN_A,
                    retained_key_ids=[_ARN_B, "alias/b"],
                ),
                id="duplicate-within-retained",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(
                    active_key_id=_ARN_A,
                    pending_key_ids=[_ARN_C, _ARN_C],
                ),
                id="duplicate-within-pending",
            ),
            pytest.param(
                lambda: AwsKmsKeyState(
                    active_key_id="",
                    retained_key_ids=[_ARN_A],
                    pending_key_ids=["alias/a"],
                ),
                id="empty-active-retained-pending-alias-duplicate",
            ),
        ],
    )
    def test_rejects_duplicate_canonical_kms_keys_without_mutating_caller_state(
        self, state_factory: Any
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        facade.add_ed25519_key(_ARN_C)
        facade.add_alias("alias/a", _ARN_A)
        facade.add_alias("alias/b", _ARN_B)

        state = state_factory()
        snapshot_before = copy.deepcopy(state)
        with pytest.raises(ArgumentError, match="duplicate key ID"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(state=state, algorithm="ED25519_SHA_512"),
            )
        assert state == snapshot_before

    def test_rejects_distinct_kms_keys_sharing_public_key_without_mutating_state(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.clone_key_material(_ARN_A, _ARN_B)
        facade.add_alias("alias/a", _ARN_A)

        state = AwsKmsKeyState(active_key_id="alias/a", retained_key_ids=[_ARN_B])
        before = copy.deepcopy(state)
        with pytest.raises(ArgumentError, match="already bound to a different KMS key ID"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(state=state, algorithm="ED25519_SHA_512"),
            )
        assert state == before

        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(active_key_id=_ARN_A, algorithm="ED25519_SHA_512"),
        )
        cache_before = dict(provider._jwk_cache)
        kms_ids_before = dict(provider._kms_key_ids)
        monkeypatch.setattr(facade, "create_signing_key", lambda *a, **kw: _ARN_B)
        with pytest.raises(ArgumentError, match="generated duplicate public key"):
            provider.generate_key()
        assert provider.state_snapshot() == AwsKmsKeyState(active_key_id=_ARN_A)
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before

    def test_does_not_mutate_caller_state_when_later_slot_fails_fetch(self) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_alias("alias/a", _ARN_A)

        state = AwsKmsKeyState(active_key_id="alias/a", retained_key_ids=["missing-key"])
        before = copy.deepcopy(state)
        with pytest.raises(KeyError, match="missing-key"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(state=state, algorithm="ED25519_SHA_512"),
            )
        assert state == before


class TestGenerateKeyAndCacheHardening:
    @pytest.mark.parametrize("slot", ["active", "retained", "pending"])
    def test_generate_key_rejects_tracked_key_id_with_same_and_different_public_key(
        self, slot: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        facade.add_ed25519_key(_ARN_C)
        facade.add_ed25519_key(_ARN_OTHER)

        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                pending_key_ids=[_ARN_C],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=True,
            ),
        )
        tracked_arn = {"active": _ARN_A, "retained": _ARN_B, "pending": _ARN_C}[slot]
        tracked_kid = facade.public_kid(tracked_arn)
        other_kid = facade.public_kid(_ARN_OTHER)
        original_jwk = provider.jwk(tracked_kid)
        state_before = provider.state_snapshot()
        cache_before = dict(provider._jwk_cache)
        kms_ids_before = dict(provider._kms_key_ids)

        # (a) create_signing_key returns already-tracked ARN with the same public key.
        monkeypatch.setattr(facade, "create_signing_key", lambda *a, **kw: tracked_arn)
        with pytest.raises(ArgumentError, match="generated duplicate key ID"):
            provider.generate_key()
        assert provider.state_snapshot() == state_before
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before
        assert provider.jwk(tracked_kid).to_dict() == original_jwk.to_dict()
        assert facade._deleted == []

        # (b) create_signing_key returns already-tracked ARN with DIFFERENT public key bytes.
        other_public = facade.get_public_key(_ARN_OTHER)
        real_get_public = facade.get_public_key

        def spoofed_get_public(key_id: str) -> dict[str, Any]:
            if key_id == tracked_arn:
                return {**other_public, "key_id": tracked_arn}
            return real_get_public(key_id)

        with monkeypatch.context() as ctx:
            ctx.setattr(facade, "create_signing_key", lambda *a, **kw: tracked_arn)
            ctx.setattr(facade, "get_public_key", spoofed_get_public)
            with pytest.raises(ArgumentError, match="generated duplicate key ID"):
                provider.generate_key()

        assert provider.state_snapshot() == state_before
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before
        assert provider.jwk(tracked_kid).to_dict() == original_jwk.to_dict()
        assert other_kid not in provider._kms_key_ids
        with pytest.raises(ArgumentError, match="key not found"):
            provider.jwk(other_kid)
        assert facade._deleted == []

        # (c) create_signing_key returns bare UUID resolving to already-tracked ARN.
        bare_uuid = tracked_arn.rsplit("/", 1)[1]
        with monkeypatch.context() as ctx:
            ctx.setattr(facade, "create_signing_key", lambda *a, **kw: bare_uuid)
            ctx.setattr(
                facade,
                "get_public_key",
                lambda key_id: real_get_public(tracked_arn)
                if key_id == bare_uuid
                else real_get_public(key_id),
            )
            with pytest.raises(ArgumentError, match="generated duplicate key ID"):
                provider.generate_key()

        assert provider.state_snapshot() == state_before
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before
        assert facade._deleted == []

    def test_public_jwk_fails_closed_when_cached_canonical_key_changes_public_material(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_OTHER)
        facade.add_alias("alias/first-a", _ARN_A)
        facade.add_alias("alias/first-b", _ARN_A)
        other_public = facade.get_public_key(_ARN_OTHER)
        real_get_public = facade.get_public_key

        def mutated_alias_b(key_id: str) -> dict[str, Any]:
            if key_id == "alias/first-b":
                return {**other_public, "key_id": _ARN_A}
            return real_get_public(key_id)

        monkeypatch.setattr(facade, "get_public_key", mutated_alias_b)

        # (a) During load() with two aliases pointing to the same canonical ARN but different bytes.
        state = AwsKmsKeyState(active_key_id="alias/first-a", retained_key_ids=["alias/first-b"])
        before = copy.deepcopy(state)
        with pytest.raises(ArgumentError, match="public key changed unexpectedly"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(state=state, algorithm="ED25519_SHA_512"),
            )
        assert state == before

        # (b) Direct non-generate _public_jwk lookup on an already-loaded provider keeps cache intact.
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(active_key_id="alias/first-a", algorithm="ED25519_SHA_512"),
        )
        orig_kid = provider.signing_key().kid
        cache_before = dict(provider._jwk_cache)
        kms_ids_before = dict(provider._kms_key_ids)
        with pytest.raises(ArgumentError, match="public key changed unexpectedly"):
            provider._public_jwk("alias/first-b")
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before
        assert provider.signing_key().kid == orig_kid
        assert facade.public_kid(_ARN_OTHER) not in provider._kms_key_ids


class TestSignKeyValidation:
    def test_sign_key_validates_response_key_id_read_only_without_cache_pollution(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_OTHER)
        facade.add_alias("alias/active", _ARN_A)
        active_kid = facade.public_kid(_ARN_A)
        other_kid = facade.public_kid(_ARN_OTHER)

        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(active_key_id=_ARN_A, algorithm="ED25519_SHA_512"),
        )
        cache_before = dict(provider._jwk_cache)
        kms_ids_before = dict(provider._kms_key_ids)
        payload = b"sign-response-key-id-validation"
        real_sign = facade.sign
        real_get_public = facade.get_public_key

        # (a) Mismatched valid key in Sign response rejects cleanly without polluting caches.
        with monkeypatch.context() as ctx:
            ctx.setattr(
                facade,
                "sign",
                lambda *a, **kw: {**real_sign(*a, **kw), "key_id": _ARN_OTHER},
            )
            with pytest.raises(ArgumentError, match="signed with unexpected key"):
                provider.sign(payload)
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before
        assert _ARN_OTHER not in provider._jwk_cache
        assert other_kid not in provider._kms_key_ids
        assert provider.list_key_ids() == [active_kid]
        with pytest.raises(ArgumentError, match="key not found"):
            provider.jwk(other_kid)

        # (b) Alias resolving to the exact canonical key ID and thumbprint succeeds read-only.
        with monkeypatch.context() as ctx:
            ctx.setattr(
                facade,
                "sign",
                lambda *a, **kw: {**real_sign(*a, **kw), "key_id": "alias/active"},
            )
            sig = provider.sign(payload)
        assert verify_signature(provider.signing_key()._raw, payload, sig)
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before
        assert "alias/active" not in provider._jwk_cache

        # (c) Alias resolving to same canonical ID but DIFFERENT public key rejects without mutation.
        other_public = real_get_public(_ARN_OTHER)
        with monkeypatch.context() as ctx:
            ctx.setattr(
                facade,
                "sign",
                lambda *a, **kw: {**real_sign(*a, **kw), "key_id": "alias/active"},
            )
            ctx.setattr(
                facade,
                "get_public_key",
                lambda key_id: {**other_public, "key_id": _ARN_A}
                if key_id == "alias/active"
                else real_get_public(key_id),
            )
            with pytest.raises(ArgumentError, match="signed with unexpected key"):
                provider.sign(payload)
        assert provider._jwk_cache == cache_before
        assert provider._kms_key_ids == kms_ids_before

        # (d) Returned key_id containing '#' fails before calling get_public_key.
        get_public_calls: list[str] = []
        with monkeypatch.context() as ctx:
            ctx.setattr(
                facade,
                "sign",
                lambda *a, **kw: {**real_sign(*a, **kw), "key_id": "bad#alias"},
            )
            ctx.setattr(
                facade,
                "get_public_key",
                lambda key_id: (get_public_calls.append(key_id), real_get_public(key_id))[1],
            )
            with pytest.raises(ArgumentError, match="must not contain '#'"):
                provider.sign(payload)
        assert get_public_calls == []


class TestSpkiValidation:
    @staticmethod
    def _spki_for(private_key: Any) -> bytes:
        return private_key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )

    @pytest.mark.parametrize(
        "wrong_key",
        [
            pytest.param(ec.generate_private_key(ec.SECP384R1()), id="p384"),
            pytest.param(ec.generate_private_key(ec.SECP521R1()), id="p521"),
            pytest.param(ec.generate_private_key(ec.SECP256K1()), id="secp256k1"),
            pytest.param(ed25519.Ed25519PrivateKey.generate(), id="ed25519"),
            pytest.param(rsa.generate_private_key(65537, 2048), id="rsa"),
        ],
    )
    def test_rejects_wrong_curve_or_key_type_for_ecdsa_sha_256(
        self, wrong_key: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spki = self._spki_for(wrong_key)
        with pytest.raises(ArgumentError, match="expected ECDSA P-256 public key"):
            _spki_to_jwk(spki, "ECDSA_SHA_256", _ARN_A)

        facade = FakeKmsFacade()
        facade.add_p256_key(_ARN_A)
        real_get_public = facade.get_public_key
        monkeypatch.setattr(
            facade,
            "get_public_key",
            lambda key_id: {**real_get_public(key_id), "public_key": spki},
        )
        with pytest.raises(ArgumentError, match="expected ECDSA P-256 public key"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(active_key_id=_ARN_A, algorithm="ECDSA_SHA_256"),
            )

    @pytest.mark.parametrize(
        "wrong_key",
        [
            pytest.param(ec.generate_private_key(ec.SECP256R1()), id="p256"),
            pytest.param(ec.generate_private_key(ec.SECP384R1()), id="p384"),
            pytest.param(ed448.Ed448PrivateKey.generate(), id="ed448"),
            pytest.param(rsa.generate_private_key(65537, 2048), id="rsa"),
        ],
    )
    def test_rejects_wrong_key_type_for_ed25519_sha_512(
        self, wrong_key: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spki = self._spki_for(wrong_key)
        with pytest.raises(ArgumentError, match="expected Ed25519 public key"):
            _spki_to_jwk(spki, "ED25519_SHA_512", _ARN_A)

        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        real_get_public = facade.get_public_key
        monkeypatch.setattr(
            facade,
            "get_public_key",
            lambda key_id: {**real_get_public(key_id), "public_key": spki},
        )
        with pytest.raises(ArgumentError, match="expected Ed25519 public key"):
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(active_key_id=_ARN_A, algorithm="ED25519_SHA_512"),
            )

    def test_rejects_malformed_der_spki(self) -> None:
        with pytest.raises(ArgumentError, match="failed to import AWS KMS public key"):
            _spki_to_jwk(b"not-valid-der", "ED25519_SHA_512", _ARN_A)


class TestDefensiveJwkCopy:
    @pytest.mark.parametrize("algorithm", ["ECDSA_SHA_256", "ED25519_SHA_512"])
    def test_mutating_returned_jwks_does_not_corrupt_provider_cache(
        self, algorithm: AwsKmsSigningAlgorithm
    ) -> None:
        facade = FakeKmsFacade()
        add_key = (
            facade.add_p256_key if algorithm == "ECDSA_SHA_256" else facade.add_ed25519_key
        )
        add_key(_ARN_A)
        add_key(_ARN_B)
        add_key(_ARN_C)
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                pending_key_ids=[_ARN_C],
                algorithm=algorithm,
            ),
        )
        active_kid = facade.public_kid(_ARN_A)
        retained_kid = facade.public_kid(_ARN_B)
        pending_kid = facade.public_kid(_ARN_C)

        active_copy = provider.signing_key()
        active_dict_before = active_copy.to_dict()
        active_copy.kid = "mutated-active-kid"
        active_copy.alg = "HS256"
        active_copy._raw["kid"] = "mutated-raw-kid"
        active_copy._raw["x"] = "tampered-x"

        retained_copy = provider.jwk(retained_kid)
        retained_dict_before = retained_copy.to_dict()
        retained_copy.kid = "mutated-retained-kid"
        retained_copy._raw["kid"] = "mutated-retained-raw"
        retained_copy._raw["x"] = "tampered-retained-x"

        pending_copy = provider.jwk(pending_kid)
        pending_dict_before = pending_copy.to_dict()
        pending_copy.kid = "mutated-pending-kid"
        pending_copy._raw["x"] = "tampered-pending-x"

        fresh_active = provider.signing_key()
        assert fresh_active.kid == active_kid
        assert fresh_active.to_dict() == active_dict_before
        assert provider.jwk(active_kid).to_dict() == active_dict_before
        assert provider.jwk(retained_kid).to_dict() == retained_dict_before
        assert provider.jwk(pending_kid).to_dict() == pending_dict_before
        assert provider.list_key_ids() == [active_kid, retained_kid]
        payload = b"still signs cleanly after caller mutated JWK"
        assert verify_signature(fresh_active._raw, payload, provider.sign(payload))


class TestSupersedeRollbackAndReload:
    def test_supersede_rolls_back_state_and_cache_on_deletion_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        facade.add_ed25519_key(_ARN_C)
        active_kid = facade.public_kid(_ARN_A)
        retained_b_kid = facade.public_kid(_ARN_B)
        retained_c_kid = facade.public_kid(_ARN_C)

        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B, _ARN_C],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=True,
                deletion_window_in_days=7,
            ),
        )
        kms_error = RuntimeError("AccessDeniedException: ScheduleKeyDeletion denied")

        with monkeypatch.context() as ctx:
            ctx.setattr(
                facade,
                "schedule_key_deletion",
                lambda key_id, window: (_ for _ in ()).throw(kms_error),
            )
            with pytest.raises(RuntimeError, match="AccessDeniedException") as caught:
                provider.supersede(retained_b_kid)
            assert caught.value is kms_error

        # Retained order, state snapshot, list_key_ids, and jwk() are all restored.
        assert provider.state_snapshot() == AwsKmsKeyState(
            active_key_id=_ARN_A,
            retained_key_ids=[_ARN_B, _ARN_C],
            pending_key_ids=[],
        )
        assert provider.list_key_ids() == [active_kid, retained_b_kid, retained_c_kid]
        assert provider.jwk(retained_b_kid).kid == retained_b_kid

        # Retry succeeds once KMS deletion recovers.
        provider.supersede(retained_b_kid)
        assert facade._deleted == [_ARN_B]
        assert provider.list_key_ids() == [active_kid, retained_c_kid]

        # Active key rollback with allow_active=True also restores state and cache on error.
        with monkeypatch.context() as ctx:
            ctx.setattr(
                facade,
                "schedule_key_deletion",
                lambda key_id, window: (_ for _ in ()).throw(kms_error),
            )
            with pytest.raises(RuntimeError, match="AccessDeniedException"):
                provider.supersede(active_kid, allow_active=True)

        assert provider.state_snapshot().active_key_id == _ARN_A
        assert provider.signing_key().kid == active_kid
        assert verify_signature(
            provider.signing_key()._raw, b"after rollback", provider.sign(b"after rollback")
        )

    def test_concurrent_supersede_deletes_once_and_hides_key_while_in_flight(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        active_kid = facade.public_kid(_ARN_A)
        old_kid = facade.public_kid(_ARN_B)
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=True,
            ),
        )

        entered = threading.Event()
        release = threading.Event()
        real_delete = facade.schedule_key_deletion

        def blocking_delete(key_id: str, window: int) -> None:
            entered.set()
            assert release.wait(5)
            real_delete(key_id, window)

        monkeypatch.setattr(facade, "schedule_key_deletion", blocking_delete)

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(provider.supersede, old_kid)
            try:
                assert entered.wait(2)
                assert provider.list_key_ids() == [active_kid]
                with pytest.raises(ArgumentError, match="key not found"):
                    provider.jwk(old_kid)
                with pytest.raises(ArgumentError, match="no retained key"):
                    provider.supersede(old_kid)
                with monkeypatch.context() as ctx:
                    ctx.setattr(facade, "create_signing_key", lambda *a, **kw: _ARN_B)
                    with pytest.raises(ArgumentError, match="generated duplicate key ID"):
                        provider.generate_key()
            finally:
                release.set()
            first.result(timeout=2)

        assert facade._deleted == [_ARN_B]
        assert provider.state_snapshot() == AwsKmsKeyState(active_key_id=_ARN_A)

    def test_reloads_three_slot_state_snapshot_and_rejects_raw_arns(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        facade.add_ed25519_key(_ARN_C)
        active_kid = facade.public_kid(_ARN_A)
        retained_kid = facade.public_kid(_ARN_B)
        pending_kid = facade.public_kid(_ARN_C)

        initial = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                pending_key_ids=[_ARN_C],
                algorithm="ED25519_SHA_512",
            ),
        )
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(state=initial.state_snapshot(), algorithm="ED25519_SHA_512"),
        )

        assert provider.list_key_ids() == [active_kid, retained_kid]
        assert provider.signing_key().kid == active_kid
        assert provider.jwk(active_kid).kid == active_kid
        assert provider.jwk(retained_kid).kid == retained_kid
        assert provider.jwk(pending_kid).kid == pending_kid

        payload = b"three-slot-reload"
        assert verify_signature(provider.jwk(active_kid)._raw, payload, provider.sign(payload))
        assert verify_signature(
            provider.jwk(active_kid)._raw, payload, provider.sign_key(active_kid, payload)
        )
        assert verify_signature(
            provider.jwk(pending_kid)._raw, payload, provider.sign_key(pending_kid, payload)
        )

        # Disallowed operations and raw KMS ARNs fail closed with zero KMS RPCs.
        rpc_calls: list[str] = []
        monkeypatch.setattr(
            facade, "get_public_key", lambda *a, **kw: rpc_calls.append("get_public_key")
        )
        monkeypatch.setattr(facade, "sign", lambda *a, **kw: rpc_calls.append("sign"))
        with pytest.raises(ArgumentError, match="no active or pending"):
            provider.sign_key(retained_kid, payload)
        with pytest.raises(ArgumentError, match="key not found"):
            provider.jwk(_ARN_A)
        with pytest.raises(ArgumentError, match="no active or pending"):
            provider.sign_key(_ARN_A, payload)
        with pytest.raises(ArgumentError, match="no pending key"):
            provider.activate(_ARN_C)
        with pytest.raises(ArgumentError, match="no retained key"):
            provider.supersede(_ARN_B)
        assert rpc_calls == []

        provider.activate(pending_kid)
        assert provider.list_key_ids() == [pending_kid, retained_kid, active_kid]
        provider.supersede(retained_kid)
        provider.supersede(active_kid)
        assert provider.list_key_ids() == [pending_kid]
        assert provider.state_snapshot() == AwsKmsKeyState(active_key_id=_ARN_C)


class TestConcurrencyAndRollbackHardening:
    @pytest.mark.parametrize("schedule_deletion", [False, True])
    def test_supersede_racing_readers_and_other_supersede_never_resurrects_cache_or_fetches_kms(
        self, schedule_deletion: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for _ in range(25):
            facade = FakeKmsFacade()
            facade.add_ed25519_key(_ARN_A)
            facade.add_ed25519_key(_ARN_B)
            facade.add_ed25519_key(_ARN_C)
            kid_a = facade.public_kid(_ARN_A)
            kid_b = facade.public_kid(_ARN_B)
            kid_c = facade.public_kid(_ARN_C)

            provider = AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(
                    active_key_id=_ARN_A,
                    retained_key_ids=[_ARN_B, _ARN_C],
                    algorithm="ED25519_SHA_512",
                    schedule_key_deletion_on_supersede=schedule_deletion,
                ),
            )

            get_public_calls: list[str] = []
            real_get_public = facade.get_public_key

            def tracked_get_public(
                key_id: str,
                _calls: list[str] = get_public_calls,
                _real: Any = real_get_public,
            ) -> dict[str, Any]:
                _calls.append(key_id)
                return _real(key_id)

            monkeypatch.setattr(facade, "get_public_key", tracked_get_public)

            barrier = threading.Barrier(4)

            def run_supersede_b(
                _p: AwsKmsKeyProvider = provider,
                _b: threading.Barrier = barrier,
                _kid: str = kid_b,
            ) -> None:
                _b.wait()
                _p.supersede(_kid)

            def run_list(
                _p: AwsKmsKeyProvider = provider,
                _b: threading.Barrier = barrier,
            ) -> list[str]:
                _b.wait()
                return _p.list_key_ids()

            def run_jwk_b(
                _p: AwsKmsKeyProvider = provider,
                _b: threading.Barrier = barrier,
                _kid: str = kid_b,
            ) -> str | None:
                _b.wait()
                try:
                    return _p.jwk(_kid).kid
                except ArgumentError as exc:
                    assert "key not found" in str(exc)
                    return None

            def run_supersede_a(
                _p: AwsKmsKeyProvider = provider,
                _b: threading.Barrier = barrier,
                _kid: str = kid_a,
            ) -> None:
                _b.wait()
                _p.supersede(_kid, allow_active=True)

            with ThreadPoolExecutor(max_workers=4) as pool:
                f_sup_b = pool.submit(run_supersede_b)
                f_list = pool.submit(run_list)
                f_jwk = pool.submit(run_jwk_b)
                f_sup_a = pool.submit(run_supersede_a)
                f_sup_b.result(timeout=5)
                f_sup_a.result(timeout=5)
                listed = f_list.result(timeout=5)
                jwk_result = f_jwk.result(timeout=5)

            assert get_public_calls == []
            assert kid_c in listed
            assert jwk_result in {None, kid_b}
            assert _ARN_A not in provider._jwk_cache
            assert _ARN_B not in provider._jwk_cache
            assert kid_a not in provider._kms_key_ids
            assert kid_b not in provider._kms_key_ids
            assert provider.state_snapshot() == AwsKmsKeyState(
                active_key_id="",
                retained_key_ids=[_ARN_C],
            )
            assert provider.list_key_ids() == [kid_c]

    @pytest.mark.parametrize("schedule_deletion", [False, True])
    def test_inflight_uncached_public_jwk_never_resurrects_superseded_key(
        self, schedule_deletion: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        kid_b = facade.public_kid(_ARN_B)

        # (a) Stale _public_jwk() after supersede() finishes must not resurrect cache entries.
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=schedule_deletion,
            ),
        )
        provider.supersede(kid_b)
        assert provider._public_jwk(_ARN_B).kid == kid_b
        assert _ARN_B not in provider._jwk_cache
        assert kid_b not in provider._kms_key_ids

        # (b) Direct-__init__ uncached fetch racing with supersede() must not resurrect cache.
        direct = AwsKmsKeyProvider(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=schedule_deletion,
            ),
        )
        # Warm _ARN_A so supersede(kid_b) only needs _ARN_B once.
        direct.signing_key()
        fetch_entered = threading.Event()
        release_fetch = threading.Event()
        real_get_public = facade.get_public_key
        blocked_once = False

        def blocking_get_public(key_id: str) -> dict[str, Any]:
            nonlocal blocked_once
            if key_id == _ARN_B and not blocked_once:
                blocked_once = True
                fetch_entered.set()
                assert release_fetch.wait(5)
            return real_get_public(key_id)

        monkeypatch.setattr(facade, "get_public_key", blocking_get_public)
        with ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(direct.jwk, kid_b)
            try:
                assert fetch_entered.wait(2)
                direct.supersede(kid_b)
            finally:
                release_fetch.set()
            assert reader.result(timeout=5).kid == kid_b

        assert _ARN_B not in direct._jwk_cache
        assert kid_b not in direct._kms_key_ids
        assert direct.state_snapshot() == AwsKmsKeyState(active_key_id=_ARN_A)

    def test_sign_does_not_fail_when_activate_swaps_active_key_concurrently(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        kid_b = facade.public_kid(_ARN_B)
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                pending_key_ids=[_ARN_B],
                algorithm="ED25519_SHA_512",
            ),
        )
        jwk_a = provider.signing_key()
        jwk_b = provider.jwk(kid_b)

        # (a) sign() resolves active key without calling signing_key() (no JWK clone).
        signing_key_calls = 0
        real_signing_key = provider.signing_key

        def tracked_signing_key() -> Any:
            nonlocal signing_key_calls
            signing_key_calls += 1
            return real_signing_key()

        with monkeypatch.context() as ctx:
            ctx.setattr(provider, "signing_key", tracked_signing_key)
            sig = provider.sign(b"no-clone-needed")
        assert signing_key_calls == 0
        assert verify_signature(jwk_a._raw, b"no-clone-needed", sig)

        # (b) Deterministic interleaving: activate() runs while sign() is inside KMS Sign.
        sign_entered = threading.Event()
        release_sign = threading.Event()
        real_sign = facade.sign

        def blocking_sign(*args: Any, **kwargs: Any) -> dict[str, Any]:
            sign_entered.set()
            assert release_sign.wait(5)
            return real_sign(*args, **kwargs)

        with monkeypatch.context() as ctx:
            ctx.setattr(facade, "sign", blocking_sign)
            with ThreadPoolExecutor(max_workers=2) as pool:
                sig_future = pool.submit(provider.sign, b"in-flight-sign")
                try:
                    assert sign_entered.wait(2)
                    provider.activate(kid_b)
                finally:
                    release_sign.set()
                in_flight_sig = sig_future.result(timeout=5)
        assert verify_signature(jwk_a._raw, b"in-flight-sign", in_flight_sig)
        assert verify_signature(jwk_b._raw, b"post-activate", provider.sign(b"post-activate"))

        # (c) Barrier race: concurrent sign() and activate() never spuriously fail.
        for _ in range(25):
            race_facade = FakeKmsFacade()
            race_facade.add_ed25519_key(_ARN_A)
            race_facade.add_ed25519_key(_ARN_B)
            race_kid_b = race_facade.public_kid(_ARN_B)
            race_provider = AwsKmsKeyProvider.load(
                race_facade,
                AwsKmsConfig(
                    active_key_id=_ARN_A,
                    pending_key_ids=[_ARN_B],
                    algorithm="ED25519_SHA_512",
                ),
            )
            race_jwk_a = race_provider.signing_key()
            race_jwk_b = race_provider.jwk(race_kid_b)
            barrier = threading.Barrier(2)

            def do_sign(
                _p: AwsKmsKeyProvider = race_provider,
                _b: threading.Barrier = barrier,
            ) -> bytes:
                _b.wait()
                return _p.sign(b"race-payload")

            def do_activate(
                _p: AwsKmsKeyProvider = race_provider,
                _b: threading.Barrier = barrier,
                _kid: str = race_kid_b,
            ) -> None:
                _b.wait()
                _p.activate(_kid)

            with ThreadPoolExecutor(max_workers=2) as pool:
                sig_f = pool.submit(do_sign)
                act_f = pool.submit(do_activate)
                sig_bytes = sig_f.result(timeout=5)
                act_f.result(timeout=5)
            assert verify_signature(race_jwk_a._raw, b"race-payload", sig_bytes) or verify_signature(
                race_jwk_b._raw, b"race-payload", sig_bytes
            )

    def test_supersede_allow_active_rollback_appends_to_retained_after_concurrent_activate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        kid_a = facade.public_kid(_ARN_A)
        kid_b = facade.public_kid(_ARN_B)
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                pending_key_ids=[_ARN_B],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=True,
            ),
        )

        entered = threading.Event()
        release = threading.Event()
        kms_error = RuntimeError("AccessDeniedException: cannot schedule deletion")

        def failing_delete(key_id: str, window: int) -> None:
            entered.set()
            assert release.wait(5)
            raise kms_error

        monkeypatch.setattr(facade, "schedule_key_deletion", failing_delete)
        with ThreadPoolExecutor(max_workers=2) as pool:
            sup = pool.submit(provider.supersede, kid_a, allow_active=True)
            try:
                assert entered.wait(2)
                provider.activate(kid_b)
            finally:
                release.set()
            with pytest.raises(RuntimeError, match="AccessDeniedException") as caught:
                sup.result(timeout=5)
            assert caught.value is kms_error

        assert provider.state_snapshot() == AwsKmsKeyState(
            active_key_id=_ARN_B,
            retained_key_ids=[_ARN_A],
            pending_key_ids=[],
        )
        assert provider.signing_key().kid == kid_b
        assert provider.list_key_ids() == [kid_b, kid_a]
        assert provider.jwk(kid_a).kid == kid_a

    def test_supersede_rollback_preserves_newer_kms_key_ids_binding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        facade.add_ed25519_key(_ARN_B)
        facade.clone_key_material(_ARN_B, _ARN_C)
        kid_b = facade.public_kid(_ARN_B)
        provider = AwsKmsKeyProvider.load(
            facade,
            AwsKmsConfig(
                active_key_id=_ARN_A,
                retained_key_ids=[_ARN_B],
                algorithm="ED25519_SHA_512",
                schedule_key_deletion_on_supersede=True,
            ),
        )

        entered = threading.Event()
        release = threading.Event()
        kms_error = RuntimeError("KMSInternalException: deletion failed")

        real_delete = facade.schedule_key_deletion

        def failing_delete(key_id: str, window: int) -> None:
            entered.set()
            assert release.wait(5)
            raise kms_error

        with monkeypatch.context() as ctx:
            ctx.setattr(facade, "schedule_key_deletion", failing_delete)
            ctx.setattr(facade, "create_signing_key", lambda *a, **kw: _ARN_C)

            with ThreadPoolExecutor(max_workers=2) as pool:
                sup = pool.submit(provider.supersede, kid_b)
                try:
                    assert entered.wait(2)
                    # While _ARN_B is hidden during deletion, _ARN_C registers under the same thumbprint.
                    assert provider.generate_key() == kid_b
                finally:
                    release.set()
                with pytest.raises(RuntimeError, match="KMSInternalException") as caught:
                    sup.result(timeout=5)
                assert caught.value is kms_error

        # Rollback restores _ARN_B to retained state and _jwk_cache without clobbering _ARN_C's binding.
        assert _ARN_B in provider.state_snapshot().retained_key_ids
        assert _ARN_C in provider.state_snapshot().pending_key_ids
        assert _ARN_B in provider._jwk_cache
        assert _ARN_C in provider._jwk_cache
        assert provider._kms_key_ids[kid_b] == _ARN_C

        # Retrying supersede(kid_b) deletes retained _ARN_B (never pending _ARN_C) and keeps _ARN_C intact.
        assert facade.schedule_key_deletion == real_delete
        provider.supersede(kid_b)
        assert facade._deleted == [_ARN_B]
        assert _ARN_B not in provider._jwk_cache
        assert _ARN_C in provider._jwk_cache
        assert provider._kms_key_ids[kid_b] == _ARN_C
        assert _ARN_B not in provider.state_snapshot().retained_key_ids
        assert _ARN_C in provider.state_snapshot().pending_key_ids

    def test_missing_or_none_key_spec_formats_as_unknown(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facade = FakeKmsFacade()
        facade.add_ed25519_key(_ARN_A)
        real_get_public = facade.get_public_key
        monkeypatch.setattr(
            facade,
            "get_public_key",
            lambda key_id: {**real_get_public(key_id), "key_spec": None},
        )
        with pytest.raises(ArgumentError, match=r"got unknown$") as caught:
            AwsKmsKeyProvider.load(
                facade,
                AwsKmsConfig(active_key_id=_ARN_A, algorithm="ED25519_SHA_512"),
            )
        assert "got None" not in str(caught.value)
