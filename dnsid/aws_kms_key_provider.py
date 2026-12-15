"""AWS KMS-backed KeyProvider."""

from __future__ import annotations

import hashlib
import re
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from ._crypto import jwk_from_dict
from ._utils import b64url_encode
from .exceptions import ArgumentError, NoActiveSigningKeyError
from .interfaces import KeyProvider
from .models import JWK

AwsKmsSigningAlgorithm = Literal["ECDSA_SHA_256", "ED25519_SHA_512"]
AwsKmsKeySpec = Literal["ECC_NIST_P256", "ECC_NIST_EDWARDS25519"]

_AWS_KMS_RAW_SIGN_LIMIT_BYTES = 4096


# ---------------------------------------------------------------------------
# State and config
# ---------------------------------------------------------------------------


@dataclass
class AwsKmsKeyState:
    """Mutable lifecycle state for AwsKmsKeyProvider.

    Persist the return value of ``state_snapshot()`` after ``generate_key()``,
    ``activate()``, or ``supersede()``; pass it back in as ``config.state`` on
    the next process start. These fields hold canonical KMS key IDs, not
    the RFC 7638 thumbprints used by the KeyProvider methods and public JWKs.
    """

    active_key_id: str
    retained_key_ids: list[str] = field(default_factory=list)
    pending_key_ids: list[str] = field(default_factory=list)


@dataclass
class AwsKmsConfig:
    """Configuration for AwsKmsKeyProvider."""

    algorithm: AwsKmsSigningAlgorithm
    """KMS signing algorithm — must match the key spec."""

    active_key_id: str = ""
    """ARN, key ID, alias, or alias ARN of the current signing key.
    Ignored when ``state`` is supplied."""

    retained_key_ids: list[str] = field(default_factory=list)
    """KMS key IDs retained for signature verification. Ignored when ``state`` is supplied."""

    pending_key_ids: list[str] = field(default_factory=list)
    """KMS key IDs generated but not yet activated. Ignored when ``state`` is supplied."""

    state: AwsKmsKeyState | None = None
    """Preferred mutable state object. Takes precedence over top-level key ID fields."""

    key_spec: AwsKmsKeySpec | None = None
    """Key spec for new keys created by ``generate_key()``. Defaults from ``algorithm``."""

    description: str | None = None
    """Description passed to KMS when ``generate_key()`` creates a new key."""

    tags: dict[str, str] | None = None
    """Tags passed to KMS when ``generate_key()`` creates a new key."""

    schedule_key_deletion_on_supersede: bool = False
    """Call ``ScheduleKeyDeletion`` when a retained key is superseded."""

    deletion_window_in_days: int = 30
    """Waiting period for ``ScheduleKeyDeletion``. AWS allows 7–30 days."""


# ---------------------------------------------------------------------------
# Facade (narrow, mockable KMS interface)
# ---------------------------------------------------------------------------


class AwsKmsFacade(ABC):
    """Narrow, mockable interface over an AWS KMS client.

    Implement this to inject a test double; use ``BotoKmsFacade`` for production.
    """

    @abstractmethod
    def create_signing_key(
        self,
        key_spec: AwsKmsKeySpec,
        description: str | None = None,
        tags: dict[str, str] | None = None,
    ) -> str:
        """Create a new SIGN_VERIFY key. Returns the key ARN."""

    @abstractmethod
    def get_public_key(self, key_id: str) -> dict[str, Any]:
        """Fetch public key info for *key_id*.

        Returns a dict with keys:
          ``key_id`` (str | None), ``public_key`` (bytes), ``key_spec`` (str | None),
          ``key_usage`` (str | None), ``signing_algorithms`` (list[str] | None).

        For newly created keys, ``key_id`` must be the canonical key ARN matching
        the ARN returned by ``create_signing_key``. When opening an existing key,
        ``key_id`` remains optional and alias references remain supported.
        """

    @abstractmethod
    def sign(
        self,
        key_id: str,
        message: bytes,
        signing_algorithm: AwsKmsSigningAlgorithm,
        message_type: Literal["RAW", "DIGEST"],
    ) -> dict[str, Any]:
        """Sign *message* with *key_id*.

        Returns a dict with keys:
          ``key_id`` (str | None), ``signature`` (bytes), ``signing_algorithm`` (str | None).
        """

    def schedule_key_deletion(self, key_id: str, pending_window_in_days: int) -> None:
        """Schedule deletion of *key_id* after a waiting period.

        Optional; only required when ``schedule_key_deletion_on_supersede`` is
        ``True``.  Raises NotImplementedError when the facade does not support
        key deletion.
        """
        raise NotImplementedError(
            "This AwsKmsFacade does not implement schedule_key_deletion; "
            "set schedule_key_deletion_on_supersede=False or use BotoKmsFacade"
        )


# ---------------------------------------------------------------------------
# BotoKmsFacade — production adapter wrapping a boto3 KMS client
# ---------------------------------------------------------------------------


class BotoKmsFacade(AwsKmsFacade):
    """Adapter wrapping a ``boto3`` KMS client.

    Usage::

        import boto3
        from dnsid import AwsKmsKeyProvider, AwsKmsConfig, BotoKmsFacade

        facade = BotoKmsFacade(boto3.client("kms", region_name="us-east-1"))
        provider = AwsKmsKeyProvider.load(facade, AwsKmsConfig(
            active_key_id="alias/dnsid-current",
            algorithm="ECDSA_SHA_256",
        ))
    """

    def __init__(self, client: Any) -> None:
        """Wrap a ``boto3`` KMS client.

        Args:
            client: A ``boto3`` KMS client, e.g. ``boto3.client("kms")``.
        """
        self._client = client

    def create_signing_key(
        self,
        key_spec: AwsKmsKeySpec,
        description: str | None = None,
        tags: dict[str, str] | None = None,
    ) -> str:
        """Create a new SIGN_VERIFY key via KMS ``CreateKey``.

        Returns:
            The new key ARN.

        Raises:
            ArgumentError: If the KMS response includes no key ARN or key ID.
        """
        kwargs: dict[str, Any] = {"KeyUsage": "SIGN_VERIFY", "KeySpec": key_spec}
        if description is not None:
            kwargs["Description"] = description
        if tags:
            kwargs["Tags"] = [{"TagKey": k, "TagValue": v} for k, v in tags.items()]
        response = self._client.create_key(**kwargs)
        metadata = response.get("KeyMetadata") or {}
        key_id = metadata.get("Arn") or metadata.get("KeyId")
        if not key_id:
            raise ArgumentError(
                "AWS KMS CreateKey response did not include KeyMetadata.Arn or KeyMetadata.KeyId"
            )
        return str(key_id)

    def get_public_key(self, key_id: str) -> dict[str, Any]:
        """Fetch public key info for *key_id* via KMS ``GetPublicKey``.

        Returns:
            A dict with keys ``key_id``, ``public_key``, ``key_spec``,
            ``key_usage``, and ``signing_algorithms``.

        Raises:
            ArgumentError: If the KMS response includes no public key bytes, or
                a request using a full immutable key ARN receives a present
                ``KeyId`` that differs from the requested ARN.
        """
        response = self._client.get_public_key(KeyId=key_id)
        pub = response.get("PublicKey")
        if not pub:
            raise ArgumentError(
                f"AWS KMS GetPublicKey response did not include PublicKey for {key_id}"
            )
        if (
            re.fullmatch(r"arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+", key_id)
            and "KeyId" in response
            and response["KeyId"] != key_id
        ):
            raise ArgumentError("AWS KMS public key reference mismatch")
        return {
            "key_id": response.get("KeyId"),
            "public_key": bytes(pub),
            "key_spec": response.get("KeySpec"),
            "key_usage": response.get("KeyUsage"),
            "signing_algorithms": response.get("SigningAlgorithms"),
        }

    def sign(
        self,
        key_id: str,
        message: bytes,
        signing_algorithm: AwsKmsSigningAlgorithm,
        message_type: Literal["RAW", "DIGEST"],
    ) -> dict[str, Any]:
        """Sign *message* with *key_id* via KMS ``Sign``.

        Returns:
            A dict with keys ``key_id``, ``signature``, and ``signing_algorithm``.

        Raises:
            ArgumentError: If the KMS response includes no signature.
        """
        response = self._client.sign(
            KeyId=key_id,
            Message=message,
            MessageType=message_type,
            SigningAlgorithm=signing_algorithm,
        )
        sig = response.get("Signature")
        if not sig:
            raise ArgumentError(f"AWS KMS Sign response did not include Signature for {key_id}")
        return {
            "key_id": response.get("KeyId"),
            "signature": bytes(sig),
            "signing_algorithm": response.get("SigningAlgorithm"),
        }

    def schedule_key_deletion(self, key_id: str, pending_window_in_days: int) -> None:
        """Schedule deletion of *key_id* via KMS ``ScheduleKeyDeletion``."""
        self._client.schedule_key_deletion(
            KeyId=key_id,
            PendingWindowInDays=pending_window_in_days,
        )


# ---------------------------------------------------------------------------
# AwsKmsKeyProvider
# ---------------------------------------------------------------------------


class AwsKmsKeyProvider(KeyProvider):
    """AWS KMS-backed DNSid KeyProvider.

    AWS KMS owns all private key material and performs signing. This provider
    manages DNSid's active/pending/retained key lifecycle, fetches public keys
    as JWKs, and routes sign() calls through KMS. Public JWK ``kid`` values
    and KeyProvider method key IDs are RFC 7638 thumbprints; KMS references
    stay internal and in :class:`AwsKmsKeyState`.

    Construct with :meth:`load` — it resolves any aliases to canonical key IDs
    before the provider is used::

        provider = AwsKmsKeyProvider.load(facade, AwsKmsConfig(
            active_key_id="alias/dnsid-current",
            algorithm="ECDSA_SHA_256",
        ))

    Persistence is the caller's responsibility: after ``generate_key()``,
    ``activate()``, or ``supersede()`` call ``state_snapshot()`` and save the result.
    """

    def __init__(self, client: AwsKmsFacade, config: AwsKmsConfig) -> None:
        """Initialize from a facade and config without resolving aliases.

        Prefer :meth:`load`, which also resolves aliases to canonical KMS key
        IDs and warms the JWK cache.

        Args:
            client: Facade over the AWS KMS client.
            config: Provider configuration and initial key lifecycle state.

        Raises:
            ArgumentError: If an algorithm/key spec is unsupported or mismatched,
                or any configured key ID is empty or contains '#'.
        """
        if config.algorithm not in {"ECDSA_SHA_256", "ED25519_SHA_512"}:
            raise ArgumentError("unsupported AWS KMS signing algorithm")
        if config.key_spec is not None and config.key_spec != _default_key_spec(config.algorithm):
            raise ArgumentError("AWS KMS key spec does not match the signing algorithm")
        self._client = client
        self._state = _state_from_config(config)
        self._algorithm: AwsKmsSigningAlgorithm = config.algorithm
        self._key_spec: AwsKmsKeySpec = config.key_spec or _default_key_spec(config.algorithm)
        self._description = config.description
        self._tags = dict(config.tags) if config.tags is not None else None
        self._schedule_deletion = config.schedule_key_deletion_on_supersede
        self._deletion_window = config.deletion_window_in_days
        self._lock = threading.RLock()
        self._jwk_cache: dict[str, JWK] = {}
        self._kms_key_ids: dict[str, str] = {}
        self._superseding: set[str] = set()

        if self._state.active_key_id:
            _validate_kid(self._state.active_key_id)
        for kid in self._state.retained_key_ids + self._state.pending_key_ids:
            _validate_kid(kid)

    @classmethod
    def load(cls, client: AwsKmsFacade, config: AwsKmsConfig) -> AwsKmsKeyProvider:
        """Create a provider and resolve all key IDs/aliases to canonical KMS key IDs.

        Makes a ``GetPublicKey`` call for every configured key ID to resolve aliases
        and warm the JWK cache.

        Raises:
            ArgumentError: If configuration is invalid, a key fails validation,
                or state contains duplicate canonical KMS key IDs or duplicate
                public keys across distinct KMS key IDs.
        """
        provider = cls(client, config)
        active_key_id = (
            provider._load_key(provider._state.active_key_id)
            if provider._state.active_key_id
            else ""
        )
        retained_key_ids = [
            provider._load_key(kid) for kid in provider._state.retained_key_ids
        ]
        pending_key_ids = [
            provider._load_key(kid) for kid in provider._state.pending_key_ids
        ]
        all_canonical = (
            ([active_key_id] if active_key_id else [])
            + retained_key_ids
            + pending_key_ids
        )
        seen_key_ids: set[str] = set()
        seen_thumbprints: set[str] = set()
        for canonical_key_id in all_canonical:
            if canonical_key_id in seen_key_ids:
                raise ArgumentError(
                    f"AWS KMS state contains duplicate key ID: {canonical_key_id}"
                )
            cached = provider._jwk_cache.get(canonical_key_id)
            if cached is None or cached.kid in seen_thumbprints:
                raise ArgumentError("AWS KMS state contains duplicate public key")
            seen_key_ids.add(canonical_key_id)
            seen_thumbprints.add(cached.kid)
        provider._state.active_key_id = active_key_id
        provider._state.retained_key_ids = retained_key_ids
        provider._state.pending_key_ids = pending_key_ids
        return provider

    def state_snapshot(self) -> AwsKmsKeyState:
        """Return a copy of the current key lifecycle state for persistence."""
        with self._lock:
            return AwsKmsKeyState(
                active_key_id=self._state.active_key_id,
                retained_key_ids=list(self._state.retained_key_ids),
                pending_key_ids=list(self._state.pending_key_ids),
            )

    # ------------------------------------------------------------------
    # KeyProvider runtime methods
    # ------------------------------------------------------------------

    def signing_key(self) -> JWK:
        """Return the active public JWK; raise NoActiveSigningKeyError if absent."""
        with self._lock:
            active_key_id = self._state.active_key_id
            if not active_key_id:
                raise NoActiveSigningKeyError("provider has no active signing key")
            cached = self._jwk_cache.get(active_key_id)
            if cached is not None:
                return _clone_jwk(cached)
        return _clone_jwk(self._public_jwk(active_key_id))

    def jwk(self, kid: str) -> JWK:
        """Return the public JWK for *kid*.

        Raises:
            ArgumentError: If *kid* is not an active, retained, or pending key.
        """
        with self._lock:
            tracked_refs = (
                ([self._state.active_key_id] if self._state.active_key_id else [])
                + list(self._state.retained_key_ids)
                + list(self._state.pending_key_ids)
            )
            matched_ref, _, cached, uncached = self._find_cached_ref_locked(tracked_refs, kid)
            if matched_ref is not None and cached is not None:
                return _clone_jwk(cached)
        for ref in uncached:
            fetched = self._public_jwk(ref)
            if fetched.kid == kid:
                return _clone_jwk(fetched)
        raise ArgumentError(f"key not found: {kid!r}")

    def list_key_ids(self) -> list[str]:
        """Return active then retained public-key thumbprints; exclude pending keys."""
        with self._lock:
            key_ids = (
                ([self._state.active_key_id] if self._state.active_key_id else [])
                + list(self._state.retained_key_ids)
            )
            resolved: list[tuple[str, str | None]] = [
                (
                    key_id,
                    cached.kid if (cached := self._jwk_cache.get(key_id)) is not None else None,
                )
                for key_id in key_ids
            ]
        return [
            kid if kid is not None else self._public_jwk(key_id).kid
            for key_id, kid in resolved
        ]

    def sign(self, payload: bytes) -> bytes:
        """Sign *payload* with the active KMS key.

        Uses RAW signing up to the KMS 4096-byte limit; larger ECDSA payloads
        are hashed locally and signed as a DIGEST.  ECDSA signatures are
        converted from DER to the JOSE IEEE P1363 format.

        Returns:
            Raw signature bytes in JOSE wire format.

        Raises:
            ArgumentError: If the payload exceeds the RAW limit for Ed25519,
                or the KMS response is inconsistent (missing signature,
                algorithm mismatch, or unexpected signing key).
        """
        with self._lock:
            active_ref = self._state.active_key_id
            if not active_ref:
                raise ArgumentError("provider has no active signing key")
            cached = self._jwk_cache.get(active_ref)
            if cached is not None:
                key_id = active_ref
                kid = cached.kid
            else:
                key_id = ""
                kid = ""
        if not kid:
            fetched = self._public_jwk(active_ref)
            kid = fetched.kid
            with self._lock:
                key_id = self._kms_key_ids.get(kid, active_ref)
        return self._sign_with_key(key_id, kid, payload)

    def sign_key(self, kid: str, payload: bytes) -> bytes:
        """Sign with an active or pending KMS key for rotation authorization.

        Applies the same payload limits and response validation as ``sign``.
        Retained keys cannot sign.
        """
        with self._lock:
            signing_refs = (
                ([self._state.active_key_id] if self._state.active_key_id else [])
                + list(self._state.pending_key_ids)
            )
            matched_ref, canonical_key_id, _, uncached = self._find_cached_ref_locked(
                signing_refs, kid
            )
        if matched_ref is None:
            for ref in uncached:
                fetched = self._public_jwk(ref)
                if fetched.kid == kid:
                    matched_ref = ref
                    with self._lock:
                        canonical_key_id = self._kms_key_ids.get(kid, ref)
                    break
        if matched_ref is None or canonical_key_id is None:
            raise ArgumentError(f"no active or pending key with kid {kid!r}")
        return self._sign_with_key(canonical_key_id, kid, payload)

    def _sign_with_key(self, key_id: str, kid: str, payload: bytes) -> bytes:
        """Sign *payload* with resolved canonical *key_id* and expected thumbprint *kid*."""
        use_digest = (
            len(payload) > _AWS_KMS_RAW_SIGN_LIMIT_BYTES and self._algorithm == "ECDSA_SHA_256"
        )
        if len(payload) > _AWS_KMS_RAW_SIGN_LIMIT_BYTES and not use_digest:
            raise ArgumentError(
                f"AWS KMS RAW signing payload exceeds {_AWS_KMS_RAW_SIGN_LIMIT_BYTES} bytes"
            )

        message = hashlib.sha256(payload).digest() if use_digest else payload
        message_type: Literal["RAW", "DIGEST"] = "DIGEST" if use_digest else "RAW"

        result = self._client.sign(key_id, message, self._algorithm, message_type)
        if not result.get("signature"):
            raise ArgumentError("AWS KMS sign response did not include a signature")

        returned_alg = result.get("signing_algorithm")
        if returned_alg and returned_alg != self._algorithm:
            raise ArgumentError(
                f"AWS KMS signing algorithm mismatch: expected {self._algorithm}, "
                f"got {returned_alg}"
            )

        returned_key_id = result.get("key_id")
        if returned_key_id and returned_key_id != key_id:
            signed_canonical_id, signed_jwk = self._fetch_public_jwk(returned_key_id)
            if signed_canonical_id != key_id or signed_jwk.kid != kid:
                raise ArgumentError(
                    f"AWS KMS signed with unexpected key: expected {key_id}, "
                    f"got {returned_key_id}"
                )

        return _signature_bytes_for_jose(self._algorithm, result["signature"])

    # ------------------------------------------------------------------
    # KeyProvider management methods
    # ------------------------------------------------------------------

    def generation_algorithm(self) -> str:
        """Return the configured JOSE generation algorithm, even without an active key."""
        return _jose_alg_for_aws(self._algorithm)

    def generate_key(self) -> str:
        """Generate a new KMS key in the pending state.

        Returns:
            The RFC 7638 thumbprint of the new public key.

        Raises:
            ArgumentError: If key creation succeeds but the public key cannot
                be loaded, or if KMS returns a key ID or public key that is
                already tracked by this provider.
        """
        key_id = self._client.create_signing_key(self._key_spec, self._description, self._tags)
        if not key_id:
            raise ArgumentError("AWS KMS create key response did not include a key ID")
        try:
            canonical_kid, jwk = self._fetch_public_jwk(key_id, created=True)
            with self._lock:
                if (
                    self._is_tracked_key_ref_locked(canonical_kid)
                    or canonical_kid in self._jwk_cache
                    or canonical_kid in self._superseding
                ):
                    raise ArgumentError(f"AWS KMS generated duplicate key ID: {canonical_kid}")
                if jwk.kid in self._kms_key_ids:
                    raise ArgumentError("AWS KMS generated duplicate public key")
                self._jwk_cache[canonical_kid] = jwk
                self._kms_key_ids[jwk.kid] = canonical_kid
                self._state.pending_key_ids.append(canonical_kid)
        except Exception as e:
            raise ArgumentError(
                f"created AWS KMS key {key_id} but failed to load its public key: {e}"
            ) from e
        return jwk.kid

    def activate(self, kid: str) -> None:
        """Promote *kid* from pending to active; current active moves to retained.

        Raises:
            ArgumentError: If no pending key matches *kid*.
        """
        with self._lock:
            matched_ref, canonical_key_id, _, uncached = self._find_cached_ref_locked(
                self._state.pending_key_ids, kid
            )
            if matched_ref is not None:
                self._state.pending_key_ids.remove(matched_ref)
                if self._state.active_key_id:
                    self._state.retained_key_ids.append(self._state.active_key_id)
                self._state.active_key_id = canonical_key_id or self._kms_key_ids.get(
                    kid, matched_ref
                )
                return
            if not uncached:
                raise ArgumentError(f"no pending key with kid {kid!r}")

        key_id: str | None = None
        for ref in uncached:
            if self._public_jwk(ref).kid == kid:
                key_id = ref
                break
        if key_id is None:
            raise ArgumentError(f"no pending key with kid {kid!r}")
        with self._lock:
            if key_id not in self._state.pending_key_ids:
                raise ArgumentError(f"no pending key with kid {kid!r}")
            canonical_key_id = self._kms_key_ids.get(kid, key_id)
            self._state.pending_key_ids.remove(key_id)
            if self._state.active_key_id:
                self._state.retained_key_ids.append(self._state.active_key_id)
            self._state.active_key_id = canonical_key_id

    def supersede(self, kid: str, *, allow_active: bool = False) -> None:
        """Remove a retained key, or the active key after verified cross-provider rotation.

        ``allow_active`` is reserved for an accepted, publicly verified rotation.
        Schedules KMS key deletion when ``schedule_key_deletion_on_supersede``
        is enabled; restores local state and cache if deletion scheduling fails.

        Raises:
            ArgumentError: If *kid* is the active key, is not a retained key,
                or deletion scheduling is enabled but unsupported by the facade.
        """
        if not kid:
            raise ArgumentError(f"no retained key with kid {kid!r}")

        fetched_by_ref: dict[str, tuple[str, JWK]] = {}
        active = False
        key_id = ""
        canonical_key_id = ""
        saved_jwk: JWK | None = None
        retained_idx = -1

        for _attempt in range(2):
            uncached: list[str] = []
            with self._lock:
                active_ref = self._state.active_key_id
                active = False
                active_canonical = active_ref
                active_jwk: JWK | None = None
                if active_ref:
                    active_jwk = self._jwk_cache.get(active_ref)
                    if active_jwk is None and active_ref in fetched_by_ref:
                        active_canonical, active_jwk = fetched_by_ref[active_ref]
                    if active_jwk is None:
                        uncached.append(active_ref)
                    elif active_jwk.kid == kid:
                        active = True

                if active:
                    if not allow_active:
                        raise ArgumentError(
                            "cannot supersede the active key; activate a replacement first"
                        )
                    key_id = active_ref
                    canonical_key_id = active_canonical
                    saved_jwk = active_jwk
                    self._state.active_key_id = ""
                    retained_idx = -1
                else:
                    matched_ref, mapped_canonical, cached_jwk, uncached_retained = (
                        self._find_cached_ref_locked(self._state.retained_key_ids, kid)
                    )
                    if matched_ref is None:
                        for ref in uncached_retained:
                            if ref in fetched_by_ref and fetched_by_ref[ref][1].kid == kid:
                                matched_ref = ref
                                mapped_canonical, cached_jwk = fetched_by_ref[ref]
                                break
                    if matched_ref is not None:
                        retained_idx = self._state.retained_key_ids.index(matched_ref)
                        key_id = matched_ref
                        canonical_key_id = mapped_canonical or self._kms_key_ids.get(kid, key_id)
                        saved_jwk = self._jwk_cache.get(canonical_key_id) or cached_jwk
                        self._state.retained_key_ids.pop(retained_idx)
                    else:
                        uncached.extend(r for r in uncached_retained if r not in fetched_by_ref)
                        if not uncached:
                            raise ArgumentError(f"no retained key with kid {kid!r}")
                        key_id = ""
                        canonical_key_id = ""
                        saved_jwk = None
                        retained_idx = -1

                if key_id:
                    if (
                        not self._is_tracked_key_ref_locked(key_id)
                        and not self._is_tracked_key_ref_locked(canonical_key_id)
                    ):
                        self._jwk_cache.pop(key_id, None)
                        self._jwk_cache.pop(canonical_key_id, None)
                        if self._kms_key_ids.get(kid) in {key_id, canonical_key_id}:
                            self._kms_key_ids.pop(kid, None)

                    if not self._schedule_deletion:
                        return
                    self._superseding.add(canonical_key_id)
                    break

            for ref in uncached:
                fetched = self._public_jwk(ref)
                with self._lock:
                    fetched_by_ref[ref] = (self._kms_key_ids.get(fetched.kid, ref), fetched)
        else:
            raise ArgumentError(f"no retained key with kid {kid!r}")

        try:
            self._client.schedule_key_deletion(canonical_key_id, self._deletion_window)
        except BaseException as e:
            with self._lock:
                if active:
                    if not self._state.active_key_id:
                        self._state.active_key_id = key_id
                    elif not self._is_tracked_key_ref_locked(key_id):
                        self._state.retained_key_ids.append(key_id)
                elif key_id not in self._state.retained_key_ids:
                    insert_at = min(retained_idx, len(self._state.retained_key_ids))
                    self._state.retained_key_ids.insert(insert_at, key_id)
                if saved_jwk is not None:
                    self._jwk_cache[canonical_key_id] = saved_jwk
                    if kid not in self._kms_key_ids or self._kms_key_ids[kid] == canonical_key_id:
                        self._kms_key_ids[kid] = canonical_key_id
            if isinstance(e, NotImplementedError):
                raise ArgumentError(str(e)) from e
            raise
        finally:
            with self._lock:
                self._superseding.discard(canonical_key_id)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _is_tracked_key_ref_locked(self, key_ref: str) -> bool:
        return (
            key_ref == self._state.active_key_id
            or key_ref in self._state.retained_key_ids
            or key_ref in self._state.pending_key_ids
        )

    def _find_cached_ref_locked(
        self, refs: list[str], kid: str
    ) -> tuple[str | None, str | None, JWK | None, list[str]]:
        """Look up *kid* in cached *refs* under ``self._lock``.

        Returns ``(matched_ref, canonical_key_id, cached_jwk, uncached_refs)``.
        When ``matched_ref`` is None and ``uncached_refs`` is empty, *kid* is
        definitively absent from *refs* without any KMS RPC.
        """
        if not kid:
            return None, None, None, []
        mapped = self._kms_key_ids.get(kid)
        if mapped is not None and mapped in refs:
            cached = self._jwk_cache.get(mapped)
            if cached is not None:
                return mapped, mapped, cached, []
        uncached: list[str] = []
        for ref in refs:
            cached = self._jwk_cache.get(ref)
            if cached is None:
                uncached.append(ref)
            elif cached.kid == kid:
                return ref, ref, cached, []
        return None, None, None, uncached

    def _load_key(self, reference: str) -> str:
        """Resolve *reference* during ``load()`` and populate provider caches."""
        with self._lock:
            cached = self._jwk_cache.get(reference)
            if cached is not None:
                return self._kms_key_ids[cached.kid]

        canonical_kid, jwk = self._fetch_public_jwk(reference)
        with self._lock:
            existing_jwk = self._jwk_cache.get(canonical_kid)
            if existing_jwk is not None and existing_jwk.kid != jwk.kid:
                raise ArgumentError(
                    f"AWS KMS key {canonical_kid} public key changed unexpectedly"
                )
            existing_key_id = self._kms_key_ids.get(jwk.kid)
            if existing_key_id is not None and existing_key_id != canonical_kid:
                raise ArgumentError(
                    "AWS KMS public key is already bound to a different KMS key ID"
                )
            self._jwk_cache[canonical_kid] = jwk
            self._kms_key_ids[jwk.kid] = canonical_kid
            return canonical_kid

    def _fetch_public_jwk(self, key_ref: str, *, created: bool = False) -> tuple[str, JWK]:
        """Fetch and validate a public key from KMS without mutating provider caches."""
        _validate_kid(key_ref)
        result = self._client.get_public_key(key_ref)
        pub_bytes = result.get("public_key")
        if not pub_bytes:
            raise ArgumentError(
                f"AWS KMS public key response did not include PublicKey for {key_ref}"
            )
        if result.get("key_usage") != "SIGN_VERIFY":
            raise ArgumentError(f"AWS KMS key {key_ref} is not a SIGN_VERIFY key")
        if result.get("key_spec") != self._key_spec:
            raise ArgumentError(
                f"AWS KMS key {key_ref} spec mismatch: expected {self._key_spec}, "
                f"got {result.get('key_spec') or 'unknown'}"
            )
        signing_algs = result.get("signing_algorithms") or []
        if self._algorithm not in signing_algs:
            raise ArgumentError(f"AWS KMS key {key_ref} does not support {self._algorithm}")

        canonical_kid = result.get("key_id") or key_ref
        if created:
            arn = re.fullmatch(
                r"arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/([A-Za-z0-9-]+)",
                result.get("key_id") or "",
            )
            bare_id = re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                key_ref,
            )
            if arn is None or (canonical_kid != key_ref and not (bare_id and arn[1] == key_ref)):
                raise ArgumentError("AWS KMS created key public reference mismatch")
        _validate_kid(canonical_kid)
        jwk = _spki_to_jwk(pub_bytes, self._algorithm, canonical_kid)
        return canonical_kid, jwk

    def _public_jwk(self, key_ref: str) -> JWK:
        with self._lock:
            cached = self._jwk_cache.get(key_ref)
            if cached is not None:
                return cached

        canonical_kid, jwk = self._fetch_public_jwk(key_ref)
        with self._lock:
            existing_jwk = self._jwk_cache.get(canonical_kid)
            if existing_jwk is not None and existing_jwk.kid != jwk.kid:
                raise ArgumentError(
                    f"AWS KMS key {canonical_kid} public key changed unexpectedly"
                )
            existing_key_id = self._kms_key_ids.get(jwk.kid)
            if existing_key_id is not None and existing_key_id != canonical_kid:
                raise ArgumentError(
                    "AWS KMS public key is already bound to a different KMS key ID"
                )
            if (
                self._is_tracked_key_ref_locked(canonical_kid)
                or self._is_tracked_key_ref_locked(key_ref)
            ) and canonical_kid not in self._superseding:
                self._jwk_cache[canonical_kid] = jwk
                self._kms_key_ids[jwk.kid] = canonical_kid
            return jwk


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _state_from_config(config: AwsKmsConfig) -> AwsKmsKeyState:
    if config.state is not None:
        return config.state
    if not config.active_key_id:
        raise ArgumentError("AWS KMS key provider requires an active key ID")
    return AwsKmsKeyState(
        active_key_id=config.active_key_id,
        retained_key_ids=list(config.retained_key_ids),
        pending_key_ids=list(config.pending_key_ids),
    )


def _validate_kid(kid: str) -> None:
    if not kid:
        raise ArgumentError("AWS KMS key ID must be non-empty")
    if "#" in kid:
        raise ArgumentError("AWS KMS key ID must not contain '#'")


def _default_key_spec(algorithm: AwsKmsSigningAlgorithm) -> AwsKmsKeySpec:
    if algorithm == "ECDSA_SHA_256":
        return "ECC_NIST_P256"
    return "ECC_NIST_EDWARDS25519"


def _jose_alg_for_aws(algorithm: AwsKmsSigningAlgorithm) -> str:
    if algorithm == "ECDSA_SHA_256":
        return "ES256"
    return "EdDSA"


def _clone_jwk(jwk: JWK) -> JWK:
    """Return an independent copy of *jwk* so caller mutations cannot corrupt cached keys."""
    return jwk_from_dict(jwk.to_dict())


def _spki_to_jwk(spki: bytes, algorithm: AwsKmsSigningAlgorithm, kid: str) -> JWK:
    """Parse a DER-encoded SPKI public key and return it as a JWK."""
    try:
        pub_key = load_der_public_key(spki)
    except Exception as e:
        raise ArgumentError(f"failed to import AWS KMS public key for {kid}: {e}") from e

    alg = _jose_alg_for_aws(algorithm)

    if algorithm == "ECDSA_SHA_256":
        if not isinstance(pub_key, ec.EllipticCurvePublicKey) or not isinstance(
            pub_key.curve, ec.SECP256R1
        ):
            actual = (
                pub_key.curve.name
                if isinstance(pub_key, ec.EllipticCurvePublicKey)
                else type(pub_key).__name__
            )
            raise ArgumentError(
                f"expected ECDSA P-256 public key for {kid}, got {actual}"
            )
        numbers = pub_key.public_numbers()
        coord_len = 32  # P-256
        raw: dict[str, Any] = {
            "kty": "EC",
            "crv": "P-256",
            "alg": alg,
            "use": "sig",
            "kid": "",
            "x": b64url_encode(numbers.x.to_bytes(coord_len, "big")),
            "y": b64url_encode(numbers.y.to_bytes(coord_len, "big")),
        }
    elif algorithm == "ED25519_SHA_512":
        if not isinstance(pub_key, ed25519.Ed25519PublicKey):
            raise ArgumentError(
                f"expected Ed25519 public key for {kid}, got {type(pub_key).__name__}"
            )
        pub_bytes = pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        raw = {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": alg,
            "use": "sig",
            "kid": "",
            "x": b64url_encode(pub_bytes),
        }
    else:
        raise ArgumentError(f"unsupported AWS KMS signing algorithm: {algorithm}")

    raw["kid"] = jwk_from_dict(raw).thumbprint()
    return jwk_from_dict(raw)


def _signature_bytes_for_jose(algorithm: AwsKmsSigningAlgorithm, signature: bytes) -> bytes:
    """Convert a KMS signature to the JOSE wire format (IEEE P1363 for ECDSA)."""
    if algorithm == "ECDSA_SHA_256":
        return _der_ecdsa_to_p1363(signature, coord_len=32)
    return signature  # Ed25519: KMS returns raw bytes directly


def _der_ecdsa_to_p1363(der: bytes, coord_len: int) -> bytes:
    """Convert a DER-encoded ECDSA signature to IEEE P1363 (r || s) format for JOSE."""
    r, s = decode_dss_signature(der)
    return r.to_bytes(coord_len, "big") + s.to_bytes(coord_len, "big")
