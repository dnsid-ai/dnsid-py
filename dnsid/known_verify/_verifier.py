"""Core implementation of the Known Systems verifier wrapper."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Protocol, runtime_checkable

from .._utils import normalize_fqdn
from ..enums import VerificationCode
from ..exceptions import ArgumentError, DNSidError, VerificationError
from ..interfaces import AsyncIdentityResolver, IdentityResolver
from ..models import (
    HttpRequest,
    HttpVerificationOptions,
    SignatureParams,
    TLSCertificate,
    VerifiedDomain,
)

REGISTRATION_URL: Final[str] = "https://knownsystems.ai/register"
"""Permanent Known Systems onboarding URL returned for UNREGISTERED callers."""


class GateMode(StrEnum):
    """Controls how :class:`KnownVerifier` handles ``UNREGISTERED`` callers."""

    STRICT = "strict"
    OPTIONAL = "optional"


class VerifierStatus(StrEnum):
    """Classification of a non-error verification result returned by :class:`KnownVerifier`."""

    VERIFIED = "VERIFIED"
    UNREGISTERED = "UNREGISTERED"


class UnregisteredReason(StrEnum):
    """Identifies why a caller was classified as ``UNREGISTERED``."""

    RECORD_NOT_FOUND = "RECORD_NOT_FOUND"
    MISSING_HTTP_SIGNATURE = "MISSING_HTTP_SIGNATURE"


@runtime_checkable
class HttpRequestVerifier(Protocol):
    """Synchronous inbound HTTP request verifier satisfied by :class:`HttpSignatureProfile`."""

    def verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        """Verify a signed inbound HTTP request and return its verified DNSid identity."""
        ...


@runtime_checkable
class AsyncHttpRequestVerifier(Protocol):
    """Asynchronous inbound HTTP request verifier satisfied by :class:`HttpSignatureProfile`."""

    async def async_verify_signed_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        """Verify a signed inbound HTTP request asynchronously."""
        ...


@dataclass(frozen=True, slots=True)
class UnregisteredEvent:
    """Metadata delivered to ``on_unregistered`` whenever a caller is ``UNREGISTERED``."""

    reason: UnregisteredReason
    registration_url: str
    mode: GateMode
    subject: str | None = None


@dataclass(slots=True)
class KnownVerifierConfig:
    """Configuration for :class:`KnownVerifier`.

    Values are validated and snapshotted at construction so mutating a
    caller-held config instance afterward has no effect on an existing verifier.
    """

    mode: GateMode | str = GateMode.STRICT
    http_verifier: HttpRequestVerifier | AsyncHttpRequestVerifier | None = None
    on_unregistered: Callable[[UnregisteredEvent], None] | None = None


@dataclass(frozen=True, slots=True)
class VerificationOutcome:
    """Structured result returned when verification succeeds or passes under ``OPTIONAL`` mode."""

    status: VerifierStatus
    allowed: bool
    verified_domain: VerifiedDomain | None = None
    registration_url: str | None = None
    reason: UnregisteredReason | None = None
    subject: str | None = None


class UnregisteredError(DNSidError):
    """Raised in ``GateMode.STRICT`` when a caller has no DNSid identity.

    Always non-transient (``transient is False``) and carries the permanent
    :data:`REGISTRATION_URL`.
    """

    transient: Final[bool] = False

    def __init__(
        self,
        *,
        reason: UnregisteredReason,
        subject: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        """Initialize an :class:`UnregisteredError` with the immutable registration URL."""
        self.subject: str | None = subject or None
        self.reason: UnregisteredReason = reason
        self.registration_url: str = REGISTRATION_URL
        if self.subject:
            message = (
                f"known_verify: domain {self.subject!r} is UNREGISTERED "
                f"({reason.value}); register at {REGISTRATION_URL}"
            )
        else:
            message = (
                f"known_verify: caller is UNREGISTERED "
                f"({reason.value}); register at {REGISTRATION_URL}"
            )
        super().__init__(message)
        if cause is not None:
            self.__cause__ = cause


def _parse_gate_mode(raw: GateMode | str) -> GateMode:
    if isinstance(raw, GateMode):
        return raw
    if isinstance(raw, str):
        try:
            return GateMode(raw)
        except ValueError:
            pass
    raise ArgumentError(f"known_verify: invalid gate mode {raw!r}")


def _is_record_not_found(exc: BaseException) -> bool:
    return isinstance(exc, VerificationError) and exc.code == VerificationCode.RECORD_NOT_FOUND


def _normalize_subject(domain: str) -> str | None:
    trimmed = domain.strip()
    if not trimmed:
        return None
    try:
        return normalize_fqdn(trimmed)
    except Exception:
        return trimmed


def _has_non_blank_header(req: HttpRequest, name: str) -> bool:
    value = req.get_header(name)
    if value is None:
        return False
    return value.strip(" \t") != ""


def _extract_claimed_domain(req: HttpRequest) -> str | None:
    raw = req.get_header("signature-input")
    if not raw:
        return None
    try:
        inputs = SignatureParams.parse_dictionary(raw)
    except Exception:
        return None
    if len(inputs) != 1:
        return None
    params = next(iter(inputs.values()))
    if not params.key_id or "#" not in params.key_id:
        return None
    domain_part, kid = params.key_id.split("#", 1)
    if not domain_part or not kid:
        return None
    try:
        return normalize_fqdn(domain_part)
    except Exception:
        return None


class KnownVerifier:
    """Wraps an open-source DNSid verifier with ``UNREGISTERED`` and gate modes.

    Introduces no negative cache and snapshots configuration on construction so
    later caller mutations cannot alter an existing verifier's gate policy.
    """

    def __init__(
        self,
        resolver: IdentityResolver | AsyncIdentityResolver,
        config: KnownVerifierConfig | None = None,
        *,
        mode: GateMode | str | None = None,
        http_verifier: HttpRequestVerifier | AsyncHttpRequestVerifier | None = None,
        on_unregistered: Callable[[UnregisteredEvent], None] | None = None,
    ) -> None:
        """Construct a :class:`KnownVerifier` wrapping *resolver*.

        Args:
            resolver: Open-source :class:`IdentityResolver` and/or
                :class:`AsyncIdentityResolver` (such as :class:`IdentityManager`).
            config: Optional :class:`KnownVerifierConfig`. Explicit keyword
                arguments override matching fields from *config*.
            mode: Gate mode override (defaults to ``GateMode.STRICT``).
            http_verifier: Optional inbound HTTP request verifier override.
            on_unregistered: Optional synchronous observer hook override.

        Raises:
            ArgumentError: If *resolver* is missing, *mode* is unrecognized,
                or *on_unregistered* is not callable.
        """
        if resolver is None or not (
            isinstance(resolver, IdentityResolver) or isinstance(resolver, AsyncIdentityResolver)
        ):
            raise ArgumentError(
                "known_verify: resolver implementing IdentityResolver or "
                "AsyncIdentityResolver is required"
            )
        if config is not None and not isinstance(config, KnownVerifierConfig):
            raise ArgumentError("known_verify: config must be a KnownVerifierConfig or None")

        raw_mode = (
            mode
            if mode is not None
            else (config.mode if config is not None else GateMode.STRICT)
        )
        resolved_mode = _parse_gate_mode(raw_mode)

        resolved_http = (
            http_verifier
            if http_verifier is not None
            else (config.http_verifier if config is not None else None)
        )
        if resolved_http is not None and not (
            isinstance(resolved_http, HttpRequestVerifier)
            or isinstance(resolved_http, AsyncHttpRequestVerifier)
        ):
            raise ArgumentError(
                "known_verify: http_verifier must implement HttpRequestVerifier or "
                "AsyncHttpRequestVerifier"
            )

        resolved_hook = (
            on_unregistered
            if on_unregistered is not None
            else (config.on_unregistered if config is not None else None)
        )
        if resolved_hook is not None and not callable(resolved_hook):
            raise ArgumentError("known_verify: on_unregistered must be callable")

        self._resolver = resolver
        self._http_verifier = resolved_http
        self._mode: GateMode = resolved_mode
        self._on_unregistered = resolved_hook

    @property
    def mode(self) -> GateMode:
        """Return the verifier's snapshotted :class:`GateMode`."""
        return self._mode

    def verify_domain(
        self,
        domain: str,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Synchronously verify *domain* through the underlying open-source resolver."""
        if not isinstance(self._resolver, IdentityResolver):
            raise ArgumentError("known_verify: resolver does not support synchronous verify_domain")
        try:
            vd = self._resolver.verify_domain(domain, peer_cert=peer_cert)
        except Exception as exc:
            if _is_record_not_found(exc):
                return self._handle_unregistered(
                    _normalize_subject(domain), UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return VerificationOutcome(
            status=VerifierStatus.VERIFIED,
            allowed=True,
            verified_domain=vd,
        )

    async def async_verify_domain(
        self,
        domain: str,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Asynchronously verify *domain* through the underlying open-source resolver."""
        try:
            if isinstance(self._resolver, AsyncIdentityResolver):
                vd = await self._resolver.async_verify_domain(domain, peer_cert=peer_cert)
            elif isinstance(self._resolver, IdentityResolver):
                vd = await asyncio.to_thread(
                    self._resolver.verify_domain, domain, peer_cert=peer_cert
                )
            else:  # pragma: no cover - guarded by __init__
                raise ArgumentError("known_verify: resolver is invalid")
        except Exception as exc:
            if _is_record_not_found(exc):
                return self._handle_unregistered(
                    _normalize_subject(domain), UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return VerificationOutcome(
            status=VerifierStatus.VERIFIED,
            allowed=True,
            verified_domain=vd,
        )

    def verify_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Synchronously verify an inbound :class:`HttpRequest`."""
        if self._http_verifier is None or not isinstance(self._http_verifier, HttpRequestVerifier):
            raise ArgumentError(
                "known_verify: synchronous http_verifier is not configured"
            )
        if req is None or not hasattr(req, "get_header"):
            raise ArgumentError("known_verify: HttpRequest is required")

        has_sig = _has_non_blank_header(req, "signature")
        has_sig_input = _has_non_blank_header(req, "signature-input")
        if not has_sig and not has_sig_input:
            return self._handle_unregistered(None, UnregisteredReason.MISSING_HTTP_SIGNATURE, None)
        if not has_sig or not has_sig_input:
            vd = self._http_verifier.verify_signed_http_request(req, opts, peer_cert=peer_cert)
            return VerificationOutcome(
                status=VerifierStatus.VERIFIED,
                allowed=True,
                verified_domain=vd,
            )

        try:
            vd = self._http_verifier.verify_signed_http_request(req, opts, peer_cert=peer_cert)
        except Exception as exc:
            if _is_record_not_found(exc):
                return self._handle_unregistered(
                    _extract_claimed_domain(req), UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return VerificationOutcome(
            status=VerifierStatus.VERIFIED,
            allowed=True,
            verified_domain=vd,
        )

    async def async_verify_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Asynchronously verify an inbound :class:`HttpRequest`."""
        if self._http_verifier is None:
            raise ArgumentError("known_verify: http_verifier is not configured")
        if req is None or not hasattr(req, "get_header"):
            raise ArgumentError("known_verify: HttpRequest is required")

        has_sig = _has_non_blank_header(req, "signature")
        has_sig_input = _has_non_blank_header(req, "signature-input")
        if not has_sig and not has_sig_input:
            return self._handle_unregistered(None, UnregisteredReason.MISSING_HTTP_SIGNATURE, None)

        async def _invoke() -> VerifiedDomain:
            if isinstance(self._http_verifier, AsyncHttpRequestVerifier):
                return await self._http_verifier.async_verify_signed_http_request(
                    req, opts, peer_cert=peer_cert
                )
            if isinstance(self._http_verifier, HttpRequestVerifier):
                return await asyncio.to_thread(
                    self._http_verifier.verify_signed_http_request,
                    req,
                    opts,
                    peer_cert=peer_cert,
                )
            raise ArgumentError("known_verify: http_verifier is invalid")

        if not has_sig or not has_sig_input:
            vd = await _invoke()
            return VerificationOutcome(
                status=VerifierStatus.VERIFIED,
                allowed=True,
                verified_domain=vd,
            )

        try:
            vd = await _invoke()
        except Exception as exc:
            if _is_record_not_found(exc):
                return self._handle_unregistered(
                    _extract_claimed_domain(req), UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return VerificationOutcome(
            status=VerifierStatus.VERIFIED,
            allowed=True,
            verified_domain=vd,
        )

    def _handle_unregistered(
        self,
        subject: str | None,
        reason: UnregisteredReason,
        cause: BaseException | None,
    ) -> VerificationOutcome:
        if self._on_unregistered is not None:
            self._on_unregistered(
                UnregisteredEvent(
                    subject=subject,
                    reason=reason,
                    registration_url=REGISTRATION_URL,
                    mode=self._mode,
                )
            )
        if self._mode is GateMode.OPTIONAL:
            return VerificationOutcome(
                status=VerifierStatus.UNREGISTERED,
                allowed=True,
                registration_url=REGISTRATION_URL,
                reason=reason,
                subject=subject,
            )
        raise UnregisteredError(reason=reason, subject=subject, cause=cause) from cause


def create_known_verifier(
    resolver: IdentityResolver | AsyncIdentityResolver,
    config: KnownVerifierConfig | None = None,
    *,
    mode: GateMode | str | None = None,
    http_verifier: HttpRequestVerifier | AsyncHttpRequestVerifier | None = None,
    on_unregistered: Callable[[UnregisteredEvent], None] | None = None,
) -> KnownVerifier:
    """Convenience factory constructing a :class:`KnownVerifier`."""
    return KnownVerifier(
        resolver,
        config,
        mode=mode,
        http_verifier=http_verifier,
        on_unregistered=on_unregistered,
    )
