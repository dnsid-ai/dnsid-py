"""Core implementation of the Known Systems verifier wrapper."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Protocol, runtime_checkable

from .._utils import normalize_fqdn, parse_key_id
from .._verification_budget import async_verification_operation, verification_operation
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

_MAX_HEADER_INSPECT_BYTES: Final[int] = 16 * 1024


class GateMode(StrEnum):
    """Controls how :class:`KnownVerifier` handles ``UNREGISTERED`` callers.

    Attributes:
        STRICT: Default mode. Rejects ``UNREGISTERED`` callers by raising
            :class:`UnregisteredError` carrying :data:`REGISTRATION_URL`.
        OPTIONAL: Invokes ``on_unregistered`` (when configured) and returns a
            :class:`VerificationOutcome` with ``status=VerifierStatus.UNREGISTERED``
            and ``allowed=True``. All other protocol, cryptographic, status,
            DNS/network, and transparency-log errors still fail closed.
    """

    STRICT = "strict"
    OPTIONAL = "optional"


class VerifierStatus(StrEnum):
    """Classification of a non-error verification result returned by :class:`KnownVerifier`.

    Attributes:
        VERIFIED: Underlying open-source DNSid verification succeeded.
        UNREGISTERED: Caller has no DNSid identity (returned as a non-error
            outcome only under ``GateMode.OPTIONAL``).
    """

    VERIFIED = "VERIFIED"
    UNREGISTERED = "UNREGISTERED"


class UnregisteredReason(StrEnum):
    """Identifies why a caller was classified as ``UNREGISTERED``.

    Attributes:
        RECORD_NOT_FOUND: ``_dnsid`` TXT lookup returned NXDOMAIN or
            NOERROR/NODATA after DNSSEC policy succeeded.
        MISSING_HTTP_SIGNATURE: Inbound HTTP request carried neither
            ``Signature`` nor ``Signature-Input`` headers (or only RFC 9110
            OWS ``SP``/``HTAB`` in both).
    """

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
    """Immutable metadata delivered to ``on_unregistered`` for ``UNREGISTERED`` callers.

    Attributes:
        reason: Reason the caller was classified as ``UNREGISTERED``.
        registration_url: Always :data:`REGISTRATION_URL`.
        mode: The verifier's configured :class:`GateMode`.
        subject: Unauthenticated caller claim normalized to a 246-octet FQDN
            (from the requested domain or ``Signature-Input`` ``keyid``) for
            log hygiene, or ``None`` for unsigned HTTP requests or invalid
            inputs. MUST NOT be treated as a verified identity.
    """

    reason: UnregisteredReason
    registration_url: str
    mode: GateMode
    subject: str | None = None


@dataclass(slots=True)
class KnownVerifierConfig:
    """Configuration for :class:`KnownVerifier`.

    Values are validated and snapshotted at construction so mutating a
    caller-held config instance afterward has no effect on an existing verifier.

    Attributes:
        mode: Gate mode for ``UNREGISTERED`` callers (defaults to ``GateMode.STRICT``).
        http_verifier: Optional inbound HTTP request verifier enabling
            :meth:`KnownVerifier.verify_http_request` and
            :meth:`KnownVerifier.async_verify_http_request`.
        on_unregistered: Optional synchronous observer callback invoked before
            returning or raising on an ``UNREGISTERED`` result. Passing an
            ``async def`` coroutine function raises :class:`ArgumentError`.
    """

    mode: GateMode | str = GateMode.STRICT
    http_verifier: HttpRequestVerifier | AsyncHttpRequestVerifier | None = None
    on_unregistered: Callable[[UnregisteredEvent], None] | None = None


@dataclass(frozen=True, slots=True)
class VerificationOutcome:
    """Structured result returned when verification succeeds or passes under ``OPTIONAL`` mode.

    Attributes:
        status: ``VerifierStatus.VERIFIED`` or ``VerifierStatus.UNREGISTERED``.
        allowed: Always ``True`` on returned outcomes (``GateMode.STRICT`` rejects
            ``UNREGISTERED`` callers by raising :class:`UnregisteredError`).
        verified_domain: Verified DNSid identity when ``status == VERIFIED``, else ``None``.
        registration_url: :data:`REGISTRATION_URL` when ``status == UNREGISTERED``, else ``None``.
        reason: :class:`UnregisteredReason` when ``status == UNREGISTERED``, else ``None``.
        subject: Unauthenticated caller claim normalized to a 246-octet FQDN
            when ``status == UNREGISTERED`` and present, else ``None``. MUST
            NOT be treated as a verified identity.
    """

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

    Attributes:
        subject: Unauthenticated caller claim normalized to a 246-octet FQDN
            when present, or ``None`` (not a verified identity).
        reason: :class:`UnregisteredReason` explaining the classification.
        registration_url: Always :data:`REGISTRATION_URL`.
        transient: Always ``False``.
    """

    transient: Final[bool] = False

    def __init__(
        self,
        *,
        reason: UnregisteredReason,
        subject: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        """Initialize an :class:`UnregisteredError` with the immutable registration URL.

        Args:
            reason: Why the caller was classified as ``UNREGISTERED``.
            subject: Unauthenticated caller claim normalized to a 246-octet FQDN
                when present, or ``None`` (not a verified identity).
            cause: Optional underlying open-source error attached as ``__cause__``.
        """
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


def _is_coroutine_callable(fn: object) -> bool:
    if inspect.iscoroutinefunction(fn):
        return True
    call_attr = getattr(fn, "__call__", None)
    return inspect.iscoroutinefunction(call_attr)


def _is_record_not_found(exc: BaseException) -> bool:
    return isinstance(exc, VerificationError) and exc.code == VerificationCode.RECORD_NOT_FOUND


def _normalize_subject(domain: object) -> str | None:
    if not isinstance(domain, str) or not domain:
        return None
    try:
        return normalize_fqdn(domain, agent_fqdn=True)
    except Exception:
        return None


def _is_ows_blank(value: str) -> bool:
    """Return True iff every character is RFC 9110 OWS (SP 0x20 or HTAB 0x09)."""
    return value.strip(" \t") == ""


def _iter_matching_header_values(req: HttpRequest, name: str) -> list[object] | None:
    """Extract individual raw header values matching *name* case-insensitively.

    Returns ``None`` when *req* does not expose an inspectable ``headers``
    container (in which case callers fall back to ``req.get_header``).
    """
    headers = getattr(req, "headers", None)
    target = name.lower()
    if isinstance(headers, Mapping):
        return [v for k, v in headers.items() if isinstance(k, str) and k.lower() == target]
    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        matched: list[object] = []
        for entry in headers:
            if isinstance(entry, tuple) and len(entry) == 2:
                k, v = entry
                if isinstance(k, str) and k.lower() == target:
                    matched.append(v)
        return matched
    return None


def _has_non_blank_header(req: HttpRequest, name: str) -> bool:
    raw_values = _iter_matching_header_values(req, name)
    if raw_values is not None:
        total = 0
        for value in raw_values:
            if value is None:
                continue
            if not isinstance(value, str):
                return True
            total += len(value)
            if total > _MAX_HEADER_INSPECT_BYTES:
                return True
            if not _is_ows_blank(value):
                return True
        return False

    fallback = req.get_header(name)
    if fallback is None:
        return False
    if not isinstance(fallback, str):
        return True
    if len(fallback) > _MAX_HEADER_INSPECT_BYTES:
        return True
    return not _is_ows_blank(fallback)


def _inspect_signature_input_for_unregistered(req: HttpRequest) -> tuple[str | None, bool]:
    """Inspect ``Signature-Input`` after ``RECORD_NOT_FOUND``.

    Returns ``(subject, single_candidate)``. Only a confirmed single valid
    RFC 8941 signature member within the 16 KiB inspection bound returns
    ``single_candidate=True``. Missing, oversized (> 16 KiB), unparseable, or
    multi-signature ``Signature-Input`` headers return ``(None, False)`` so
    another candidate's forged, revoked, or DNSSEC error cannot be masked into
    an ``OPTIONAL``-mode allow.
    """
    raw_values = _iter_matching_header_values(req, "signature-input")
    if raw_values is not None:
        parts = [v for v in raw_values if isinstance(v, str) and not _is_ows_blank(v)]
        if not parts:
            return None, False
        raw = ", ".join(parts)
    else:
        header_val = req.get_header("signature-input")
        if not isinstance(header_val, str) or not header_val:
            return None, False
        raw = header_val

    if len(raw) > _MAX_HEADER_INSPECT_BYTES:
        return None, False
    try:
        inputs = SignatureParams.parse_dictionary(raw)
    except Exception:
        return None, False
    if len(inputs) != 1:
        return None, False
    params = next(iter(inputs.values()))
    if not params.key_id:
        return None, True
    try:
        domain, _ = parse_key_id(params.key_id)
        return normalize_fqdn(domain, agent_fqdn=True), True
    except Exception:
        return None, True


def _verified_outcome(vd: VerifiedDomain | None) -> VerificationOutcome:
    if vd is None:
        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            "known_verify: underlying verifier returned None without error",
            transient=False,
        )
    return VerificationOutcome(
        status=VerifierStatus.VERIFIED,
        allowed=True,
        verified_domain=vd,
    )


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
                Async coroutine callables are rejected with :class:`ArgumentError`.

        Raises:
            ArgumentError: If *resolver* is missing, *config* is invalid,
                *mode* is unrecognized, *http_verifier* does not implement
                ``HttpRequestVerifier`` / ``AsyncHttpRequestVerifier``, or
                *on_unregistered* is not a synchronous callable.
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
        if resolved_hook is not None:
            if not callable(resolved_hook):
                raise ArgumentError("known_verify: on_unregistered must be callable")
            if _is_coroutine_callable(resolved_hook):
                raise ArgumentError(
                    "known_verify: on_unregistered must be a synchronous callable, "
                    "not an async coroutine function"
                )

        self._resolver = resolver
        self._http_verifier = resolved_http
        self._mode: GateMode = resolved_mode
        self._on_unregistered = resolved_hook

    @property
    def mode(self) -> GateMode:
        """Return the verifier's snapshotted :class:`GateMode`."""
        return self._mode

    @verification_operation
    def verify_domain(
        self,
        domain: str,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Synchronously verify *domain* through the underlying open-source resolver.

        Only ``VerificationCode.RECORD_NOT_FOUND`` is classified as ``UNREGISTERED``;
        all other errors (DNS failures, DNSSEC failures, malformed records, invalid
        signatures, revoked/retired statuses, transparency-log failures, budget
        expiry, and input validation errors) propagate unchanged.

        Args:
            domain: Agent FQDN to verify.
            peer_cert: Optional trusted application peer TLS certificate for
                ``fl=mtls`` enforcement.

        Returns:
            :class:`VerificationOutcome` with ``status=VERIFIED`` or (in
            ``GateMode.OPTIONAL``) ``status=UNREGISTERED``.

        Raises:
            ArgumentError: If the wrapped resolver does not support synchronous
                ``verify_domain``.
            UnregisteredError: In ``GateMode.STRICT`` when no ``_dnsid`` TXT
                record exists.
            VerificationError: For all non-``RECORD_NOT_FOUND`` verification errors.
        """
        if not isinstance(self._resolver, IdentityResolver):
            raise ArgumentError("known_verify: resolver does not support synchronous verify_domain")
        try:
            if peer_cert is not None:
                vd = self._resolver.verify_domain(domain, peer_cert=peer_cert)
            else:
                vd = self._resolver.verify_domain(domain)
        except Exception as exc:
            if _is_record_not_found(exc):
                return self._handle_unregistered(
                    _normalize_subject(domain), UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return _verified_outcome(vd)

    @async_verification_operation
    async def async_verify_domain(
        self,
        domain: str,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Asynchronously verify *domain* through the underlying open-source resolver.

        Uses native ``async_verify_domain`` when the wrapped resolver implements
        :class:`AsyncIdentityResolver`; falls back to running synchronous-only
        resolvers in a worker thread under the shared verification budget.

        Args:
            domain: Agent FQDN to verify.
            peer_cert: Optional trusted application peer TLS certificate for
                ``fl=mtls`` enforcement.

        Returns:
            :class:`VerificationOutcome` with ``status=VERIFIED`` or (in
            ``GateMode.OPTIONAL``) ``status=UNREGISTERED``.

        Raises:
            UnregisteredError: In ``GateMode.STRICT`` when no ``_dnsid`` TXT
                record exists.
            VerificationError: For all non-``RECORD_NOT_FOUND`` verification errors
                (including ``DEADLINE_EXCEEDED`` if the verification budget expires).
        """
        try:
            if isinstance(self._resolver, AsyncIdentityResolver):
                if peer_cert is not None:
                    vd = await self._resolver.async_verify_domain(domain, peer_cert=peer_cert)
                else:
                    vd = await self._resolver.async_verify_domain(domain)
            elif isinstance(self._resolver, IdentityResolver):
                if peer_cert is not None:
                    vd = await asyncio.to_thread(
                        self._resolver.verify_domain, domain, peer_cert=peer_cert
                    )
                else:
                    vd = await asyncio.to_thread(self._resolver.verify_domain, domain)
            else:  # pragma: no cover - guarded by __init__
                raise ArgumentError("known_verify: resolver is invalid")
        except Exception as exc:
            if _is_record_not_found(exc):
                return self._handle_unregistered(
                    _normalize_subject(domain), UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return _verified_outcome(vd)

    @verification_operation
    def verify_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Synchronously verify an inbound :class:`HttpRequest`.

        Requests carrying neither ``Signature`` nor ``Signature-Input`` headers
        (or only RFC 9110 OWS ``SP``/``HTAB`` in both) are classified as
        ``UNREGISTERED`` with ``UnregisteredReason.MISSING_HTTP_SIGNATURE``
        without invoking ``http_verifier``. Requests carrying only one of the two
        headers delegate to ``http_verifier`` and fail closed even under
        ``GateMode.OPTIONAL``. Multi-signature requests fail closed on
        ``RECORD_NOT_FOUND`` to prevent masking forged or revoked signatures.

        Args:
            req: Inbound :class:`HttpRequest` to verify.
            opts: Optional :class:`HttpVerificationOptions` forwarded to
                ``http_verifier``.
            peer_cert: Optional trusted application peer TLS certificate for
                ``fl=mtls`` enforcement.

        Returns:
            :class:`VerificationOutcome` with ``status=VERIFIED`` or (in
            ``GateMode.OPTIONAL``) ``status=UNREGISTERED``.

        Raises:
            ArgumentError: If synchronous ``http_verifier`` is not configured or
                *req* is invalid.
            UnregisteredError: In ``GateMode.STRICT`` for unsigned requests or
                single-signature ``RECORD_NOT_FOUND`` lookups.
            VerificationError: For partial/malformed headers, multi-signature
                failures, or any non-``RECORD_NOT_FOUND`` error.
        """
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
            self._http_verifier.verify_signed_http_request(req, opts, peer_cert=peer_cert)
            raise VerificationError(
                VerificationCode.SIGNATURE_INVALID,
                "known_verify: partial HTTP signature headers must fail verification",
                transient=False,
            )

        try:
            vd = self._http_verifier.verify_signed_http_request(req, opts, peer_cert=peer_cert)
        except Exception as exc:
            if _is_record_not_found(exc):
                subject, single_candidate = _inspect_signature_input_for_unregistered(req)
                if not single_candidate:
                    raise
                return self._handle_unregistered(
                    subject, UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return _verified_outcome(vd)

    @async_verification_operation
    async def async_verify_http_request(
        self,
        req: HttpRequest,
        opts: HttpVerificationOptions | None = None,
        *,
        peer_cert: TLSCertificate | None = None,
    ) -> VerificationOutcome:
        """Asynchronously verify an inbound :class:`HttpRequest`.

        Uses native ``async_verify_signed_http_request`` when ``http_verifier``
        implements :class:`AsyncHttpRequestVerifier`; falls back to running
        synchronous-only HTTP verifiers in a worker thread under the shared
        verification budget.

        Args:
            req: Inbound :class:`HttpRequest` to verify.
            opts: Optional :class:`HttpVerificationOptions` forwarded to
                ``http_verifier``.
            peer_cert: Optional trusted application peer TLS certificate for
                ``fl=mtls`` enforcement.

        Returns:
            :class:`VerificationOutcome` with ``status=VERIFIED`` or (in
            ``GateMode.OPTIONAL``) ``status=UNREGISTERED``.

        Raises:
            ArgumentError: If ``http_verifier`` is not configured or *req* is invalid.
            UnregisteredError: In ``GateMode.STRICT`` for unsigned requests or
                single-signature ``RECORD_NOT_FOUND`` lookups.
            VerificationError: For partial/malformed headers, budget expiry, or
                any non-``RECORD_NOT_FOUND`` error.
        """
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
            await _invoke()
            raise VerificationError(
                VerificationCode.SIGNATURE_INVALID,
                "known_verify: partial HTTP signature headers must fail verification",
                transient=False,
            )

        try:
            vd = await _invoke()
        except Exception as exc:
            if _is_record_not_found(exc):
                subject, single_candidate = _inspect_signature_input_for_unregistered(req)
                if not single_candidate:
                    raise
                return self._handle_unregistered(
                    subject, UnregisteredReason.RECORD_NOT_FOUND, exc
                )
            raise
        return _verified_outcome(vd)

    def _handle_unregistered(
        self,
        subject: str | None,
        reason: UnregisteredReason,
        cause: BaseException | None,
    ) -> VerificationOutcome:
        if self._on_unregistered is not None:
            res = self._on_unregistered(
                UnregisteredEvent(
                    subject=subject,
                    reason=reason,
                    registration_url=REGISTRATION_URL,
                    mode=self._mode,
                )
            )
            if inspect.isawaitable(res):
                if inspect.iscoroutine(res):
                    res.close()
                raise ArgumentError(
                    "known_verify: on_unregistered must be synchronous and must not return "
                    "an awaitable"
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
    """Convenience factory constructing a :class:`KnownVerifier`.

    Args:
        resolver: Open-source :class:`IdentityResolver` and/or
            :class:`AsyncIdentityResolver`.
        config: Optional :class:`KnownVerifierConfig`.
        mode: Optional gate mode override (defaults to ``GateMode.STRICT``).
        http_verifier: Optional inbound HTTP request verifier override.
        on_unregistered: Optional synchronous observer hook override.

    Returns:
        Configured :class:`KnownVerifier` instance.
    """
    return KnownVerifier(
        resolver,
        config,
        mode=mode,
        http_verifier=http_verifier,
        on_unregistered=on_unregistered,
    )
