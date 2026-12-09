"""Known Systems AI, Inc. verifier extension over the open-source DNSid verifier.

This verify-only subpackage is a product profile and is not part of the open
DNSid protocol. It leaves the open-source verifier untouched and adds:

- An ``UNREGISTERED`` classification for callers with no DNSid identity
  (``VerificationCode.RECORD_NOT_FOUND`` on domain lookup, or completely
  unsigned inbound HTTP requests carrying neither ``Signature`` nor
  ``Signature-Input`` headers).
- A permanent, compiled-in registration URL (``REGISTRATION_URL``).
- Configurable gate modes (``GateMode.STRICT`` default fail-closed via
  :class:`UnregisteredError`; ``GateMode.OPTIONAL`` observe-and-allow for
  ``UNREGISTERED`` only while still failing closed on all DNS, DNSSEC,
  malformed-header, signature, status, and transparency-log errors).
"""

from ._verifier import (
    REGISTRATION_URL,
    AsyncHttpRequestVerifier,
    GateMode,
    HttpRequestVerifier,
    KnownVerifier,
    KnownVerifierConfig,
    UnregisteredError,
    UnregisteredEvent,
    UnregisteredReason,
    VerificationOutcome,
    VerifierStatus,
    create_known_verifier,
)

__all__ = [
    "REGISTRATION_URL",
    "AsyncHttpRequestVerifier",
    "GateMode",
    "HttpRequestVerifier",
    "KnownVerifier",
    "KnownVerifierConfig",
    "UnregisteredError",
    "UnregisteredEvent",
    "UnregisteredReason",
    "VerificationOutcome",
    "VerifierStatus",
    "create_known_verifier",
]
