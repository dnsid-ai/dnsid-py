---
title: "Python: Interfaces"
description: "Extension-point protocols: key providers, logs, caches, DNS resolvers, and identity resolution."
---

<!-- GENERATED FILE — do not edit. Regenerate with `python scripts/gen_docs.py` in dnsid-ai/dnsid-py. -->

Implement these interfaces to integrate your own backends. `IdentityResolver` is the minimal protocol satisfied by `IdentityManager` and accepted by the application profiles.

## `IdentityResolver`

```python
from dnsid import IdentityResolver
```

*Bases:* `Protocol`

Minimal interface required by application-layer profiles.

Any object exposing verify_domain with this signature satisfies the protocol
structurally — no inheritance needed.  IdentityManager satisfies it.
Profiles (JoseProfile, HttpSignatureProfile, WebBotAuthProfile, OIDCProfile)
accept IdentityResolver so they can be tested with lightweight doubles instead
of a full IdentityManager.

### `verify_domain`

```python
IdentityResolver.verify_domain(domain: str, peer_cert: TLSCertificate | None = None) -> VerifiedDomain
```

Verify the DNSid identity record for *domain*.

**Arguments:**

- `domain` (`str`): Agent FQDN to verify.
- `peer_cert` (`TLSCertificate | None`): TLS certificate of the live peer connection, when the caller wants channel binding against the identity record. — default `None`

**Returns:**

- `VerifiedDomain` — A VerifiedDomain describing the verified identity.

**Raises:**

- `VerificationError`: If any verification step fails.

## `RefreshingIdentityResolver`

```python
from dnsid import RefreshingIdentityResolver
```

*Bases:* `IdentityResolver`, `Protocol`

Identity resolver with full verification that bypasses cached identity results.

### `refresh_domain`

```python
RefreshingIdentityResolver.refresh_domain(domain: str, peer_cert: TLSCertificate | None = None) -> VerifiedDomain
```

Acquire fresh evidence with the same peer, acceptance, and freshness checks.

Revalidate injected resource caches; never fall back to cached identity
evidence after failure. Cached DNS answers retain their remaining TTL.

## `AsyncIdentityResolver`

```python
from dnsid import AsyncIdentityResolver
```

*Bases:* `Protocol`

Async identity verification contract for application-layer profiles.

### `async_verify_domain`

```python
AsyncIdentityResolver.async async_verify_domain(domain: str, peer_cert: TLSCertificate | None = None) -> VerifiedDomain
```

Verify identity evidence and enforce per-caller policy.

## `AsyncDNSResolver`

```python
from dnsid import AsyncDNSResolver
```

*Bases:* `Protocol`

Optional async TXT lookup capability of a synchronous DNSResolver.

Supply the same object through IdentityManagerDependencies.dns_resolver; it
must still implement fetch_txt for synchronous callers. Async-led cold
verification awaits this capability; sync-only resolvers use workers.
Return values, absolute-name handling, DNSSEC states and errors match
DNSResolver.fetch_txt. Implementations must not block the event loop and
must honor the remaining verification budget. Injected resolvers remain
caller-owned and must support concurrent calls on their supported event loops.

### `async_fetch_txt`

```python
AsyncDNSResolver.async async_fetch_txt(name: str) -> tuple[list[TXTRecord], DNSSECState]
```

Fetch TXT records and DNSSEC validation state for an absolute name.

## `AsyncHTTPSFetcher`

```python
from dnsid import AsyncHTTPSFetcher
```

*Bases:* `Protocol`

Optional async JSON fetch capability of a synchronous HTTPSFetcher.

Supply the same object through IdentityManagerDependencies.https_fetcher;
fetch_strict_json remains required for synchronous verification. Async-led
cold verification, explicit refreshes, and stale-status refreshes await
async_fetch_strict_json for key sets and status; sync-only fetchers retain
the worker fallback.

TLS validation, redirect boundaries, peer certificate reporting and error
taxonomy match HTTPSFetcher.fetch_strict_json. Explicit refreshes pass
revalidate=True: bypass local caches and require upstream HTTP revalidation.
Bound decoded bodies during
reads (64 KiB for status and 1 MiB for key sets), honor the remaining
verification budget, and close responses on cancellation. Methods must not
block the event loop. Injected fetchers and clients remain caller-owned;
implementations must support concurrent calls on their supported event loops.

### `async_fetch_strict_json`

```python
AsyncHTTPSFetcher.async async_fetch_strict_json(url: str, allowed_host: str | None = None, domain_boundary: bool = False, *, revalidate: bool = False) -> tuple[dict[str, Any], TLSCertificate]
```

Fetch bounded JSON and its peer certificate under the sync HTTPS rules.

## `AsyncLogReader`

```python
from dnsid import AsyncLogReader
```

*Bases:* `Protocol`

Optional async read capability of a synchronous LogReader.

Registered factories continue to return LogReader instances. A reader may
additionally implement this contract without changing its synchronous API.
Canonical serialization remains synchronous. Async reads have the same
proof, timestamp, consistency and fail-closed requirements as LogReader.

Async-led manager verification awaits these methods. Sync-led verification
retains synchronous reads. Implementations must not block the event loop,
must honor the remaining verification budget, and must close
in-progress responses on cancellation. Blocking stores require worker offload
without splitting atomic checkpoint verification and advancement. Injected
readers and their resources remain caller-owned.

### `async_preload_history`

```python
AsyncLogReader.async async_preload_history(domain: str, entity_key: JWK) -> None
```

Load authenticated history for subsequent lifecycle checks.

### `async_key_timestamp`

```python
AsyncLogReader.async async_key_timestamp(domain: str, key_thumbprint: str) -> datetime.datetime
```

Return a verified key binding timestamp, as LogReader.key_timestamp.

### `async_verify_non_revocation`

```python
AsyncLogReader.async async_verify_non_revocation(domain: str, at: datetime.datetime) -> LoggedStateEvidence
```

Verify complete, fresh, non-terminal history through *at*.

### `async_read_event`

```python
AsyncLogReader.async async_read_event(ref: LogRef) -> AnyLogEvent
```

Read an event with verified inclusion and timestamp proofs.

### `async_rebuild_history`

```python
AsyncLogReader.async async_rebuild_history(domain: str) -> list[AnyLogEvent]
```

Rebuild verified chronological history, including consistency checks.

### `async_rebuild_history_through`

```python
AsyncLogReader.async async_rebuild_history_through(domain: str, final_entry_ref: str, entity_key: JWK, *, max_depth: int, max_events: int, max_response_bytes: int, seen_log_references: frozenset[str]) -> VerifiedCutoffHistory
```

Verify history through the exact signed cutoff within cumulative bounds.

### `async_verify_bilateral_binding`

```python
AsyncLogReader.async async_verify_bilateral_binding(record: DnsIdTxtRecord, entity_key: JWK, operational_key: JWK) -> Any
```

Verify both authorizing signatures and the identity's genesis binding.

### `async_verify_operational_continuity`

```python
AsyncLogReader.async async_verify_operational_continuity(domain: str, initial_operational_thumbprint: str, current_operational_thumbprint: str) -> None
```

Verify the rotation chain connecting initial and current operational keys.

## `KeyProvider`

```python
from dnsid import KeyProvider
```

*Bases:* `ABC`

Standardized interface for Key Management Systems.

Implementations may wrap local key files, cloud KMS (AWS KMS, GCP Cloud KMS,
Azure Key Vault), or HSMs. LocalKeyProvider handles private key material
locally; external KMS/HSM providers can keep it out of the SDK process.

> **Key lifecycle states:** Pending — generated but not yet promoted; excluded from JWKS. Active — current signing key; the single key in the live JWKS. Superseded — rotated out; retained only in log/archive/KMS for audit. Not in the live JWKS and never used for signing; historical verification uses key material recorded in the lifecycle log.

Driving generate_key/activate/supersede directly does not record the
KEY_ROTATION lifecycle event; for a registry-managed draft 01 rotation use
IdentityManager.rotate_operational_key, which appends the event before
activating the new key.

### `signing_key`

```python
KeyProvider.signing_key() -> JWK
```

Return the JWK of the current active signing key (public side only).

The returned kid MUST NOT contain '#' because application-layer helpers
encode key IDs as '{domain}#{kid}'.

**Raises:**

- `NoActiveSigningKeyError`: If provider state has no active key. Key-access failures must use a different error.

### `jwk`

```python
KeyProvider.jwk(kid: str) -> JWK
```

Return the JWK for the given kid (active, retained, or pending).

**Raises:**

- `ArgumentError`: If *kid* is not found.

### `list_key_ids`

```python
KeyProvider.list_key_ids() -> list[str]
```

Return IDs of all active and retained keys (pending excluded).

The active key ID MUST appear first; retained keys follow in any order.

### `sign`

```python
KeyProvider.sign(payload: bytes) -> bytes
```

Sign *payload* with the current active key.

**Returns:**

- `bytes` — Raw signature bytes.

### `sign_key`

```python
KeyProvider.sign_key(kid: str, payload: bytes) -> bytes
```

Sign *payload* with a specified active or pending key.

Used for rotation authorization and proof of possession, where the
signing key is not (yet) the active key.  Providers that cannot
address keys by kid may leave this unimplemented.

### `generation_algorithm`

```python
KeyProvider.generation_algorithm() -> str
```

Return the JOSE algorithm used by generate_key without generating.

Defaults to the active key algorithm. Providers with independent
generation settings must override this method, including those that
generate without an active key.

### `generate_key`

```python
KeyProvider.generate_key() -> str
```

Generate a new key pair in the pending state.

**Returns:**

- `str` — The kid of the newly generated key.

### `activate`

```python
KeyProvider.activate(kid: str) -> None
```

Promote *kid* from pending to active; previous active transitions to retained.

**Raises:**

- `ArgumentError`: If *kid* is unknown or already active/retained.

### `supersede`

```python
KeyProvider.supersede(kid: str, *, allow_active: bool = False) -> None
```

Rotate *kid* out of live use after a completed key rotation.

The key leaves the live JWKS and is never used for signing again;
implementations may retain the material in a log/archive/KMS for audit.
``allow_active`` is only for an accepted, publicly verified cross-provider
rotation, after activation of the replacement in the target provider.

**Raises:**

- `ArgumentError`: If *kid* is the current active key (activate a replacement first).

## `Log`

```python
from dnsid import Log
```

*Bases:* `ABC`

Write interface for the agent's own immutable ledger.

Implementations may wrap a blockchain, CT-style transparency log,
SCITT transparency service, or any append-only verifiable log.
Canonical serialization is log-method-specific; Log.canonical and
LogReader.canonical MUST produce identical bytes for the same event.

### `canonical`

```python
Log.canonical(event: LogEvent) -> bytes
```

Return the canonical byte representation of *event* for this log method.

Used by IdentityManager.sign_and_write_event to produce bytes that are signed.

### `write_event`

```python
Log.write_event(event: LogEvent) -> LogRef
```

Append a signed event to the log.

*event* MUST already carry sig; implementations MUST reject unsigned
events or events with invalid signatures.

**Returns:**

- `LogRef` — A LogRef identifying the recorded entry.

## `LogReader`

```python
from dnsid import LogReader
```

*Bases:* `ABC`

Read and verify interface for a specific ledger entry.

Bound at construction to a full lr value (e.g.
``c2sp-tlog:public:https://log.dnsid.ai#<stream-id>``).
The implementation stores the entry reference internally; callers do not pass
it per-method.  All methods MUST verify cryptographic inclusion proofs,
verifiable timestamps, and append-only consistency before returning.

### `canonical`

```python
LogReader.canonical(event: LogEvent) -> bytes
```

Return the canonical byte representation of *event* for this log method.

MUST produce identical output to Log.canonical for the same event.

### `key_timestamp`

```python
LogReader.key_timestamp(domain: str, key_thumbprint: str) -> datetime.datetime
```

Return the timestamp when *key_thumbprint* was bound to *domain*.

Matches ISSUANCE or KEY_ROTATION events.  Used for ka validation.
MUST verify inclusion proof, timestamp proof, and append-only consistency.

### `verify_non_revocation`

```python
LogReader.verify_non_revocation(domain: str, at: datetime.datetime) -> LoggedStateEvidence
```

Verify complete, fresh, non-terminal history for *domain* through *at*.

MUST verify the cryptographic evidence required by the log binding and
return the accepted proof boundary.

**Raises:**

- `VerificationError`: With LOG_ERROR if a terminal entry is found or complete, fresh log evidence cannot be established.

### `read_event`

```python
LogReader.read_event(ref: LogRef) -> AnyLogEvent
```

Read a single event by log reference.

MUST verify inclusion proof and timestamp proof before returning.

### `rebuild_history`

```python
LogReader.rebuild_history(domain: str) -> list[AnyLogEvent]
```

Rebuild the full event history for *domain* in chronological order.

MUST verify inclusion proofs, timestamp proofs, and append-only consistency.

### `rebuild_history_through`

```python
LogReader.rebuild_history_through(domain: str, final_entry_ref: str, entity_key: JWK, *, max_depth: int, max_events: int, max_response_bytes: int, seen_log_references: frozenset[str]) -> VerifiedCutoffHistory
```

Verify history through exactly *final_entry_ref* within cumulative bounds.

Bindings supporting migration predecessors override this method. The
returned event references MUST parallel ``events`` and end at the exact
signed cutoff; ``response_bytes`` reports bytes consumed by this read.

### `verify_bilateral_binding`

```python
LogReader.verify_bilateral_binding(record: DnsIdTxtRecord, entity_key: JWK, operational_key: JWK) -> Any
```

Verify the draft 01 bilateral ISSUANCE binding for *record*.

Confirms the logged ISSUANCE (or verified MIGRATION genesis) binds the
record's identity to *entity_key* (ek) and an initial operational key,
with both authorizing signatures verified.

**Returns:**

- `Any` — A binding object exposing at least ``initial_operational_thumbprint``.

**Raises:**

- `VerificationError`: With LOG_ERROR when the binding does not support this operation.

### `verify_operational_continuity`

```python
LogReader.verify_operational_continuity(domain: str, initial_operational_thumbprint: str, current_operational_thumbprint: str) -> None
```

Verify the logged KEY_ROTATION chain between two operational keys.

Confirms the chain of logged KEY_ROTATION events connects the initial
operational key from the ISSUANCE binding to the currently published
operational key for *domain*.

**Raises:**

- `VerificationError`: With LOG_ERROR when unsupported or when the chain does not connect the two thumbprints.

## `NoopLogReader`

```python
from dnsid import NoopLogReader
```

*Bases:* `LogReader`

Placeholder LogReader for ledger methods with no registered factory.

Every method raises VerificationError(LOG_ERROR) with a descriptive message.
Draft 01 verification requires lifecycle-log checks, so verify_domain fails
closed when no capable reader is registered.

### `NoopLogReader` constructor

```python
NoopLogReader(method: str) -> None
```

Record the unregistered log method for error messages.

**Arguments:**

- `method` (`str`): Log method name that has no registered LogReader factory.

### `canonical`

```python
NoopLogReader.canonical(event: LogEvent) -> bytes
```

Raise VerificationError(LOG_ERROR); no LogReader is registered for this method.

### `key_timestamp`

```python
NoopLogReader.key_timestamp(domain: str, key_thumbprint: str) -> datetime.datetime
```

Raise VerificationError(LOG_ERROR); no LogReader is registered for this method.

### `verify_non_revocation`

```python
NoopLogReader.verify_non_revocation(domain: str, at: datetime.datetime) -> LoggedStateEvidence
```

Raise VerificationError(LOG_ERROR); no LogReader is registered for this method.

### `read_event`

```python
NoopLogReader.read_event(ref: LogRef) -> AnyLogEvent
```

Raise VerificationError(LOG_ERROR); no LogReader is registered for this method.

### `rebuild_history`

```python
NoopLogReader.rebuild_history(domain: str) -> list[AnyLogEvent]
```

Raise VerificationError(LOG_ERROR); no LogReader is registered for this method.

## `IdentityCache`

```python
from dnsid import IdentityCache
```

*Bases:* `ABC`

Cache for verified domain results.

Implementations MUST be safe for concurrent use.
Get MUST return None for entries whose VerifiedDomain.expiry() has passed.
Put MUST derive the entry TTL from result.expiry() and evict automatically.

### `get`

```python
IdentityCache.get(domain: str) -> VerifiedDomain | None
```

Return the cached VerifiedDomain, or None if absent or expired.

### `put`

```python
IdentityCache.put(domain: str, result: VerifiedDomain) -> None
```

Store *result*. Entry expires at result.expiry().

### `evict`

```python
IdentityCache.evict(domain: str) -> None
```

Remove *domain* from the cache immediately.

## `DNSResolver`

```python
from dnsid import DNSResolver
```

*Bases:* `ABC`

Pluggable DNS resolver.

Decouples VerifyDomain from the system resolver so deployments can substitute
a DNSSEC-validating library, a trusted DoT/DoH upstream, or a test double.
Implementations MUST be safe for concurrent use. Shared verification runs
blocking adapters in workers for both synchronous and asynchronous callers.

### `fetch_txt`

```python
DNSResolver.fetch_txt(name: str) -> tuple[list[TXTRecord], DNSSECState]
```

Fetch TXT records for *name* (normalized FQDN, no trailing dot).

Implementations MUST treat *name* as an absolute name — no search-domain
expansion. Returns the record set and the DNSSEC validation state.
NXDOMAIN and NOERROR/NODATA return an empty set with the response's
state, or UNKNOWN if unavailable. Normalize runtime not-found exceptions.
Known DNSSEC validation failures return FAILED; timeouts, network
failures, and ordinary SERVFAIL raise a transient DNS_RESOLUTION error.
Verification applies DNSSEC policy before classifying record absence.

## `HTTPSFetcher`

```python
from dnsid import HTTPSFetcher
```

*Bases:* `ABC`

Pluggable HTTPS JSON fetch dependency.

Decouples VerifyDomain from any particular runtime HTTP stack while preserving
DNSid TLS and redirect semantics.  Language bindings may expose this dependency
as a configured HTTP client, transport, session, or other idiomatic abstraction.

Injected via IdentityManagerDependencies.https_fetcher.  When omitted,
IdentityManager uses a default implementation backed by TransportConfig.

Implementations MUST be safe for concurrent use: after the record
signature is authenticated, verify_domain fetches the status endpoint on
a helper thread while the runtime JWKS and lifecycle-log work proceed.
When revalidate=True, revalidate resource caches instead of reusing cached evidence.

The built-in fetcher enforces strict HTTPS and rejects su/JWKS hosts that
resolve to non-public addresses. The only exception is a hostname matching
an exact or leading-dot suffix entry in
TransportConfig.private_address_hosts (empty by default, no built-in
exemption), which may resolve to loopback or private-use addresses only.
A blocked resolution raises a non-transient VerificationError with
FETCH_POLICY_DENIED.

### `fetch_strict_json`

```python
HTTPSFetcher.fetch_strict_json(url: str, allowed_host: str | None = None, domain_boundary: bool = False, *, revalidate: bool = False) -> tuple[dict[str, Any], TLSCertificate]
```

Fetch and parse a JSON document from an HTTPS URL.

When *revalidate* is True, bypass local caches and require upstream HTTP
cache revalidation. Ordinary fetches may use HTTP-fresh cached responses.

Must perform full TLS certificate validation, reject credentials,
fragments, non-HTTPS URLs, and non-HTTPS redirects, and return the
peer TLS certificate.
When *allowed_host* is supplied, any redirect that changes the host away
from *allowed_host* MUST be rejected (used for JWKS fetches).  When
*domain_boundary* is additionally true, hosts equal to *allowed_host*
or within its DNS domain (subdomains) are permitted. Draft 01 uses this
for `ek`; `ku` remains pinned to the exact identity FQDN.
Without *allowed_host*, host-changing HTTPS redirects are permitted
(used for status endpoint fetches).

**Raises:**

- `VerificationError`: With permanent TLS_ERROR on certificate, non-HTTPS, or host-redirect failures. Address-policy rejection, URL credentials/fragments, and redirect-count exhaustion use permanent FETCH_POLICY_DENIED. Unexpected HTTP responses use HTTP_ERROR with http_status; only 408, 429, and 500–599 are transient. Require HTTP 200 before parsing JSON, regardless of the error response's body. Invalid JSON/documents and decoded size violations use permanent RECORD_INVALID. Network failures and interrupted body reads use transient JWKS_UNAVAILABLE for keys or STATUS_UNAVAILABLE for status. Legacy DNS_RESOLUTION transport errors are remapped at the manager's fetch boundary. Preserve underlying failures as causes and honor the invocation deadline/cancellation. Never infer agent_state from HTTP status.

## `AbstractRegistryClient`

```python
from dnsid import AbstractRegistryClient
```

*Bases:* `ABC`

Abstract interface for operator-side DNSid registry workflows.

Defines the core methods specified by the DNSid registry transport design.
The bundled `RegistryClient` is the default
concrete implementation; inject a custom subclass via
`IdentityManager` workflows when needed.

``AbstractRegistryClient`` is NOT used by ``VerifyDomain`` — protocol
verification always fetches the ``su`` endpoint asserted in the signed TXT
record and never contacts the registry operator API.

**Attributes:**

- `registry_config` (`RegistryConfig`): Return the resolved registry URL and API, including through wrappers.

### `get_registration`

```python
AbstractRegistryClient.get_registration(domain: str) -> AgentRegistration | None
```

Return the operator workflow record, or ``None`` if unregistered.

### `wait_for_status`

```python
AbstractRegistryClient.wait_for_status(domain: str, *, timeout: float = 120.0, interval: float = 5.0, target_state: str | None = None) -> RegistryAgentStatus
```

Wait for publication or an explicitly requested workflow state.

### `canonical_record_content`

```python
AbstractRegistryClient.canonical_record_content(domain: str, signing_kid: str) -> CanonicalRecordContentResponse
```

Fetch the registry's canonical TXT record content for signing.

POST ``{baseUrl}/api/v1/agent/{domain}/record``.
The SDK MUST validate the response before signing; it is not trusted input.

### `publish_signature`

```python
AbstractRegistryClient.publish_signature(domain: str, sig: str) -> PublishedRecord
```

Submit the profile-encoded signature to complete the publish workflow.

POST ``{baseUrl}/api/v1/agent/{domain}/signature``.
Draft 01 requires bare unpadded base64url signature bytes.

### `prepare_issuance`

```python
AbstractRegistryClient.prepare_issuance(domain: str, idempotency_key: str = '') -> PreparedRegistryEvent
```

Fetch exact untrusted accountable-entity-signed ISSUANCE bytes.

GET ``{baseUrl}/api/v1/agent/{domain}/tlog/issuance/prepare`` with no
body and the supplied ``Idempotency-Key`` header on v1. v1 requires
1–200 UTF-8 bytes without surrounding whitespace. On v2 the key is
optional, ignored without validation, and never sent. Validate returned
bytes with ``dnsid.c2sp_tlog.parse_prepared_issuance`` against the
expected identity and keys before countersigning.

### `prepare_key_rotation`

```python
AbstractRegistryClient.prepare_key_rotation(domain: str, request: KeyRotationPreparationRequest, idempotency_key: str = '') -> PreparedRegistryEvent
```

Return an untrusted registry-prepared KEY_ROTATION response.

v1 requires a valid transport idempotency key; v2 accepts omission
and ignores supplied keys without validation or transmission. The caller
verifies the exact returned bytes against the identity's verified log
reference before adding any signature.

### `submit_prepared_event`

```python
AbstractRegistryClient.submit_prepared_event(domain: str, entry_bytes: bytes, idempotency_key: str = '', *, search: SubmissionSearch | None = None) -> SubmissionResult
```

Submit exact bytes; v2 uses search for verified saved-stream history.

v1 requires a valid transport idempotency key. On v2 it is optional,
ignored without validation, and never sent. Managed operations retain
the existing idempotency_key and saved signed bytes on both APIs;
v2 uses the key only as the local recovery identifier.

## `retry_transient`

```python
from dnsid import retry_transient
```

```python
retry_transient(fn: Callable[[], T], *, max_attempts: int = 3, base_delay: float = 1.0, max_delay: float = 30.0) -> T
```

Call *fn* and retry on transient VerificationError with exponential backoff.

Only retries when the raised `VerificationError` has
``transient=True``; any other exception — including non-transient
``VerificationError`` — propagates immediately.

**Arguments:**

- `fn` (`Callable[[], T]`): Zero-argument callable to call (use ``functools.partial`` or a lambda to bind arguments).
- `max_attempts` (`int`): Total number of attempts before re-raising the last error. — default `3`
- `base_delay` (`float`): Initial delay in seconds; doubles each retry. — default `1.0`
- `max_delay` (`float`): Upper cap on the per-retry delay before jitter. — default `30.0`

Example::

    result = retry_transient(lambda: idm.verify_domain("example.com"))

## `async_retry_transient`

```python
from dnsid import async_retry_transient
```

```python
async async_retry_transient(fn: Callable[[], object], *, max_attempts: int = 3, base_delay: float = 1.0, max_delay: float = 30.0) -> object
```

Async variant of `retry_transient`.

*fn* must return an awaitable (e.g. a coroutine function call).
Sleeps with ``asyncio.sleep`` between retries so the event loop is not blocked.

Example::

    result = await async_retry_transient(lambda: some_async_fn("example.com"))
