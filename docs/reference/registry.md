---
title: "Python: Registry"
description: "Registry control-plane workflows: RegistryClient, log-method registry, and registry data models."
---

<!-- GENERATED FILE — do not edit. Regenerate with `python scripts/gen_docs.py` in dnsid-ai/dnsid-py. -->

## `LogRegistry`

```python
from dnsid import LogRegistry
```

Holds one factory per log method; constructs bound LogReader instances on demand.

For C2SP, prefer ``create_dnsid_managed_verification_registry()`` or
``create_c2sp_tlog_verification_registry(...)`` over manual registration.
IdentityManager uses the registry to bind the local log and to construct
counterparty readers during verification. Factories remain synchronous and
return LogReader instances; readers may additionally implement AsyncLogReader.
Factory construction must not block the event loop when used by native async
verification. Synchronous verification constructs readers in workers.

Convenience factories own their default resource fetchers. After all managers
using a registry have drained, close it with ``async with`` or ``aclose()``
after async reads, or ``with`` / ``close()`` for synchronous-only use. Injected
fetchers remain caller-owned. Keep HTTP-owning event loops running until
async shutdown completes.

### `LogRegistry` constructor

```python
LogRegistry() -> None
```

Initialize an empty registry with no registered log method factories.

### `close`

```python
LogRegistry.close() -> None
```

Close factory-owned resources after synchronous use.

### `aclose`

```python
LogRegistry.async aclose() -> None
```

Close factory-owned resources after all verification work drains.

### `register`

```python
LogRegistry.register(method: str, factory: LogReaderFactory) -> None
```

Register a factory for *method* (e.g. 'c2sp-tlog').

**Arguments:**

- `method` (`str`): Log method name; must match ``[a-z][a-z0-9-]*``.
- `factory` (`LogReaderFactory`): Callable that builds a LogReader bound to a full lr string.

**Raises:**

- `ArgumentError`: If *method* does not match ``[a-z][a-z0-9-]*``.

### `new_reader`

```python
LogRegistry.new_reader(lr: str) -> LogReader
```

Construct a LogReader bound to the full log reference *lr*.

Splits *lr* on the first ':' to extract the method prefix, then calls
the registered factory.

**Arguments:**

- `lr` (`str`): Full log reference string, e.g. ``"c2sp-tlog:public:https://log.dnsid.ai#<stream-id>"``.

**Returns:**

- `LogReader` — A LogReader bound to *lr*, or a NoopLogReader when the method has no registered factory.

**Raises:**

- `ParseError`: If *lr* is malformed.

## `RegistryClient`

```python
from dnsid import RegistryClient
```

*Bases:* `AbstractRegistryClient`

Operator-side client for managing the local agent's own registration.

Select ``api="v1"`` (default) for the Identity Digital API under ``/api/v1``.
Select ``api="v2"`` with an explicit base URL for the open DNSid Server,
contract 0.3.0, under ``/v2``. There is no route probing or fallback.
v2 supports managed registration, issuance, rotation, and instance-safe
lifecycle calls; product-only operations raise ``UnsupportedRegistry``.

The v1 routes are:

* ``POST /api/v1/agent`` — register an agent
* ``POST /api/v1/agent/{fqdn}/verify`` — request verification
* ``POST /api/v1/agent/{fqdn}/challenge`` — submit the signed challenge nonce
* ``POST /api/v1/agent/{fqdn}/proof`` — submit managed Live proof
* ``POST /api/v1/agent/{fqdn}/proof/reissue`` — reissue managed Live proof
* ``GET  /api/v1/agent/{fqdn}/status`` — fetch lifecycle state
* ``POST /api/v1/agent/{fqdn}/record`` — fetch canonical record content
* ``POST /api/v1/agent/{fqdn}/signature`` — submit signature for publication
* ``POST /api/v1/agent/{fqdn}/retire`` — retire an agent
* ``DELETE /api/v1/agent/{fqdn}`` — unregister

NOT used by VerifyDomain; protocol verification always fetches the signed su endpoint.

Hosted mutation calls require owner credentials (an organization session or
API key), supplied as ``api_key`` and sent as an ``Authorization: Bearer``
header. Loopback registry calls do not require credentials. An agent bearer
token is not sufficient. Legacy status reads are public, but Live status
requires the same owner authentication because it
may expose a proof challenge. A configured credential is sent on all reads.
The credential is never included in ``repr()``/``str()``, exceptions, or logs.
Requests share a protected connection pool, including when transport settings
are omitted. Every registry operation has an ``async_`` variant using
native async HTTP and the same validation, credentials and error handling.
Use a ``with`` block or ``close()`` for synchronous use; use ``async with``
or ``await aclose()`` after async use. Async requests share a separate pool
on one event loop. Finish outstanding requests before closing either pool.
Cancellation stops the local request, not mutations already accepted by
the server. Reconcile uncertain results before retrying with the same
request and idempotency key; methods never retry mutations automatically.

Restore/reactivation operations (un-retiring or un-revoking an agent) are
deliberately not exposed: the registry treats RETIRED and REVOKED as
terminal, so recovery is an operator/registry-console action, not an SDK
call.  The signed ``_dnsid`` TXT record is authoritative in DNS, not in
the registry API — read the effective published values (e.g. ku/su) by
resolving and verifying the record with ``IdentityManager.verify_domain``.

**Attributes:**

- `registry_config` (`RegistryConfig`): Return the resolved management URL and API, including through wrappers.
- `registry_url` (`str`): Return the base URL without the management prefix.
- `api` (`str`): Return the management API, not a DNSid protocol version.

### `RegistryClient` constructor

```python
RegistryClient(base_url: str | None = None, *, api_key: str | None = None, api: str = '', transport_config: TransportConfig | None = None) -> None
```

Initialize the client with a registry base URL and optional credential.

**Arguments:**

- `base_url` (`str | None`): HTTPS registry base URL, or HTTP loopback URL for the local registry; defaults to ``DEFAULT_REGISTRY_URL`` (the local registry from ``dnsid local up``). Hosted use requires an explicit URL; see `dnsid.registry_client_from_environment`. A trailing slash is stripped. — default `None`
- `api` (`str`): Management API: ``v1`` (default) or ``v2`` (contract 0.3.0). v2 requires an explicit base URL; there is no route probing or fallback. — default `''`
- `transport_config` (`TransportConfig | None`): Effective DNS/TLS settings for SDK-managed requests. — default `None`
- `api_key` (`str | None`): Owner session or organization API-key credential sent as an ``Authorization: Bearer`` header. Whitespace-only values are treated as absent; without one hosted clients can only read legacy status. The loopback registry does not require a credential. Constructors never read the environment themselves. — default `None`

**Raises:**

- `ValueError`: If *base_url* is not a safe HTTPS or loopback HTTP URL, or *api_key* contains control characters that could corrupt the Authorization header.

### `require_supported`

```python
RegistryClient.require_supported(operation: str) -> None
```

Reject unavailable operations before requests or key generation.

### `close`

```python
RegistryClient.close() -> None
```

Close synchronous connections; use aclose after async requests.

### `aclose`

```python
RegistryClient.async aclose() -> None
```

Close both pools after the last request, on the async pool's event loop.

### `register_agent`

```python
RegistryClient.register_agent(input: AgentRegistrationInput, idempotency_key: str | None = None) -> AgentRegistration
```

Create an identity without automatic retries.

v1 accepts exact-domain, GI/root, or public-key-only input and HTTP 201.
Omitted v1 selectors generate a sandbox name. The registry resolves hosting;
an exact domain does not imply client-controlled publication. Explicit
legacy selectors are sent unchanged. Managed Live uses register_live_agent.
A v1 idempotency key is transport metadata; retain the same request and key.

v2 requires domain and public_key_jwk, rejects an idempotency key, and
accepts HTTP 201 or a pre-issuance HTTP 200 replay. Replay must retain the
FQDN, public key (including kid), name, and capabilities URL. After ISSUANCE
submission, read status instead. Cancellation or name reuse can make a
repeated POST create a replacement: compare any known stream ID before
accepting recovery. Without a known ID, replay cannot prove recovery of
the original registration.
SDK errors retain registration_request, registration_idempotency_key, and
registration_response (known creation facts), without exposing credentials.
The returned publication snapshot does not establish counterparty trust.

### `async_register_agent`

```python
RegistryClient.async async_register_agent(input: AgentRegistrationInput, idempotency_key: str | None = None) -> AgentRegistration
```

Async variant of `register_agent` with the same validation and errors.

### `register_live_agent`

```python
RegistryClient.register_live_agent(input: LiveAgentRegistrationInput, idempotency_key: str) -> LiveProvisioningResponse
```

Start managed Live registration and return the assigned identity.

``POST /api/v1/agent`` sends fixed ``tier="live"`` and ``managed=true``
discriminators. No registration nonce/proof exchange is needed: continue
from `LiveProvisioningResponse.agent_id` and ``domain`` to bilateral
ISSUANCE. ``challenge`` and ``challenge_message`` are optional compatibility
metadata from older registries and are not validated unless they are the
only source of the domain.

### `async_register_live_agent`

```python
RegistryClient.async async_register_live_agent(input: LiveAgentRegistrationInput, idempotency_key: str) -> LiveProvisioningResponse
```

Async variant of `register_live_agent` with the same validation and errors.

### `verify_agent`

```python
RegistryClient.verify_agent(domain: str) -> AgentRegistration
```

Request registry verification for a registered self-managed agent.

``POST /api/v1/agent/{domain}/verify``

### `async_verify_agent`

```python
RegistryClient.async async_verify_agent(domain: str) -> AgentRegistration
```

Async variant of `verify_agent` with the same validation and errors.

### `revoke_agent`

```python
RegistryClient.revoke_agent(domain: str, agent_id: str, reason: RegistryRevocationReason) -> LifecycleResult
```

Revoke an agent through the registry-owned terminal lifecycle flow.

``POST /api/v1/agent/{domain}/revoke``

The registry owns persistence and the transparency-log append; this
convenience method does not prepare or append a second local event.

**Arguments:**

- `domain` (`str`): Agent FQDN to revoke.
- `agent_id` (`str`): Immutable registry agent ID for safe retries after domain re-registration.
- `reason` (`RegistryRevocationReason`): Typed owner-authorized registry revocation reason.

**Returns:**

- `LifecycleResult` — The registry lifecycle transition result.

**Raises:**

- `ArgumentError`: If *reason* is not a ``RegistryRevocationReason``.

### `async_revoke_agent`

```python
RegistryClient.async async_revoke_agent(domain: str, agent_id: str, reason: RegistryRevocationReason) -> LifecycleResult
```

Async variant of `revoke_agent` with the same validation and errors.

### `retire_agent`

```python
RegistryClient.retire_agent(domain: str, agent_id: str) -> LifecycleResult
```

Retire an agent while retaining its key for historical verification.

``POST /api/v1/agent/{domain}/retire`` with the immutable *agent_id*.

### `async_retire_agent`

```python
RegistryClient.async async_retire_agent(domain: str, agent_id: str) -> LifecycleResult
```

Async variant of `retire_agent` with the same validation and errors.

### `cancel_agent`

```python
RegistryClient.cancel_agent(domain: str, agent_id: str = '') -> LifecycleResult
```

Cancel an agent that is still inside the registration workflow.

``POST /api/v1/agent/{domain}/cancel``. A PENDING agent cannot be
revoked (the registry answers 409 ``INVALID_TRANSITION``); cancelling
is the transition that removes it. Mirrors ``cancelAgent`` in the
TypeScript SDK and ``CancelAgent`` in Go. For v2, *agent_id* is required
and must be the saved registration ID (``stream_id``); cancellation
applies only before ISSUANCE submission and deletes the registration,
so a retried cancel that answers 404 with ``error="not_found"`` is done.

### `async_cancel_agent`

```python
RegistryClient.async async_cancel_agent(domain: str, agent_id: str = '') -> LifecycleResult
```

Async variant of `cancel_agent` with the same validation and errors.

### `submit_challenge_signature`

```python
RegistryClient.submit_challenge_signature(domain: str, nonce: str, signature: bytes | str) -> LifecycleResult
```

Submit the signed verification challenge to prove key possession.

``POST /api/v1/agent/{domain}/challenge``

During the ``VERIFICATION`` lifecycle state the registry exposes a
challenge nonce on the status document (``raw["challenge"]``).  The
agent signs the base64url-decoded nonce bytes with its active signing
key and submits the signature here.  The registry accepts the
challenge and completes verification asynchronously; use
`wait_for_status` with ``target_state="VERIFIED"`` afterwards.
The nonce is single-use — a fresh one must be fetched before retrying.

**Arguments:**

- `domain` (`str`): Agent FQDN.
- `nonce` (`str`): Challenge nonce exactly as returned by the status endpoint.
- `signature` (`bytes | str`): Raw signature bytes (base64url-encoded automatically), or an already base64url-encoded signature string.

### `async_submit_challenge_signature`

```python
RegistryClient.async async_submit_challenge_signature(domain: str, nonce: str, signature: bytes | str) -> LifecycleResult
```

Async variant of `submit_challenge_signature`.

### `submit_live_proof`

```python
RegistryClient.submit_live_proof(domain: str, request: LiveProofRequest) -> LiveProofResponse
```

Submit signed proof for managed Live provisioning.

.. deprecated:: 0.38
    The registry no longer needs a registration proof; continue from the
    assigned identity to ISSUANCE. Removal is tracked by dnsid#3638.

``POST /api/v1/agent/{domain}/proof`` requires owner/session/API-key
credentials, not an agent bearer token. ``request.request_id`` is sent
as the required ``Idempotency-Key`` header.

### `async_submit_live_proof`

```python
RegistryClient.async async_submit_live_proof(domain: str, request: LiveProofRequest) -> LiveProofResponse
```

Async variant of `submit_live_proof` with the same validation and errors.

### `reissue_live_proof`

```python
RegistryClient.reissue_live_proof(domain: str, request: LiveProofReissueRequest) -> LiveProofReissueResponse
```

Request a replacement challenge for an expired managed Live proof.

.. deprecated:: 0.38
    The registry no longer needs a registration proof; continue from the
    assigned identity to ISSUANCE. Removal is tracked by dnsid#3638.

``POST /api/v1/agent/{domain}/proof/reissue`` requires owner/session/API-key
credentials, not an agent bearer token. ``request.request_id`` is sent
as the required ``Idempotency-Key`` header. The original public key is
validated locally and binds the replacement transcript, but is not sent.
The replacement challenge supersedes every earlier challenge; only the
latest message may be signed.

### `async_reissue_live_proof`

```python
RegistryClient.async async_reissue_live_proof(domain: str, request: LiveProofReissueRequest) -> LiveProofReissueResponse
```

Async variant of `reissue_live_proof` with the same validation and errors.

### `get_status`

```python
RegistryClient.get_status(domain: str) -> str | None
```

Fetch the raw lifecycle status string from the registry.

``GET /api/v1/agent/{domain}/status``

Returns the uppercased status string (e.g. ``"ACTIVE"``, ``"VERIFIED"``),
or ``None`` if the agent is not registered (HTTP 404). Live status
requires owner/session/API-key authentication; legacy status is public.

### `async_get_status`

```python
RegistryClient.async async_get_status(domain: str) -> str | None
```

Async variant of `get_status` with the same validation and errors.

### `get_agent_status`

```python
RegistryClient.get_agent_status(domain: str) -> RegistryAgentStatus | None
```

Fetch registry lifecycle state.

``GET /api/v1/agent/{domain}/status``

Returns ``None`` if the agent is not registered (HTTP 404). Live status
requires owner/session/API-key authentication; legacy status is public.
Returns a `RegistryAgentStatus` with computed boolean flags that
mirror the TypeScript ``RegistryAgentStatus`` interface.

### `async_get_agent_status`

```python
RegistryClient.async async_get_agent_status(domain: str) -> RegistryAgentStatus | None
```

Async variant of `get_agent_status` with the same validation and errors.

### `get_organization_onboarding`

```python
RegistryClient.get_organization_onboarding(*, expected_org_id: str | None = None, expected_gi: str | None = None) -> dict[str, Any]
```

Read account/GI proofs and delegation using authenticated effective transport.

Compare saved/configured IDs when supplied; derive ``bindings_ready``
only from matching verified GI proof and verified entity delegation.
Pending proofs are not ready bindings. This read supplies no entity JWKS
URL and makes no claim about named creation or permanent replay support.

### `async_get_organization_onboarding`

```python
RegistryClient.async async_get_organization_onboarding(*, expected_org_id: str | None = None, expected_gi: str | None = None) -> dict[str, Any]
```

Async variant of `get_organization_onboarding`.

### `list_agents`

```python
RegistryClient.list_agents(options: ListAgentsOptions | None = None) -> AgentListResponse
```

List registrations using the server's default page size unless specified.

Routes are GET /api/v1/agent (v1) and GET /v2/agent (v2).
Pass next_cursor unchanged as options.cursor. v2 defaults to registrations
that have not ended; each page is a fresh query, not a snapshot. Identify
v2 rows by stream ID, not domain. A short v2 page can still have next_cursor;
continue until it is empty. Environment and updated_at remain unset on v2
because the server does not supply them.

### `async_list_agents`

```python
RegistryClient.async async_list_agents(options: ListAgentsOptions | None = None) -> AgentListResponse
```

Async variant of `list_agents` with the same validation and errors.

### `get_registration`

```python
RegistryClient.get_registration(domain: str) -> AgentRegistration | None
```

Read authenticated management status without conflating status namespaces.

Owner credentials are required on hosted registries. Failed authenticated
reads are never retried anonymously. This is not the public protocol su route.

### `async_get_registration`

```python
RegistryClient.async async_get_registration(domain: str) -> AgentRegistration | None
```

Async variant of `get_registration` with the same validation and errors.

### `get_agent_detail`

```python
RegistryClient.get_agent_detail(domain: str) -> AgentRegistration | None
```

Read authenticated management detail to obtain publication authority.

The product exposes agent detail on the management status route, not
GET /api/v1/agent/{domain}. This does not read the public protocol su URL.

### `async_get_agent_detail`

```python
RegistryClient.async async_get_agent_detail(domain: str) -> AgentRegistration | None
```

Async variant of `get_agent_detail` with the same validation and errors.

### `wait_for_status`

```python
RegistryClient.wait_for_status(domain: str, *, timeout: float = 120.0, interval: float = 5.0, target_state: str | None = None) -> RegistryAgentStatus
```

Poll the registry until the agent reaches a settled or target state.

Returns when the agent is READY/ACTIVE with DNS published, failed, or
terminal, or when *target_state* (a raw registry status string such as
``"VERIFIED"``) is reached. Raises `VerificationError(LOG_ERROR)`
on timeout or if a failed/terminal state is reached before *target_state*.

**Arguments:**

- `domain` (`str`): Agent FQDN.
- `timeout` (`float`): Maximum seconds to wait before raising. — default `120.0`
- `interval` (`float`): Seconds between status polls. — default `5.0`
- `target_state` (`str | None`): Raw registry status string to wait for specifically. — default `None`

### `async_wait_for_status`

```python
RegistryClient.async async_wait_for_status(domain: str, *, timeout: float = 120.0, interval: float = 5.0, target_state: str | None = None) -> RegistryAgentStatus
```

Async variant of `wait_for_status`.

Uses native async HTTP and sleeps without blocking the event loop.
Cancellation closes the current response and stops polling.

### `unregister_agent`

```python
RegistryClient.unregister_agent(domain: str) -> None
```

Best-effort unregister. Silently ignores 404 and 405.

``DELETE /api/v1/agent/{domain}``

### `async_unregister_agent`

```python
RegistryClient.async async_unregister_agent(domain: str) -> None
```

Async variant of `unregister_agent` with the same validation and errors.

### `canonical_record_content`

```python
RegistryClient.canonical_record_content(domain: str, signing_kid: str) -> CanonicalRecordContentResponse
```

Fetch the registry's canonical TXT record content for signing.

``POST /api/v1/agent/{domain}/record``

Returns a `CanonicalRecordContentResponse` with the canonical
byte string and the registry's view of the active signing key ID.
The SDK MUST validate both before signing; this response is not trusted input.

### `async_canonical_record_content`

```python
RegistryClient.async async_canonical_record_content(domain: str, signing_kid: str) -> CanonicalRecordContentResponse
```

Async variant of `canonical_record_content` with the same validation and errors.

### `publish_signature`

```python
RegistryClient.publish_signature(domain: str, sig: str) -> PublishedRecord
```

Submit the record signature to complete the publish workflow.

``POST /api/v1/agent/{domain}/signature``

*sig* MUST be the profile-owned sg value.  For draft 01 this is the bare
unpadded base64url signature bytes.

### `async_publish_signature`

```python
RegistryClient.async async_publish_signature(domain: str, sig: str) -> PublishedRecord
```

Async variant of `publish_signature` with the same validation and errors.

### `prepare_issuance`

```python
RegistryClient.prepare_issuance(domain: str, idempotency_key: str = '') -> PreparedRegistryEvent
```

Fetch exact raw ISSUANCE bytes for operational countersigning.

v1 uses ``GET /api/v1/agent/{domain}/tlog/issuance/prepare``;
v2 uses ``GET /v2/agent/{domain}/prepare/issuance`` without an
idempotency header. v1 requires a key of 1–200 UTF-8 bytes without
surrounding whitespace. On v2 the parameter is optional and any supplied
value is ignored without validation. Neither sends a body. The response is untrusted. Use
``dnsid.c2sp_tlog.parse_prepared_issuance`` with the expected identity
and keys to validate them against the entry's signed ``lr`` before
countersigning.

### `async_prepare_issuance`

```python
RegistryClient.async async_prepare_issuance(domain: str, idempotency_key: str = '') -> PreparedRegistryEvent
```

Async variant of `prepare_issuance` with the same validation and errors.

### `prepare_key_rotation`

```python
RegistryClient.prepare_key_rotation(domain: str, request: KeyRotationPreparationRequest, idempotency_key: str = '') -> PreparedRegistryEvent
```

Request a registry-prepared KEY_ROTATION envelope.

v1 uses ``POST /api/v1/agent/{domain}/tlog/key-rotation/prepare``;
v2 uses ``POST /v2/agent/{domain}/prepare/key-rotation`` without an
idempotency header or reservation. On v2 the parameter is optional and
any supplied value is ignored without validation. v1 requires a key of
1–200 UTF-8 bytes without surrounding whitespace. Do not prepare a
replacement while earlier completed bytes remain unresolved.

This operation requires owner/session/API-key credentials, not an
agent bearer token. For v1, the idempotency key travels as transport metadata
(``Idempotency-Key`` header); reusing it with different key material fails server-side, as
does a second preparation against the same previous key.  Only public
JWK members are sent — a *request.public_key* carrying private
material is rejected locally before any request.

Returns the exact prepared-envelope bytes as UNTRUSTED input. The
caller must parse them against the identity's verified log reference
(``dnsid.c2sp_tlog.parse_prepared_event``), independently reproduce
the signed bytes, and verify domain, previous key, new key, log
context, and stream-chain fields before adding any signature.

### `async_prepare_key_rotation`

```python
RegistryClient.async async_prepare_key_rotation(domain: str, request: KeyRotationPreparationRequest, idempotency_key: str = '') -> PreparedRegistryEvent
```

Async variant of `prepare_key_rotation` with the same validation and errors.

### `submit_prepared_event`

```python
RegistryClient.submit_prepared_event(domain: str, entry_bytes: bytes, idempotency_key: str = '', *, search: SubmissionSearch | None = None) -> SubmissionResult
```

Submit exact complete canonical entry bytes for append.

``POST /api/v1/agent/{domain}/tlog/events``

The bytes are sent unchanged as application/json. v1 retries use the
same bytes and idempotency key (1–200 UTF-8 bytes, no surrounding
whitespace). On v2 the key is optional and any supplied value is ignored
without validation or transmission. Managed operations still retain a
durable operation identifier and exact signed bytes on both APIs.
v2 reads the registration first and sends the bytes only when the server has not
taken them. When a later entry has passed the saved bytes, v2 needs a
``search`` of the saved stream's verified lifecycle history. Managed
issuance and rotation build it from their configured log binding. Without
one, or if the bytes are absent, the result stays indeterminate. A search
failure is retained in the result's ``cause``. Keep signing paused and leave
recovery to the application or operator; do not prepare another event.
No write is retried automatically.

### `async_submit_prepared_event`

```python
RegistryClient.async async_submit_prepared_event(domain: str, entry_bytes: bytes, idempotency_key: str = '', *, search: SubmissionSearch | None = None) -> SubmissionResult
```

Async variant of `submit_prepared_event` with the same validation and errors.

## `AgentRegistrationInput`

```python
from dnsid import AgentRegistrationInput
```

Unified registration selectors and optional legacy settings.

v2 requires domain and public_key_jwk and accepts no idempotency key.
On v1, use domain for an exact FQDN, root_domain for an assigned name under an
active delegated zone, or governance_domain for GI-selected creation.
domain and root_domain are mutually exclusive. Assigned names require a
public key; public-key-only input selects the sandbox root. The registry
determines hosting and publication authority, not the request shape.
Legacy environment, tier, managed, and zone_id are not defaulted by the SDK.
idempotency_key is retained for compatibility; prefer the method argument.

## `AgentRegistration`

```python
from dnsid import AgentRegistration
```

Agent registration record returned by the registry.

## `ListAgentsOptions`

```python
from dnsid import ListAgentsOptions
```

Agent-list page size and opaque cursor; zero limit uses the server default.

## `AgentListItem`

```python
from dnsid import AgentListItem
```

Registration summary; v2 identifies rows by stream ID, not domain.

v2 does not supply environment or updated_at; these remain unset.

## `AgentListResponse`

```python
from dnsid import AgentListResponse
```

Registration page; pass next_cursor unchanged as the next request's cursor.

## `LiveAgentRegistrationInput`

```python
from dnsid import LiveAgentRegistrationInput
```

Input for the dedicated managed Live registration operation.

## `LiveChallengeTranscript`

```python
from dnsid import LiveChallengeTranscript
```

Validated transcript encoded by a deprecated managed Live proof challenge.

## `LiveProvisioningResponse`

```python
from dnsid import LiveProvisioningResponse
```

Assigned identity returned when managed Live provisioning starts.

``challenge``, ``challenge_message`` and ``challenge_transcript`` are deprecated
compatibility metadata. No registration proof is required.

## `LiveProofRequest`

```python
from dnsid import LiveProofRequest
```

Deprecated signed proof for managed Live registration (no longer required).

## `LiveProofResponse`

```python
from dnsid import LiveProofResponse
```

Deprecated handoff status returned after managed Live proof.

## `LiveProofReissueRequest`

```python
from dnsid import LiveProofReissueRequest
```

Deprecated request for a replacement managed Live proof challenge.

The original public key is local validation context and is not sent to the
registry.

## `LiveProofReissueResponse`

```python
from dnsid import LiveProofReissueResponse
```

Deprecated replacement challenge returned for an expired managed Live proof.

## `LifecycleResult`

```python
from dnsid import LifecycleResult
```

Lifecycle transition result.

Returned by registry mutation endpoints such as ``submit_challenge_signature``.

## `RegistryAgentStatus`

```python
from dnsid import RegistryAgentStatus
```

Registry workflow status, kept separate from protocol ``AgentStatus``.

## `CanonicalRecordContentResponse`

```python
from dnsid import CanonicalRecordContentResponse
```

Registry-prepared canonical TXT record content for a local identity signing workflow.

## `PublishedRecord`

```python
from dnsid import PublishedRecord
```

Record returned after a successful publish_to_registry call.

## `PreparedRegistryEvent`

```python
from dnsid import PreparedRegistryEvent
```

Exact untrusted response bytes returned by a prepare endpoint.

## `KeyRotationPreparationRequest`

```python
from dnsid import KeyRotationPreparationRequest
```

Input for RegistryClient.prepare_key_rotation.

*previous_key_id* is the RFC 7638 thumbprint of the current operational
key — the registry rejects a stale or concurrent rotation.  *public_key*
is one pending public signing key including kid and alg; private JWK
members are forbidden and never leave the SDK.

## `KeyRotationResult`

```python
from dnsid import KeyRotationResult
```

Durable recovery state for a managed operational-key rotation.

Entry bytes, their hash, key bindings, and the idempotency key are fixed
once first persisted. When *activated* is False, call
``IdentityManager.resume_key_rotation(registry_client, result)`` to retry
the exact same bytes at the saved registry URL and API. v1 uses keyed
replay; v2 reads registration state and, for advanced or replaced streams,
searches verified lifecycle history through the configured log binding.
Missing API bindings mean v1. A v1 record may inherit a missing registry URL
from the supplied v1 client. Saved URLs and APIs must still match.
Application signing remains paused until accepted submission, local activation/supersession,
and durable state reconciliation all complete.

## `SubmissionResult`

```python
from dnsid import SubmissionResult
```

Typed result of RegistryClient.submit_prepared_event.

*state* is pending, submitting, indeterminate, accepted, or rejected.
Retain exact bytes and the local idempotency key. v1 recovers by keyed
replay; v2 reads registration state before retrying and may require verified
history of the saved stream. Never regenerate an unresolved entry.
cause retains a search failure on an indeterminate result; it is diagnostic,
not durable recovery data.

**Attributes:**

- `accepted` (`bool`): Return True when the registry reported the appended entry as accepted.

## `SubmissionSearch`

```python
from dnsid import SubmissionSearch
```

*Value:* `Callable[[bytes], SubmissionResult | None]`

Search the saved stream's verified history for exact bytes.

Return accepted hash/index/reference facts, or None if absent. Read and
verification failures raise; the v2 adapter retains them as indeterminate causes.
