# Python Runtime and Dependency Compatibility Matrix

This document describes the supported Python versions, dependency version ranges,
and platform support for the `dnsid` Python SDK.

## Registry management APIs

| API selection | Prefix | Supported contract |
|---|---|---|
| `v1` (default) | `/api/v1` | Identity Digital API, including `dnsid local` |
| `v2` | `/v2` | Open DNSid Server `0.3.0` (`info.version`) |

Select `RegistryClient(url, api="v2")` or set `DNSID_REGISTRY_API=v2` and
`DNSID_REGISTRY_URL`. v2 requires an explicit URL. The SDK does not probe routes
or fall back to v1. API selection does not change protocol verification or trust.

v2 supports registry-managed registration, listing, issuance, operational-key rotation,
and lifecycle calls. Client-signature publication, unregister, Live/proof,
onboarding, and verification requests raise the shared `UnsupportedRegistry`
error before network I/O. The error carries `api` and `operation_name` and is
non-transient. v2 has no OIDC issuer. v2 sends no `managed`; every v2
registration is registry-managed, as `publication_authority` reports.

Save each registration's `id` (`stream_id`), publication URLs, `registry_url`, and
`registry_api`. Injected clients and wrappers must report the resolved target
through `registry_config`. Managed issuance and rotation save that target and
reject a different saved URL or API before any request. Missing API bindings mean
v1. Legacy v1 records may inherit a missing URL from the supplied v1 client;
a saved URL must still match. This cannot prove which registry originally
handled the write, so supply the original v1 client URL. v2 requires both target
fields and never uses the legacy fallback.

v2 creation requires an explicit domain and public key; omission raises
`ArgumentError` before network I/O. It has no idempotency key or automatic retry.
The server returns HTTP 201 for creation or HTTP 200 for an identical-request replay
while the registration is `PROVISIONING` with no chain head or pending entries,
before ISSUANCE submission. Retain the same FQDN, public key JWK (including `kid`),
display name, and capabilities URL. After ISSUANCE submission, read status instead.

Replay is not permanent idempotency: after cancellation or name reuse, another
POST can create a new registration. Errors preserve the exact request, registry
target, and any known creation facts. Compare any known stream ID with replay or
status results; a different ID is a replacement and must not overwrite the saved
registration. Without a known stream ID, replay cannot prove it recovered the
original registration. v1 keyed recovery still requires the original request and key.

`list_agents` and `async_list_agents` accept optional `ListAgentsOptions` and return
`AgentListResponse`. Omitted options use the server's default page size.

| Common field | v1 wire name | v2 wire name |
|---|---|---|
| Options `limit` | `limit` | `limit` |
| Options `cursor` | `cursor` | `next` |
| Response `next_cursor` | `next_cursor` | `next_token` |
| Item `id` | `id` | `stream_id` |
| Item `domain` | `domain` | `fqdn` |
| Item `domain_display` | `domain_display` | `fqdn_display` |
| Item `status` | `status` | `state` |
| Item `created_at` | `created_at` | `created_at` |
| Item `environment` | `environment` | Unset (`""`) |
| Item `updated_at` | `updated_at` | Unset (`None`) |

Both APIs return `agents`; timestamps decode to timezone-aware `datetime` values.
Pass `next_cursor` back as `cursor` without decoding or changing it. v2 listing
defaults to registrations that have not ended. Identify rows by stream ID because
names can be reused. Each v2 page is a fresh query, not a snapshot.

Design baseline: [`f4eb531`](https://github.com/dnsid-ai/dnsid-sdk-compliance/commit/f4eb531232b3b2af00147d422d898f294e113b3d).

For v2, low-level issuance preparation, rotation preparation, and submission
accept an omitted `idempotency_key` and ignore any supplied value without validation
or an `Idempotency-Key` header. This applies to sync and async methods. v1 requires
a key of 1–200 UTF-8 bytes without surrounding whitespace and sends it unchanged;
omission or an invalid key raises `ArgumentError` before requests.
Managed issuance and rotation retain the existing `idempotency_key`, saved
registry/stream/key bindings, and exact signed bytes on both APIs. v2 uses the
key only as the local recovery identifier and never sends it. Existing records
need no additional operation-identifier field or migration.
Incomplete submissions use registration reads before any exact-byte retry;
v2 `submit_prepared_event` does
this read itself and accepts an optional `search: SubmissionSearch`. The callable
searches the saved stream's verified history for exact bytes and returns an accepted
`SubmissionResult` or `None`. A search failure returns `indeterminate` with the
exception in `cause`; that diagnostic is not recovery data. Managed v2 issuance
requires `log_registry`, and rotation uses the manager's configured log registry.
They build and pass the search on every submission, including recovery, using the
saved log reference and the binding's checkpoint/entity trust. The SDK does not
build this search from registry answers. Without verified inclusion, bytes remain unresolved
and application signing stays paused. Only an application or operator decision,
such as revocation and reissuance, can resolve that state. A registration read
returning 404 with `error="not_found"` rejects the submission with
`error_code="not_found"`. Other 404 responses leave the submission indeterminate.
Publication waiting requires `READY` (v1) or `ACTIVE` (v2), plus DNS publication.
Rotation accepts append-before-publication
and still verifies public evidence before local activation.

v2 support targets the Open DNSid Server
[OpenAPI contract `0.3.0`](https://github.com/dnsid-ai/server/blob/5b0c813a4f08e9ff03616c1eaa8e5d2e1ea439f8/api/openapi.yaml).
API selection does not negotiate by `info.version` or fall back to earlier contracts.
V2 requires a lowercase SHA-256 `entry_hash` on every chain head and limits
capabilities URLs to 256 ASCII characters (256 bytes). Lifecycle `stream_moved`
errors set `registration_replaced` without a status read. The flag means the saved
stream is not current, not that re-registration occurred; call `get_registration`
if the current registration is needed. A 422 `invalid_entry`, `preparation_mismatch`,
or `signature_invalid` rejects the submitted bytes without another status read.
Submission `stream_moved` remains indeterminate until saved-stream recovery
resolves it.

A v2 list page can contain fewer than the requested limit and still return
`next_cursor`. Continue until that cursor is empty. The server targets 1 MiB per
page but returns an oversized single row alone.

Live v1 and v2 registry checks run in
[dnsid-sdk-compliance](https://github.com/dnsid-ai/dnsid-sdk-compliance)
(`make registry-interop`), shared with the Go and TypeScript SDKs. They use real
DNS and TLS against registry images.

`tests/test_registry_legacy_upgrade.py` resumes issuance and rotation
records written by the pre-registry SDK
(`34d54e0d6256a25e341437b3697656413889a039`). The records in
`tests/vectors/legacy-registry-records.json` came from
`tests/_registry_legacy_export.py`, run in an archive of that commit; their keys
are disposable test keys. The recovery tests use registry and public-evidence
doubles.

### Upgrading existing v1 integrations

This release also breaks these existing v1 integrations:

- Injected or wrapped registry clients used for publication, issuance, or rotation
  must expose `registry_config = RegistryConfig(resolved_url, "v1")`.
- `wait_for_status` and `async_wait_for_status` now require both published DNS and
  `READY` or `ACTIVE` for normal publication completion. Published DNS under
  another state no longer ends the wait unless that state is an explicit
  `target_state`.

HTTP failures from `prepare_key_rotation` now raise `RegistryRequestError`,
which preserves the status and registry error code. It remains a subclass of
`VerificationError`, so existing handlers for that base class still work.

## Foundry migration

After 0.42.0, DNSid removes the source-only `dnsid.foundry` workflow and
the public configuration and error types that supported it. If you use
Foundry, stay on 0.42.0 until a compatible [Known Python SDK](https://github.com/known-systems/known-py)
is available. Source users must also keep their workflow checkout until then.

- For DNSid alone, remove the top-level `foundry` member. Even an empty
  section raises `ArgumentError` in `load_file`, `load_document` and
  `identity_manager_from_file`.
- To keep a mixed file unchanged, import `load_file`, `load_document`,
  `merge_loaded_config`, `LoadedConfig` and `FoundryConfig` from `known`.
  Only Known's `LoadedConfig` has a `foundry` field. Move workflow imports
  to `known.foundry` and keep the existing recovery store.
- Replace `except dnsid.exceptions.FoundryError` for unsupported operations
  with `except dnsid.UnsupportedRegistry`. It now derives directly from
  `dnsid.DNSidError`. Catch Known workflow failures separately.
  Remove the `operation` and `resumable` arguments and read recovery state
  from Known instead. The error still carries `api`, `operation_name` and
  the original cause, HTTP status and registry error code when available.

## Python Version Support

| Python Version | Status |
|---|---|
| 3.11 | ✅ Supported, tested in CI |
| 3.12 | ✅ Supported, tested in CI |
| 3.13 | ✅ Supported, tested in CI |
| < 3.11 | ❌ Not supported |

**Minimum required:** Python ≥ 3.11 (declared in `pyproject.toml` via `requires-python = ">=3.11"`).

The CI matrix currently validates against **Python 3.11, 3.12, and 3.13** on **Ubuntu (latest)**.

## Core Runtime Dependencies

These are installed automatically with `pip install dnsid`:

| Package | Required Version | Purpose |
|---|---|---|
| [idna](https://pypi.org/project/idna/) | ≥ 3.6 | IDNA A-label normalisation (`normalize_fqdn`) |
| [httpx](https://pypi.org/project/httpx/) | ≥ 0.27 | HTTP client for JWKS, status endpoint fetches, and DoH queries |
| [dnspython](https://pypi.org/project/dnspython/) | ≥ 2.9.0 | System DNS resolver (TXT record lookup with DNSSEC awareness) |
| [cryptography](https://pypi.org/project/cryptography/) | ≥ 42.0 | JWK thumbprint, ECDSA/EdDSA signature verification and signing |
| [http-sf](https://pypi.org/project/http-sf/) | ≥ 1.3.0, < 2 | HTTP Structured Fields parsing and serialization |

## Optional Dependencies

### `aws` extra (`pip install "dnsid[aws]"`)

| Package | Required Version | Purpose |
|---|---|---|
| [boto3](https://pypi.org/project/boto3/) | ≥ 1.34 | AWS KMS-backed signing key provider |

### `gcp` extra (`pip install "dnsid[gcp]"`)

| Package | Required Version | Purpose |
|---|---|---|
| [google-cloud-kms](https://pypi.org/project/google-cloud-kms/) | ≥ 3.0 | Google Cloud KMS-backed signing key provider |
| [google-crc32c](https://pypi.org/project/google-crc32c/) | ≥ 1.5 | KMS request and response integrity checks |

### `dev` extra (`pip install "dnsid[dev]"`)

| Package | Required Version | Purpose |
|---|---|---|
| [pytest](https://pypi.org/project/pytest/) | ≥ 8.0 | Test framework |
| [pytest-asyncio](https://pypi.org/project/pytest-asyncio/) | ≥ 0.23 | Async test support |
| [ruff](https://pypi.org/project/ruff/) | ≥ 0.4 | Linter and formatter |
| [mypy](https://pypi.org/project/mypy/) | ≥ 1.10 | Static type checker |
| [griffe](https://pypi.org/project/griffe/) | ≥ 1.5 | Generate the API reference from docstrings |

## Platform Support

| Platform | Architecture | Status |
|---|---|---|
| Linux (Ubuntu) | x86_64 | ✅ Tested in CI |
| macOS | x86_64 / arm64 | ✅ Supported (not currently in CI matrix) |
| Windows | x86_64 | ⚠️ Expected to work but not tested in CI |

The SDK is pure Python with no platform-specific native code. Platform compatibility
is primarily determined by the `cryptography` package's binary wheel availability.
See [cryptography's installation docs](https://cryptography.io/en/latest/installation/)
for platform-specific details.

## Compliance update: `5e5c783`

Reviewed the committed `astra-review` changes in `dnsid-sdk-compliance`.
This SDK update covers absolute DNS expiry, zero-TTL non-reuse, return-time
TLS/key-age/DNS checks, manager-private injected cache namespaces, snapshotted
protocol/transport configuration, strict JOSE/OIDC decoding and NumericDates,
expiration rechecks, and explicit JWT audiences without local identity setup.
HTTP, JOSE and OIDC already forward current-peer certificates and retain
caller-owned `logchk` policy.

Injected resolver, fetcher, and log-registry trust configuration must remain
immutable for the manager's lifetime. Construct a new manager when changing
trust or policy; mutating returned configuration copies does not reconfigure it.
Shared cache backends receive opaque manager-prefixed keys, not bare domains.

Standalone JOSE/OIDC verification rejects compact tokens over 1 MiB and encoded
protected headers over 16 KiB before JSON parsing. HTTP signature verification
rejects combined Signature/Signature-Input values over 64 KiB, Content-Digest
over 16 KiB, more than 16 labels per dictionary, more than 64 components per
label, or bodies over 8 MiB. HTTP hosts must enforce body/header limits while
reading, before constructing the already-buffered `HttpRequest`; the SDK rejects
oversized buffered inputs before hashing or discovery. These are rejection
limits, never candidate truncation.

### Breaking C2SP wire correction

All scopes now require signed method/origin/stream/reference context and logical
chains. `C2spChain.previous_event_id` replaces physical predecessor index and leaf
hash fields. Genesis uses `seq=0`; successors require `prev_event_id` and
`prev_state_hash`. Top-level `event_id`, `prev_index`, and `prev_leaf_hash` are
prohibited. Use `dnsid.c2sp_tlog.c2sp_event_id(entry_bytes)` to derive the logical
ID; it excludes signatures but preserves unknown signed fields. Leaf hashes
still cover the exact complete entry bytes.

Readers reject bare-FQDN stream IDs and unchained verification. Old unbound or
physical-chain entries cannot be silently upgraded: use newly signed,
identity-instance streams. Generic canonicalization supports ISSUANCE only;
later events require the prepared API and authoritative chain validation in
all scopes. Re-signed copies apply once, invalid signatures cannot reserve an
ID, and authenticated historical-key forks/duplicate genesis/post-terminal
transitions fail closed. Direct reads and migration cutoffs authenticate the
exact occurrence, including every required signature. All supplied bundle
proofs are checked even for ignored candidates. Signed bundle fixtures have
been regenerated; primitive hashes match the committed compliance vectors.

Lifecycle selection defaults to at most 100,000 supplied entries and 64 MiB of
entry bytes, including ignored copies. Advanced `StreamVerifierOptions` callers
can configure those limits. Existing scan and recursive migration limits still
apply independently.

### Overall verification budget

Verification entry points share a default **30-second monotonic budget** across
DNS, HTTPS, candidate processing, recursive C2SP verification, and coalescing
waits. Override it around the outer call:

```python
import threading
from dnsid import verification_budget

cancelled = threading.Event()  # another thread may call cancelled.set()
with verification_budget(15.0, cancelled=cancelled):
    identity = manager.verify_domain("agent.example")
```

Nested calls cannot extend the deadline. A timed-out waiter does not cancel
another caller's shared verification. No background worker is spawned to leave
abandoned network work running. SDK-managed DNS and socket/TLS operations use
the remaining time; streamed responses and lifecycle loops check cancellation.
Safe HTTPS hostname resolution now uses dnspython with system DNS configuration
rather than uninterruptible libc/NSS resolution (`localhost` remains supported;
NSS aliases and hosts-file overrides are not consulted).

Cancellation is cooperative: it is checked between blocking operations, not by
forcibly terminating Python threads. Injected resolvers, fetchers, HTTP clients,
and log readers **must honor `dnsid.remaining_seconds()`**, bound their reads,
and propagate the budget when handing work to another thread. A noncooperating
callback cannot be forcibly interrupted; its late result is rejected, but the
SDK cannot guarantee prompt return from arbitrary caller code.

Standalone bundle migration rejection remains an API limitation rather than a
design deviation: configured readers recursively verify predecessor histories.
Managed log-trust construction uses the effective transport configuration through
`SafeC2spResourceFetcher(transport_config=...)`. Applications that need durable
checkpoint storage construct and inject their log registry explicitly.

## Configuration and Lifecycle Boundaries

Configuration-selected operational and entity signers must match verified local
publication (kid, algorithm, and RFC 7638 thumbprint) before construction returns.
Provider availability/settings are checked before policy fetch or discovery.
Local publication validation checks protocol evidence, including ACTIVE status,
but has no application peer or counterparty acceptance decision. Public
`verify_domain` and `refresh_domain` still enforce both on every invocation.
Injected providers still take precedence and remain their workflow's responsibility.
Initial setup without existing ACTIVE publication must use explicitly injected
providers, not configuration-selected signers.

`RegistryClient.get_organization_onboarding(expected_org_id=..., expected_gi=...)`
compares saved account bindings and adds locally derived `bindings_ready` to the
returned dictionary. Missing/pending proof or delegation keeps this value false;
registry authorization and unavailable-service errors are preserved.

`PreparedC2spTlogEvent.event_id` is locally derived from canonical signed bytes.
It is not a signed envelope member and does not change when signatures are added.

`dnsid.c2sp_tlog` exports the shared durable issuance coordinator:
`begin_managed_issuance`, `resume_managed_issuance`, and `complete_managed_issuance`.
It persists intent and exact signed bytes through the supplied store and binds
acceptance to the submitted hash and reference. The caller supplies exclusive
durable storage, owns publication and retries, and verifies public ACTIVE
convergence before calling `complete_managed_issuance`. SDK tests do not establish
deployment-owned persistence or recovery.

### Known Design Deviations

`SDK_CONFORMANCE.known_deviations` records these remaining differences:

- JOSE, HTTP Message Signatures, and OIDC profiles retain caller-owned mutable
  configuration. Do not mutate their configuration after construction.
- The JWT bearer helper is still exported as `WebBotAuthProfile`, although the
  design reserves Web Bot Auth naming for RFC 9421. Its bearer tokens do not
  authenticate HTTP method, URI, or content.

## Consistency Reference

The following project files are the sources of truth and must remain consistent:

- **`pyproject.toml`** — `requires-python`, `dependencies`, `[project.optional-dependencies]`, and trove classifiers
- **`.github/workflows/lint-test.yml`** — CI Python version matrix and OS runners
- **`README.md`** — Installation section and compatibility statements
