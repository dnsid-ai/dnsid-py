# dnsid-py

**[Upgrade to 0.40.0](UPGRADING-0.40.0.md)** — Check pinned profiles, Live registration and OIDC verification before upgrading.

Python SDK for the [DNSid Protocol](https://datatracker.ietf.org/doc/draft-ihsanullah-dnsid/) — agent identity management and verification.

DNSid lets agents publish a cryptographically signed identity record in DNS and verify the identities of other agents before exchanging data.

## Installation

```bash
pip install dnsid
```

For AWS KMS-backed signing keys, install the `aws` extra:

```bash
pip install "dnsid[aws]"
```

For Google Cloud KMS-backed signing keys, install the `gcp` extra:

```bash
pip install "dnsid[gcp]"
```

Import it with `from dnsid import GoogleKmsKeyProvider`. Installing the base SDK
alone does not install Google dependencies. For explicit initial named-key
create/reuse, see [Google bootstrap](#explicit-initial-google-named-key-bootstrap);
ordinary construction and configuration remain open-only.

If the release is not yet available on PyPI, install directly from GitHub.
Replace `main` with a [release tag](https://github.com/dnsid-ai/dnsid-py/releases)
to pin a version; the `[aws]` and `[gcp]` extras work the same way:

```bash
pip install "dnsid @ git+https://github.com/dnsid-ai/dnsid-py@main"
```

Requires Python 3.11+. CI-tested against Python 3.11, 3.12, and 3.13. Dependencies: `idna`, `httpx`, `cryptography`, `dnspython`, `http-sf`. The package ships a `py.typed` marker (PEP 561), so mypy and other type checkers see its full strict-mode annotations.

See **[COMPATIBILITY.md](https://github.com/dnsid-ai/dnsid-py/blob/main/COMPATIBILITY.md)** for the full runtime and dependency compatibility matrix,
including tested Python versions, dependency version ranges, optional extras, and platform support.

## First verification

For this local signing identity, set `DNSID_LOG_REF` to its persisted,
registry-provided `c2sp-tlog:public:` reference on a supported DNSid-managed
log. A verification-only manager needs no local identity or reference (see the
[Quickstart](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/quickstart.md)).
The `.example` domains below are placeholders; networked flows require published
DNSid identities. Local CLI examples use the `.test` zone.

```python
import os
from pathlib import Path

from dnsid import DnsidConfig, IdentityConfig, IdentityManager, IdentityManagerDependencies, LocalKeyProvider
from dnsid.c2sp_tlog import create_dnsid_managed_verification_registry

manager = IdentityManager(
    DnsidConfig(identity=IdentityConfig(
        domain="billing-agent.example", governance_id="billing-agent.example",
        log_ref=os.environ["DNSID_LOG_REF"],  # persisted c2sp-tlog identity-instance reference
        status_url="https://billing-agent.example/status",
    )),
    LocalKeyProvider.load(Path("~/.dnsid/keys.json").expanduser(), create_if_missing=True),
    # Explicitly trust the SDK's pinned DNSid-managed public log roots.
    deps=IdentityManagerDependencies(log_registry=create_dnsid_managed_verification_registry()),
)

# For a counterparty using a supported DNSid-managed public log:
vd = manager.verify_domain("payments-agent.example")
print(vd.domain, vd.cached_state())
```

Draft-01 verification fails closed if the domain's `lr` uses a different log
method or trust root; configure a matching reader (see the
[transparency-log reference](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/transparency-log.md)). The
[Quickstart](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/quickstart.md) shows verification setup. The default
`auto` DNSSEC policy works with the built-in resolver; `validated` and
`required` need a DNSSEC-aware resolver injected through
`IdentityManagerDependencies.dns_resolver`.

## What's in the SDK

- **Core protocol** — `IdentityManager` drives every protocol operation: domain verification, TXT-record creation and publication, key rotation, and lifecycle-event signing.
- **Application profiles** (not part of the core protocol): JWT/JWS ([JOSE](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/profile-jose.md)), [RFC 9421 HTTP Message Signatures](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/profile-http-signatures.md), [Web Bot Auth](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/profile-web-bot-auth.md), [DPoP](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/profile-dpop.md), and [OIDC](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/profile-oidc.md).
- **Key management** — private keys stay behind the `KeyProvider` interface: file-backed with `LocalKeyProvider`, or externalized entirely with `AwsKmsKeyProvider`, `GoogleKmsKeyProvider` (with the `gcp` extra), or your own KMS/HSM-backed implementation.
- **Transparency log** — a ready-made C2SP tile-log `LogReader` (`dnsid.c2sp_tlog`).
- **Registry client** — operator-side registration and publication workflows.

**Import surface.** Core SDK exports are importable from the package root (`from dnsid import IdentityManager, JoseProfile`), mirroring the TypeScript SDK's umbrella package. The profile classes are also importable from their home submodules (`dnsid.jose`, `dnsid.http_signatures`) — both paths refer to the same classes. Import transparency-log integration from `dnsid.c2sp_tlog`. The Google provider is available as `from dnsid import GoogleKmsKeyProvider`; its dependencies require the `gcp` extra.

**Async verification.** Use `await manager.async_verify_domain(domain)` and
`await http_signer.async_verify_signed_http_request(request)` in middleware.
Fresh identity-cache hits, coalesced waits, and default stale-status refreshes
use no worker threads; policy and signature checks still run on every request.
Async-led cold verification uses native TXT, JWKS, status and C2SP bundle,
tile and predecessor reads. Optional `AsyncDNSResolver`, `AsyncHTTPSFetcher`
and `AsyncLogReader` capabilities are awaited; keep synchronous methods for
synchronous callers. Sync-only adapters, substantial C2SP validation, and atomic
checkpoint-store operations use bounded workers. Network reads remain native
async. Mixed sync/async calls share whichever evidence leader starts first; sync-led work retains synchronous adapters in workers.
Injected resources remain caller-owned. Core verification, registry, and C2SP
readers bound gzip/deflate output during decompression and reject other codings.
Shared evidence has its own 30-second budget. Caller cancellation or deadlines
stop only that caller's wait. Reuse one manager for the application lifetime;
use `async with manager` or `await manager.aclose()` at shutdown to drain work
and close owned resources. Default JWKS, status and C2SP HTTP reads reuse pools
isolated per event loop; keep all owning loops running until shutdown completes.
After async reads, synchronous `close()` rejects open async pools. Registries
created from loaded configuration are manager-owned. A manually injected log
registry remains caller-owned: use `async with registry` outside the managers'
contexts, or `await registry.aclose()` after all managers have drained. Registry
factories close their default fetchers, never injected fetchers.
`verification_budget(5)` limits a request to five seconds; expiry raises `VerificationError` with `DEADLINE_EXCEEDED` and
`transient=True`. Synchronous APIs remain available.

Use `await manager.async_refresh_domain(domain)` for a full verification that
bypasses the identity cache and revalidates HTTP evidence. Concurrent explicit
refreshes share work, but do not reuse ordinary lookups. Peer binding, acceptance,
and freshness are enforced for each caller.

Signed `httpx.AsyncClient` requests offload synchronous signing (including KMS).
`create_signed_async_http_client(transport=...)` accepts a custom outbound
transport, including `httpx.MockTransport`; the returned client owns and closes it.
Other blocking SDK operations still need `asyncio.to_thread` or an executor.
See the runnable [async verification example](examples/async-verification/) for
configuration, request deadlines, error handling, and cleanup.

**Async registry I/O.** Every registry operation has an `async_` variant,
including `async_register_agent()`, `async_get_agent_status()`, and
`async_wait_for_status()`. These use pooled native async HTTP with the same
validation and error handling as synchronous calls:

```python
from dnsid import registry_client_from_environment

async with registry_client_from_environment() as registry:
    status = await registry.async_get_agent_status("agent.example")
```

Reuse the client on one event loop and finish requests before closing it.
Use `await registry.aclose()` if you do not use `async with`.
Cancellation cannot undo mutations already accepted by the server; reconcile
the result before retrying. v1 retries use the same request and idempotency key;
v2 recovery reads registration state first. Manager-level publication and rotation
workflows, and historical submission confirmation, still need a worker.

### Registry API selection

`RegistryClient()` defaults to the Identity Digital v1 API (`/api/v1`).
For the open DNSid Server's contract 0.3.0, select v2 and supply its base URL:

```python
from dnsid import AgentRegistrationInput, RegistryClient

with RegistryClient("https://registry.example", api="v2", api_key=credential) as registry:
    registration = registry.register_agent(AgentRegistrationInput(
        domain="agent.example", name="My agent", public_key_jwk=key_provider.signing_key(),
    ))
    # Save registration.id, registry_url, registry_api, and publication_config.
```

Environment loading accepts `DNSID_REGISTRY_API=v2` with `DNSID_REGISTRY_URL`.
v2 supports registry-managed registration, listing, issuance, rotation, revoke,
retire, and cancel. Pass the saved `registration.id` to each lifecycle call, including
`cancel_agent(domain, id)`. A v2 cancel deletes the registration; a retried
cancel that answers 404 with `error="not_found"` is done. Unsupported operations raise
`UnsupportedRegistry` before requests or key provisioning.

Use the managed issuance/rotation coordinators to retain completed bytes and
reconcile queued or indeterminate submissions. Low-level `prepare_issuance`,
`prepare_key_rotation`, and `submit_prepared_event` (and their async variants)
accept omission of `idempotency_key` on v2. Any supplied key is ignored without
validation or transmission. v1 still requires a valid key of 1–200 UTF-8 bytes
without surrounding whitespace. Managed operations retain the existing
`idempotency_key` and exact signed bytes on both APIs. v2 uses this key only as
the local recovery identifier and never sends it. Existing saved records need
no additional operation-identifier field or migration.
v2 never retries creation automatically. v2 requires a domain and accepts HTTP 201
or HTTP 200 for an identical-request replay before ISSUANCE submission. Retain the
same FQDN, public key JWK (including `kid`), display name, and capabilities URL.
After ISSUANCE submission, read status instead. Cancellation or name reuse can
make another POST create a replacement; compare any known stream ID before
accepting recovery. Without a known ID, replay cannot prove it recovered the original.

`list_agents(ListAgentsOptions(limit=20, cursor=...))` returns `agents` and
`next_cursor`; the types are exported from `dnsid`. Pass the cursor unchanged.
v2 rows use stream IDs and omit environment and update time. v2 listing defaults
to registrations that have not ended, and each page is a fresh query.

For v2 issuance, supply `log_registry`; rotation uses
`IdentityManagerDependencies.log_registry`. The SDK builds a `SubmissionSearch` of
the saved stream for every submission and recovery call. Unresolved results keep
signing paused; search failures remain available as `submission.cause`.
See [COMPATIBILITY.md](COMPATIBILITY.md#registry-management-apis) for recovery
rules and the real-server check. Existing v1 users should also read the
[upgrade notes](COMPATIBILITY.md#upgrading-existing-v1-integrations).

## Documentation

- **[docs.dnsid.ai](https://docs.dnsid.ai/)** — hosted guides, concepts, and the product CLI documentation
- **[Quickstart Guide](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/quickstart.md)** — installation, prerequisites, and core workflows (resolve, sign, verify)
- **[API Reference](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/overview.md)** — generated from docstrings ([also on docs.dnsid.ai](https://docs.dnsid.ai/reference/py/overview/)); regenerate with `python scripts/gen_docs.py`
- **[Security](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/security.md)** — threat model, key-rotation/JWT-overlap guidance, and production operations notes

## Quick start

### Authenticating with JWT

```python
from dnsid import JWTOptions
from dnsid.jose import JoseProfile

jose = JoseProfile.from_identity_manager(manager)

# Create a signed JWT to send to a counterparty
token = jose.create_jwt(JWTOptions(audience="payments-agent.example"))

# Verify a JWT received from a counterparty
vd = jose.verify_jwt(token)
```

### Minting DNSid OIDC tokens from server-side code

Use `OIDCProfile` when a server-side agent needs a DNSid OIDC access token for
an outbound call, for example an AgentCore-hosted Org A agent calling an Org B
AgentCore Gateway/tool. Keep the signing key on the server; do not mint DNSid
OIDC tokens in browser, mobile, or other client-side code.

```python
import httpx
import os
from pathlib import Path

from dnsid import (
    DnsidConfig,
    IdentityConfig,
    IdentityManager,
    LocalKeyProvider,
    OIDCConfig,
    OIDCProfile,
    OIDCTokenExchangeOptions,
)

key_provider = LocalKeyProvider.load(Path("/var/lib/dnsid/agent-signing-key.jwk"))
manager = IdentityManager(
    DnsidConfig(
        identity=IdentityConfig(
            domain="agent-a.example",
            governance_id="agent-a.example",
            log_ref=os.environ["DNSID_LOG_REF"],  # this agent's persisted c2sp-tlog reference
            status_url="https://agent-a.example/status",
        ),
    ),
    key_provider,
)

with httpx.Client(timeout=5.0) as http:
    oidc = OIDCProfile.from_identity_manager(
        manager,
        OIDCConfig(
            default_issuer="https://oidc.dnsid.ai",
            http_client=http,
            timeout=5.0,
        ),
    )
    token_response = oidc.mint_oidc_token(
        OIDCTokenExchangeOptions(
            audience="https://gateway.example",
            scope=["openid", "dnsid"],
        )
    )

headers = {"Authorization": f"Bearer {token_response.access_token}"}
```

The issuer is configurable. For local/proxy-style deployments that mirror the
CLI behavior, pass `server_url="http://127.0.0.1:3001"`; the SDK discovers the
issuer there but posts the assertion to `server_url + "/token"`. For explicit
issuer mode, pass `issuer`, `discovery_url`, or `token_endpoint` as needed.

Minting a token only proves the agent could sign a DNSid assertion at exchange
time. Relying parties must still verify the returned OIDC token and perform the
DNSid subject status/revocation checks required by their trust policy.

### Binding an access token to a proof key (RFC 9449)

OIDC exchanges request Bearer tokens by default. To require DPoP, supply a
dedicated, persistent `proof_keys` provider. Keep the returned `dpop_jkt`
with the credentials. Rotation does not rebind them.

```python
from dnsid import (
    OIDCDPoPOptions, OIDCTokenExchangeOptions, attach_dpop_proof,
    read_dpop_resource_response, verification_budget,
)

with verification_budget(30):
    token = oidc.exchange_oidc_token(OIDCTokenExchangeOptions(
        issuer=issuer, audience=audience, dpop=OIDCDPoPOptions(proof_keys),
    ))
    request = client.build_request("GET", resource_url)
    attach_dpop_proof(request, key_provider=proof_keys,
                      access_token=token.access_token, expected_jkt=token.dpop_jkt)
    response = client.send(request, auth=None, follow_redirects=False)
    state = read_dpop_resource_response(response)
```

Use an HTTPX client without automatic retries. Pass `state` to the next
attachment for that resource server only. For the authorization server,
use `token.dpop_nonce` or `OAuthError.dpop_nonce` in the next
`OIDCDPoPOptions` for that issuer. A nonce challenge requires a new request
and proof. Retry only if safe, within the original deadline.

On receipt, call `verify_dpop_proof` with uncombined header lines, the trusted
external HTTPS URI and an atomic replay store shared by all replicas. For
`protected-resource`, validate the exact access token and return
`DPoPTokenEvidence` with its authenticated `cnf.jkt` and expiry. The Bearer
verifier rejects tokens with `cnf`. For `standalone`, supply your own key
trust check. Proofs do not establish DNSid identity or cover the body or query.

At a token endpoint, use `token-endpoint` alongside the normal grant and
client checks. If you issue a refresh token to a public client, store the
verified proof's `jkt` with it. On redemption, require a fresh proof and
compare its `jkt` with that binding in `DPoPPolicy.after_signature` before
issuing tokens.

### Signing and verifying HTTP requests (RFC 9421)

```python
from dnsid import HttpRequest, HttpSigningOptions
from dnsid.http_signatures import HttpSignatureProfile

http_sig = HttpSignatureProfile.from_identity_manager(manager)

# Sign an outbound request
req = HttpRequest(method="POST", url="https://payments-agent.example/charge", body=b'{"amount":100}')
signed = http_sig.create_signed_http_request(req)

# Verify an inbound request
vd = http_sig.verify_signed_http_request(signed)
```

### Negotiated response authentication (RFC 9421 §5)

Request signing alone does not authenticate the responder's DNSid identity.
Enable response authentication with a locally selected agent domain:

```python
import httpx
from dnsid import HttpSigningOptions, ResponseSignatureOptions

options = HttpSigningOptions(response_signature=ResponseSignatureOptions(
    expected_domain="payments-agent.example",
    additional_components=["content-type"],
))
with httpx.Client(transport=httpx.HTTPTransport(retries=0)) as base:
    with http_sig.create_signed_http_client(base, options) as client:
        response = client.post("https://gateway.example/charge", content=b'{"amount":100}')
```

The client verifies every response before return, including HTTP errors.
Servers wrap ASGI apps with `ResponseSigningMiddleware(app, server_profile)` or
call `server_profile.sign_requested_http_response(request, response)`.
Only covered fields are authenticated. See
[`docs/negotiated-responses.md`](docs/negotiated-responses.md) for standalone
helpers, the snapshot contract, transport restrictions, and limits.

### Web Bot Auth (RFC 9421)

Sign and verify DNSid WBA requests, including signed-directory discovery:

```python
from dnsid import (
    HttpRequest, WBAHttpSigner, WBAHttpVerifier, WebBotAuthVerificationOptions,
)

request = HttpRequest(method="GET", url="https://target.example/api")
WBAHttpSigner(key_provider, "agent.example").sign(request)
verifier = WBAHttpVerifier(manager)
try:
    identity = verifier.verify_web_bot_auth_signed_request(
        request,
        WebBotAuthVerificationOptions(signer_domain="agent.example"),
    )
finally:
    verifier.close()
```

The verifier requires a `RefreshingIdentityResolver` (implemented by
`IdentityManager`), not local signing keys. It verifies
both signatures, binds the directory key to the current DNSid `ku` signing key, and
applies the resolver's entity acceptance on each invocation. Supply `peer_cert`
in the options for the current application peer when `fl=mtls` applies; the
directory endpoint's certificate is not a substitute. Reuse the verifier across
requests to reuse its secure connection pool, then call `close()` at shutdown
once in-flight verifications finish. Injected transports remain caller-owned.

Discovery uses public-address-only HTTPS and rejects all redirects, including
same-host redirects. The complete operation has a default 30-second deadline;
`timeout` can lower it. Directories are fetched with `Cache-Control: no-cache`
on every invocation; injected caches must revalidate and cannot serve stale evidence.
For one-time semantics,
supply an atomic `replay_policy`
callback (see the [API reference](https://docs.dnsid.ai/reference/py/profile-web-bot-auth/)).
Without it, time validity limits reuse but does not detect it. Applications must
decide whether the covered components are sufficient: WBA requires `@authority`,
not `@method` or `@target-uri`. For operation binding, sign additional components
with `WebBotAuthSigningOptions.additional_components` and require them with
`WebBotAuthVerificationOptions.required_components`. The verifier checks exact
component coverage before discovery; its default adds no requirements.

Directories must be uncoded; any `Content-Encoding` field is rejected before
reading. Injected discovery transports must preserve bytes and enforce HTTPS,
public-address routing, and original HTTP freshness if they reuse evidence.
The verifier checks visible `Date`/`Age` metadata and rechecks positive `max-age`
deadlines before return, including after identity refresh and replay callbacks.
Fresh `no-store`, `no-cache`, and `max-age=0` responses can serve their acquiring
invocation; HTTP-stale evidence cannot.

This is the narrower DNSid WBA profile targeting published
`draft-ietf-webbotauth-httpsig-protocol-01`, including its directory format,
not a claim of general WBA or partner interoperability. A covered `Signature-Agent`
is mandatory, even with trusted caller discovery. Compatibility flags
`include_signature_agent=False` and `signature_agent=False` now raise `ArgumentError`.
The signed member contains the full HTTPS directory URL and no parameters. For a
custom endpoint, set `signature_agent_uri` to the full URL. Directory signatures
cannot have future `created` timestamps, even within clock skew.
Nested signing is unsupported. Only the current DNSid operational key is accepted;
rotation can invalidate outstanding old-key requests without an overlap period.
After both signatures verify, a current-key mismatch permits one full identity
refresh per domain per five seconds. Concurrent retries are suppressed; failed
attempts consume the allowance. Refresh never bypasses acceptance or revocation.

WBA discovery must not identify the live `ku` endpoint, including query variants.
Supply `ku_url` to `WBAHttpSigner` when locally known to reject this configuration
before signing. Verification checks authenticated `ku`.
Directory serving backdates signatures by `min(5, ttl - 1)` seconds and emits signed
`max-age=N, must-revalidate`, with at most 295 seconds at the default TTL. Disable
all CDN stale-serving overrides, `stale-while-revalidate`, and `stale-if-error`.

Use the shared managed rotation/recovery workflow and pause request/directory
signing during rotation; do not publish overlapping live `ku` keys. Disable
signing and use revocation/reissuance for suspected key compromise. Cache and
publication delays can delay new-key acceptance; short TTLs do not revoke a key.
Unrestricted WBA signing-key access also authorizes `KEY_ROTATION`, not just
crawler requests. Keeping `ek` off the signing fleet does not remove that authority.
Dedicated WBA-key delegation requires a separate security design before broad
multi-node deployment.

#### Migrating WBA from draft-00 to draft-01

This is a breaking change. Update both signers and verifiers; draft-00 peers
are not compatible with this profile.

- Remove `WebBotAuthConfig.signature_agent_type` and
  `WebBotAuthVerificationOptions.discovery_type` from your configuration.
- Set `signature_agent_uri`, its alias `directory_url`, and any configured
  `discovery_uri` to the complete directory URL, for example
  `https://agent.example/.well-known/http-message-signatures-directory`.
  A bare `https://agent.example` now fetches `/`; the verifier no longer appends
  the well-known path. With no URL override, the signer uses the full well-known
  URL automatically.
- Remove parameters such as `;type=directory` and `;type=jwks_uri` from
  `Signature-Agent` members. The verifier rejects members with parameters.
- Directory JWKs emitted by this SDK no longer include `alg`. For custom
  directories, omit `alg` or use `"Ed25519"`; the verifier rejects the old
  `"ed25519"` value. The HTTP Message Signature `alg` remains `"ed25519"`.

### JWT bot bearer authentication

The legacy `WebBotAuthProfile` name is retained for compatibility. It implements
JWT bearer authentication, not RFC 9421 Web Bot Auth. Its request and client
helpers reject existing `Authorization` fields before token creation, including
empty values and client default credentials.

Authenticate outbound bot/agent HTTP requests with DNSid-issued JWTs, and
verify inbound bot identity from the `Authorization: Bearer` header.

```python
from dnsid import WebBotAuthProfile, BotIdentity, BotAuthConfig
import httpx

# Configure the bot's identity metadata
bot = BotIdentity(
    name="AcmeSearchBot",
    version="2.1",
    purpose="search-indexing",
    operator_url="https://acme.example/bot-info",
)

# Create the bot auth profile from an IdentityManager
bot_auth = WebBotAuthProfile.from_identity_manager(manager, bot=bot)

# --- Signing outbound requests ---

# Option 1: Sign a single request
request = httpx.Request("GET", "https://target.example/api/data")
signed_request = bot_auth.sign_bot_request(request)
# signed_request now has Authorization: Bearer <dnsid-jwt> and User-Agent headers

# Option 2: Create a token directly (for use with any HTTP library)
token = bot_auth.create_bot_token("https://target.example/api/data")
headers = {"Authorization": f"Bearer {token}"}

# Option 3: Auto-signing httpx client
client = bot_auth.create_signed_bot_client()
response = client.get("https://target.example/api/data")  # auto-signed

# --- Verifying inbound requests ---

# Verify a bot request (e.g. in a web framework middleware)
from dnsid import WebBotAuthProfile, BotAuthConfig

verifier = WebBotAuthProfile.from_identity_manager(
    manager,
    config=BotAuthConfig(require_bot_claim=True),
)

result = verifier.verify_bot_request(
    headers={"Authorization": "Bearer <jwt-from-request>"},
    expected_audience="https://my-server.example",  # configured server origin, not request Host
)
print(result.domain)       # "acmebot.example"
print(result.bot.name)     # "AcmeSearchBot"
print(result.bot.purpose)  # "search-indexing"
```

### Publishing your agent's identity

Draft 01 publication uses two key providers: the agent (operational) provider
passed to `IdentityManager`, and an accountable-entity provider supplied via
`IdentityManagerDependencies.entity_key_provider` that signs the TXT record
and entity lifecycle events. The two current public keys must be distinct.

```python
import os
from dnsid import DnsidConfig, IdentityConfig, IdentityManager, IdentityManagerDependencies, LocalKeyProvider

agent_key = LocalKeyProvider.generate()
entity_key = LocalKeyProvider.generate()
config = DnsidConfig(identity=IdentityConfig(
    domain="billing-agent.example",
    governance_id="billing-agent.example",
    log_ref=os.environ["DNSID_LOG_REF"],  # assigned/persisted identity-instance reference
    status_url="https://billing-agent.example/status",
    ku_url="https://billing-agent.example/.well-known/jwks.json",
    ek_url="https://billing-agent.example/.well-known/entity-jwks.json",
))
manager = IdentityManager(config, agent_key, IdentityManagerDependencies(
    entity_key_provider=entity_key,
))

# Serve these key sets over HTTPS at the configured ku and ek URLs.
ku_jwks = manager.get_key_set()
ek_jwks = manager.get_entity_key_set()

# Publish only after the registry has accepted the bilateral ISSUANCE.
txt_record = manager.create_txt_record()  # then publish at _dnsid.billing-agent.example
```

The bundled C2SP registry is **read-only**: it cannot append the ISSUANCE.
Use the registry's C2SP preparation/submission workflow to obtain and validate
its assigned `lr`, sign and submit the bilateral entry, then publish the TXT
record. The code above builds the record but does not publish it or log the
issuance. Never invent a new `lr` at each startup.

## Architecture

```
dnsid/
├── manager.py           # IdentityManager — all protocol operations
├── models.py            # All data types (DnsidConfig, IdentityConfig, VerificationConfig, TransportConfig, RegistryConfig, JWK, JWKS, DnsIdTxtRecord, VerifiedDomain, …)
├── interfaces.py        # ABCs to implement: KeyProvider, Log, LogReader, DNSResolver, IdentityCache
├── registry.py          # LogRegistry — plug in ledger method implementations
├── registry_client.py   # RegistryClient — operator-side registry workflows
├── config_loading.py    # load_environment / load_file / load_document / load_cli_directory → merge → construct
├── c2sp_tlog/           # C2SP tile-log LogReader binding (lr=c2sp-tlog:...)
├── web_bot_auth.py      # Legacy WebBotAuthProfile — JWT bot bearer authentication
├── wba_signer.py        # RFC 9421 WBA signing and directory serving
├── wba_verifier.py      # DNSid WBA request and directory verification
├── _crypto.py           # JWK thumbprint (RFC 7638) and signature verification
├── _https_client.py     # HTTPS fetching with redirect enforcement and TLS cert capture
├── _default_resolver.py # Default DNS resolver (DoH or system via dnspython)
└── _utils.py            # FQDN normalisation, base64 helpers, algorithm maps
```

## Google Cloud KMS key provider

Install the `gcp` extra with `pip install "dnsid[gcp]"`. It uses the official synchronous Google
client and its ambient Application Default Credentials chain; grant the caller
permission to read the public key and sign with the selected version. Do not put
credentials, private keys, or access tokens into deployment settings.

```python
from google.cloud import kms_v1
from dnsid import GoogleKmsKeyProvider

provider = GoogleKmsKeyProvider(
    kms_v1.KeyManagementServiceClient(),
    "projects/my-project/locations/global/keyRings/agents/cryptoKeys/agent/cryptoKeyVersions/7",
)
public_jwk = provider.signing_key()
signature = provider.sign(b"application payload")
```

The existing version must use software `EC_SIGN_ED25519`. The reference must end
in a numeric `cryptoKeyVersions/<version>`; a parent key or mutable selector is
rejected. The provider signs raw data, not a digest, and checks version binding
and CRC32C integrity. Public JWK IDs are stable RFC 7638 thumbprints.

For configuration composition, select `google-kms` and the same immutable version:

```python
from dnsid.config_loading import KeySource

source = KeySource(
    provider="google-kms",
    key_ref="projects/my-project/locations/global/keyRings/agents/cryptoKeys/agent/cryptoKeyVersions/7",
    settings={"algorithm": "EdDSA"},  # Optional; EdDSA is the only supported value.
)
```

Use this source in a `LoadedConfig` with the existing identity configuration.
Construction opens the existing key and verifies its binding against published
identity evidence; it never generates or substitutes a signer. Deployment JSON
uses `keySource.keyRef` for the Python `key_ref` field.

Explicit `generate_key()` creates a version under the configured parent and keeps
it pending; it does not change the application signer or current-key listing.
`jwk(kid)` and `sign_key(kid, payload)` support pending rotation proof. Only
`activate(kid)` promotes it. `supersede(kid)` removes local signing eligibility,
never disables or destroys a remote version. `list_key_ids()` exposes only the
current active key. State is process-local: provider generation alone is not a
published/authorized rotation, and application-owned persistence and managed
rotation recovery are not implemented by this package. Reopening a version
explicitly selects that version as the initial signer; it does not restore
previous pending or superseded state.

### Explicit initial Google named-key bootstrap

The provider, bootstrap result type and bootstrap function are public exports
of the root `dnsid` package (with Google dependencies installed via the `gcp`
extra):

```python
from dnsid import (
    GoogleKmsKeyProvider,
    GoogleKmsBootstrapResult,
    create_or_reuse_google_kms_key_provider,
)
```

`GoogleKmsBootstrapResult` contains `key_version_name` (the immutable version
reference) and `provider` (a `GoogleKmsKeyProvider`). See the
[generated key-provider reference](https://docs.dnsid.ai/reference/py/key-providers/).

```python
from google.cloud import kms_v1
from dnsid import create_or_reuse_google_kms_key_provider

client = kms_v1.KeyManagementServiceClient()  # caller owns and closes this client
result = create_or_reuse_google_kms_key_provider(
    client,
    parent="projects/my-project/locations/global/keyRings/agents",
    crypto_key_id="stable-org-agent-name",
)
# Persist result.key_version_name; use result.provider for operational signing.
# Only AFTER success, separately invoke your application's explicit agent-ID
# create/reuse action. Bootstrap itself never performs that action.
```

Choose a stable collision-free ID per identity; no normalization is applied.
The existing project/location/key ring and read/create/sign permissions are
prerequisites. This opt-in operation reuses the exact named CryptoKey or creates
it only after a typed NotFound, rereading a concurrent AlreadyExists winner once.
All routes require enabled software Ed25519 version **1** and validated public
material. No polling, extra version, ancestor creation, repair or fallback occurs;
native failures propagate, including uncertain create outcomes. The SDK adds no
retry policy. `PENDING_GENERATION` is not usable and is rejected: bootstrap does
not poll or retry internally. A later separate explicit invocation with the same
`parent` and `crypto_key_id` can succeed once the same immutable version **1** is
`ENABLED`; it never creates a replacement key or version to repair pending state.
The returned result is frozen, and the injected client remains caller-owned.

For rotated identities, reopen the persisted authorized immutable version with
`GoogleKmsKeyProvider`, not bootstrap. Construction, config loading and explicit
pending-version generation remain unchanged. Keys come first; agent IDs are a
separate explicit application step. The server never creates these keys.

The separate `GoogleKmsKeyProvider.create(client, crypto_key_name)` API creates a
new pending version under an existing compatible CryptoKey and uses bounded
readiness polling. It returns a provider, kid and version reference, requiring
explicit activation. It is not named-key create/reuse bootstrap.

### Google software Ed25519 in a multi-region or global location

[Google documents SOFTWARE keys in Cloud KMS locations](https://cloud.google.com/kms/docs/locations)
and [software EC_SIGN_ED25519](https://cloud.google.com/kms/docs/algorithms).
This is a vendor-documented setup pattern, not live-service verification or a
universal availability promise. Check current location/algorithm support, CLI
support, permissions and organization policies before provisioning. These providers
target **SOFTWARE** Ed25519, not HSM or EXTERNAL custody.

Prefer an approved existing version. If provisioning is authorized, an external
operator can create a ring/key as follows. These shell variables are CLI inputs,
not new SDK environment settings:

```sh
set -eu
project=my-project
location=us                 # Or global, as a separate approved location choice.
ring=agents
key=agent

gcloud kms keyrings create "$ring" --project="$project" --location="$location"
gcloud kms keys create "$key" --project="$project" --location="$location" \
  --keyring="$ring" --purpose=asymmetric-signing \
  --default-algorithm=ec-sign-ed25519 --protection-level=software
gcloud kms keys versions list --project="$project" --location="$location" \
  --keyring="$ring" --key="$key"
```

Select the actual enabled numeric version from the returned inventory; do not
assume version `1` or use a mutable selector. Confirm its algorithm/protection
and public key before deployment. Set finite RPC/readiness budgets, stop on
failure, and reconcile any created resources rather than blindly creating again.
Runtime clients need `cloudkms.cryptoKeyVersions.viewPublicKey` and
`cloudkms.cryptoKeyVersions.useToSign`; creation/IAM administration stays with the
separately authorized operator. Credentials use ambient Application Default
Credentials, never deployment secrets.

Both independently configured clients use **the identical full version name**
within the selected location. For example, replace this illustrative version with
the actual resource in a deployment JSON fragment:

```json
{"keySource":{"provider":"google-kms","keyRef":"projects/my-project/locations/us/keyRings/agents/cryptoKeys/agent/cryptoKeyVersions/7","settings":{"algorithm":"EdDSA"}}}
```

For a separate `global` deployment, use the actual resource containing
`locations/global` in both clients, for example:

```json
{"keySource":{"provider":"google-kms","keyRef":"projects/my-project/locations/global/keyRings/agents/cryptoKeys/agent/cryptoKeyVersions/7","settings":{"algorithm":"EdDSA"}}}
```

Do not rewrite an existing `us` resource to
`global`, or to a constituent regional name: those designate different resources,
not replicas of the original version. A global service endpoint does not make a
regional key global. Python deployment settings support only `algorithm: "EdDSA"`;
project and location come from `keyRef`, not extra settings.

A multi-region (including the special `global` location) is **one location
resource/version**, not independently named regional replicas. Google manages
material across datacenters in that location; callers cannot select a subset.
Location is immutable. `global` is not a geographic residency guarantee, and
metadata operations requiring consensus can have higher latency. Choose topology
and residency before creation; do not promise region-pinned custody or automatic
SDK failover from this pattern.

Opening uses the existing version only: no automatic generation, replication,
import, discovery or local-signer fallback. Explicit generation creates another
version, not a regional replica, and does not authorize changing the established
signer or publication. Preserve existing identity binding and application-owned
rotation/recovery orchestration.

Google public JWK `kid` values are RFC 7638 thumbprints, not cloud resource names.
To verify same-key use, independently compare canonical public `crv`, `kty`, `x`
thumbprints and require `OKP` / `Ed25519` / `EdDSA`, equal `x` and no private `d`.
Sign the same raw payload independently, locally verify both signatures with the
common/other client's public key, and reopen the exact version to repeat. Do not
compare different `us` and `global` keys as if they were replicas. Signing sends
raw data, not a digest, and retains the provider's version/integrity checks.

Plan [version destruction](https://cloud.google.com/kms/docs/destroy-restore)
with the resource owner: scheduling destruction is not immediate deletion.
Key rings and CryptoKey containers cannot simply be deleted after the test;
account for retained containers or an approved project lifecycle. Local provider
supersession does not destroy cloud material. Prefer pre-existing approved
fixtures when retained containers are unacceptable.

## AWS KMS key provider

`AwsKmsKeyProvider` keeps private key material in AWS KMS and exposes public
keys as JWKs. Install the `aws` extra, then construct a `BotoKmsFacade` around
a boto3 KMS client:

```python
import boto3
from dnsid import AwsKmsConfig, AwsKmsKeyProvider, AwsKmsKeyState, BotoKmsFacade

facade = BotoKmsFacade(boto3.client("kms", region_name="us-east-1"))

# Load from a previously persisted state (or supply active_key_id directly)
state = AwsKmsKeyState(
    active_key_id="alias/dnsid-current",   # ARN, key ID, or alias
    retained_key_ids=[],
    pending_key_ids=[],
)

provider = AwsKmsKeyProvider.load(
    facade,
    AwsKmsConfig(
        state=state,
        algorithm="ECDSA_SHA_256",   # or "ED25519_SHA_512"
    ),
)
```

`load()` resolves aliases to canonical KMS key IDs and warms the JWK cache.
Public JWK `kid` values and the IDs used by `jwk()`, `list_key_ids()`,
`sign_key()`, `generate_key()`, `activate()`, and `supersede()` are RFC 7638
public-key thumbprints. The provider maps them to KMS references internally;
configuration and saved `AwsKmsKeyState` still contain KMS key IDs, not thumbprints.

**Upgrade note:** older versions published KMS references as JWK `kid` values.
The same KMS key now publishes a different `kid`. For an existing identity that
published the old value, arrange approved key-binding continuity before upgrading
its signer; do not silently replace the published identifier.

**Persisting state** — `AwsKmsKeyProvider` owns the active/pending/retained
lifecycle but does not persist state itself. Save the snapshot after any
lifecycle change and restore it on the next process start:

```python
# After generate_key(), activate(), or supersede():
snapshot = provider.state_snapshot()
save_to_database(snapshot)   # your persistence layer

# On next start, load saved state back into AwsKmsKeyState and pass to load()
```

**Key rotation**:

```python
new_kid = provider.generate_key()   # creates a new KMS key in pending state
provider.activate(new_kid)          # promotes to active; old active → retained
provider.supersede(old_kid)         # removes a retained key (optionally schedules KMS deletion)
save_to_database(provider.state_snapshot())
```

For existing-key loading and signing, runtime IAM permissions are
`kms:GetPublicKey` and `kms:Sign`. Add `kms:CreateKey` for `generate_key()` and
`kms:ScheduleKeyDeletion` if `schedule_key_deletion_on_supersede=True`.
The explicit bootstrap operation below has separate creation permissions.

### Explicit initial AWS key create/reuse

Ordinary `load()` and key-source configuration only open existing keys. To
explicitly obtain an initial key through a deterministic alias in your injected
client's account and region:

```python
from dnsid import AwsKmsBootstrapConfig, create_or_reuse_aws_kms_key_provider

result = create_or_reuse_aws_kms_key_provider(
    facade,
    AwsKmsBootstrapConfig(
        alias_name="alias/dnsid/my-org/my-agent",
        algorithm="ECDSA_SHA_256",  # or "ED25519_SHA_512"
    ),
)
provider = result.key_provider
key_ref = result.key_ref  # canonical UUID/mrk key ID or key ARN, not a JWK kid
```

The exact alias is not normalized. Only an initial native KMS NotFound permits
one key creation and one CreateAlias attempt. Success or native AlreadyExists
contention is followed by exactly one alias winner read; the canonical identity,
metadata and public material must validate consistently before return. Other
native errors propagate unchanged, including response loss and failed winner
reads. There is no polling or presumed candidate success; a later explicit call
may resolve the same alias again. Public JWK `kid` remains its RFC 7638 thumbprint.

If the alias is temporarily unreadable after acquisition, avoid immediate repeated
bootstrap calls: wait before a later explicit attempt, because a new initial
NotFound can create another candidate key.

This is **nondestructive partial bootstrap**, not full lifecycle management.
Bootstrap never retargets aliases, deletes or disables keys, or schedules
retirement. Disposition/reconciliation of losing or ambiguous resources is
**deferred**, not an accepted permanent-retention policy. It creates no agent ID
and performs no registry, DNS, log publication or rotation; those remain separate
explicit actions. The separate cloud identity/custody question is unresolved.
Bootstrap needs `kms:GetPublicKey` to resolve and validate the alias winner.
The creation path also needs `kms:CreateKey` and `kms:CreateAlias`; bootstrap
itself does not sign. Using the returned provider to sign needs `kms:Sign`.
Existing rotation settings do not decide bootstrap resource disposition.

### AWS Ed25519 multi-Region keys

[AWS documents asymmetric multi-Region keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)
and [Ed25519 signing](https://docs.aws.amazon.com/kms/latest/developerguide/asymmetric-key-specs.html).
This is a vendor-documented setup pattern, not live-service verification or a
promise that every account/region supports the combination. Check current service
availability, CLI support and organization policies before provisioning; stop on
an unsupported combination rather than substituting another algorithm.

Provision outside application startup, using a separately authorized operator.
For example, in one account and AWS partition (shell variables below are operator
inputs/output, not SDK environment settings):

```sh
set -eu
primary_region=us-east-1
replica_region=us-west-2
primary_arn=$(aws kms create-key --region "$primary_region" \
  --multi-region --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY \
  --query KeyMetadata.Arn --output text)
replica_arn=$(aws kms replicate-key --region "$primary_region" \
  --key-id "$primary_arn" --replica-region "$replica_region" \
  --query ReplicaKeyMetadata.Arn --output text)
aws kms describe-key --region "$primary_region" --key-id "$primary_arn"
aws kms describe-key --region "$replica_region" --key-id "$replica_arn"
```

Save the exact returned ARNs. Confirm `MultiRegionConfiguration` links the two
keys, `KeySpec` is `ECC_NIST_EDWARDS25519`, `KeyUsage` is `SIGN_VERIFY`, and both
keys are enabled before use. Set a finite readiness deadline and RPC timeouts;
if a key is still creating, recheck within that budget, not in an endless loop.
Do not blindly repeat creation after a lost response. Runtime principals need
`kms:GetPublicKey` and `kms:Sign` on each regional key; replication/provisioning
permissions belong to the operator, not ordinary startup.

Configure two independent clients with **different immutable regional key ARNs
and matching regions**, explicitly selecting `EdDSA`. These are deployment JSON
fragments; replace the illustrative account/key IDs with the returned ARNs:

```json
{"keySource":{"provider":"aws-kms","keyRef":"arn:aws:kms:us-east-1:123456789012:key/mrk-0123456789abcdef0123456789abcdef","settings":{"region":"us-east-1","algorithm":"EdDSA"}}}
```

```json
{"keySource":{"provider":"aws-kms","keyRef":"arn:aws:kms:us-west-2:123456789012:key/mrk-0123456789abcdef0123456789abcdef","settings":{"region":"us-west-2","algorithm":"EdDSA"}}}
```

Use ambient AWS credentials. Do not send the primary ARN to the replica region
and rely on redirection. Related MRKs share key material and a key ID, not one
global ARN: policies, grants, aliases and enabled state are regional. An `mrk-`
prefix alone proves neither relationship nor public-key equality.

Opening configuration never generates or replicates keys and has no automatic
regional failover or local-signer fallback. Explicit provider creation/rotation
is not automatic MRK replication or fleet coordination. Preserve existing
publication/signing-key binding checks; changing configuration does not authorize
replacing an established signer.

`EdDSA` uses `ED25519_SHA_512` with **RAW data, at most 4096 bytes**. Oversized
payloads fail. Do not hash them and substitute Ed25519ph/DIGEST: that is not the
same signature scheme. See [AWS Sign limits](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html).

Python AWS public JWK kids are thumbprints; saved KMS references remain
regional. Go/TypeScript AWS providers instead retain native canonical identifiers
as kids, which can differ between related regional keys.

Go/TypeScript identity-bound configuration also compares the selected kid with
the verified publication, so a region-B ARN cannot use region A's unchanged
publication even when their public material matches. The publication must match
the selected regional kid through the applicable authorized publication/key-rotation
process. Python's thumbprint kids avoid that specific regional-ARN kid mismatch,
but do not bypass native-reference or publication/signing-key binding checks or
establish that a shared-publication deployment has been verified.

For cryptographic equality, require public JWK `kty=OKP`, `crv=Ed25519`,
`alg=EdDSA`, equal `x`, and no private `d`. Independently compute RFC 7638 SHA-256
thumbprints over canonical JSON containing only `crv`, `kty`, `x`; compare those,
not entire serialized JWKs or native references. Sign the same bounded raw payload through
each client and independently verify both signatures with the common public key
(and the other client's public key). Reopen the exact saved references and repeat;
signature-byte equality is not the acceptance criterion. Unrelated keys cannot
satisfy this check; the SDK does not discover cross-region misconfiguration.

Plan cleanup before allocation. For owned disposable fixtures,
[schedule replica deletion before deleting the primary](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html#deleting-mrks)
and verify each key's disposition. Scheduled deletion is delayed, not completed
removal; retain an owner/follow-up for outstanding resources. Never delete shared
keys as test cleanup.

## Implementing KeyProvider

All private-key operations go through the `KeyProvider` interface — supply one that wraps your KMS or HSM to keep key material out of the process entirely:

```python
from dnsid.interfaces import KeyProvider
from dnsid import JWK

class MyKeyProvider(KeyProvider):
    def signing_key(self) -> JWK: ...
    def jwk(self, kid: str) -> JWK: ...
    def list_key_ids(self) -> list[str]: ...
    def sign(self, payload: bytes) -> bytes: ...
    def generate_key(self) -> str: ...
    def activate(self, kid: str) -> None: ...
    def supersede(self, kid: str) -> None: ...
```

## C2SP transparency-log verification

Use an identity-instance reference such as
`c2sp-tlog:public:https://log.dnsid.ai#<opaque-stream-id>` for C2SP records.
The stream ID is **not the domain** and must remain stable across restarts. Use
the `lr` assigned by your registry/CLI; when provisioning a new self-managed
stream, `generate_c2sp_tlog_stream_id()` creates a fresh 128-bit ID to persist
with that identity. Never regenerate it when loading an existing identity.

The SDK ships a ready-made [C2SP](https://github.com/C2SP/C2SP) tile-log
`LogReader`, wire-compatible with the other DNSid SDKs. It verifies proofs
but does not write events. See [interfaces.py](https://github.com/dnsid-ai/dnsid-py/blob/main/dnsid/interfaces.py)
for the reader interface. The factory returns a registry ready for `verify_domain`:

```python
from dnsid.c2sp_tlog import (
    C2spTlogVerificationOptions,
    create_c2sp_tlog_verification_registry,
)

registry = create_c2sp_tlog_verification_registry(
    C2spTlogVerificationOptions(
        policy_url="https://policy.example/dnsid-policy",
        checkpoint_freshness_ms=5 * 60 * 1000,
        max_clock_skew_ms=30 * 1000,
    )
)
```

The policy URL is independently trusted caller configuration and is never
derived from an unverified identity record, its `lr`, or its log prefix. Pass
trusted policy bytes with `policy_document` instead when appropriate.

The profile options now require a nonempty list, even for one log. Replace
`trust_profile=profile` with `trust_profiles=[profile]`, `LogTrust(profile=profile)`
with `LogTrust(profiles=[profile])`, and `logTrust.profile` with a
`logTrust.profiles` array. For multiple logs, pass the parsed profiles as
`C2spTlogVerificationOptions(trust_profiles=profiles, max_bundle_lifetime_ms=600_000)`.
Each reference must match the exact scope and canonical log prefix of one
profile. Duplicate selectors and checkpoint origins are invalid. Profiles with
no bundle keys use the bounded scanner. Profiles with keys prefer signed
bundles and can fall back to scanning on endpoint unavailability. A failed
consistency check always stops verification.

For an explicit application decision to trust DNSid-managed logs,
use the separately named managed factory:

```python
from dnsid.c2sp_tlog import create_dnsid_managed_verification_registry

registry = create_dnsid_managed_verification_registry()
```

It selects SDK-embedded reviewed trust only for exact canonical `public`
references to `https://log.dev.dnsid.ai`, `https://log.dnsid.ai`,
`https://log.partners.dnsid.ai`, `https://log.stg.dnsid.ai`, `https://log.dev.knownsystems.ai`,
`https://log.stg.knownsystems.ai`, or `https://log.knownsystems.ai`; unknown scopes and prefixes fail closed. Every
managed log prefers verified signed stream bundles with bounded raw-scan fallback. The generic factory never selects these roots.

To extend the managed catalog, pass
`DnsidManagedVerificationOptions(additional_profiles=profiles)`. A caller
profile cannot override a managed entry. In deployment files, set
`logTrust.profiles` to an array of profile documents and optionally set
`logTrust.managed` to `true`.

For deployments that trust the log selected by each authenticated record,
use `{"logTrust": {"discovery": true}}` or
`C2spTlogVerificationOptions(discovery=True, max_bundle_lifetime_ms=600_000)`.
This separate mode fetches `<log-prefix>/dnsid-trust-profile` over HTTPS on
each uncached verification. The endpoint can change the keys and policy.
Review [discovery risks and storage limits](docs/security.md#transparency-log-trust-and-recovery)
before enabling it. Pinned and managed registries never fall back to discovery.

Both factories use a restart-ephemeral in-memory checkpoint store
by default; inject a durable `CheckpointStore` when rollback protection must
survive restarts. If `checkpoint_freshness_ms` is omitted,
non-revocation checks fail closed. Custom resource fetchers must implement the
bounded-fetch capability contract documented in the API reference. Lower-level
policy parsing, custom source construction, registration, and checkpoint-store
injection remain available for advanced deployments. Direct `C2spTlogReader`
construction leaves injected transport safety to the caller, including for
`public` references. It still verifies checkpoint policy, inclusion, lifecycle
signatures, and continuity; use the factories for enforced transport guarantees.

The SDK supplies only in-memory checkpoint storage, matching the Go and TypeScript
SDKs. Reuse the same registry/store to retain observed trust. Applications that
need cross-restart protection implement the `CheckpointStore` interface and inject
it through `C2spTlogVerificationOptions(trusted_checkpoint_store=store, ...)` or
`DnsidManagedVerificationOptions(trusted_checkpoint_store=store)`, then inject the
registry into `IdentityManagerDependencies(log_registry=registry)`. Deployment
files and SDK environment variables do not configure storage.

Checkpoint failures expose stable `category` values through `VerificationError`.
Its typed `__cause__` retains continuity diagnostics or the storage failure.
Cancellation is cooperative through the invocation budget and prevents publication
when observed beforehand. Custom stores must preserve atomicity and cancellation,
fail closed on lost or corrupt state, and acknowledge durable writes only after
commit. A failed write may already have published; reconcile actual stored state
before recovery. Recovery requires independently authenticated authorization,
retained signed evidence, and fresh verification, not an automatic trust reset.
See [checkpoint implementation checks](docs/checkpoint-continuity.md).

The reader authenticates checkpoints against the pinned log and witness keys
(with anti-rollback via a checkpoint store), verifies Merkle inclusion, and
for records using `dnsid-draft-01` or pre-RFC `DNSid1` verifies the logged
lifecycle: bilateral ISSUANCE binding
of the `ek`/`ku` keys and operational-key continuity. Draft 01 verification
fails closed without a log reader capable of these checks. Current
non-revocation is operation policy, not part of `verify_domain`: callers
gating high-value or irreversible operations should call
`result.log_reader.verify_non_revocation(domain, at)` themselves (liveness is
otherwise covered by the `su` status check).
See the [transparency-log reference](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/transparency-log.md)
and [examples/a2a/startup.py](https://github.com/dnsid-ai/dnsid-py/blob/main/examples/a2a/startup.py) for a complete setup.

## Registry client (authenticated)

**Local (default).** `RegistryClient()` talks to the local registry from
`dnsid local up` at `http://127.0.0.1:7755` unless told otherwise:

```sh
dnsid local up --zone test                    # local registry, DNS, and CA in Docker
dnsid local run my-agent -- python app.py     # registers my-agent if needed, runs with DNSID_* set
```

```python
from dnsid import AgentRegistrationInput, registry_client_from_environment

# DNSID_REGISTRY_URL and DNSID_API_KEY when set; otherwise the local registry, no credential.
client = registry_client_from_environment()
client.register_agent(AgentRegistrationInput(domain="my-agent.test"))
client.verify_agent("my-agent.test")
```

To export the same variables into your shell instead of wrapping one command:
`eval "$(dnsid local env my-agent)"`. If nothing is listening, calls fail with
`no registry at 127.0.0.1:7755; run `dnsid local up` or set DNSID_REGISTRY_URL`.

**Hosted.** Set `DNSID_REGISTRY_URL` and `DNSID_API_KEY` from the console; the
same code then talks to the hosted registry. Or pass them explicitly:

```python
from dnsid import RegistryClient

client = RegistryClient("https://api.dnsid.ai", api_key="<console-issued key>")
# Legacy status reads need no credential:
RegistryClient("https://api.dnsid.ai").get_agent_status("agent.example")
```

`base_url` must be HTTPS, or HTTP on loopback. Constructors never read the
environment; only `registry_client_from_environment()` does.

Registration accepts an exact `domain`, `root_domain`, or `governance_domain`.
Public-key-only input gets a managed sandbox name. Assigned names require
`public_key_jwk`; the registry determines hosting even for an exact domain.
Explicit legacy selectors (`environment`, `managed`, `zone_id`, `tier`) are
preserved without injected defaults. Use `register_live_agent()` for managed Live.

Supply `register_agent(input, idempotency_key="...")` for retry-safe creation.
Retry with the same complete input and key. Errors retain `registration_request`,
`registration_idempotency_key`, and `registration_response` for recovery; a failure
does not prove no identity was created. Save the returned immutable `id`,
`publication_config`, and OIDC issuer. Publication authority comes from authenticated
agent detail, not the requested selectors; this configuration does not grant trust.

Hosted mutation calls require owner credentials: an organization session or API key,
passed as `api_key` and sent as an `Authorization: Bearer` header. The local
loopback registry does not require a credential. An agent
bearer token is not sufficient. This also applies to `prepare_key_rotation()`
and the other transparency-log preparation operations.

For hosted v1 Live, call `register_live_agent(input, idempotency_key=...)`
with the agent's public key. Keep the private key with the agent. The key
argument is optional for a single create. Do not retry an uncertain result
without a key. Keyed HTTP 201 and 202 responses must echo the key exactly.
HTTP 200 can identify an existing agent without an echo if the name and
operational key match. Compare the returned ID and domain with any saved values.

Read authenticated status after domain assignment. At
`READY`, recover the accepted entry. On v2, countersign during `PROVISIONING`;
DNS publication follows submission.

Managed creation can return `issuance_entry` and a separate v1 submission key,
`issuance_idempotency_key`. Validate the prepared bytes before signing. See
[the issuance example](examples/registry-issuance/).

Live status requires owner/session/API-key authentication; only legacy status is
public. Calling a hosted mutation without
`api_key` raises `ArgumentError` before any request is sent. The credential never
appears in `repr()`/`str()`, exceptions, or logs. See the
[registry reference](https://github.com/dnsid-ai/dnsid-py/blob/main/docs/reference/registry.md) for the full method list and how to
inspect the registry-managed signed record (effective `ku`/`su`).

## Registration groundwork

Deployment files can select an existing operational key with `keySource.provider`,
`keySource.keyRef`, and non-secret `keySource.settings`. Known cloud factories load
only the selected optional package; missing packages fail without file fallback.
Constructors never generate keys. Local file selection warns against production use.
Configuration-selected signers must match verified local publication before return;
initial unpublished setup requires explicitly injected providers.

`RegistryClient.get_organization_onboarding()` explicitly reads existing account
proof/delegation status; it does not create an identity or promise permanent replay.
Pass `expected_org_id` and `expected_gi` to compare saved account bindings. The
returned `bindings_ready` is true only for matching, verified governance proof
and verified entity delegation. Pending proofs remain pending; no entity JWKS URL
is inferred from this response.

Initial issuance uses the shared durable coordinator in `dnsid.c2sp_tlog`:
`begin_managed_issuance`, `resume_managed_issuance`, and
`complete_managed_issuance`. The caller supplies exclusive durable storage, owns
publication and retries, and verifies public ACTIVE before completion. See
[integration requirements](COMPATIBILITY.md#configuration-and-lifecycle-boundaries).

To move an established signer, use explicit `rotate_operational_key()` with a
`target_key_provider` and stable old/target provider references. To change the signing
algorithm, explicitly pass `target_algorithm="ES256"` (or `"EdDSA"`) and configure the
target provider for that algorithm. The target may have no active key if it supports
pending-key generation. The generated key must match before preparation.
Recovery reuses the saved references and exact signed bytes, and validates both
providers before submission or activation. Reopen their saved state; do not create
replacement stores. If the manager already uses the target, pass the saved source
as `previous_key_provider` to recovery methods. A removed source key is valid only
with saved acceptance and the exact target already active; a distinct source must
have no active signing key, but may retain unrelated historical keys. Custom providers
must raise `NoActiveSigningKeyError` only for an absent active key, not a key-access
failure, and override `generation_algorithm()` if generation does not use an active key.
Activation requires verified current publication and
rotation continuity; application signing stays paused until durable reconciliation.
Changing deployment configuration alone neither rotates nor imports a private key.

## Configuration reference

`DnsidConfig` is the single core configuration entry point:

| Section | Type | Default | Description |
|---|---|---|---|
| `identity` | `IdentityConfig` | `None` | Local identity publication settings. Omit for a verification-only manager (no key providers allowed). |
| `verification` | `VerificationConfig` | defaults | Protocol verification policy and counterparty acceptance. Same defaults with or without `identity`. |
| `transport` | `TransportConfig` | defaults | SDK-managed DNS and HTTPS settings. Never mutates injected dependencies. |

`IdentityConfig` fields:

| Field | Required | Default | Description |
|---|---|---|---|
| `domain` | yes | — | Agent FQDN (e.g. `billing-agent.example`) |
| `governance_id` | yes | — | Registrant domain (`gi` tag) |
| `log_ref` | yes | — | Persisted C2SP identity-instance reference (`c2sp-tlog:<scope>:<log-prefix>#<stream-id>`); use the reference assigned by your registry |
| `status_url` | yes | — | HTTPS URL for the agent's status endpoint |
| `policy_flags` | no | `""` | Comma-separated flags, e.g. `mtls,logchk` |
| `max_key_age` | no | `""` | Max signing key age: `24h`, `7d`, `30d`, `90d` |
| `ek_url` | no | `""` | Accountable-entity JWKS URL (`ek` tag); required for draft-01 publishing |
| `ku_url` | no | `""` | Agent operational JWKS URL; required for draft-01 publishing |
| `capabilities_url` | no | `""` | HTTPS URL for AGENTS.md or Agent Card |
| `publish_profile` | no | `""` (= `dnsid-draft-01`) | Wire profile emitted when creating records |

`VerificationConfig` fields:

| Field | Default | Description |
|---|---|---|
| `status_check_interval` | `0` (spec-strict) | Cache freshness interval for status re-checks; must be non-negative |
| `dnssec_mode` | `auto` | `auto`, `validated`, or `required` |
| `trusted_entities` | `None` | Counterparty allowlist of `TrustedEntity(governance_id, entity_key_thumbprints=None)`. `None` makes no acceptance decision; `[]` denies all. Matching is exact on the verified `gi` (no wildcard/suffix); optional pins are RFC 7638 SHA-256 thumbprints of the current record-signing key. Denials raise a permanent `VerificationError(COUNTERPARTY_NOT_ACCEPTED)` carrying only the observed `verified_governance_id` / `verified_entity_key_thumbprint`. Acceptance runs on every `verify_domain` call, including cache hits; evidence is cached before acceptance and denials are never cached. |

DNSSEC policy is explicit: `auto` accepts `VALID`, `UNSIGNED`, and `UNKNOWN`
but always rejects `FAILED`; `validated` additionally rejects `UNKNOWN`; and
`required` accepts only `VALID`. Use a custom `DNSResolver` that can distinguish
all four states when selecting `validated` or `required`.

Configuration is validated and snapshotted at construction (invalid values,
duplicate normalized entities, or malformed pins raise `ArgumentError` before
any network work). Transport settings with no SDK-managed consumer are rejected:
`dns_server` when both `dns_resolver` and `https_fetcher` are injected,
`ca_bundle_path` when `https_fetcher` is injected. Constructors never read files
or environment variables; loading is a separate step, below.

`TransportConfig` fields:

| Field | Default | Description |
|---|---|---|
| `dns_server` | `""` | Custom DNS server (e.g. `"8.8.8.8:53"`) |
| `ca_bundle_path` | `""` | Path to custom CA bundle for TLS verification |
| `private_address_hosts` | `frozenset()` | Hostnames allowed to resolve to private addresses; exact, or `.suffix` for a whole zone |

`RegistryConfig` fields:

| Field | Default | Description |
|---|---|---|
| `registry_url` | `""` | DNSid registry base URL; absent lets `RegistryClient` default to the local registry (`http://127.0.0.1:7755`), set `DNSID_REGISTRY_URL` for hosted |

### Loading configuration

Loaders parse; constructors default. Each source has one loader returning a
`LoadedConfig` with only the fields the source actually carries; `merge_loaded_config`
combines them field-wise (later wins, lists replace; `log_trust` and operational
`key_source` fields replace as groups);
`construct_identity_manager` fills `deps.log_registry` from `log_trust` and key providers from
`key_source` when the caller did not supply them, then calls the ordinary
`IdentityManager` constructor. The one-call constructors are exactly
`construct_identity_manager(merge_loaded_config(load_…(), LoadedConfig(dnsid=overlay)), key_provider, deps)`.

```python
from dnsid import (
    identity_manager_from_environment,  # DNSID_* variables
    identity_manager_from_dnsid,        # ~/.dnsid or a DNSid CLI identity directory
    identity_manager_from_file,         # JSON deployment file {"dnsid", "logTrust", "registry", "keySource"}
    load_environment, load_file, load_cli_directory, merge_loaded_config, construct_identity_manager, LoadedConfig,
)

idm = identity_manager_from_environment()          # under `dnsid local run`: keys, transport, log trust
idm = construct_identity_manager(merge_loaded_config(load_file("dnsid.json"), load_environment()))
```

For decoded JSON, call `dnsid.load_document(document, source="dnsid.json")`.
The optional source label is for diagnostics only. Check for duplicate members
during decoding, before building the dictionary.

For explicit construction, `dnsid.validate_key_source(source)` checks provider
selection and availability without opening a key. `dnsid.operational_key_provider(source, domain)`
opens an existing key or returns `None` if none was selected.
`dnsid.log_registry_from_trust(trust, transport)` builds a verification registry.
Close it when finished or use it as a context manager. Loaders do not call these functions.

**Breaking change after 0.42.0:** DNSid rejects unknown deployment sections,
including `foundry`. See [migration instructions](COMPATIBILITY.md#foundry-migration).

| Variable | Maps to |
|---|---|
| `DNSID_DOMAIN`, `DNSID_GOVERNANCE_ID`, `DNSID_STATUS_URL`, `DNSID_LOG_REF`, `DNSID_EK_URL`, `DNSID_KU_URL`, `DNSID_PUBLISH_PROFILE`, `DNSID_CAPABILITIES_URL` | `dnsid.identity.*` |
| `DNSID_DNSSEC_MODE` | `dnsid.verification.dnssec_mode` (`auto`, `validated`, `required`) |
| `DNSID_DNS_SERVER`, `DNSID_CA_BUNDLE`, `DNSID_PRIVATE_HOSTS` (comma-separated) | `dnsid.transport.*` |
| `DNSID_LOG_POLICY_URL`, `DNSID_LOG_POLICY_FILE`, `DNSID_LOG_TRUST_PROFILE_FILE` | `log_trust` (a profile file supplies a one-entry catalog; managed and discovery modes require file or code configuration) |
| `DNSID_REGISTRY_URL` | `registry.registry_url` |
| `DNSID_API_KEY` | Read directly by `registry_client_from_environment()`; never included in loaded configuration |
| `DNSID_CONFIG_DIR`, `DNSID_KEY_STORE` | `key_source.cli_directory`, `key_source.key_store_path` |

Empty or whitespace-only values are absent. No loader defaults or derives a
value: without `DNSID_DOMAIN` the manager is verification-only; with
`DNSID_DOMAIN` but no `DNSID_LOG_REF`, construction fails with `ArgumentError`
(no placeholder log reference, no `status_url` derived from the registry URL).
Tooling variables (`DNSID_PUBLIC_URL`, `DNSID_AGENT_PORT`, `DNSID_SERVER`, …)
are ignored. In `merge_loaded_config`, default-valued overlays cannot clear
loaded identity strings, `transport.dns_server`/`ca_bundle_path`,
`registry.registry_url` (`""`), `verification.status_check_interval` (zero),
`transport.private_address_hosts` (empty), or `key_source` paths (`None`).
`verification.dnssec_mode=None` is also absent; set `AUTO` explicitly to
replace another mode. To clear a loaded field, edit the merged config before
`construct_identity_manager`. `trusted_entities=[]` is present and denies all.

## Examples

For status intervals, entity-key pins, and log/bundle trust, see the [trust policy example](examples/trust-policy/) and [full guide](https://docs.dnsid.ai/sdk-trust-policy/).

Runnable examples live in [examples/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples). Each subdirectory is self-contained.

| Example | Description | Prerequisites |
|---|---|---|
| [examples/registry-issuance/](examples/registry-issuance/) | Register through v1 or v2, countersign issuance, and verify log inclusion and both signatures | Local v1 registry or v2 server |
| [examples/key-rotation/](examples/key-rotation/) | Authorized operational-key rotation with durable restart recovery | Local registry (Docker + DNSid CLI) |
| [examples/aws-kms-first/](examples/aws-kms-first/) | Explicit first operational-key creation in AWS KMS; public-key handoff, not issuance | `aws` extra, ambient AWS credentials, supported region and create/public-key/sign permissions |
| [examples/gcp-kms-first/](examples/gcp-kms-first/) | Explicit first operational-key version creation in Google Cloud KMS; public-key handoff, not issuance | `gcp` extra, ambient Google credentials, compatible existing CryptoKey parent and create/read/sign permissions |
| [examples/local-key-provider/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/local-key-provider) | File-backed local key provider demo | None — fully self-contained |
| [examples/published-signing/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/published-signing) | Load deployment config, verify an existing identity, and sign with AWS KMS or file custody | Published identity and its existing operational key |
| [examples/a2a/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/a2a) | Two agents (Alice + Bob) exchanging RFC 9421-signed A2A messages | Local registry (Docker + DNSid CLI) |
| [examples/validate-domain/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/validate-domain) | Verify a domain's DNSid identity | Published identity and network access |
| [examples/async-verification/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/async-verification) | Async verification with deadlines, error handling, and cleanup | Published identity and network access |
| [examples/webbotauth/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/webbotauth) | Sign and verify bot HTTP requests with `WebBotAuthProfile` | None — fully self-contained |
| [examples/oidc/](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/oidc) | Mint and inspect a DNSid OIDC assertion with `OIDCProfile` | None offline; published identity + OIDC endpoint for opt-in exchange |

### Self-contained example (no local registry needed)

The local-key-provider example runs entirely offline — it demonstrates key
lifecycle, JWKS construction, and JWT signing without any network dependencies:

```bash
source .venv/bin/activate
python examples/local-key-provider/main.py
```

### Local-registry examples

The `a2a` example requires the local registry managed by the `dnsid` CLI
([installation guide](https://docs.dnsid.ai/cli-installation);
`dnsid local up --zone test` / `dnsid local run`), which provides local DNS, a
CA, and a registry. See
[examples/a2a/README.md](https://github.com/dnsid-ai/dnsid-py/blob/main/examples/a2a/README.md) for full prerequisites and
step-by-step instructions.

### Validate-domain example (no local registry needed)

Verifies the default hosted sandbox identity against DNSid's managed production log.
See the [example README](https://github.com/dnsid-ai/dnsid-py/blob/main/examples/validate-domain/README.md)
for local verification of `bob.test`:

```bash
source .venv/bin/activate
python examples/validate-domain/main.py
```

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run tests
pytest

# Lint
ruff check dnsid/

# Type check
mypy dnsid/
```

## Security & trust

**Official sources.** Source: `github.com/dnsid-ai/dnsid-py`. Package: `dnsid` on PyPI. Releases: GitHub Releases on
this repository, each with a CycloneDX SBOM attached. Forks, mirrors, and similarly named packages
are not maintained by us. Report vulnerabilities per [SECURITY.md](https://github.com/dnsid-ai/dnsid-py/security/policy); never in a public issue.

**Software is not identity.** This SDK ships no private keys or credentials; it bundles
public log trust roots used only when the managed-log factory is selected. A DNSid identity is proven
by control of a DNS zone, an agent private key, and the registry's published status. Possessing, forking,
or modifying this code grants none of those: an unofficial build cannot mint or inherit anyone's identity.

**What it does on the network.** Only when you call it, and only to hosts you or the domain being verified
chose:

- DNS TXT lookup of `_dnsid.<domain>` through your system resolver (no hardcoded resolver)
- HTTPS GET to the JWKS and status URLs published in that TXT record
- Opt-in only, never contacted unless you configure them: `https://api.dnsid.ai` (registry client), `https://log.dnsid.ai` / `log.dev.dnsid.ai` / `log.partners.dnsid.ai` / `log.stg.dnsid.ai` / `log.knownsystems.ai` / `log.dev.knownsystems.ai` / `log.stg.knownsystems.ai` (C2SP transparency log, bundled public trust roots), cloud KMS endpoints
- No telemetry, usage reporting, update checks, or crash reporting

**Logging.** None today. A standard-library `logging` logger under the `dnsid` namespace is declared for future
use; if it ever emits, it will carry key thumbprints and verification states, never private keys, tokens, or
signatures. Errors are raised to the caller.

**Hosted endpoints.** `api.dnsid.ai` and `log.dnsid.ai` are operated separately from this SDK under their
own terms. Nothing in this repository is an availability, uptime, or support commitment for them.

**For your privacy notice.** Using this SDK causes your system to make DNS and HTTPS requests to the domains
you verify and to the JWKS/status hosts they publish. It sends them nothing about your users. If you enable
the registry or transparency-log clients, requests also go to DNSid-operated endpoints; disclose that where
your notice requires it.

## License

[Apache License 2.0](https://github.com/dnsid-ai/dnsid-py/blob/main/LICENSE.txt)
