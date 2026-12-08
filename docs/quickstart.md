# Quickstart Guide

Get up and running with the `dnsid` Python SDK in minutes.

## Installation

Install from PyPI:

```bash
pip install dnsid
```

For AWS KMS-backed signing keys:

```bash
pip install "dnsid[aws]"
```

For Google Cloud KMS-backed signing keys:

```bash
pip install "dnsid[gcp]"
```

If the release is not yet available on PyPI, install directly from GitHub.
Replace `main` with a [release tag](https://github.com/dnsid-ai/dnsid-py/releases)
to pin a version; the `[aws]` and `[gcp]` extras work the same way:

```bash
pip install "dnsid @ git+https://github.com/dnsid-ai/dnsid-py@main"
```

**Requirements:** Python 3.11+

## Prerequisites

Before using DNSid, you need:

1. **A domain name** — Your agent's FQDN (e.g. `my-agent.example`)
2. **A signing key** — An Ed25519 or P-256 key pair (the SDK can generate one for you)
3. **DNS TXT record** — A `_dnsid.<your-domain>` TXT record published in DNS
4. **JWKS endpoint** — Your public keys served at `https://<your-domain>/.well-known/jwks.json`
5. **Status endpoint** — An HTTPS URL returning your agent's lifecycle status

The `.example` names below are placeholders; replace them with published DNSid
domains for networked workflows. For a local `.test` identity, see the
[validate-domain example](https://github.com/dnsid-ai/dnsid-py/blob/main/examples/validate-domain/README.md).

For explicit first-key creation inside KMS without a local key file, see the
[AWS KMS first-key setup example](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/aws-kms-first)
or [Google Cloud KMS first-key setup example](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/gcp-kms-first).
Use ambient cloud credentials with the permissions listed in each example. AWS
requires a supported region; Google requires an existing `ASYMMETRIC_SIGN`
CryptoKey parent with a `SOFTWARE` / `EC_SIGN_ED25519` version template, but no
prior version. These examples hand off the operational public key; entity
signing, publication and protocol issuance remain separate requirements.
Subsequent startup reopens the saved reference, never reruns creation; ordinary
configuration remains open-only.

For local development and testing, use `LocalKeyProvider.generate()` for Ed25519 or
`LocalKeyProvider.generate("ES256")` for P-256.

## Core Workflows

### 1. Resolve — Look Up a DNSid Identity

Verify a remote agent's identity by resolving its DNS record and fetching its JWKS:

```python
from dnsid import DnsidConfig, IdentityManager, IdentityManagerDependencies, TrustedEntity, VerificationConfig
from dnsid.c2sp_tlog import create_dnsid_managed_verification_registry

# A verifier needs no local identity or keys. This explicitly trusts the
# SDK's pinned DNSid-managed public logs; other logs need their own reader.
registry = create_dnsid_managed_verification_registry()
manager = IdentityManager(
    DnsidConfig(verification=VerificationConfig(
        trusted_entities=[TrustedEntity("payments-agent.example")],
    )),
    deps=IdentityManagerDependencies(
        log_registry=registry,
    ),
)

# Resolve and verify a counterparty's DNSid identity
verified = manager.verify_domain("payments-agent.example")

print(f"Domain: {verified.domain}")
print(f"State: {verified.cached_state()}")
print(f"Governance ID: {verified.record.gi}")
print(f"JWKS keys: {len(verified.jwks.keys)}")
print(f"Cache expires: {verified.expiry()}")
```

`verify_domain` performs a full verification:
- Fetches the `_dnsid` TXT record from DNS
- Validates the record structure and signature
- Fetches the JWKS from the `ku` URL
- Checks the agent's status endpoint
- Caches identity evidence until `expiry()` (status is re-fetched on every call by default)

> **Note:** draft-01 (`v=dnsid-draft-01` or verification-only `v=DNSid1`)
> verification requires a capable log reader. The managed factory above supports
> only exact DNSid-managed public log references; for other logs, configure a
> matching reader or verification fails closed. The `trusted_entities` entry
> must match the counterparty's verified `gi`. See the
> [transparency-log reference](reference/transparency-log.md) for other setups.

### Async verification

Use the manager configured above for async verification. In a server, reuse it
for the application lifetime and close it during shutdown, not after each request.
This one-shot example closes it after verification:

```python
import asyncio

from dnsid import VerificationError, verification_budget


async def main():
    async with registry, manager:
        try:
            with verification_budget(5):
                verified = await manager.async_verify_domain("payments-agent.example")
            print(verified.domain)
        except VerificationError as error:
            print(f"{error.code.name}: {error.message}; retryable={error.transient}")


asyncio.run(main())
```

Request-budget expiry reports `VerificationCode.DEADLINE_EXCEEDED` with
`transient=True`. Cancelling or timing out a caller does not cancel shared
identity evidence work, which has its own 30-second budget. `aclose()` waits for
that work before releasing resources, so shutdown can outlast the request deadline.
Async-led cold verification uses native TXT, JWKS, status and C2SP reads.
Sync-only adapters, substantial C2SP validation, and atomic checkpoint stores
use bounded workers. Mixed sync/async
calls share whichever evidence leader starts first; sync-led work remains
worker-backed. Injected blocking adapters must honor verification budgets.
HTTP reads reuse separate pools per event loop. Keep participating event loops
running until shutdown completes. A manually injected registry remains caller-owned;
close it after its managers drain, as above. Registries created from loaded
configuration are closed by the manager. Use `aclose()`, not synchronous `close()`,
after async HTTP reads.

For an explicit full refresh, use `await manager.async_refresh_domain(domain)`.
It bypasses the identity cache and revalidates HTTP evidence. Concurrent
explicit refreshes share work, but do not reuse ordinary lookups. Peer binding,
acceptance, freshness, and cancellation follow the same per-caller rules.

For inbound HTTP signatures, await
`http_signer.async_verify_signed_http_request(request)`. The A2A example shows
bounded ASGI body reads, per-request verification, and 401/403/503 responses.
See the [runnable async example](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/async-verification)
and [A2A example](https://github.com/dnsid-ai/dnsid-py/tree/main/examples/a2a).

### 2. Sign — Create a JWT with a DNSid Identity

Set `DNSID_LOG_REF` to this identity's persisted, registry-provided C2SP
reference (`c2sp-tlog:<scope>:<log-prefix>#<opaque-stream-id>`). Each
identity instance has its own stream; never generate a new ID on startup.

Sign a JWT that a counterparty can verify against your DNS-published identity:

```python
import os
from pathlib import Path
from dnsid import DnsidConfig, IdentityConfig, IdentityManager, LocalKeyProvider, JWTOptions
from dnsid.jose import JoseProfile

# Set up your identity
key_provider = LocalKeyProvider.load(Path.home() / ".dnsid" / "keys.json", create_if_missing=True)
config = DnsidConfig(
    identity=IdentityConfig(
        domain="billing-agent.example",
        governance_id="billing-agent.example",
        log_ref=os.environ["DNSID_LOG_REF"],
        status_url="https://billing-agent.example/status",
    ),
)
manager = IdentityManager(config, key_provider)

# Create the JOSE profile for JWT operations
jose = JoseProfile.from_identity_manager(manager)

# Sign a JWT for a specific audience
token = jose.create_jwt(JWTOptions(audience="payments-agent.example"))
print(f"Signed JWT: {token}")

# You can also include custom claims
token_with_claims = jose.create_jwt(
    JWTOptions(
        audience="payments-agent.example",
        additional_claims={"action": "charge", "amount": 100},
    )
)
```

The JWT contains:
- `iss` / `sub` — your domain
- `aud` — the counterparty's domain
- `iat`, `exp`, `jti` — standard timing and uniqueness claims

### 3. Verify — Validate a JWT Against Its DNSid Record

Verify a JWT received from a counterparty, confirming its signature matches the issuer's published DNSid identity:

```python
from dnsid import IdentityManager, IdentityManagerDependencies
from dnsid.c2sp_tlog import create_dnsid_managed_verification_registry
from dnsid.jose import JoseProfile, JoseConfig
from dnsid.exceptions import VerificationError

# Verification needs no local identity or signing key. Explicitly trust the
# managed public C2SP logs used by the counterparty being verified.
manager = IdentityManager(deps=IdentityManagerDependencies(
    log_registry=create_dnsid_managed_verification_registry(),
))

# Create JOSE profile with custom freshness settings
jose = JoseProfile.from_identity_manager(manager, config=JoseConfig())

# Verify a JWT from a counterparty
incoming_token = "eyJ..."  # JWT received from the counterparty

try:
    verified = jose.verify_jwt(incoming_token, expected_audience="payments-agent.example")
    print(f"Verified issuer: {verified.domain}")
    print(f"Issuer state: {verified.cached_state()}")
    print(f"Governance: {verified.record.gi}")
except VerificationError as e:
    print(f"Verification failed: {e.code.name} — {e.message}")
    if e.transient:
        print("This error is transient; retrying may help.")
```

## Common Errors and How to Handle Them

The SDK raises specific exception types to help you diagnose issues:

```python
from dnsid.exceptions import (
    ParseError,
    ValidationError,
    VerificationError,
    ArgumentError,
)
from dnsid.enums import VerificationCode

try:
    verified = manager.verify_domain("some-agent.example")
except VerificationError as e:
    match e.code:
        case VerificationCode.DEADLINE_EXCEEDED:
            print("Verification timed out; identity status is indeterminate")
        case VerificationCode.DNS_RESOLUTION:
            # DNS lookup failed — network issue or domain doesn't exist
            print("DNS error (transient, may retry)")
        case VerificationCode.DNSSEC_FAILED:
            # DNSSEC validation failed — potential spoofing
            print("DNSSEC failure — do not trust this domain")
        case VerificationCode.RECORD_INVALID:
            # TXT record malformed or missing required fields
            print("Invalid DNSid record")
        case VerificationCode.SIGNATURE_INVALID:
            # Record signature doesn't match any JWKS key
            print("Signature verification failed")
        case VerificationCode.TLS_ERROR:
            # TLS certificate issue fetching JWKS or status
            print("TLS error on HTTPS fetch")
        case VerificationCode.HTTP_ERROR:
            print(f"Unexpected HTTP {e.http_status}; retryable: {e.transient}")
        case VerificationCode.JWKS_UNAVAILABLE:
            print("Key endpoint unavailable; verification is incomplete")
        case VerificationCode.FETCH_POLICY_DENIED:
            print("Fetch policy rejected the destination or URL; change input or configuration")
        case VerificationCode.STATUS_UNAVAILABLE:
            print("Status endpoint unavailable; do not treat this as revocation")
        case VerificationCode.STATUS_NOT_ACTIVE:
            # Agent status endpoint returned non-ACTIVE state
            print(f"Agent not active: {e.agent_state}")
        case VerificationCode.LOG_ERROR:
            # Ledger verification failed
            print("Log verification error")
        case VerificationCode.KEY_AGE_EXCEEDED:
            # Signing key is older than the ka policy allows
            print("Key age exceeded policy limit")

    # Check if retrying might help
    if e.transient:
        print("Retry recommended")
```

HTTP 408, 429, and 500–599 are retryable. Other unexpected responses, including
404, 410, and non-200 2xx, are permanent `HTTP_ERROR` failures. HTTP 200 with
malformed JSON, an invalid document, or an oversized decoded body raises
`RECORD_INVALID`. Certificate, non-HTTPS, and host-redirect failures are
permanent `TLS_ERROR`. Address policy, URL credentials/fragments, and redirect
limits use permanent `FETCH_POLICY_DENIED`; automatic retries cannot fix them.

After record authentication, runtime JWKS HTTP failures and transient identity
failures allow status to finish within the invocation budget. A validated
inactive status takes precedence over these replaceable errors. ACTIVE, malformed,
or unavailable status leaves the identity error unchanged. Observed permanent
identity failures other than runtime HTTP errors take precedence over status.
Cancellation or deadline exhaustion takes precedence over branch errors.
An inactive status invalidates cached ACTIVE evidence even when another error
is returned. A returned transient error is INDETERMINATE, never verified-ACTIVE.

| Exception | When It's Raised |
|-----------|-----------------|
| `ParseError` | TXT record has invalid syntax (malformed tags, duplicates) |
| `ValidationError` | Record parses but violates semantic rules (e.g. malformed `gi`) |
| `VerificationError` | Live verification step failed (DNS, JWKS, signature, status) |
| `ArgumentError` | Invalid argument passed to an SDK method |

## Next Steps

- **[API Reference](reference/overview.md)** — generated documentation for every public class, function, and exception
- **[examples/](../examples/)** — Runnable example scripts
- **[README](../README.md)** — Installation, SDK usage, architecture overview, and configuration reference
