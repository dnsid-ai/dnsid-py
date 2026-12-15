---
title: "Python: DPoP profile"
description: "RFC 9449 proof creation, verification and resource requests (dnsid.dpop)."
---

<!-- GENERATED FILE — do not edit. Regenerate with `python scripts/gen_docs.py` in dnsid-ai/dnsid-py. -->

> Application profiles are **not part of the core DNSid protocol** — they are optional application-layer integrations built on top of it.

## `DPoPPolicy`

```python
from dnsid import DPoPPolicy
```

Local limits and checks. Callbacks return True or an exclusive Unix deadline.

Defaults: ES256 and EdDSA, 120 seconds maximum age, 30 seconds future
skew, 5 seconds replay grace, 8192 proof bytes and 128 UTF-8 jti bytes.
The before check sees untrusted data on both creation and receipt. The after
check must finish all trust and content checks before replay insertion.
Set raw_path to preserve dot segments and percent escapes byte for byte.
Extension allowlists apply to creation; use before_signature for closed schemas.

## `DPoPProof`

```python
from dnsid import DPoPProof
```

Read-only protected header, claims and original embedded public key.

## `DPoPRequest`

```python
from dnsid import DPoPRequest
```

*Bases:* `VerifiedDPoPProof`

Signed proof and trusted request context for checks before replay commitment.

## `DPoPResourceState`

```python
from dnsid import DPoPResourceState
```

Keep the latest nonce and algorithms separately for each resource server.

## `DPoPTokenEvidence`

```python
from dnsid import DPoPTokenEvidence
```

Authenticated cnf.jkt and exclusive Unix expiry for the exact validated access token.

## `VerifiedDPoPProof`

```python
from dnsid import VerifiedDPoPProof
```

*Bases:* `DPoPProof`

Proof of possession and SHA-256 key thumbprint, not an authorization decision.

## `create_dpop_proof`

```python
from dnsid import create_dpop_proof
```

```python
create_dpop_proof(*, purpose: Purpose, method: str, uri: str, key_provider: KeyProvider, access_token: str | None = None, expected_jkt: str | None = None, nonce: str | None = None, advertised_algorithms: tuple[str, ...] | None = None, policy: DPoPPolicy = DPoPPolicy(), extra_headers: Fields | None = None, extra_claims: Fields | None = None) -> str
```

Sign a fresh proof. Pin expected_jkt to the thumbprint stored with a credential.

Select standalone, token-endpoint or protected-resource from trusted configuration.
Only protected-resource requires and accepts access_token. Supply the actual HTTP
method and external HTTPS URI, including the original path. The proof excludes
query, fragment and body. Use a dedicated persistent signing key.

## `verify_dpop_proof`

```python
from dnsid import verify_dpop_proof
```

```python
verify_dpop_proof(*, purpose: Purpose, method: str, uri: str, headers: Iterable[tuple[str, str]], check_and_record: Callable[[str, float], bool], validate_token: Callable[[str], DPoPTokenEvidence] | None = None, expected_nonce: str | Callable[[str], Check] | None = None, policy: DPoPPolicy = DPoPPolicy()) -> VerifiedDPoPProof
```

Verify uncombined header lines against the trusted external HTTPS request URI.

Select the same purpose as on creation. Never infer it from untrusted
fields or fall back to standalone after a failed token check.
Supply expected_nonce once issued. The token validator must authenticate the
exact token, issuer, audience, activity, expiry and permissions. Scope the
atomic insert-if-absent callback to the protection space across all replicas.
Retain entries through the supplied Unix timestamp. Return False on conflict
or capacity. Bound all synchronous dependencies with remaining_seconds().

## `attach_dpop_proof`

```python
from dnsid import attach_dpop_proof
```

```python
attach_dpop_proof(request: httpx.Request, *, key_provider: KeyProvider, access_token: str, expected_jkt: str, state: DPoPResourceState | None = None, policy: DPoPPolicy = DPoPPolicy(), extra_headers: Fields | None = None, extra_claims: Fields | None = None) -> httpx.Request
```

Attach credentials in place after client.build_request applies default headers.

Send once with client.send(request, auth=None, follow_redirects=False).
Never send the same prepared request again, even after a nonce challenge.

## `read_dpop_nonce`

```python
from dnsid import read_dpop_nonce
```

```python
read_dpop_nonce(headers: httpx.Headers) -> str | None
```

Read one challenge or success nonce, rejecting repeated or combined fields.

## `read_dpop_resource_response`

```python
from dnsid import read_dpop_resource_response
```

```python
read_dpop_resource_response(response: httpx.Response, previous: DPoPResourceState | None = None) -> DPoPResourceState
```

Capture a success nonce or a 401 DPoP challenge without retrying the request.
