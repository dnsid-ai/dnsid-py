# Registry issuance with v1 and v2

One program registers an Ed25519 operational key, countersigns ISSUANCE, submits
it, and verifies the exact logged bytes and both lifecycle signatures.
Use an unused FQDN for each new run. The registration remains on the server.

[main.py](main.py) registers the agent with the selected API:

```python
if args.api == "v1":
    request.managed = True
    agent = registry.register_agent(request, idempotency_key=f"create-{key.kid}")
else:
    agent = registry.register_agent(request)
```

The example validates the decoded `issuance_entry` before countersigning.
On v1 it uses the returned `issuance_idempotency_key` when present, separate
from the creation key. If the entry is absent, it calls `prepare_issuance`.
On v2 the entry is required at creation. Submit it during `PROVISIONING`;
DNS publication follows submission.

## Run v2

Start the new server in a separate terminal:

```sh
cd ~/server
go run ./cmd/dnsid-server serve --listen 127.0.0.1:8080
```

From this SDK checkout, with Python 3.11 or later:

```sh
uv sync
uv run python examples/registry-issuance/main.py \
  --api v2 --registry http://127.0.0.1:8080 --domain example.test
```

The server's no-file profile manages `test`, accepts anonymous loopback requests,
and keeps state in memory. Its DNS records do not resolve on the public Internet.

## Run v1

Start the original local registry:

```sh
dnsid local up --zone dev.dnsid.test
```

From this SDK checkout:

```sh
uv run python examples/registry-issuance/main.py \
  --api v1 --registry http://127.0.0.1:7755 --domain example.dev.dnsid.test
```

Change the FQDN if your registry manages a different zone. Set `DNSID_API_KEY`
if either local server requires a bearer token.

A successful run prints the saved-files directory, domain, stream ID, and:

```text
issuance inclusion and both signatures verified: c2sp-tlog:...@...
```

## API differences

| Area | v1 | v2 |
|---|---|---|
| Client | `RegistryClient(url, api="v1")`; SDK default | Explicit `RegistryClient(url, api="v2")` |
| Prefix | `/api/v1` | `/v2` |
| Registration | This example sets `managed=True` and a creation key | Always registry-managed; no creation key |
| Wire fields | `domain`, `public_key`, optional legacy selectors | `fqdn`, `public_key`, optional name and capabilities URL |
| Preparation | Create response or keyed `GET /agent/{fqdn}/tlog/issuance/prepare` | Create response |
| Submission | Keyed `POST /agent/{fqdn}/tlog/events` | Unkeyed `POST /agent/{fqdn}/events`; SDK reads status first |
| Completed status | `READY` | `ACTIVE` |

On v2, this example omits `idempotency_key` from preparation and submission.
Those low-level methods, rotation preparation, and their async variants ignore
any supplied key without validation or transmission. v1 requires a valid key.
Managed issuance and rotation retain the existing idempotency_key and exact
signed bytes for recovery on both APIs. v2 uses this key only as the local
recovery identifier and never sends it. No additional operation-identifier field
is required.

V2 requires an explicit FQDN. It rejects v1 governance/root/zone/tier/environment
selectors, metadata, and creation idempotency keys. Creation replay applies only
before issuance submission, with matching request fields and no pending entries.
Changing `--api` does not transfer an identity to another server.

Save the immutable registration `id` and publication configuration. On v2, the
ID is the lifecycle `stream_id`; a later registration can reuse the FQDN.
Pass the saved ID to v2 cancel, revoke, and retire calls.

V2 does not support client-controlled signature publication, unregister,
Live/proof, onboarding, remote domain verification, Foundry, or an OIDC issuer.
See [registry management APIs](../../COMPATIBILITY.md#registry-management-apis)
for the full contract and recovery requirements.

## Saved files and limits

By default, the program retains a private temporary directory. Use
`--state /path/to/new-directory` for a location outside temporary storage.
The parent must exist; the directory itself must not. Existing directories are
never reused.

The directory contains `keys.json` and its lock file, `registration.json`, the
exact countersigned `issuance.json`, and, after acceptance, `submission.json`.
The program saves the signed entry before submission. Keep these files private.
On POSIX systems, writes sync the file and its directory; on Windows, only the
file is synced.

This is a single-run example, with no restart or uncertain-outcome recovery.
It polls known queued submissions and log inclusion for up to two minutes,
plus in-flight request time. After an error, retain the files and reconcile the
existing registration before retrying. Do not start with a new key or prepare
another issuance for an uncertain submission. Production recovery should use
`begin_managed_issuance` and `resume_managed_issuance` with a durable store and
a proof-verifying log registry bound to the saved stream, API, and registry URL.

[local.py](local.py) routes public-document and log GET requests to the selected
HTTP loopback IP while preserving Host. It strips credentials and cookies,
refuses redirects, and bounds response sizes. This development-only routing
avoids local DNS/TLS setup. The selected server supplies the initial entity key
and log policy; checkpoint trust lasts only for this run. Production needs
independently trusted keys and policy, normal HTTPS transport, and durable
checkpoint storage. This example uses the low-level reader, whose injected
transport is caller-controlled. The local server can advertise a `public` log
reference, but this HTTP routing and server-supplied trust do not establish
production public-log trust. The safe verification factory still requires
HTTPS and the complete resource-fetch security capabilities.

Verified issuance does not establish application readiness. This example does
not verify public DNS or JWKS/status publication, enable application signing,
or call `complete_managed_issuance`.
