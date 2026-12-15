# Upgrade the Python SDK from 0.39.1 to 0.40.0

Check pinned profiles, Live registration and OIDC verification before upgrading.
Do not create a new identity or signing key to clear an upgrade error.

## Before changing the dependency

1. Record the identity ID, domain, registry URL, current verified public JWK
   and its RFC 7638 SHA-256 thumbprint. Record the entity and operational
   keys separately. Confirm that the current deployment can sign and verify.
2. Stop new registrations and rotations. Finish pending work with 0.39.1.
   If the outcome is unknown, reconcile authenticated registry status and
   verified log history first. Do not start another operation.
3. Stop writers. Keep the previous build, configuration and dependency pins.
   Back up the private key store using its protected backup mechanism, the
   provider's active, pending and retained references, recovery documents,
   signed request bytes, idempotency keys and trusted checkpoints together.
   A public JWK or KMS reference cannot restore a deleted private key.
   Keep KMS keys accessible and check permissions for the rollout identity.

## AWS KMS

Python already uses public thumbprints. Keep the KMS references in
`AwsKmsKeyState` unchanged. If another SDK signs for the same identity,
check its public `kid` against the verified publication before switching.
Do not replace a KMS reference with a thumbprint.

## Update configuration and callers

### Log trust

In deployment JSON, replace the single `logTrust.profile` member with
`logTrust.profiles`, a nonempty array containing the same complete document.
`DNSID_LOG_TRUST_PROFILE_FILE` still points to one document.
Change `LogTrust(profile=p)` to `LogTrust(profiles=[p])` and `trust_profile=p` to `trust_profiles=[p]`. Use `additional_profiles` for additions to managed trust.

Validate the catalog before deployment. Each selector and checkpoint origin
must be unique. Use witness cosignature keys (type `0x04`) from a trusted
source, distinct from log keys. Do not weaken the quorum to make a policy load.

Keep pinned or managed trust in its existing checkpoint namespace. Discovery
is opt-in and lets the advertised endpoint choose trust roots. Do not enable
it to bypass a configuration error. If you use discovery, isolate its store,
persist `TrustedCheckpoint.discovery_scope`, and enforce a finite origin limit atomically.
For a store migration, stop all writers and copy every checkpoint, scope and
admission count. Recover missing discovery scope only from independent prior
configuration. If unavailable, stop. Never clear checkpoints to make verification
pass. See [checkpoint recovery](docs/security.md).

### Registry and issuance

Remove uses of `submit_challenge_signature`, `submit_live_proof`, `reissue_live_proof`, their async variants and the Live challenge/proof models.
An existing registered identity does not need another create call.

- For new Live registrations, call `register_live_agent` with a public Ed25519
  JWK (`alg: EdDSA`, thumbprint `kid`). Save the exact name, complete input
  and registration idempotency key before sending. A keyed 201/202 must
  echo the key. A named 200 can identify an existing agent without an echo.
  Check the name, key, ID and domain against local records. Never retry an
  uncertain unkeyed creation automatically.
- Read authenticated status. On hosted v1 Live, countersign ISSUANCE at
  `VERIFIED`; at `READY`, recover the accepted entry. On v2, countersign
  during `PROVISIONING`, before DNS publication.
- A creation response can include prepared bytes. Validate the entry,
  log reference and key bindings before signing. Keep the issuance
  idempotency key separate from the creation key. Retry only the same
  signed bytes with their original key. Confirm public DNS, HTTPS and
  logged `ACTIVE` state before signing application traffic.

### OIDC

`verify_oidc_token` now rejects tokens with any `cnf` claim. For unbound
tokens, keep the Bearer flow. For DPoP-bound access tokens, opt in at the
HTTPS token endpoint and use a resource verifier that authenticates the
access token, checks the proof against `cnf.jkt` and rejects replay.
Do not strip `cnf` or accept a bound token as Bearer.

### Foundry

Foundry is excluded from the published Python packages.
For source checkouts, Foundry defaults to managed trust when neither a trust
selection nor a log registry is supplied. Keep the original explicit trust
or injected registry. Reopen with the same account, exact name, key source
and store. Old `proof-pending` operations continue without a nonce exchange.
If a saved profile or key binding fails to reopen, keep the previous checkout
and original state. Do not edit the recovery document. Before using `rotate()`,
stop other signers and ensure the provider can restore pending and retained
keys after restart. After an interruption, reopen with `create()` using the original name and
call `rotate()` again. Do not generate another pending key.

## Install and verify

After release, update a staging build first:

```sh
python -m pip install 'dnsid==0.40.0'
```

Keep your existing extras, for example `dnsid[aws]==0.40.0`. Update the project lockfile and run `python -m pip check` and your application tests.

Reopen an existing identity without registering or rotating. Check the ID,
domain, public key, `kid` and checkpoint continuity. Sign a test message
and verify it against the published key. Restart and repeat before rolling
out to the remaining signers.

If checks fail, stop the rollout. If no remote or durable state changed,
restore the previous build and matching configuration. If a publication,
rotation or checkpoint advanced, preserve the newest state and reconcile it
before resuming. Do not overwrite it with a stale backup or run old and new
writers together.
