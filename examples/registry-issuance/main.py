"""Register a local identity through v1 or v2 and verify its countersigned issuance."""

import argparse
import base64
import json
import os
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

import httpx
from local import LocalDocuments

from dnsid import JWK, AgentRegistrationInput, LocalKeyProvider, RegistryClient
from dnsid.c2sp_tlog import (
    C2spSignerRole,
    C2spTlogReader,
    C2spTlogReaderOptions,
    C2spVerificationContext,
    entry_bytes,
    parse_c2sp_policy_file,
    parse_c2sp_tlog_lr,
    parse_prepared_issuance,
    sign_prepared_event,
)
from dnsid.exceptions import VerificationError


def run(args: argparse.Namespace) -> None:
    with (
        RegistryClient(args.registry, api=args.api, api_key=os.getenv("DNSID_API_KEY")) as registry,
        httpx.Client(timeout=15, follow_redirects=False, trust_env=False) as http,
    ):
        public = LocalDocuments(registry.registry_url, http)
        if args.state is None:
            state = Path(tempfile.mkdtemp(prefix="dnsid-issuance-"))
        else:
            state = args.state.resolve()
            state.mkdir(mode=0o700)  # Refuse to reuse files from an earlier registration.
        print(f"saved files (retain even after errors): {state}")
        provider = LocalKeyProvider.load(state / "keys.json", create_if_missing=True)
        key = provider.signing_key()
        request = AgentRegistrationInput(
            domain=args.domain, name="Python issuance example", public_key_jwk=key,
        )

        if args.api == "v1":
            request.managed = True
            agent = registry.register_agent(request, idempotency_key=f"create-{key.kid}")
        else:
            # V2 is always registry-managed and accepts no creation idempotency key.
            agent = registry.register_agent(request)

        issuance_key = agent.issuance_idempotency_key or f"issuance-{key.kid}"
        save_json(state / "registration.json", {
            "registry": asdict(registry.registry_config),
            "agent": {**asdict(agent), "issuance_entry": base64.b64encode(agent.issuance_entry).decode()},
            "issuance_key": issuance_key,
        })
        domain = agent.domain
        print(f"agent: {domain} stream ID: {agent.id}")
        publication = agent.publication_config
        if publication is None:
            raise ValueError("registration has no publication configuration")
        reference = parse_c2sp_tlog_lr(publication.log_ref)
        if not agent.id or reference.stream_id != agent.id:
            raise ValueError("registration does not match the returned stream")
        # Bootstrap trust from the selected local server, not independent production roots.
        keys = json.loads(public.fetch_bounded(publication.ek_url, 1 << 20))["keys"]
        if len(keys) != 1:
            raise ValueError("example requires exactly one entity public key")
        entity = JWK.from_dict(keys[0])
        policy = parse_c2sp_policy_file(
            public.fetch_bounded(reference.log_prefix + "/dnsid-policy", 1 << 20).decode()
        )
        # shortcut: checkpoint trust lasts one run; use a durable store for production recovery.
        reader = C2spTlogReader(publication.log_ref, C2spTlogReaderOptions(
            policy=policy, transport=public, entity_key=entity, checkpoint_freshness_ms=600_000,
        ))
        context = C2spVerificationContext(
            fqdn=domain, gi=publication.governance_id, entity_key=entity, operational_key=key,
        )
        # V2 ignores transport keys; this low-level example omits them.
        transport_key = {"idempotency_key": issuance_key} if args.api == "v1" else {}
        # v2 supplies the preparation before publication. v1 may omit it.
        envelope = agent.issuance_entry or registry.prepare_issuance(domain, **transport_key).entry_bytes
        prepared = parse_prepared_issuance(envelope, context)
        if prepared.reference.lr != publication.log_ref:
            raise ValueError("prepared ISSUANCE names a different stream")
        prepared = sign_prepared_event(
            prepared, C2spSignerRole.OPERATIONAL_COUNTERSIGNATURE, provider, context,
        )
        entry = entry_bytes(prepared, context)
        save_file(state / "issuance.json", entry)

        # Follow known queued results only; stop on an uncertain outcome.
        deadline = time.monotonic() + 120
        while True:
            result = registry.submit_prepared_event(domain, entry, **transport_key)
            if result.accepted:
                break
            if result.state != "submitting":
                raise RuntimeError(f"submission stopped: {result.state} ({result.error_code})")
            wait(deadline)
        save_json(state / "submission.json", {
            "state": result.state, "entry_hash": result.entry_hash,
            "log_ref": str(result.log_ref), "index": result.index,
        })
        accepted = parse_c2sp_tlog_lr(str(result.log_ref))
        if (
            accepted.lr != publication.log_ref
            or result.index is None
            or accepted.entry_index != result.index
        ):
            raise ValueError("accepted submission returned an unexpected stream or index")

        # Acceptance is not inclusion. Verify the exact bytes and both lifecycle signatures.
        while True:
            try:
                proven = reader.confirm_submission(domain, entry)
            except VerificationError:
                # A checkpoint may not contain the accepted issuance yet.
                if time.monotonic() >= deadline:
                    raise
                wait(deadline)
                continue
            if proven is not None:
                if proven.log_ref != result.log_ref or proven.index != result.index:
                    raise ValueError("verified inclusion differs from the accepted submission")
                break
            wait(deadline)
        print(f"issuance inclusion and both signatures verified: {result.log_ref}")


def wait(deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out waiting for submission or log inclusion")
    time.sleep(min(1, remaining))


def save_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    if os.name == "posix":
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def save_json(path: Path, value: dict[str, object]) -> None:
    save_file(path, json.dumps(value, indent=2, default=str).encode())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", choices=("v1", "v2"), required=True)
    parser.add_argument("--registry", required=True, help="local HTTP loopback registry URL")
    parser.add_argument("--domain", required=True, help="unused FQDN in a server-managed zone")
    parser.add_argument("--state", type=Path, help="new private directory; default: keep a temporary one")
    run(parser.parse_args())


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(
            f"issuance: {error}\nRetain saved files and reconcile before retrying; do not start with a new key."
        ) from None
