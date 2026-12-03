"""Real-server workflow check: DNSID_SERVER_BIN=~/server/bin/dnsid-server pytest -q ...

The server writes actual zone files. Injected testnet fetchers forward advertised
HTTPS resources to its loopback HTTP listener with the original Host header.
This checks protocol evidence and API behavior, not TLS or DNS transport.
"""

import copy
import datetime
import os
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import dns.zone
import httpx
import pytest

from dnsid import (
    JWK,
    AgentRegistrationInput,
    DnsidConfig,
    IdentityConfig,
    IdentityManager,
    IdentityManagerDependencies,
    LocalKeyProvider,
    LogRegistry,
    RegistryClient,
    RegistryRevocationReason,
    TLSCertificate,
    TXTRecord,
)
from dnsid.c2sp_tlog import (
    C2spTlogReader,
    C2spTlogReaderOptions,
    begin_managed_issuance,
    complete_managed_issuance,
    resume_managed_issuance,
)
from dnsid.c2sp_tlog.policy import parse_c2sp_policy_file
from dnsid.enums import DNSSECState
from dnsid.exceptions import RegistryRequestError

pytestmark = pytest.mark.skipif(not os.environ.get("DNSID_SERVER_BIN"), reason="real server opt-in")


class IssuanceStore:
    def __init__(self):
        self.state = None

    def create_managed_issuance(self, state):
        if self.state is not None:
            return copy.deepcopy(self.state)
        self.persist_managed_issuance(state)

    def persist_managed_issuance(self, state):
        self.state = copy.deepcopy(state)

    def load_managed_issuance(self, domain):
        return copy.deepcopy(self.state)


class LocalEvidence:
    def __init__(self, url, directory):
        self.url, self.directory = url, directory
        self.http = httpx.Client(timeout=10, trust_env=False)

    def fetch_bounded(self, url, max_bytes):
        parsed = urlsplit(url)
        assert parsed.scheme == "https" and parsed.hostname.endswith(".test")
        with self.http.stream(
            "GET", self.url + parsed.path, headers={"Host": parsed.netloc}
        ) as resp:
            resp.raise_for_status()
            result = bytearray()
            for chunk in resp.iter_bytes():
                result.extend(chunk)
                assert len(result) <= max_bytes
            return bytes(result)

    def fetch_strict_json(self, url, allowed_host=None, domain_boundary=False, *, revalidate=False):
        import json

        return json.loads(self.fetch_bounded(url, 1024 * 1024)), TLSCertificate(
            not_after=datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1),
            san_dns_names=[urlsplit(url).hostname],
        )

    def fetch_txt(self, name):
        zone = dns.zone.from_file(self.directory / "zones/db.test", origin="test.")
        rdataset = zone.get_rdataset(name + ".", "TXT")
        records = [TXTRecord(list(record.strings), rdataset.ttl) for record in rdataset or []]
        return records, DNSSECState.UNKNOWN


def until(action, predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        result = action()
        if predicate(result):
            return result
        assert time.monotonic() < deadline, result
        time.sleep(0.1)


def test_real_server_registration_issuance_rotation_and_lifecycle(tmp_path):
    binary = Path(os.environ["DNSID_SERVER_BIN"]).expanduser().resolve()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    config = tmp_path / "server.yaml"
    config.write_text(
        f"listen: 127.0.0.1:{port}\ndata: {tmp_path}\nzone: test\nentity: registry.test\n"
        "external_url: https://registry.test\nauth:\n  name: anonymous\n"
        "dns:\n  name: zonefile\ntlog:\n  name: tessera\n  config:\n    scope: testnet\n"
        "resume_interval: 100ms\n"
    )
    with (tmp_path / "server.log").open("w") as log:
        process = subprocess.Popen(  # noqa: S603 - caller-selected local test binary
            [str(binary), "serve", "--config", str(config)],
            stdout=log,
            stderr=log,
        )
        evidence = LocalEvidence(url, tmp_path)
        try:

            def healthy():
                assert process.poll() is None, (tmp_path / "server.log").read_text()
                try:
                    return evidence.http.get(url + "/health").status_code == 200
                except httpx.ConnectError:
                    return False

            until(healthy, bool)
            assert evidence.http.get(url + "/openapi.json").json()["info"]["version"] == "0.3.0"
            policy = parse_c2sp_policy_file(
                evidence.fetch_bounded("https://registry.test/tlog/dnsid-policy", 65536).decode(),
            )
            entity = JWK.from_dict(
                evidence.fetch_strict_json(
                    "https://registry.test/.well-known/dnsid/entity.jwks",
                )[0]["keys"][0]
            )
            options = C2spTlogReaderOptions(
                policy=policy,
                transport=evidence,
                entity_key=entity,
                checkpoint_freshness_ms=300000,
            )
            logs = LogRegistry()
            logs.register("c2sp-tlog", lambda lr: C2spTlogReader(lr, options))
            with RegistryClient(url, api="v2") as registry:

                def issue(name):
                    provider, store = LocalKeyProvider.generate(), IssuanceStore()
                    registration = registry.register_agent(
                        AgentRegistrationInput(
                            domain=f"{name}.test",
                            public_key_jwk=provider.signing_key(),
                            name=name,
                        )
                    )
                    publication = registration.publication_config
                    args = dict(
                        domain=registration.domain,
                        log_reference=publication.log_ref,
                        entity_public_key=entity,
                        key_provider=provider,
                        registry_client=registry,
                        log_registry=logs,
                        store=store,
                        set_activation_blocked=lambda value: None,
                    )
                    state = begin_managed_issuance(
                        **args,
                        governance_id=publication.governance_id,
                        idempotency_key="issuance",
                    )
                    assert state.registry_url == url and state.registry_api == "v2"
                    assert state.submission.state in {"submitting", "accepted"}
                    saved_bytes = state.entry_bytes
                    state = until(
                        lambda: resume_managed_issuance(**args), lambda s: s.submission.accepted
                    )
                    assert state.entry_bytes == saved_bytes
                    identity = IdentityConfig(
                        domain=registration.domain,
                        governance_id=publication.governance_id,
                        log_ref=publication.log_ref,
                        status_url=publication.status_url,
                        ek_url=publication.ek_url,
                        ku_url=publication.ku_url,
                    )
                    manager = IdentityManager(
                        DnsidConfig(identity=identity),
                        provider,
                        deps=IdentityManagerDependencies(
                            dns_resolver=evidence,
                            https_fetcher=evidence,
                            log_registry=logs,
                        ),
                    )
                    manager.await_registry_managed_publication(registry, timeout=30, interval=0.1)
                    complete_managed_issuance(registration.domain, store, lambda value: None)
                    return registration, provider, manager

                registration, provider, manager = issue("sdk-rotate")
                persisted, paused = [], []
                hooks = dict(
                    persist_rotation=lambda state: persisted.append(copy.deepcopy(state)),
                    set_application_signing_paused=paused.append,
                )
                rotation = manager.rotate_operational_key(
                    registry, idempotency_key="rotation", **hooks
                )
                original_bytes = rotation.entry_bytes
                rotation = until(
                    lambda: manager.resume_key_rotation(registry, persisted[-1], **hooks),
                    lambda state: state.activated,
                )
                assert rotation.entry_bytes == original_bytes
                assert rotation.registry_api == "v2" and rotation.registry_url == url
                assert provider.signing_key().kid == rotation.new_kid and paused[-1] is False
                reader = logs.new_reader(registration.publication_config.log_ref)
                retired = registry.retire_agent(registration.domain, registration.id)
                assert retired.state == "RETIRED"
                until(
                    lambda: registry.get_registration(registration.domain),
                    lambda r: not r.raw["pending_entries"],
                )
                # A later lifecycle head requires verified exact-byte history, not a repost.
                recovered = registry.submit_prepared_event(
                    registration.domain,
                    original_bytes,
                    "rotation",
                    search=lambda data: reader.confirm_submission(registration.domain, data),
                )
                assert recovered.accepted and recovered.entry_hash == rotation.entry_hash
                manager.close()

                replacement = registry.register_agent(
                    AgentRegistrationInput(
                        domain=registration.domain,
                        public_key_jwk=LocalKeyProvider.generate().signing_key(),
                    )
                )
                assert replacement.id != registration.id
                assert registry.submit_prepared_event(
                    registration.domain,
                    original_bytes,
                    "rotation",
                    search=lambda data: reader.confirm_submission(registration.domain, data),
                ).accepted
                with pytest.raises(RegistryRequestError) as conflict:
                    registry.retire_agent(registration.domain, registration.id)
                assert conflict.value.registration_replaced
                assert registry.cancel_agent(replacement.domain, replacement.id).state == "PROVISIONING"
                # The cancel deleted the replacement, so the name holds the earlier registration.
                with pytest.raises(RegistryRequestError) as gone:
                    registry.cancel_agent(replacement.domain, replacement.id)
                assert gone.value.registration_replaced
                earlier = registry.get_registration(replacement.domain)
                assert earlier.id == registration.id and earlier.protocol_status.state == "RETIRED"

                revoked, _, manager = issue("sdk-revoke")
                assert (
                    registry.revoke_agent(
                        revoked.domain,
                        revoked.id,
                        RegistryRevocationReason.KEY_COMPROMISE,
                    ).state
                    == "REVOKED"
                )
                observed = registry.get_registration(revoked.domain)
                assert observed.protocol_status.revocation_reason == "keyCompromise"
                manager.close()
        finally:
            evidence.http.close()
            process.terminate()
            process.wait(timeout=15)
