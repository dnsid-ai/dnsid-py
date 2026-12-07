"""Real-server workflow check; setup and the pinned server are in COMPATIBILITY.md.

The server writes actual zone files. Injected testnet fetchers forward advertised
HTTPS resources to its loopback HTTP listener with the original Host header.
This checks protocol evidence and API behavior, not TLS or DNS transport.
"""

import copy
import os

import pytest

from dnsid import (
    AgentRegistrationInput,
    DnsidConfig,
    IdentityConfig,
    IdentityManager,
    IdentityManagerDependencies,
    LocalKeyProvider,
    RegistryClient,
    RegistryRevocationReason,
)
from dnsid.c2sp_tlog import (
    begin_managed_issuance,
    complete_managed_issuance,
    resume_managed_issuance,
)
from dnsid.exceptions import RegistryRequestError
from tests._registry_server import IssuanceStore, registry_server, until

pytestmark = pytest.mark.skipif(not os.environ.get("DNSID_SERVER_BIN"), reason="real server opt-in")


def test_real_server_registration_issuance_rotation_and_lifecycle(tmp_path):
    with registry_server(tmp_path, "v2") as server:
        url, evidence, entity, logs = server.url, server.evidence, server.entity, server.logs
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
