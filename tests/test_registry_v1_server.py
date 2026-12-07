"""Production v1 handlers: run unchanged against the pre-registry SDK as a baseline."""

import asyncio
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
from dnsid._crypto import verify_signature
from dnsid.c2sp_tlog import (
    begin_managed_issuance,
    complete_managed_issuance,
    resume_managed_issuance,
)
from tests._registry_server import IssuanceStore, registry_server, until


@pytest.mark.parametrize("selection", [None, "v1"])
def test_v1_registration_issuance_rotation_and_lifecycle(tmp_path, selection):
    if selection and os.environ.get("DNSID_PRE_REGISTRY_BASELINE"):
        pytest.skip("pre-registry SDK has no API selector")
    with registry_server(tmp_path, "v1") as server:
        with RegistryClient(server.url, **({"api": selection} if selection else {})) as registry:
            provider, store = LocalKeyProvider.generate(), IssuanceStore()
            registration = registry.register_agent(
                AgentRegistrationInput(domain="sdk.dev.dnsid.test", public_key_jwk=provider.signing_key())
            )
            assert registration.id and registration.registry_url == server.url
            publication = registration.publication_config
            assert publication.log_ref.endswith("#" + registration.id)
            args = dict(
                domain=registration.domain,
                log_reference=publication.log_ref,
                entity_public_key=server.entity,
                key_provider=provider,
                registry_client=registry,
                store=store,
                set_activation_blocked=lambda value: None,
            )
            state = begin_managed_issuance(
                **args, governance_id=publication.governance_id, idempotency_key="issuance"
            )
            saved_bytes = state.entry_bytes
            state = until(lambda: resume_managed_issuance(**args), lambda s: s.submission.accepted)
            assert state.entry_bytes == saved_bytes
            with IdentityManager(
                DnsidConfig(identity=IdentityConfig(
                    domain=registration.domain,
                    governance_id=publication.governance_id,
                    log_ref=publication.log_ref,
                    status_url=publication.status_url,
                    ek_url=publication.ek_url,
                    ku_url=publication.ku_url,
                )),
                provider,
                deps=IdentityManagerDependencies(
                    dns_resolver=server.evidence, https_fetcher=server.evidence,
                    log_registry=server.logs,
                ),
            ) as manager:
                manager.await_registry_managed_publication(registry, timeout=30, interval=0.1)
                assert registry.get_agent_status(registration.domain).registry_status == "READY"
                observed = manager.verify_local_publication()
                assert verify_signature(
                    observed.jwks.keys[0].to_dict(), b"sdk-v1", provider.sign(b"sdk-v1")
                )
                complete_managed_issuance(registration.domain, store, lambda value: None)
                saved, paused = [], []
                hooks = dict(
                    persist_rotation=lambda state: saved.append(copy.deepcopy(state)),
                    set_application_signing_paused=paused.append,
                )
                rotation = manager.rotate_operational_key(registry, idempotency_key="rotation", **hooks)
                original = rotation.entry_bytes
                rotation = until(
                    lambda: manager.resume_key_rotation(registry, saved[-1], **hooks),
                    lambda r: r.activated,
                )
                assert rotation.entry_bytes == original and not paused[-1]
                assert provider.signing_key().kid == rotation.new_kid
                observed = manager.verify_local_publication()
                assert verify_signature(
                    observed.jwks.keys[0].to_dict(), b"rotated-v1", provider.sign(b"rotated-v1")
                )
                assert registry.retire_agent(registration.domain, registration.id).state == "RETIRED"
                # An immutable-ID retry must not append another lifecycle event.
                reader = server.logs.new_reader(publication.log_ref)
                history = reader._load_complete_history(registration.domain).current_stream_events
                assert sum(entry.data == original for entry in history) == 1
                assert len(history) == 3  # ISSUANCE, KEY_ROTATION, RETIREMENT.
                assert registry.retire_agent(registration.domain, registration.id).state == "RETIRED"
                assert len(reader._load_complete_history(registration.domain).current_stream_events) == 3

            # Native async calls use a separate client and an isolated registration.
            async def async_lifecycle():
                async with RegistryClient(server.url, **({"api": selection} if selection else {})) as client:
                    created = await client.async_register_agent(AgentRegistrationInput(
                        domain="async.dev.dnsid.test", public_key_jwk=LocalKeyProvider.generate().signing_key(),
                    ))
                    assert (await client.async_get_registration(created.domain)).id == created.id
                    assert (await client.async_get_agent_status(created.domain)).registry_status == "VERIFIED"
                    cancelled = await client.async_cancel_agent(created.domain)
                    assert cancelled.id == created.id

            asyncio.run(async_lifecycle())
            revoked = registry.register_agent(AgentRegistrationInput(
                domain="revoke.dev.dnsid.test", public_key_jwk=LocalKeyProvider.generate().signing_key(),
            ))
            assert registry.revoke_agent(
                revoked.domain, revoked.id, RegistryRevocationReason.KEY_COMPROMISE,
            ).state == "REVOKED"
