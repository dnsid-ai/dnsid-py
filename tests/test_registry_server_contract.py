"""Wire interoperability not established by mock or shared compliance tests."""

import asyncio
import datetime

import pytest

from dnsid import AgentRegistrationInput, ListAgentsOptions, LocalKeyProvider, RegistryClient
from dnsid.exceptions import RegistryRequestError, VerificationError
from tests._registry_server import registry_server


@pytest.mark.parametrize("api", ["v1", "v2"])
@pytest.mark.parametrize("asynchronous", [False, True])
def test_registration_replay_listing_and_wrong_api(tmp_path, api, asynchronous):
    with registry_server(tmp_path, api) as server:
        async def run():
            async with RegistryClient(server.url, api=api) as client:
                async def call(name, *args, **kwargs):
                    if asynchronous:
                        return await getattr(client, "async_" + name)(*args, **kwargs)
                    return getattr(client, name)(*args, **kwargs)

                expected = {}
                for name in ("alpha", "bravo", "charlie"):
                    domain = f"{name}.test" if api == "v2" else f"{name}.dev.dnsid.test"
                    request = AgentRegistrationInput(
                        domain=domain, name=name, public_key_jwk=LocalKeyProvider.generate().signing_key(),
                    )
                    kwargs = {"idempotency_key": name} if api == "v1" else {}
                    created = await call("register_agent", request, **kwargs)
                    replay = await call("register_agent", request, **kwargs)
                    assert replay.id == created.id
                    assert replay.publication_config == created.publication_config
                    assert replay.registry_url == server.url and replay.registry_api == api
                    assert replay.publication_config.log_ref.endswith("#" + replay.id)
                    assert (await call("get_registration", domain)).id == created.id
                    expected[created.id] = domain
                    if api == "v2":
                        request.public_key_jwk = LocalKeyProvider.generate().signing_key()
                        with pytest.raises(VerificationError):
                            await call("register_agent", request)

                # Omitted options must use server defaults, not a synthetic SDK limit.
                default = await call("list_agents")
                assert {row.id: row.domain for row in default.agents} == expected
                seen, cursors, cursor = {}, set(), ""
                while True:
                    page = await call("list_agents", ListAgentsOptions(limit=1, cursor=cursor))
                    assert len(page.agents) == 1
                    row = page.agents[0]
                    assert row.id not in seen and row.status in {"VERIFIED", "PROVISIONING"}
                    assert isinstance(row.created_at, datetime.datetime) and row.created_at.tzinfo
                    seen[row.id] = row.domain
                    cursor = page.next_cursor
                    if not cursor:
                        break
                    assert cursor not in cursors
                    cursors.add(cursor)
                assert seen == expected
                if api == "v2":
                    removed = next(iter(expected))
                    domain = expected.pop(removed)
                    await call("cancel_agent", domain, removed)
                    # Retrying a confirmed deletion is done, not a new lifecycle write.
                    await call("cancel_agent", domain, removed)
                    replacement = await call("register_agent", AgentRegistrationInput(
                        domain=domain, public_key_jwk=LocalKeyProvider.generate().signing_key(),
                    ))
                    assert replacement.id != removed
                    expected[replacement.id] = domain
                    page = await call("list_agents")
                    assert {row.id: row.domain for row in page.agents} == expected
                    with pytest.raises(RegistryRequestError) as conflict:
                        await call("cancel_agent", domain, removed)
                    assert conflict.value.registration_replaced

            # Wrong API selection fails; no requests are retried on the other prefix.
            async with RegistryClient(server.url, api="v1" if api == "v2" else "v2") as wrong:
                if asynchronous:
                    with pytest.raises(RegistryRequestError):
                        await wrong.async_list_agents()
                else:
                    with pytest.raises(RegistryRequestError):
                        wrong.list_agents()

        asyncio.run(run())
