"""Foundry is optional loader data, never core identity or acceptance policy."""

import json
from unittest.mock import Mock, patch

import pytest

from dnsid import (
    FoundryConfig,
    IdentityManagerDependencies,
    KeySource,
    LoadedConfig,
    LocalKeyProvider,
    LogTrust,
    RegistryConfig,
    TransportConfig,
    UnsupportedRegistry,
    construct_identity_manager,
    load_environment,
    load_file,
    merge_loaded_config,
)
from dnsid.exceptions import ArgumentError
from dnsid.foundry import FoundryError, KeyMissing, create
from dnsid.foundry import UnsupportedRegistry as FoundryUnsupportedRegistry
from tests.test_foundry import DOMAIN, GI, ORG, FoundryServer


def test_foundry_file_fields_are_partial_and_merge_individually(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"foundry": {"organizationId": ORG, "governanceId": GI}}))
    loaded = load_file(path)
    assert loaded.foundry == FoundryConfig(ORG, GI)
    assert loaded.dnsid.identity is None
    merged = merge_loaded_config(
        loaded, LoadedConfig(foundry=FoundryConfig(governance_id="other.example"))
    )
    assert merged.foundry == FoundryConfig(ORG, "other.example")
    assert loaded.foundry == FoundryConfig(ORG, GI)
    assert merge_loaded_config(loaded, LoadedConfig()).foundry == loaded.foundry
    assert merge_loaded_config(LoadedConfig(), LoadedConfig()).foundry == FoundryConfig()


@pytest.mark.parametrize(
    "foundry",
    [
        {"unknown": "x"},
        {"organizationId": 1},
        {"governanceId": []},
        {"organization_id": ORG},
        None,
    ],
)
def test_unknown_and_mistyped_foundry_file_members_rejected(tmp_path, foundry):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"foundry": foundry}))
    with pytest.raises(ArgumentError):
        load_file(path)


def test_foundry_empty_source_values_absent_and_no_new_environment_names(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"foundry":{"organizationId":"  ","governanceId":""}}')
    assert load_file(path).foundry == FoundryConfig()
    assert (
        load_environment(
            {
                "DNSID_FOUNDRY_ORGANIZATION_ID": ORG,
                "DNSID_FOUNDRY_GOVERNANCE_ID": GI,
                "DNSID_GOVERNANCE_ID": GI,
            }
        ).foundry
        == FoundryConfig()
    )


@pytest.mark.parametrize("variable", ["DNSID_DOMAIN", "DNSID_GOVERNANCE_ID"])
def test_foundry_rejects_ordinary_identity_environment_before_registry_calls(variable):
    registry = Mock()
    with patch.dict("os.environ", {variable: GI}, clear=True):
        with pytest.raises(ArgumentError, match="ordinary identity selectors"):
            create("invalid-config", registry_client=registry)
    assert not registry.mock_calls


@pytest.mark.parametrize("injected", [False, True])
def test_foundry_rejects_v2_before_key_provisioning_or_requests(injected):
    assert FoundryUnsupportedRegistry is UnsupportedRegistry
    registry = Mock(registry_config=RegistryConfig("http://127.0.0.1:18080", "v2"))
    config = LoadedConfig(registry=RegistryConfig("http://127.0.0.1:18080", "v2"))
    with pytest.raises(UnsupportedRegistry):
        create("name", config=config, registry_client=registry if injected else None)
    registry.assert_not_called()
    assert registry.method_calls == []


def test_core_construction_ignores_foundry_expectations():
    manager = construct_identity_manager(LoadedConfig(foundry=FoundryConfig(ORG, GI)))
    assert manager.config.identity is None
    assert manager.config.verification.trusted_entities is None
    manager.close()


def test_deployment_file_plus_environment_plus_code_reaches_same_workflow(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "foundry": {"governanceId": GI},
                "registry": {"registryUrl": FoundryServer._base_url},
            }
        )
    )
    loaded = merge_loaded_config(
        load_file(path), load_environment({"DNSID_REGISTRY_URL": FoundryServer._base_url})
    )
    loaded = merge_loaded_config(loaded, LoadedConfig(foundry=FoundryConfig(organization_id=ORG)))
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    deps = IdentityManagerDependencies(log_registry=server.logs)
    monkeypatch.setenv("DNSID_REGISTRY_URL", "https://wrong.example")
    from dnsid.foundry import FileFoundryStore

    with create(
        "from-file",
        config=loaded,
        api_key="explicit",
        key_provider=key,
        registry_client=server,
        deps=deps,
        store=FileFoundryStore(tmp_path / "state"),
    ) as identity:
        assert identity.domain == DOMAIN
    assert server.created[0][0].name == "from-file"


def test_one_argument_facade_loads_environment_and_separate_credential(tmp_path, monkeypatch):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    loaded = LoadedConfig(
        registry=RegistryConfig(server._base_url), log_trust=LogTrust(managed=True)
    )
    with (
        patch("dnsid.foundry._workflow.load_environment", return_value=loaded),
        patch(
            "dnsid.foundry._workflow._operational_key_provider",
            return_value=key,
        ),
        patch("dnsid.foundry._workflow.RegistryClient", return_value=server) as registry,
        patch(
            "dnsid.foundry._workflow._log_registry_from_trust",
            return_value=server.logs,
        ),
        patch("dnsid.foundry.store.Path.home", return_value=tmp_path),
    ):
        monkeypatch.setenv("DNSID_API_KEY", "  secret-from-environment  ")
        # The registry is facade-owned in this case.
        server.close = Mock()
        with create("one-call") as identity:
            assert identity.domain == DOMAIN
        registry.assert_called_once_with(
            server._base_url, api="", api_key="secret-from-environment",
            transport_config=TransportConfig()
        )
    documents = list((tmp_path / ".dnsid/foundry").glob("*.json"))
    assert len(documents) == 1 and "secret-from-environment" not in documents[0].read_text()


def test_injected_dependencies_ignore_displaced_sources(tmp_path):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    loaded = LoadedConfig(
        key_source=KeySource(
            provider="unavailable-provider", settings={"ignored": "not-a-reference"}
        ),
        log_trust=LogTrust(managed=False),
    )
    from dnsid.foundry import FileFoundryStore

    store = FileFoundryStore(tmp_path / "state")
    with create(
        "injected",
        config=loaded,
        key_provider=key,
        registry_client=server,
        store=store,
        deps=IdentityManagerDependencies(log_registry=server.logs),
    ):
        pass
    with store.lock((server._base_url, ORG, "injected")):
        document = store.load((server._base_url, ORG, "injected"))
    assert document["keySource"]["provider"] == "injected"
    assert "ignored" not in json.dumps(document) and "logTrust" not in document


def test_no_provider_or_trust_never_uses_sandbox(tmp_path):
    server = FoundryServer(LocalKeyProvider.generate())
    with pytest.raises(KeyMissing):
        create("missing", config=LoadedConfig(), registry_client=server)
    assert not server.created


@pytest.mark.parametrize("source", ["cli_directory", "key_ref"])
def test_missing_configured_key_fails_before_registry_calls(tmp_path, source):
    path = tmp_path / "missing"
    if source == "cli_directory":
        path.mkdir()
    config = LoadedConfig(key_source=KeySource(**{source: str(path)}))
    registry = Mock(registry_config=RegistryConfig("https://registry.example", "v1"))
    with (
        pytest.warns(UserWarning, match="Local file keys"),
        pytest.raises(KeyMissing, match="create the key first") as caught,
    ):
        create("missing-key", config=config, registry_client=registry)
    assert caught.value.category == "KEY_MISSING"
    assert isinstance(caught.value.__cause__, FileNotFoundError)
    assert not caught.value.resumable
    assert not registry.mock_calls


def test_managed_log_fetcher_uses_effective_transport_and_is_owned():
    from dnsid.config_loading import _log_registry_from_trust
    from dnsid.registry import LogRegistry

    transport = TransportConfig(dns_server="1.1.1.1:53")
    with patch(
        "dnsid.c2sp_tlog.create_dnsid_managed_verification_registry", return_value=LogRegistry()
    ) as factory:
        registry = _log_registry_from_trust(LogTrust(managed=True), transport)
    fetcher = factory.call_args.args[0].resource_fetcher
    assert fetcher._transport_config == transport
    assert fetcher in registry._owned_resources
    registry.close()


def test_default_managed_log_trust_when_omitted(tmp_path):
    from dnsid.foundry import FileFoundryStore

    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    store = FileFoundryStore(tmp_path / "state")

    # Omitting log_trust and deps.log_registry defaults to managed log trust,
    # persists {"managed": True}, and uses the embedded verification catalog
    # (which rejects the test fixture's untrusted log stream before submission).
    with create(
        "default-trust",
        config=LoadedConfig(registry=RegistryConfig(server._base_url)),
        key_provider=key,
        registry_client=server,
        store=store,
    ) as identity:
        assert identity.domain == DOMAIN
        with store.lock((server._base_url, ORG, "default-trust")):
            document = store.load((server._base_url, ORG, "default-trust"))
        assert document["logTrust"] == {"managed": True}
        with pytest.raises(FoundryError):
            identity.active()
        assert not server.submitted

    # Reopening with omitted log_trust or explicit LogTrust(managed=True) matches saved binding.
    for reopen_trust in (LogTrust(), LogTrust(managed=True)):
        with create(
            "default-trust",
            config=LoadedConfig(registry=RegistryConfig(server._base_url), log_trust=reopen_trust),
            key_provider=key,
            registry_client=server,
            store=store,
        ) as reopened:
            assert reopened.domain == DOMAIN

    # Reopening with a conflicting explicit trust fails binding verification offline.
    from tests.test_c2sp_verification_registry import _policy_document

    with pytest.raises(FoundryError, match="log trust differs"):
        create(
            "default-trust",
            config=LoadedConfig(
                registry=RegistryConfig(server._base_url),
                log_trust=LogTrust(policy_document=_policy_document()),
            ),
            key_provider=key,
            registry_client=server,
            store=store,
        )


@pytest.mark.parametrize(
    "bad_trust",
    [
        LogTrust(managed=False),
        LogTrust(managed=True, policy_url="https://policy.example/conflict"),
    ],
)
def test_explicit_invalid_log_trust_still_rejected(tmp_path, bad_trust):
    from dnsid.foundry import FileFoundryStore

    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    with pytest.raises(ArgumentError):
        create(
            "bad-trust",
            config=LoadedConfig(registry=RegistryConfig(server._base_url), log_trust=bad_trust),
            key_provider=key,
            registry_client=server,
            store=FileFoundryStore(tmp_path / "state"),
        )
    assert not server.created
