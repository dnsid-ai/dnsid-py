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
from dnsid._utils import b64url_encode
from dnsid.c2sp_tlog import (
    C2spTlogParseError,
    C2spTlogReader,
    SafeC2spResourceFetcher,
    parse_c2sp_tlog_trust_profile,
)
from dnsid.config_loading import _has_trust
from dnsid.exceptions import ArgumentError
from dnsid.foundry import FileFoundryStore, FoundryError, KeyMissing, UnsupportedContract, create
from dnsid.foundry import UnsupportedRegistry as FoundryUnsupportedRegistry
from tests.test_c2sp_trust_profile import _document as _trust_profile_document
from tests.test_c2sp_verification_registry import _policy_document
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


def _assert_embedded_managed_catalog(log_registry):
    for lr in (
        "c2sp-tlog:public:https://log.dnsid.ai#instance_AAAAAAAAAAAAAAAAAAAAAA",
        "c2sp-tlog:public:https://log.knownsystems.ai#instance_AAAAAAAAAAAAAAAAAAAAAA",
    ):
        assert isinstance(log_registry.new_reader(lr), C2spTlogReader)


def test_default_managed_log_trust_when_omitted(tmp_path):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    store = FileFoundryStore(tmp_path / "state")
    deps = IdentityManagerDependencies(dns_resolver=server.dns, https_fetcher=server.https)
    caller_config = LoadedConfig(registry=RegistryConfig(server._base_url))

    # Omitting log_trust and deps.log_registry defaults to managed log trust without
    # mutating caller_config, persists {"managed": True}, resolves embedded managed
    # catalog entries, and rejects the fixture's untrusted stream before submission.
    with create(
        "default-trust",
        config=caller_config,
        key_provider=key,
        registry_client=server,
        store=store,
        deps=deps,
    ) as identity:
        assert caller_config.log_trust == LogTrust()
        assert identity.domain == DOMAIN
        _assert_embedded_managed_catalog(identity._facade._owned_log_registry)
        with store.lock((server._base_url, ORG, "default-trust")):
            document = store.load((server._base_url, ORG, "default-trust"))
        assert document["logTrust"] == {"managed": True}
        with pytest.raises(FoundryError) as caught:
            identity.active()
        assert caught.value.category == "workflow"
        assert not caught.value.resumable
        assert isinstance(caught.value.__cause__, C2spTlogParseError)
        assert "unknown DNSid managed trust selector" in str(caught.value.__cause__)
        assert server.prepare_calls == 0
        assert not server.submitted
        assert server.reader._load_complete_history.call_count == 0

    # Reopening with omitted log_trust or explicit LogTrust(managed=True) matches saved binding.
    for reopen_trust in (LogTrust(), LogTrust(managed=True)):
        reopen_config = LoadedConfig(
            registry=RegistryConfig(server._base_url), log_trust=reopen_trust
        )
        with create(
            "default-trust",
            config=reopen_config,
            key_provider=key,
            registry_client=server,
            store=store,
            deps=deps,
        ) as reopened:
            assert reopened.domain == DOMAIN
            assert reopen_config.log_trust == reopen_trust

    # Reopening with any conflicting explicit trust fails binding verification offline.
    profile = parse_c2sp_tlog_trust_profile(_trust_profile_document())
    for conflicting in (
        LogTrust(discovery=True),
        LogTrust(policy_document=_policy_document()),
        LogTrust(profiles=[profile]),
        LogTrust(managed=True, profiles=[profile]),
    ):
        with pytest.raises(UnsupportedContract, match="log trust differs") as mismatch:
            create(
                "default-trust",
                config=LoadedConfig(
                    registry=RegistryConfig(server._base_url),
                    log_trust=conflicting,
                ),
                key_provider=key,
                registry_client=server,
                store=store,
                deps=deps,
            )
        assert isinstance(mismatch.value, FoundryError)
        assert mismatch.value.category == "unsupported_contract"
        assert not mismatch.value.resumable
    assert len(server.created) == 1


def test_one_arg_env_and_deployment_file_omitting_log_trust_default_to_managed(tmp_path):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    server.close = Mock()
    env = {
        "DNSID_REGISTRY_URL": server._base_url,
        "DNSID_API_KEY": "  env-secret  ",
    }
    with (
        patch.dict("os.environ", env, clear=True),
        patch("dnsid.foundry._workflow._operational_key_provider", return_value=key),
        patch("dnsid.foundry._workflow.RegistryClient", return_value=server),
        patch("dnsid.foundry.store.Path.home", return_value=tmp_path),
    ):
        with create("env-default") as identity:
            assert identity.domain == DOMAIN
            _assert_embedded_managed_catalog(identity._facade._owned_log_registry)
    documents = list((tmp_path / ".dnsid/foundry").glob("*.json"))
    assert len(documents) == 1
    env_doc_text = documents[0].read_text()
    assert "env-secret" not in env_doc_text
    assert json.loads(env_doc_text)["logTrust"] == {"managed": True}

    # Deployment file omitting logTrust keeps loaded.log_trust empty and defaults in create().
    config_file = tmp_path / "deploy.json"
    config_file.write_text(json.dumps({"registry": {"registryUrl": server._base_url}}))
    loaded = load_file(config_file)
    assert loaded.log_trust == LogTrust()
    file_store = FileFoundryStore(tmp_path / "file-state")
    file_server = FoundryServer(key)
    deps = IdentityManagerDependencies(
        dns_resolver=file_server.dns, https_fetcher=file_server.https
    )
    with create(
        "file-default",
        config=loaded,
        key_provider=key,
        registry_client=file_server,
        store=file_store,
        deps=deps,
    ) as identity:
        assert loaded.log_trust == LogTrust()
        assert identity.domain == DOMAIN
        _assert_embedded_managed_catalog(identity._facade._owned_log_registry)
    with file_store.lock((file_server._base_url, ORG, "file-default")):
        saved = file_store.load((file_server._base_url, ORG, "file-default"))
    assert saved["logTrust"] == {"managed": True}


@pytest.mark.parametrize(
    ("name", "log_trust_factory", "expected_document"),
    [
        ("explicit-discovery", lambda: LogTrust(discovery=True), {"discovery": True}),
        (
            "explicit-profiles",
            lambda: LogTrust(profiles=[parse_c2sp_tlog_trust_profile(_trust_profile_document())]),
            {"profiles": [json.loads(_trust_profile_document())]},
        ),
        (
            "explicit-managed-profiles",
            lambda: LogTrust(
                managed=True,
                profiles=[parse_c2sp_tlog_trust_profile(_trust_profile_document())],
            ),
            {"managed": True, "profiles": [json.loads(_trust_profile_document())]},
        ),
        (
            "explicit-policy-document",
            lambda: LogTrust(policy_document=_policy_document()),
            {"policyDocument": b64url_encode(_policy_document())},
        ),
    ],
)
def test_explicit_valid_log_trust_variants_preserved(
    tmp_path, name, log_trust_factory, expected_document
):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    store = FileFoundryStore(tmp_path / "state")
    deps = IdentityManagerDependencies(dns_resolver=server.dns, https_fetcher=server.https)

    with create(
        name,
        config=LoadedConfig(
            registry=RegistryConfig(server._base_url), log_trust=log_trust_factory()
        ),
        key_provider=key,
        registry_client=server,
        store=store,
        deps=deps,
    ) as identity:
        assert identity.domain == DOMAIN
        with store.lock((server._base_url, ORG, name)):
            document = store.load((server._base_url, ORG, name))
        assert document["logTrust"] == expected_document

    # Reopening with the same explicit selection succeeds.
    with create(
        name,
        config=LoadedConfig(
            registry=RegistryConfig(server._base_url), log_trust=log_trust_factory()
        ),
        key_provider=key,
        registry_client=server,
        store=store,
        deps=deps,
    ) as reopened:
        assert reopened.domain == DOMAIN

    # Reopening with omitted log_trust defaults to managed and rejects the differing saved binding.
    with pytest.raises(UnsupportedContract, match="log trust differs") as mismatch:
        create(
            name,
            config=LoadedConfig(registry=RegistryConfig(server._base_url)),
            key_provider=key,
            registry_client=server,
            store=store,
            deps=deps,
        )
    assert mismatch.value.category == "unsupported_contract"
    assert not mismatch.value.resumable
    assert len(server.created) == 1


def test_explicit_policy_url_preserved_and_mismatch_rejected(tmp_path):
    from dnsid import DnsidConfig
    from tests.test_config_loading import _tls_server

    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    store = FileFoundryStore(tmp_path / "state")
    with _tls_server(tmp_path, _policy_document()) as (url, ca_bundle):
        transport = TransportConfig(
            ca_bundle_path=ca_bundle, private_address_hosts=frozenset({"localhost"})
        )
        config = LoadedConfig(
            dnsid=DnsidConfig(transport=transport),
            registry=RegistryConfig(server._base_url),
            log_trust=LogTrust(policy_url=url),
        )
        with create(
            "explicit-policy-url",
            config=config,
            key_provider=key,
            registry_client=server,
            store=store,
        ) as identity:
            assert identity.domain == DOMAIN
            with store.lock((server._base_url, ORG, "explicit-policy-url")):
                document = store.load((server._base_url, ORG, "explicit-policy-url"))
            assert document["logTrust"] == {"policyUrl": url}

        # Reopening with the same policy_url succeeds.
        with create(
            "explicit-policy-url",
            config=config,
            key_provider=key,
            registry_client=server,
            store=store,
        ) as reopened:
            assert reopened.domain == DOMAIN

        # Reopening with omitted log_trust defaults to managed and rejects the saved policyUrl.
        with pytest.raises(UnsupportedContract, match="log trust differs") as mismatch:
            create(
                "explicit-policy-url",
                config=LoadedConfig(registry=RegistryConfig(server._base_url)),
                key_provider=key,
                registry_client=server,
                store=store,
            )
        assert mismatch.value.category == "unsupported_contract"
        assert not mismatch.value.resumable
        assert len(server.created) == 1

        # Reverse direction: created with omitted log_trust, reopened with policy_url fails.
        reverse_server = FoundryServer(key)
        reverse_store = FileFoundryStore(tmp_path / "reverse-state")
        with create(
            "default-then-policy-url",
            config=LoadedConfig(registry=RegistryConfig(reverse_server._base_url)),
            key_provider=key,
            registry_client=reverse_server,
            store=reverse_store,
        ) as identity:
            assert identity.domain == DOMAIN
        with pytest.raises(UnsupportedContract, match="log trust differs") as reverse_mismatch:
            create(
                "default-then-policy-url",
                config=LoadedConfig(
                    dnsid=DnsidConfig(transport=transport),
                    registry=RegistryConfig(reverse_server._base_url),
                    log_trust=LogTrust(policy_url=url),
                ),
                key_provider=key,
                registry_client=reverse_server,
                store=reverse_store,
            )
        assert reverse_mismatch.value.category == "unsupported_contract"
        assert not reverse_mismatch.value.resumable
        assert len(reverse_server.created) == 1


@pytest.mark.parametrize(
    "bad_trust",
    [
        LogTrust(managed=False),
        LogTrust(discovery=False),
        LogTrust(profiles=[]),
        LogTrust(managed=True, profiles=[]),
        LogTrust(managed=False, profiles=[parse_c2sp_tlog_trust_profile(_trust_profile_document())]),
        LogTrust(policy_url=""),
        LogTrust(policy_url="   "),
        LogTrust(policy_url="http://policy.example/p"),
        LogTrust(policy_url=" https://policy.example/p "),
        LogTrust(policy_url="https://policy.example/p#"),
        LogTrust(policy_url="https://policy.example/p\n"),
        LogTrust(policy_document=b""),
        LogTrust(policy_document=b"   "),
        LogTrust(discovery=True, managed=True),
        LogTrust(managed=True, policy_url="https://policy.example/conflict"),
        LogTrust(
            discovery=True,
            profiles=[parse_c2sp_tlog_trust_profile(_trust_profile_document())],
        ),
    ],
)
def test_explicit_invalid_log_trust_still_rejected(tmp_path, bad_trust):
    assert _has_trust(bad_trust) is True
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    server.get_organization_onboarding = Mock(side_effect=server.get_organization_onboarding)
    with pytest.raises(ArgumentError):
        create(
            "bad-trust",
            config=LoadedConfig(registry=RegistryConfig(server._base_url), log_trust=bad_trust),
            key_provider=key,
            registry_client=server,
            store=FileFoundryStore(tmp_path / "state"),
        )
    assert not server.created
    server.get_organization_onboarding.assert_not_called()


@pytest.mark.parametrize("bad_log_trust", [None, {}, "managed"])
def test_non_log_trust_rejected_without_registry_and_ignored_when_injected(tmp_path, bad_log_trust):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    server.get_organization_onboarding = Mock(side_effect=server.get_organization_onboarding)
    with pytest.raises(ArgumentError, match="LogTrust"):
        create(
            "non-log-trust",
            config=LoadedConfig(
                registry=RegistryConfig(server._base_url),
                log_trust=bad_log_trust,  # type: ignore[arg-type]
            ),
            key_provider=key,
            registry_client=server,
            store=FileFoundryStore(tmp_path / "rejected"),
        )
    assert not server.created
    server.get_organization_onboarding.assert_not_called()

    # Injected log_registry ignores non-LogTrust values and omits logTrust.
    store = FileFoundryStore(tmp_path / "injected")
    with create(
        "non-log-trust-injected",
        config=LoadedConfig(
            registry=RegistryConfig(server._base_url),
            log_trust=bad_log_trust,  # type: ignore[arg-type]
        ),
        key_provider=key,
        registry_client=server,
        store=store,
        deps=IdentityManagerDependencies(log_registry=server.logs),
    ) as identity:
        assert identity.domain == DOMAIN
    with store.lock((server._base_url, ORG, "non-log-trust-injected")):
        document = store.load((server._base_url, ORG, "non-log-trust-injected"))
    assert "logTrust" not in document


def test_deployment_file_empty_and_blank_log_trust_rejected(tmp_path):
    empty_trust_file = tmp_path / "empty-trust.json"
    empty_trust_file.write_text(json.dumps({"logTrust": {}}))
    with pytest.raises(ArgumentError, match="logTrust requires one of"):
        load_file(empty_trust_file)

    empty_profiles_file = tmp_path / "empty-profiles.json"
    empty_profiles_file.write_text(json.dumps({"logTrust": {"profiles": []}}))
    with pytest.raises(ArgumentError, match="nonempty"):
        load_file(empty_profiles_file)

    key = LocalKeyProvider.generate()
    for name, raw_trust in (
        ("blank-url", {"policyUrl": "   "}),
        ("managed-false", {"managed": False}),
        ("discovery-false", {"discovery": False}),
    ):
        file_path = tmp_path / f"{name}.json"
        file_path.write_text(
            json.dumps(
                {
                    "registry": {"registryUrl": FoundryServer._base_url},
                    "logTrust": raw_trust,
                }
            )
        )
        loaded = load_file(file_path)
        assert _has_trust(loaded.log_trust) is True
        server = FoundryServer(key)
        server.get_organization_onboarding = Mock(side_effect=server.get_organization_onboarding)
        with pytest.raises(ArgumentError):
            create(
                name,
                config=loaded,
                key_provider=key,
                registry_client=server,
                store=FileFoundryStore(tmp_path / f"state-{name}"),
            )
        assert not server.created
        server.get_organization_onboarding.assert_not_called()


@pytest.mark.parametrize(
    "log_trust",
    [
        LogTrust(),
        LogTrust(managed=False),
        LogTrust(policy_document=b""),
    ],
)
def test_injected_log_registry_precedence_and_omits_log_trust(tmp_path, log_trust):
    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    store = FileFoundryStore(tmp_path / "state")
    caller_config = LoadedConfig(
        registry=RegistryConfig(server._base_url), log_trust=log_trust
    )
    with create(
        "injected-log-registry",
        config=caller_config,
        key_provider=key,
        registry_client=server,
        store=store,
        deps=IdentityManagerDependencies(log_registry=server.logs),
    ) as identity:
        assert identity.domain == DOMAIN
        assert caller_config.log_trust == log_trust
    with store.lock((server._base_url, ORG, "injected-log-registry")):
        document = store.load((server._base_url, ORG, "injected-log-registry"))
    assert "logTrust" not in document


def test_reopen_between_injected_log_registry_and_configured_log_trust(tmp_path):
    key = LocalKeyProvider.generate()

    # (a) Created with injected deps.log_registry (omits logTrust); reopening without
    # deps.log_registry (omitted or explicit log_trust) fails closed before any mutation.
    server_a = FoundryServer(key)
    store_a = FileFoundryStore(tmp_path / "state-a")
    with create(
        "injected-then-configured",
        config=LoadedConfig(registry=RegistryConfig(server_a._base_url)),
        key_provider=key,
        registry_client=server_a,
        store=store_a,
        deps=IdentityManagerDependencies(log_registry=server_a.logs),
    ) as identity:
        assert identity.domain == DOMAIN
    with store_a.lock((server_a._base_url, ORG, "injected-then-configured")):
        assert "logTrust" not in store_a.load((server_a._base_url, ORG, "injected-then-configured"))

    deps_no_log_a = IdentityManagerDependencies(
        dns_resolver=server_a.dns, https_fetcher=server_a.https
    )
    for reopen_trust in (LogTrust(), LogTrust(managed=True), LogTrust(discovery=True)):
        with pytest.raises(UnsupportedContract, match="log trust differs") as mismatch:
            create(
                "injected-then-configured",
                config=LoadedConfig(
                    registry=RegistryConfig(server_a._base_url), log_trust=reopen_trust
                ),
                key_provider=key,
                registry_client=server_a,
                store=store_a,
                deps=deps_no_log_a,
            )
        assert mismatch.value.category == "unsupported_contract"
        assert not mismatch.value.resumable
    assert len(server_a.created) == 1

    # (b) Created with omitted log_trust (saves {"managed": True}); reopening with injected
    # deps.log_registry bypasses comparison and preserves saved logTrust across rewrites.
    server_b = FoundryServer(key)
    store_b = FileFoundryStore(tmp_path / "state-b")
    with create(
        "configured-then-injected",
        config=LoadedConfig(registry=RegistryConfig(server_b._base_url)),
        key_provider=key,
        registry_client=server_b,
        store=store_b,
        deps=IdentityManagerDependencies(dns_resolver=server_b.dns, https_fetcher=server_b.https),
    ) as identity:
        assert identity.domain == DOMAIN
    with store_b.lock((server_b._base_url, ORG, "configured-then-injected")):
        assert store_b.load((server_b._base_url, ORG, "configured-then-injected"))["logTrust"] == {
            "managed": True
        }

    with create(
        "configured-then-injected",
        config=LoadedConfig(
            registry=RegistryConfig(server_b._base_url), log_trust=LogTrust(managed=False)
        ),
        key_provider=key,
        registry_client=server_b,
        store=store_b,
        deps=IdentityManagerDependencies(
            log_registry=server_b.logs,
            dns_resolver=server_b.dns,
            https_fetcher=server_b.https,
        ),
    ) as reopened:
        assert reopened.domain == DOMAIN
        reopened.active()
    with store_b.lock((server_b._base_url, ORG, "configured-then-injected")):
        rewritten = store_b.load((server_b._base_url, ORG, "configured-then-injected"))
    assert rewritten["phase"] == "complete"
    assert rewritten["logTrust"] == {"managed": True}


def test_foundry_closes_owned_fetcher_on_trust_and_close_failures(tmp_path):
    created = 0
    closed = 0

    class TrackingFetcher(SafeC2spResourceFetcher):
        def __init__(self, **kwargs: object) -> None:
            nonlocal created
            created += 1
            super().__init__(**kwargs)  # type: ignore[arg-type]

        def close(self) -> None:
            nonlocal closed
            closed += 1
            super().close()

    key = LocalKeyProvider.generate()
    server = FoundryServer(key)
    with patch("dnsid.c2sp_tlog.verification_registry.SafeC2spResourceFetcher", TrackingFetcher):
        # Malformed policy_url fails before constructing a fetcher.
        with pytest.raises(ArgumentError):
            create(
                "leak-url",
                config=LoadedConfig(
                    registry=RegistryConfig(server._base_url),
                    log_trust=LogTrust(policy_url="https://policy.example/p#"),
                ),
                key_provider=key,
                registry_client=server,
                store=FileFoundryStore(tmp_path / "state-url"),
            )
        assert (created, closed) == (0, 0)

        # Invalid policy_document bytes fail parse and close the owned fetcher.
        with pytest.raises(FoundryError):
            create(
                "leak-doc",
                config=LoadedConfig(
                    registry=RegistryConfig(server._base_url),
                    log_trust=LogTrust(policy_document=b"not a valid policy"),
                ),
                key_provider=key,
                registry_client=server,
                store=FileFoundryStore(tmp_path / "state-doc"),
            )
        assert created == 1
        assert closed == created

    # _Foundry.close() still closes _owned_log_registry even if _registry.close() raises.
    failing_server = FoundryServer(key)
    failing_server.close = Mock(side_effect=RuntimeError("registry close failed"))
    owned_log_registry = Mock()
    with (
        patch("dnsid.foundry._workflow.RegistryClient", return_value=failing_server),
        patch("dnsid.foundry._workflow._log_registry_from_trust", return_value=owned_log_registry),
    ):
        identity = create(
            "close-cleanup",
            config=LoadedConfig(registry=RegistryConfig(failing_server._base_url)),
            key_provider=key,
            store=FileFoundryStore(tmp_path / "state-close"),
        )
        with pytest.raises(RuntimeError, match="registry close failed"):
            identity.close()
    owned_log_registry.close.assert_called_once()


def test_loaders_and_core_construct_do_not_apply_foundry_managed_default(tmp_path):
    env_loaded = load_environment({})
    assert env_loaded.log_trust == LogTrust()
    assert not _has_trust(env_loaded.log_trust)

    path = tmp_path / "no-trust.json"
    path.write_text(json.dumps({"registry": {"registryUrl": "https://registry.example"}}))
    file_loaded = load_file(path)
    assert file_loaded.log_trust == LogTrust()
    assert not _has_trust(file_loaded.log_trust)

    with construct_identity_manager(env_loaded) as manager:
        assert manager._log_registry is None
        assert manager._owned_log_registry is None
        assert env_loaded.log_trust == LogTrust()
