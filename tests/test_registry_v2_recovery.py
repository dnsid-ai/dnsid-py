"""Durable target binding and common-workflow recovery for both APIs."""

from unittest.mock import Mock

import pytest

from dnsid import LocalKeyProvider, RegistryConfig, SubmissionResult, UnsupportedRegistry
from dnsid.c2sp_tlog import resume_managed_issuance
from dnsid.config_loading import LoadedConfig
from dnsid.exceptions import ArgumentError
from dnsid.foundry import create
from tests.test_key_rotation import FakeRotationRegistry, RotationProvider, _hooks, _manager
from tests.test_managed_issuance import DOMAIN, LR, IssuanceRegistry, IssuanceStore, begin


@pytest.mark.parametrize(
    "api,url",
    [
        ("v2", "https://registry.example.com"),
        ("v1", "https://another.example"),
    ],
)
def test_rotation_resume_refuses_another_target_before_io(api, url):
    registry, provider = FakeRotationRegistry(submit_state="pending"), RotationProvider()
    manager = _manager(provider)
    hooks, _, _ = _hooks()
    rotation = manager.rotate_operational_key(registry, idempotency_key="rotation", **hooks)
    registry.registry_config = RegistryConfig(url, api)
    registry.prepare_key_rotation = Mock(side_effect=AssertionError("network I/O"))
    registry.submit_prepared_event = Mock(side_effect=AssertionError("network I/O"))
    with pytest.raises(ArgumentError, match="registry URL or API"):
        manager.resume_key_rotation(registry, rotation, **hooks)


def test_issuance_resume_refuses_another_api_before_io():
    entity, provider, store = (
        LocalKeyProvider.generate(),
        LocalKeyProvider.generate(),
        IssuanceStore(),
    )
    registry = IssuanceRegistry(entity, provider, store)
    registry.result = SubmissionResult(state="pending")
    shared = dict(
        domain=DOMAIN,
        log_reference=LR,
        entity_public_key=entity.signing_key(),
        key_provider=provider,
        registry_client=registry,
        store=store,
        set_activation_blocked=Mock(),
    )
    begin(shared)
    registry.registry_config = RegistryConfig(registry.registry_config.registry_url, "v2")
    registry.prepare_issuance = Mock(side_effect=AssertionError("network I/O"))
    registry.submit_prepared_event = Mock(side_effect=AssertionError("network I/O"))
    with pytest.raises(ArgumentError, match="registry URL or API"):
        resume_managed_issuance(**shared)


@pytest.mark.parametrize("injected", [False, True])
def test_foundry_rejects_v2_before_key_provisioning_or_requests(injected):
    registry = Mock(registry_config=RegistryConfig("http://127.0.0.1:18080", "v2"))
    config = LoadedConfig(registry=RegistryConfig("http://127.0.0.1:18080", "v2"))
    with pytest.raises(UnsupportedRegistry):
        create("name", config=config, registry_client=registry if injected else None)
    registry.assert_not_called()
    assert registry.method_calls == []
