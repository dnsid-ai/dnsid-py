"""Durable target binding and common-workflow recovery for both APIs."""

from unittest.mock import Mock

import pytest

from dnsid import LocalKeyProvider, RegistryConfig, SubmissionResult
from dnsid.c2sp_tlog import resume_managed_issuance
from dnsid.exceptions import ArgumentError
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
    rotation = manager.rotate_operational_key(registry, operation_id="operation-1", idempotency_key="rotation", **hooks)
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
