"""Resume records written by the pre-registry SDK (34d54e0) with the current SDK.

vectors/legacy-registry-records.json came from tests/_registry_legacy_export.py,
run in an archive of that commit; its private keys are disposable test keys.
These tests explicitly assign operation IDs before recovery; the SDK must not
derive operation identity from a saved transport key.
"""

import base64
import datetime
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.serialization import load_der_private_key

from dnsid import JWK, KeyRotationResult, LocalKeyProvider, LogRef, SubmissionResult
from dnsid.c2sp_tlog import ManagedIssuanceState, resume_managed_issuance
from dnsid.c2sp_tlog.event_codec import parse_c2sp_event_entry
from dnsid.local_key_provider import _KeyStore
from tests.test_key_rotation import FakeRotationRegistry, RotationProvider, _hooks, _manager
from tests.test_managed_issuance import IssuanceRegistry, IssuanceStore


def decode(value):
    if isinstance(value, list):
        return [decode(item) for item in value]
    if not isinstance(value, dict):
        return value
    if set(value) == {"jwk"}:
        return JWK.from_dict(value["jwk"])
    if set(value) == {"logRef"}:
        return LogRef.parse(value["logRef"])
    if set(value) == {"bytes"}:
        return base64.b64decode(value["bytes"], validate=True)
    if set(value) == {"datetime"}:
        return datetime.datetime.fromisoformat(value["datetime"])
    return {key: decode(item) for key, item in value.items()}


@pytest.fixture
def records():
    return json.loads((Path(__file__).parent / "vectors" / "legacy-registry-records.json").read_text())


def test_old_unresolved_issuance_uses_original_v1_client(records):
    raw = decode(records["issuance"])
    assert "registry_api" not in raw and "registry_url" not in raw
    raw["submission"] = SubmissionResult(**raw["submission"])
    state = ManagedIssuanceState(**raw, operation_id="restored-issuance")
    provider = LocalKeyProvider(_KeyStore.from_dict(records["issuance_keys"]), None)
    store = IssuanceStore()
    store.state = state
    entity = SimpleNamespace(signing_key=lambda: state.entity_public_key)
    registry = IssuanceRegistry(entity, provider, store)
    registry.prepare_issuance = Mock(side_effect=AssertionError("must not prepare again"))
    provider.sign = Mock(side_effect=AssertionError("must not sign again"))
    resumed = resume_managed_issuance(
        domain=state.domain, log_reference=state.log_reference,
        entity_public_key=state.entity_public_key, key_provider=provider,
        registry_client=registry, store=store, set_activation_blocked=lambda value: None,
    )
    assert resumed.submission.accepted and not resumed.complete and resumed.activation_blocked
    assert resumed.registry_url == registry.registry_config.registry_url and resumed.registry_api == "v1"
    assert registry.submits == [(state.domain, state.entry_bytes, state.idempotency_key)]


def test_old_unresolved_rotation_activates_only_after_exact_acceptance(records):
    raw = decode(records["rotation"])
    assert "registry_api" not in raw and "registry_url" not in raw
    raw["submission"] = SubmissionResult(**raw["submission"])
    state = KeyRotationResult(**raw, operation_id="restored-rotation")
    provider = RotationProvider()
    provider._keys = {
        kid: (load_der_private_key(base64.b64decode(value["private"]), None), JWK.from_dict(value["public"]))
        for kid, value in records["rotation_keys"].items()
    }
    provider.pending = [state.new_kid]
    provider.generate_key = Mock(side_effect=AssertionError("must not generate another key"))
    provider.sign_key = Mock(side_effect=AssertionError("must not sign again"))
    registry = FakeRotationRegistry("pending")
    registry.prepare_key_rotation = Mock(side_effect=AssertionError("must not prepare again"))
    registry.submit_prepared_event = Mock(return_value=SubmissionResult("pending"))
    hooks, _, paused = _hooks()
    with _manager(provider) as manager:
        waiting = manager.resume_key_rotation(registry, state, **hooks)
        assert not waiting.activated and provider.active_kid == state.previous_kid and paused[-1]
        registry.submit_prepared_event.return_value = SubmissionResult(
            "accepted", entry_hash=state.entry_hash, key_id=state.new_kid,
            index=1, log_ref=LogRef.parse(f"{state.log_reference}@1"),
        )
        resumed = manager.resume_key_rotation(registry, waiting, **hooks)
        assert resumed.activated and provider.active_kid == state.new_kid and not paused[-1]
        assert resumed.registry_api == "v1" and resumed.registry_url == registry.registry_config.registry_url
    assert registry.submit_prepared_event.call_count == 2
    for call in registry.submit_prepared_event.call_args_list:
        assert call.args == (state.domain, state.entry_bytes, state.idempotency_key)


@pytest.mark.parametrize("phase", ["pending", "complete"])
def test_old_foundry_documents_resume_without_recreation(records, tmp_path, phase):
    from dnsid.foundry import FileFoundryStore, create
    from dnsid.foundry.store import issuance_key
    from tests.test_foundry import FoundryServer, saved
    from tests.test_foundry import setup as foundry_setup

    old = records[phase]
    operation = old["operation"]
    # The importer must explicitly assign the now-required durable operation identity.
    operation["issuance"]["operationId"] = issuance_key(operation["requestId"])
    assert "registryApi" not in operation and "registryUrl" not in operation["issuance"]
    _, _, arguments = foundry_setup.__wrapped__(tmp_path)
    provider = LocalKeyProvider(_KeyStore.from_dict(old["keys"]), None)
    server = FoundryServer(provider)
    server.entity = LocalKeyProvider(_KeyStore.from_dict(old["entity"]), None)
    server.history = [
        SimpleNamespace(index=index, data=data, event=parse_c2sp_event_entry(data))
        for index, data in enumerate(decode(old["entries"]))
    ]
    if phase == "complete":
        server.status = "READY"
    store = FileFoundryStore(tmp_path / "imported")
    store.import_operation(json.dumps(operation).encode())
    arguments.update(
        key_provider=provider, registry_client=server, store=store,
        deps=replace(arguments["deps"], log_registry=server.logs, dns_resolver=server.dns,
                     https_fetcher=server.https),
    )
    server.register_live_agent = Mock(side_effect=AssertionError("must not recreate"))
    server.prepare_issuance = Mock(side_effect=AssertionError("must not prepare again"))
    with create("billing-agent", **arguments) as identity:
        identity.active()
        assert provider.signing_key().verify(b"upgraded", identity.sign(b"upgraded"))
    current = saved(store)
    assert current["registryApi"] == current["issuance"]["registryApi"] == "v1"
    assert current["issuance"]["registryUrl"] == operation["registryUrl"]
    assert current["identityId"] == operation["identityId"]
    assert current["issuance"]["entryBytes"] == operation["issuance"]["entryBytes"]
    assert len(server.submitted) == (1 if phase == "pending" else 0)
    assert len(server.history) == 1
