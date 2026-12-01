"""Open-server management selection, exact-byte observation, and instance safety."""

import copy
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx
import pytest

from dnsid import (
    AgentRegistrationInput,
    LoadedConfig,
    LocalKeyProvider,
    LogRef,
    PreparedRegistryEvent,
    RegistryClient,
    RegistryConfig,
    RegistryRequestError,
    SubmissionResult,
    UnsupportedRegistry,
    load_environment,
    load_file,
    merge_loaded_config,
    registry_client_from_environment,
)
from dnsid.c2sp_tlog import (
    C2spTlogReader,
    ManagedIssuanceOperationError,
    begin_managed_issuance,
    parse_c2sp_tlog_lr,
    resume_managed_issuance,
)
from dnsid.exceptions import ArgumentError, ValidationError, VerificationError
from tests.test_c2sp_tlog import TestEndToEndReader as _ReaderFixture
from tests.test_key_rotation import FakeRotationRegistry, RotationProvider, _hooks, _manager
from tests.test_managed_issuance import DOMAIN, GI, LR, IssuanceRegistry, IssuanceStore
from tests.test_registry_client import _PUBLICATION_CONFIG, _REGISTER_RESPONSE, _live_key


def _client(handler):
    client = RegistryClient("https://registry.example", api="v2", api_key="operator-token")
    client._http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return client


def _reader(reference=LR, entity=None):
    reader = Mock(spec=C2spTlogReader)
    reader.parsed = parse_c2sp_tlog_lr(reference)
    reader._options = SimpleNamespace(entity_key=entity or LocalKeyProvider.generate().signing_key())
    reader._trusted_entity_key = None
    reader.confirm_submission.return_value = None
    return reader


@pytest.mark.parametrize("api", ["v3", "V2", " v2 ", None, [], 2])
def test_unknown_contract_fails_without_network(api):
    with pytest.raises(ArgumentError):
        RegistryClient("https://registry.example", api=api)


def test_configuration_selection_and_explicit_override(tmp_path):
    assert RegistryClient().registry_config.api == "v1"
    assert load_environment({}).registry.api == ""
    with pytest.raises(ArgumentError, match="explicit"):
        RegistryClient(api="v2")
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"registry": {"registryUrl": "https://registry.example", "api": "v2"}}))
    loaded = load_file(path)
    assert loaded.registry == load_environment({
        "DNSID_REGISTRY_URL": "https://registry.example", "DNSID_REGISTRY_API": "v2",
    }).registry
    merged = merge_loaded_config(loaded, LoadedConfig(registry=RegistryConfig(api="v1")))
    assert merged.registry == RegistryConfig("https://registry.example", "v1")
    assert merge_loaded_config(loaded, LoadedConfig(registry=RegistryConfig("https://other.example"))).registry.api == "v2"
    with registry_client_from_environment({"DNSID_REGISTRY_API": "v2"}, api="v1") as client:
        assert client.registry_config.api == "v1"
    with pytest.raises(ArgumentError):
        registry_client_from_environment({"DNSID_REGISTRY_API": "v2"})


def test_registration_preserves_api_stream_and_public_urls():
    requests = []

    def handle(request):
        requests.append(request)
        assert request.headers["authorization"] == "Bearer operator-token"
        assert request.url.path.startswith("/v2/agent")
        if request.method == "POST":
            assert "idempotency-key" not in request.headers
            assert json.loads(request.content) == {"public_key": _live_key().to_dict(), "name": "agent"}
            return httpx.Response(201, json=_REGISTER_RESPONSE)
        return httpx.Response(200, json={**_REGISTER_RESPONSE, "managed": "dnsid"})

    with _client(handle) as client:
        registration = client.register_agent(AgentRegistrationInput(public_key_jwk=_live_key(), name=" agent "))
    assert registration.registry_api == "v2"
    assert registration.registry_url == "https://registry.example"
    assert registration.publication_config.log_ref == _PUBLICATION_CONFIG["log_ref"]
    assert registration.publication_config.ku_url == _PUBLICATION_CONFIG["ku_url"]
    assert len(requests) == 2


def test_registration_replacement_and_failed_read_retain_original_facts():
    def handle(request):
        if request.method == "POST":
            return httpx.Response(201, json=_REGISTER_RESPONSE)
        publication = {**_PUBLICATION_CONFIG, "log_ref": LR}
        return httpx.Response(200, json={**_REGISTER_RESPONSE, "managed": "dnsid", "publication_config": publication})

    with _client(handle) as client, pytest.raises(ValidationError, match="stream") as caught:
        client.register_agent(AgentRegistrationInput(public_key_jwk=_live_key()))
    error = caught.value
    assert error.registration_registry_api == "v2"
    assert error.registration_registry_url == "https://registry.example"
    assert error.registration_response == _REGISTER_RESPONSE
    assert error.registration_request == {"public_key": _live_key().to_dict()}


@pytest.mark.parametrize("changes", [
    {"environment": "production"}, {"tier": "dev"}, {"root_domain": "example.com"},
    {"governance_domain": "example.com"}, {"zone_id": "zone"}, {"metadata": {"x": 1}},
    {"managed": False}, {"idempotency_key": "create-1"},
])
def test_unsupported_creation_inputs_fail_locally(changes):
    handle = Mock()
    with _client(handle) as client, pytest.raises(UnsupportedRegistry):
        client.register_agent(AgentRegistrationInput(public_key_jwk=_live_key(), **changes))
    handle.assert_not_called()


@pytest.mark.parametrize("operation,args", [
    ("revoke_agent", (DOMAIN, "id", "owner_request")), ("retire_agent", (DOMAIN, "id")),
    ("cancel_agent", (DOMAIN,)), ("unregister_agent", (DOMAIN,)),
    ("get_organization_onboarding", ()), ("publish_signature", (DOMAIN, "signature")),
    ("verify_agent", (DOMAIN,)),
])
@pytest.mark.asyncio
async def test_unsupported_mutations_fail_before_sync_or_async_io(operation, args):
    handle = Mock()
    with _client(handle) as client:
        with pytest.raises(UnsupportedRegistry) as caught:
            getattr(client, operation)(*args)
        assert caught.value.api == "v2" and caught.value.operation == operation
        with pytest.raises(UnsupportedRegistry):
            await getattr(client, "async_" + operation)(*args)
    handle.assert_not_called()


@pytest.mark.parametrize("status", [301, 302, 307, 308, 400, 401, 403, 404, 405, 409, 422, 503])
def test_errors_keep_lowercase_codes_without_route_or_auth_fallback(status):
    calls = []

    def handle(request):
        calls.append(request)
        return httpx.Response(status, json={"error": "wrong_state"}, headers={"location": "https://other.example"})

    with _client(handle) as client, pytest.raises(RegistryRequestError) as caught:
        client.prepare_issuance(DOMAIN, "issue-1")
    assert caught.value.status_code == status
    assert caught.value.error_code == "wrong_state"
    assert len(calls) == 1 and calls[0].url.path.startswith("/v2/")


@pytest.mark.asyncio
async def test_sync_and_async_preparation_and_journal_ack_preserve_bytes():
    data = b'{"exact":"canonical-bytes"}'
    calls = []

    def handle(request):
        calls.append((request.method, request.url.path, request.content))
        assert request.headers["authorization"] == "Bearer operator-token"
        if request.url.path.endswith("/prepare"):
            return httpx.Response(200, content=data)
        assert request.content == data
        return httpx.Response(202, json={"state": "submitting", "entry_hash": hashlib.sha256(data).hexdigest()})

    with _client(handle) as client:
        sync_prepared = client.prepare_issuance(DOMAIN, "issue-1")
        sync_result = client.submit_prepared_event(DOMAIN, data, "issue-1")
    async with RegistryClient("https://registry.example", api="v2", api_key="operator-token") as client:
        client._async_http_client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
        async_prepared = await client.async_prepare_issuance(DOMAIN, "issue-1")
        async_result = await client.async_submit_prepared_event(DOMAIN, data, "issue-1")
    assert sync_prepared.entry_bytes == async_prepared.entry_bytes == data
    assert sync_result == async_result
    assert calls[:2] == calls[2:]


def test_wrong_acknowledgment_hash_is_not_journal_acceptance():
    with _client(lambda _: httpx.Response(202, json={"state": "submitting", "entry_hash": "wrong"})) as client:
        with pytest.raises(VerificationError):
            client.submit_prepared_event(DOMAIN, b"saved", "issue-1")


@pytest.fixture
def issuance():
    entity, operational = LocalKeyProvider.generate(), LocalKeyProvider.generate()
    store = IssuanceStore()
    registry = IssuanceRegistry(entity, operational, store)
    registry.registry_config = RegistryConfig("https://registry.example", "v2")
    registry.result = SubmissionResult("submitting")
    submit = registry.submit_prepared_event

    def acknowledge(domain, data, key):
        registry.result.entry_hash = hashlib.sha256(data).hexdigest()
        return submit(domain, data, key)

    registry.submit_prepared_event = acknowledge
    reader = _reader(entity=entity.signing_key())
    shared = dict(domain=DOMAIN, log_reference=LR, entity_public_key=entity.signing_key(),
                  key_provider=operational, registry_client=registry, store=store,
                  set_activation_blocked=Mock(), confirmation_reader=reader)
    return shared, registry, store, reader


def test_issuance_requires_confirmation_before_preparation(issuance):
    shared, registry, store, _ = issuance
    with pytest.raises(ArgumentError, match="reader"):
        begin_managed_issuance(**{**shared, "confirmation_reader": None}, governance_id=GI, idempotency_key="issue-1")
    assert not registry.prepares and store.state is None


def test_acknowledged_issuance_resume_observes_without_reposting(issuance):
    shared, registry, store, reader = issuance
    state = begin_managed_issuance(**shared, governance_id=GI, idempotency_key="issue-1")
    assert state.confirmation_mode == "proof_observation" and state.submission.state == "submitting"
    assert resume_managed_issuance(**shared) == store.state
    reader.confirm_submission.return_value = SubmissionResult(
        "accepted", state.entry_hash, 0, LogRef.parse(f"{LR}@0"),
    )
    registry.get_registration = Mock(side_effect=RegistryRequestError("/status", 401, "unauthorized"))
    recovered = resume_managed_issuance(**shared)
    registry.get_registration.assert_not_called()
    assert recovered.submission.accepted and recovered.activation_blocked
    assert len(registry.submits) == 1
    assert reader.confirm_submission.call_args.args == (DOMAIN, state.entry_bytes)


def test_unknown_issuance_reconciles_before_exact_byte_retry(issuance):
    shared, registry, store, reader = issuance
    registry.error = TimeoutError()
    with pytest.raises(ManagedIssuanceOperationError):
        begin_managed_issuance(**shared, governance_id=GI, idempotency_key="issue-1")
    saved = copy.deepcopy(store.state)
    registry.error = None
    reader.confirm_submission.side_effect = VerificationError("LOG_ERROR", "no proof")
    with pytest.raises(ManagedIssuanceOperationError):
        resume_managed_issuance(**shared)
    assert len(registry.submits) == 1
    reader.confirm_submission.side_effect = None
    resume_managed_issuance(**shared)
    assert registry.submits[0] == registry.submits[1]
    assert store.state.entry_bytes == saved.entry_bytes


@pytest.mark.parametrize("changed", [RegistryConfig("https://other.example", "v2"), RegistryConfig("https://registry.example", "v1")])
def test_issuance_recovery_cannot_change_management_target(issuance, changed):
    shared, registry, _, reader = issuance
    begin_managed_issuance(**shared, governance_id=GI, idempotency_key="issue-1")
    registry.registry_config = changed
    with pytest.raises(ArgumentError, match="target"):
        resume_managed_issuance(**shared)
    reader.confirm_submission.assert_not_called()
    assert len(registry.submits) == 1


def test_wrappers_must_expose_contract_before_key_generation():
    provider = RotationProvider()
    manager = _manager(provider)
    hooks, _, _ = _hooks()
    wrapped = SimpleNamespace(prepare_key_rotation=Mock(), submit_prepared_event=Mock())
    with patch.object(provider, "generate_key") as generate, pytest.raises(ArgumentError, match="registry_config"):
        manager.rotate_operational_key(wrapped, idempotency_key="rotation", **hooks)
    generate.assert_not_called()


def test_rotation_requires_and_restores_proof_observation():
    from tests.test_key_rotation import _LR

    provider = RotationProvider()
    registry = FakeRotationRegistry()
    registry.registry_config = RegistryConfig("https://registry.example", "v2")
    manager = _manager(provider)
    hooks, _, pauses = _hooks()
    with patch.object(provider, "generate_key") as generate, pytest.raises(ArgumentError):
        manager.rotate_operational_key(registry, idempotency_key="rotation", **hooks)
    generate.assert_not_called()
    reader = _reader(_LR)
    entity = reader._options.entity_key
    previous = provider.signing_key()
    reader._load_complete_history.return_value = SimpleNamespace(current_stream_events=[
        SimpleNamespace(event=SimpleNamespace(event_type="ISSUANCE"),
                        post_keys=(entity, previous), chain={"seq": 0},
                        event_id="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    ])
    prepare = registry.prepare_key_rotation

    def prepare_rotation(*args):
        from dnsid.c2sp_tlog.canonical import canonical_bytes
        from dnsid.c2sp_tlog.stream_verifier import state_hash

        envelope = json.loads(prepare(*args).entry_bytes)
        envelope["prev_state_hash"] = state_hash({
            "fqdn": args[0], "status": "ACTIVE", "entity_thumb": entity.thumbprint(),
            "operational_thumb": previous.thumbprint(),
        })
        return PreparedRegistryEvent(canonical_bytes(envelope))

    registry.prepare_key_rotation = prepare_rotation
    result = manager.rotate_operational_key(registry, idempotency_key="rotation", confirmation_reader=reader, **hooks)
    assert not result.activated and result.submission.state == "submitting"
    assert result.registry_api == "v2"
    pending = manager.resume_key_rotation(registry, result, confirmation_reader=reader, **hooks)
    assert not pending.activated and len(registry.submit_calls) == 1
    original_target = registry.registry_config
    registry.registry_config = RegistryConfig("https://other.example", "v2")
    with pytest.raises(ArgumentError, match="target"):
        manager.resume_key_rotation(registry, pending, confirmation_reader=reader, **hooks)
    registry.registry_config = original_target
    reader.confirm_submission.return_value = replace(result.submission, state="accepted")
    completed = manager.resume_key_rotation(registry, pending, confirmation_reader=reader, **hooks)
    assert completed.activated and pauses[-1] is False
    assert len(registry.submit_calls) == 1


def test_real_reader_confirms_exact_bytes_and_reuses_verified_history():
    fixture = _ReaderFixture()
    reader, _ = fixture._build_log()
    data = reader._source.load_stream(reader.parsed, fixture.DOMAIN).entries[0].data
    with patch.object(reader._source, "load_stream", wraps=reader._source.load_stream) as scan:
        result = reader.confirm_submission(fixture.DOMAIN, data)
        assert result.accepted and result.index == 0
        assert result.entry_hash == hashlib.sha256(data).hexdigest()
        assert reader.confirm_submission(fixture.DOMAIN, data) == result
        assert scan.call_count == 1
        altered = json.loads(data)
        altered["sigs"]["op"]["sig"] = "A" * 86
        from dnsid.c2sp_tlog.canonical import canonical_bytes

        assert reader.confirm_submission(fixture.DOMAIN, canonical_bytes(altered)) is None
        assert scan.call_count == 1


def test_real_reader_rejects_invalid_inclusion_evidence():
    fixture = _ReaderFixture()
    reader, _ = fixture._build_log()
    evidence = reader._source.load_stream(reader.parsed, fixture.DOMAIN)
    data = evidence.entries[0].data
    evidence.entries[0].data = data + b" "
    with patch.object(reader._source, "load_stream", return_value=evidence), pytest.raises(VerificationError):
        reader.confirm_submission(fixture.DOMAIN, data)


@pytest.mark.parametrize("registry", [None, SimpleNamespace(), SimpleNamespace(
    registry_config=RegistryConfig("https://registry.example", "v2"),
)])
def test_foundry_rejects_v2_or_unknown_injected_contract_before_loading_keys(registry):
    from dnsid.foundry import UnsupportedRegistry as FoundryUnsupported
    from dnsid.foundry import create

    config = LoadedConfig(registry=RegistryConfig(api="v2")) if registry is None else LoadedConfig()
    with patch("dnsid.foundry._workflow._operational_key_provider") as load, pytest.raises(FoundryUnsupported):
        create("unsupported", config=config, registry_client=registry)
    load.assert_not_called()


def test_v2_canonical_read_does_not_allow_client_entity_signing():
    from tests.test_manager import _BASE_CANONICAL, TestPublishToRegistry, _make_registry

    manager = TestPublishToRegistry()._manager()
    registry = _make_registry(_BASE_CANONICAL)
    registry.registry_config = RegistryConfig("https://registry.example.com", "v2")
    with pytest.raises(UnsupportedRegistry):
        manager.publish_client_controlled_record(registry)
    registry.get_registration.assert_not_called()
    registry.canonical_record_content.assert_not_called()
    registry.publish_signature.assert_not_called()


def test_invalid_submission_receipt_remains_recoverable_by_proof(issuance):
    shared, registry, store, reader = issuance
    registry.submit_prepared_event = Mock(side_effect=VerificationError("RECORD_INVALID", "bad receipt"))
    with pytest.raises(ManagedIssuanceOperationError) as caught:
        begin_managed_issuance(**shared, governance_id=GI, idempotency_key="issue-1")
    assert not store.state.terminal_failure and not caught.value.retry_same_bytes
    reader.confirm_submission.return_value = SubmissionResult(
        "accepted", store.state.entry_hash, 0, LogRef.parse(f"{LR}@0"),
    )
    assert resume_managed_issuance(**shared).submission.accepted
    assert registry.submit_prepared_event.call_count == 1


def test_stateless_rotation_cannot_sign_unverified_predecessor_fields():
    from dnsid.c2sp_tlog import C2spVerificationContext, parse_prepared_event
    from dnsid.c2sp_tlog.managed_confirmation import validate_rotation_preparation
    from dnsid.models import KeyRotationPreparationRequest

    fixture = _ReaderFixture()
    reader, _ = fixture._build_log()
    previous = reader._load_complete_history(fixture.DOMAIN).current_stream_events[-1].post_keys[1]
    registry = FakeRotationRegistry()
    raw = registry.prepare_key_rotation(
        fixture.DOMAIN, KeyRotationPreparationRequest(previous.thumbprint(), _live_key()), "rotation",
    )
    prepared = parse_prepared_event(raw.entry_bytes, reader.lr, C2spVerificationContext(
        fqdn=fixture.DOMAIN, previous_operational_key=previous,
    ))
    with pytest.raises(ValidationError, match="verified lifecycle"):
        validate_rotation_preparation(reader, prepared, previous)
