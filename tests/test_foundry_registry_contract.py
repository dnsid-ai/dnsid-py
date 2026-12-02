"""Low-level wire additions needed by named Live and issuance recovery."""

from unittest.mock import Mock, patch

import httpx
import pytest

from dnsid import LiveProofRequest, LocalKeyProvider, RegistryClient, SubmissionResult
from dnsid.exceptions import RegistryRequestError, ValidationError, VerificationError
from dnsid.foundry._issuance import IssuanceRegistry
from dnsid.registry_client import _live_provisioning_from_response
from tests.test_foundry import DOMAIN, FoundryServer


def test_challenge_free_replay_domain_present_absent_or_invalid():
    provider = LocalKeyProvider.generate()
    raw = {
        "request_id": "request-1",
        "agent_id": "id-1",
        "status": "PROVISIONING",
        "challenge": "",
        "challenge_message": "",
    }
    assert _live_provisioning_from_response(raw, provider.signing_key()).domain == ""
    assert (
        _live_provisioning_from_response(
            dict(raw, domain="Agent.Example.COM."), provider.signing_key()
        ).domain
        == DOMAIN
    )
    with pytest.raises(ValidationError):
        _live_provisioning_from_response(
            dict(raw, domain="https://invalid"), provider.signing_key()
        )


def test_wire_domain_wins_and_compatibility_transcript_is_not_read():
    provider = LocalKeyProvider.generate()
    server = FoundryServer(provider)
    raw = server.challenge(provider.signing_key(), "request-1")
    raw["domain"] = "Agent.Example.COM."
    raw["challenge_message"] = "not-a-transcript"
    result = _live_provisioning_from_response(raw, provider.signing_key())
    assert result.domain == DOMAIN and result.challenge_transcript is None


def test_challenge_members_are_optional():
    provider = LocalKeyProvider.generate()
    raw = {"request_id": "request-1", "agent_id": "id-1", "status": "PROVISIONING"}
    result = _live_provisioning_from_response(dict(raw, domain=DOMAIN), provider.signing_key())
    assert (result.domain, result.challenge, result.challenge_message) == (DOMAIN, "", "")
    with pytest.raises(VerificationError):
        _live_provisioning_from_response(dict(raw, challenge=7), provider.signing_key())


def test_live_proof_routes_warn_deprecated():
    with RegistryClient("https://registry.example", api_key="test-placeholder") as client:
        response = httpx.Response(202, json={"request_id": "r", "agent_id": "a", "status": "s"})
        with (
            patch.object(client, "_http_request", return_value=response),
            pytest.warns(DeprecationWarning, match="submit_live_proof"),
        ):
            client.submit_live_proof(
                DOMAIN,
                LiveProofRequest("live-1", "challenge", LocalKeyProvider.generate().signing_key(), "sig"),
            )


def test_onboarding_without_governance_domain_keeps_proof_but_is_not_ready():
    body = {
        "org_id": "org-1", "ek": {"status": "verified"},
        "gi": {"domain": "example.com", "state": "verified", "gate_authorized": True},
    }
    with RegistryClient("https://registry.example", api_key="test-placeholder") as client:
        with patch.object(client, "_http_request", return_value=httpx.Response(200, json=body)):
            assert client.get_organization_onboarding() == {**body, "bindings_ready": False}


def test_issuance_prepare_preserves_wire_status_and_code():
    response = httpx.Response(409, json={"error": "TLOG_PREPARATION_MISMATCH"})
    with (
        RegistryClient("https://registry.example", api_key="test-placeholder") as client,
        patch.object(
            client,
            "_http_request",
            return_value=response,
        ),
    ):
        with pytest.raises(RegistryRequestError) as caught:
            client.prepare_issuance(DOMAIN, "issuance-1")
    assert caught.value.status_code == 409
    assert caught.value.error_code == "TLOG_PREPARATION_MISMATCH"


def test_pending_202_is_not_a_registry_request_error():
    registry, store = Mock(), Mock()
    registry.submit_prepared_event.return_value = SubmissionResult("pending", status_code=202)
    result = IssuanceRegistry(registry, store).submit_prepared_event(DOMAIN, b"{}", "issuance-1")
    assert result.state == "pending" and result.status_code == 202
    assert store.request_error is None


def test_submission_rejection_preserves_http_status_with_normalized_result():
    response = httpx.Response(422, json={"error": "IDEMPOTENCY_MISMATCH"})
    with (
        RegistryClient("https://registry.example", api_key="test-placeholder") as client,
        patch.object(
            client,
            "_http_request",
            return_value=response,
        ),
    ):
        result = client.submit_prepared_event(DOMAIN, b"{}", "issuance-1")
    assert result.state == "rejected" and result.status_code == 422
    assert result.error_code == "IDEMPOTENCY_MISMATCH"
