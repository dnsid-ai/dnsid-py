"""Open server 0.3.0 routes, outcomes, and instance-safe recovery."""

import asyncio
import hashlib
import json

import httpx
import pytest

from dnsid import (
    AgentRegistrationInput,
    LocalKeyProvider,
    RegistryClient,
    RegistryConfig,
    UnsupportedRegistry,
    load_environment,
    registry_client_from_environment,
)
from dnsid.exceptions import ArgumentError, RegistryRequestError, ValidationError, VerificationError

DOMAIN = "agent.example.test"
LR = "c2sp-tlog:testnet:https://registry.example.test/tlog#saved_stream"
ENTRY = json.dumps({"lr": LR, "seq": 1, "type": "KEY_ROTATION", "new_ku": {"kid": "new"}}).encode()
HASH = hashlib.sha256(ENTRY).hexdigest()


def agent(**changes):
    return {
        "fqdn": DOMAIN,
        "stream_id": "saved_stream",
        "state": "ACTIVE",
        "dns": "published",
        "last_transition_at": "2026-12-03T00:00:00Z",
        "pending_entries": [],
        "record": {
            "v": "dnsid-draft-01",
            "gi": "example.test",
            "ku": f"https://{DOMAIN}/keys",
            "ek": "https://example.test/entity",
            "lr": LR,
            "su": "https://status.example.test/opaque-status",
        },
        **changes,
    }


def client(handler):
    result = RegistryClient("http://127.0.0.1:18080", api="v2")
    result._http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return result


def test_selection_and_environment():
    assert RegistryClient().api == "v1"
    for api in ("v0", "V2", 2):
        with pytest.raises(ArgumentError):
            RegistryConfig(api=api)
    with pytest.raises(ArgumentError, match="explicit"):
        RegistryClient(api="v2")
    env = {"DNSID_REGISTRY_API": "v2", "DNSID_REGISTRY_URL": "http://127.0.0.1:18080"}
    assert load_environment(env).registry == RegistryConfig(env["DNSID_REGISTRY_URL"], "v2")
    with registry_client_from_environment(env, api="v1") as registry:
        assert registry.api == "v1"


@pytest.mark.parametrize("status", [200, 201])
def test_creation_and_mapping(status):
    key = LocalKeyProvider.generate().signing_key()

    def handle(request):
        assert request.url.path == "/v2/agent" and request.method == "POST"
        assert "Idempotency-Key" not in request.headers
        assert json.loads(request.content) == {
            "fqdn": DOMAIN,
            "display_name": "name",
            "public_key": key.to_dict(),
            "capabilities_url": "https://agent.example.test/capabilities",
        }
        return httpx.Response(status, json=agent(issuance_entry="e30="))

    with client(handle) as registry:
        registration = registry.register_agent(
            AgentRegistrationInput(
                domain=DOMAIN,
                name="name",
                public_key_jwk=key,
                managed=True,
                capabilities_url="https://agent.example.test/capabilities",
            )
        )
        assert registration.id == "saved_stream" and registration.registry_api == "v2"
        assert registration.issuance_entry == b"{}" and not registration.issuance_idempotency_key
        assert registration.oidc_issuer_url == ""
        assert registration.publication_config.status_url.endswith("/opaque-status")
        assert registration.publication_config.max_key_age == ""
        assert registration.protocol_status.state == "ACTIVE"


@pytest.mark.parametrize("fields", [
    {}, {"issuance_entry": "!"}, {"issuance_entry": "e30=", "issuance_idempotency_key": "v1"},
])
def test_creation_requires_prepared_entry_without_submission_key(fields):
    with client(lambda _: httpx.Response(201, json=agent(**fields))) as registry:
        with pytest.raises((ValidationError, VerificationError), match="issuance_"):
            registry.register_agent(AgentRegistrationInput(
                domain=DOMAIN, public_key_jwk=LocalKeyProvider.generate().signing_key(),
            ))


@pytest.mark.parametrize(
    "changes",
    [
        {"governance_domain": "example.test"},
        {"root_domain": "example.test"},
        {"zone_id": "zone"},
        {"tier": "live"},
        {"environment": "production"},
        {"metadata": {"x": 1}},
        {"idempotency_key": "create"},
    ],
)
def test_creation_rejects_v1_options_before_network(changes):
    with client(lambda _: pytest.fail("network I/O")) as registry:
        with pytest.raises(ArgumentError):
            registry.register_agent(
                AgentRegistrationInput(
                    public_key_jwk=LocalKeyProvider.generate().signing_key(),
                    **changes,
                )
            )


@pytest.mark.parametrize(
    "operation,args",
    [
        ("canonical_record_content", (DOMAIN, "kid")),
        ("publish_signature", (DOMAIN, "sig")),
        ("unregister_agent", (DOMAIN,)),
        ("verify_agent", (DOMAIN,)),
        ("get_organization_onboarding", ()),
        ("register_live_agent", (None, "key")),
    ],
)
def test_unsupported_operations_are_local(operation, args):
    with client(lambda _: pytest.fail("network I/O")) as registry:
        with pytest.raises(UnsupportedRegistry):
            getattr(registry, operation)(*args)


@pytest.mark.parametrize(
    "code,body,expected",
    [
        (
            200,
            {
                "state": "logged",
                "entry_hash": HASH,
                "index": 3,
                "event_ref": f"{LR}@3",
                "key_id": "new",
            },
            "accepted",
        ),
        (202, {"state": "queued", "entry_hash": HASH}, "submitting"),
        (202, {"state": "queued"}, "indeterminate"),
        (200, {"state": "logged", "entry_hash": "other"}, "indeterminate"),
        (
            200,
            {"state": "logged", "entry_hash": HASH, "index": 3, "event_ref": f"{LR}@4"},
            "indeterminate",
        ),
        (200, {"state": "accepted", "entry_hash": HASH}, "indeterminate"),
        (503, {"error": "submission_busy", "message": "busy"}, "indeterminate"),
        (503, {"error": "tlog_unavailable"}, "indeterminate"),
        (500, {}, "indeterminate"),
        (409, {"error": "wrong_state"}, "indeterminate"),
        (422, {"error": "invalid_entry"}, "rejected"),
        (422, {"error": "preparation_mismatch"}, "rejected"),
        (422, {"error": "signature_invalid"}, "rejected"),
    ],
)
def test_submission_outcomes(code, body, expected):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, json=agent())
        assert request.url.path == f"/v2/agent/{DOMAIN}/events"
        assert request.content == ENTRY and "Idempotency-Key" not in request.headers
        return httpx.Response(code, json=body)

    with client(handle) as registry:
        result = registry.submit_prepared_event(DOMAIN, ENTRY, "local-journal-key")
        assert result.state == expected and result.status_code == code
        assert result.entry_hash == HASH


@pytest.mark.parametrize(
    "document,expected,writes",
    [
        (agent(pending_entries=[{"entry_hash": HASH, "seq": 1}]), "submitting", 0),
        (
            agent(chain_head={"entry_hash": HASH, "seq": 1, "index": 4, "event_ref": f"{LR}@4"}),
            "accepted",
            0,
        ),
        (agent(chain_head={"entry_hash": "0" * 64, "seq": 2}), "indeterminate", 0),
        (agent(pending_entries=[{"entry_hash": "later", "seq": 1}]), "indeterminate", 0),
        (None, "rejected", 0),
        (agent(), "submitting", 1),
        (
            agent(
                stream_id="replacement",
                record={**agent()["record"], "lr": LR.replace("saved_stream", "replacement")},
            ),
            "indeterminate",
            0,
        ),
    ],
)
def test_reconcile_reads_before_any_identical_byte_retry(document, expected, writes):
    requests = []

    def handle(request):
        requests.append(request)
        if request.method == "GET":
            if document is None:
                return httpx.Response(404, json={"error": "not_found", "message": "cancelled"})
            return httpx.Response(200, json=document)
        assert request.content == ENTRY
        return httpx.Response(202, json={"state": "queued", "entry_hash": HASH})

    with client(handle) as registry:
        result = registry.submit_prepared_event(DOMAIN, ENTRY, "local-key")
        assert result.state == expected
        assert requests[0].method == "GET"
        assert sum(r.method == "POST" for r in requests) == writes
        if result.accepted:
            assert result.key_id == "new" and str(result.log_ref) == f"{LR}@4"


def test_replaced_stream_is_not_a_422_rejection():
    replacement = agent(
        stream_id="replacement",
        record={
            **agent()["record"],
            "lr": LR.replace("saved_stream", "replacement"),
        },
    )
    with client(
        lambda req: httpx.Response(
            200 if req.method == "GET" else 422,
            json=replacement if req.method == "GET" else {"error": "invalid_entry"},
        )
    ) as registry:
        assert registry.submit_prepared_event(DOMAIN, ENTRY, "key").state == "indeterminate"


def test_cancel_requires_saved_id_and_reports_replacement():
    def handle(request):
        assert request.method == "POST"
        assert dict(request.url.params) == {"stream_id": "saved_stream"}
        assert request.content == b""
        return httpx.Response(409, json={"error": "stream_moved", "message": "changed"})

    with client(handle) as registry:
        with pytest.raises(ArgumentError):
            registry.cancel_agent(DOMAIN)
        with pytest.raises(RegistryRequestError) as caught:
            registry.cancel_agent(DOMAIN, "saved_stream")
        assert caught.value.registration_replaced


def test_lost_creation_is_not_replayed():
    requests = []

    def handle(request):
        requests.append(request)
        raise httpx.ReadTimeout("lost response")

    with client(handle) as registry:
        with pytest.raises(VerificationError) as caught:
            registry.register_agent(
                AgentRegistrationInput(
                    domain=DOMAIN,
                    public_key_jwk=LocalKeyProvider.generate().signing_key(),
                )
            )
        assert len(requests) == 1
        assert caught.value.registration_registry_api == "v2"
        assert caught.value.registration_idempotency_key == ""


def test_lost_lifecycle_answer_reads_registration_without_another_write():
    methods = []

    def handle(request):
        methods.append(request.method)
        if request.method == "POST":
            raise httpx.ReadTimeout("lost answer")
        return httpx.Response(200, json=agent(state="PROVISIONING"))

    with client(handle) as registry:
        with pytest.raises(VerificationError) as caught:
            registry.cancel_agent(DOMAIN, "saved_stream")
        assert methods == ["POST", "GET"]
        assert caught.value.registration_response["stream_id"] == "saved_stream"


def test_async_uses_the_same_adapter():
    async def run():
        async with client(lambda _: None) as registry:
            registry._async_http_client = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, json=agent()),
                )
            )
            registration = await registry.async_get_registration(DOMAIN)
            status = await registry.async_get_agent_status(DOMAIN)
            assert registration.registry_api == "v2" and status.ready_for_publication

    asyncio.run(run())
