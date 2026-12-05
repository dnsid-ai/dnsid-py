"""Public Foundry rotation adapter, using real dual-signed rotation transactions."""

import datetime
import hashlib
from types import SimpleNamespace

import pytest

from dnsid import LocalKeyProvider, LogRef, PreparedRegistryEvent, SubmissionResult
from dnsid._utils import b64url_encode
from dnsid.c2sp_tlog import C2spChain, prepare_event
from dnsid.c2sp_tlog.canonical import canonical_bytes
from dnsid.c2sp_tlog.event_codec import parse_c2sp_event_entry
from dnsid.foundry import FoundryError, SigningPaused, create
from dnsid.models import KeyRotationEvent
from tests.test_foundry import LR, saved, setup  # noqa: F401


@pytest.mark.parametrize(
    "lag", ["ku", "log", "submission", "activation-crash", "submission-crash", "pending-crash"]
)
def test_rotation_waits_for_both_public_surfaces(setup, monkeypatch, lag):  # noqa: F811
    server, store, args = setup
    identity = create("billing-agent", **args).active()
    old_key = server.provider.signing_key()
    if lag == "activation-crash":
        activate = server.provider.activate

        def interrupted_activate(kid):
            activate(kid)
            raise RuntimeError("process stopped after activation")

        monkeypatch.setattr(server.provider, "activate", interrupted_activate)
    old_provider = LocalKeyProvider.generate()
    old_provider.signing_key = lambda: old_key
    server.public_provider = old_provider
    calls, generated = [], []
    generate = server.provider.generate_key

    def generate_key():
        kid = generate()
        generated.append(kid)
        return kid

    monkeypatch.setattr(server.provider, "generate_key", generate_key)

    def prepare(domain, request, idempotency_key):
        event = KeyRotationEvent(
            domain=domain,
            previous_kid=old_key.kid,
            previous_thumbprint=request.previous_key_id,
            new_kid=request.public_key.kid,
            new_thumbprint=request.public_key.thumbprint(),
            new_public_key=request.public_key,
            timestamp=datetime.datetime(2026, 11, 2, tzinfo=datetime.UTC),
        )
        prepared = prepare_event(
            event,
            LR,
            C2spChain(
                sequence=1,
                previous_event_id=b64url_encode(bytes(32)),
                previous_state_hash=b64url_encode(bytes(32)),
            ),
        )
        return PreparedRegistryEvent(canonical_bytes(prepared.envelope))

    def submit(domain, data, idempotency_key):
        event = parse_c2sp_event_entry(data)
        calls.append((data, idempotency_key))
        if lag == "submission-crash" and len(calls) == 1:
            raise SystemExit("process stopped during submission")
        server.rotation = SimpleNamespace(index=1, data=data, event=event)
        if lag != "ku":
            server.public_provider = SimpleNamespace(signing_key=lambda: event.new_public_key)
        if lag != "log" and len(server.history) == 1:
            server.history.append(server.rotation)
        return SubmissionResult(
            "pending" if lag in {"submission", "pending-crash"} and len(calls) == 1 else "accepted",
            hashlib.sha256(data).hexdigest(),
            1,
            LogRef.parse(f"{LR}@1"),
            event.new_kid,
        )

    server.prepare_key_rotation = prepare
    server.submit_prepared_event = submit

    def sleep(delay):
        if lag == "pending-crash":
            raise SystemExit("process stopped with pending submission")
        if lag == "activation-crash":
            raise RuntimeError("process stopped")
        with pytest.raises(SigningPaused):
            identity.sign(b"paused")
        server.public_provider = SimpleNamespace(
            signing_key=lambda: server.rotation.event.new_public_key,
        )
        if len(server.history) == 1:
            server.history.append(server.rotation)
        return delay * 2

    monkeypatch.setattr("dnsid.foundry._workflow._sleep", sleep)
    if lag == "activation-crash":
        with pytest.raises(FoundryError) as interrupted:
            identity.rotate()
        assert str(interrupted.value.__cause__) == "process stopped"
        identity = create("billing-agent", **args)
        with pytest.raises(SigningPaused):
            identity.sign(b"not recovered")
    if lag in {"submission-crash", "pending-crash"}:
        with pytest.raises(SystemExit, match="process stopped"):
            identity.rotate()
        submission = saved(store)["rotation"]["submission"]
        if lag == "submission-crash":
            assert submission is None
        else:
            assert submission["state"] == "pending"
        identity = create("billing-agent", **args)
        with pytest.raises(SigningPaused):
            identity.sign(b"not recovered")
    result = identity.rotate()
    assert result.success and result.old_kid == old_key.kid
    assert result.new_kid != old_key.kid
    assert generated == [result.new_kid]
    assert all(call == calls[0] for call in calls)
    assert server.provider.jwk(result.old_kid) == old_key
    assert saved(store)["currentPublicKey"]["kid"] == result.new_kid
    assert identity.sign(b"ready")
    assert create("billing-agent", **args).sign(b"reopened")


def test_rotation_before_active_does_not_generate(setup, monkeypatch):  # noqa: F811
    server, _, args = setup
    identity = create("billing-agent", **args)
    monkeypatch.setattr(server.provider, "generate_key", lambda: pytest.fail("must not generate"))
    with pytest.raises(Exception, match=r"call active\(\)"):
        identity.rotate()
