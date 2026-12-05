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
from dnsid.enums import VerificationCode
from dnsid.exceptions import (
    ManagedKeyRotationActivationError,
    RegistryRequestError,
    ValidationError,
    VerificationError,
)
from dnsid.foundry import FoundryError, SigningPaused, create
from dnsid.models import KeyRotationEvent
from tests.test_foundry import LR, saved, setup  # noqa: F401


@pytest.mark.parametrize(
    "lag",
    [
        "ku",
        "log",
        "submission",
        "activation-crash",
        "submission-crash",
        "pending-crash",
        "rejected",
        "algorithm-mismatch",
        "invalid-preparation",
        "invalid-acceptance",
        "rejected-changed-key",
        "rejected-log-unavailable",
        "activation-permission",
        "activation-key-mismatch",
        "prepare-denied",
        "aws-complete",
        "aws-submission-crash",
    ],
)
def test_rotation_waits_for_both_public_surfaces(setup, monkeypatch, lag):  # noqa: F811
    server, store, args = setup
    if lag.startswith("aws-"):
        import boto3

        from dnsid.aws_kms_key_provider import AwsKmsConfig, AwsKmsKeyProvider
        from dnsid.config_loading import KeySource
        from tests.test_aws_kms_key_provider import FakeKmsFacade

        kms = FakeKmsFacade()
        initial_ref = "arn:aws:kms:us-east-1:111122223333:key/original"
        kms.add_ed25519_key(initial_ref)
        server.provider = AwsKmsKeyProvider.load(
            kms,
            AwsKmsConfig(
                algorithm="ED25519_SHA_512",
                active_key_id=initial_ref,
            ),
        )
        server.public_provider = server.provider
        server.reader.verify_bilateral_binding.return_value.initial_operational_thumbprint = (
            server.provider.signing_key().thumbprint()
        )
        args.pop("key_provider")
        args["config"].key_source = KeySource(provider="aws-kms", key_ref=initial_ref)
        monkeypatch.setattr(
            boto3, "Session", lambda **kwargs: SimpleNamespace(client=lambda *a, **kw: None)
        )
        monkeypatch.setattr("dnsid.aws_kms_key_provider.BotoKmsFacade", lambda client: kms)
    identity = create("billing-agent", **args).active()
    if lag.startswith("aws-"):
        server.provider = identity._facade.provider
    old_key = server.provider.signing_key()
    server.reader.rebuild_history.side_effect = lambda domain: [
        entry.event for entry in server.history
    ]
    if lag == "algorithm-mismatch":
        monkeypatch.setattr(server.provider, "generation_algorithm", lambda: "ES256")
    if lag == "rejected-log-unavailable":
        server.reader.verify_non_revocation.side_effect = VerificationError(
            VerificationCode.LOG_ERROR,
            "log unavailable",
            transient=True,
        )
    if lag == "activation-permission":

        def denied_activate(kid):
            raise PermissionError("provider activation denied")

        monkeypatch.setattr(server.provider, "activate", denied_activate)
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
        if lag == "prepare-denied":
            raise RegistryRequestError("/prepare", 403, "FORBIDDEN")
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
        if lag == "invalid-preparation":
            prepared.envelope["fqdn"] = "other.example"
        return PreparedRegistryEvent(canonical_bytes(prepared.envelope))

    def submit(domain, data, idempotency_key):
        event = parse_c2sp_event_entry(data)
        calls.append((data, idempotency_key))
        if lag in {"submission-crash", "aws-submission-crash"} and len(calls) == 1:
            raise SystemExit("process stopped during submission")
        server.rotation = SimpleNamespace(index=1, data=data, event=event)
        if lag == "activation-key-mismatch":
            other = LocalKeyProvider.generate().signing_key()
            jwk = server.provider.jwk
            monkeypatch.setattr(
                server.provider, "jwk", lambda kid: other if kid == old_key.kid else jwk(kid)
            )
        if lag in {"rejected", "rejected-log-unavailable"}:
            return SubmissionResult("rejected", error_code="TLOG_INVALID_ENTRY")
        if lag != "ku":
            server.public_provider = SimpleNamespace(signing_key=lambda: event.new_public_key)
        if lag != "log" and len(server.history) == 1:
            server.history.append(server.rotation)
        if lag == "rejected-changed-key":
            return SubmissionResult("rejected", error_code="TLOG_INVALID_ENTRY")
        return SubmissionResult(
            "pending" if lag in {"submission", "pending-crash"} and len(calls) == 1 else "accepted",
            "0" * 64 if lag == "invalid-acceptance" else hashlib.sha256(data).hexdigest(),
            1,
            LogRef.parse(f"{LR}@1"),
            event.new_kid,
        )

    server.prepare_key_rotation = prepare
    server.submit_prepared_event = submit

    def sleep(delay):
        if lag in {"activation-permission", "activation-key-mismatch"}:
            pytest.fail("permanent local activation errors must not enter publication polling")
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
        assert isinstance(interrupted.value.__cause__, ManagedKeyRotationActivationError)
        assert str(interrupted.value.__cause__.__cause__) == "process stopped after activation"
        identity = create("billing-agent", **args)
        with pytest.raises(SigningPaused):
            identity.sign(b"not recovered")
    if lag in {"submission-crash", "pending-crash", "aws-submission-crash"}:
        with pytest.raises(SystemExit, match="process stopped"):
            identity.rotate()
        submission = saved(store)["rotation"]["submission"]
        if lag in {"submission-crash", "aws-submission-crash"}:
            assert submission is None
        else:
            assert submission["state"] == "pending"
        with pytest.raises(FoundryError, match="rotation is pending"):
            identity.active()
        with store.lock(identity._key):
            document = store.load(identity._key)
            document["signingPaused"] = False
            store.save(identity._key, document)
        previous_provider = server.provider
        identity = create("billing-agent", **args)
        if lag.startswith("aws-"):
            server.provider = identity._facade.provider
            assert server.provider is not previous_provider
        with pytest.raises(SigningPaused):
            identity.sign(b"not recovered")
        with pytest.raises(FoundryError, match="rotation is pending"):
            identity.active()
    if lag in {"activation-permission", "activation-key-mismatch"}:
        with pytest.raises(FoundryError) as failed:
            identity.rotate()
        assert isinstance(failed.value.__cause__, ManagedKeyRotationActivationError)
        expected = PermissionError if lag == "activation-permission" else ValidationError
        assert isinstance(failed.value.__cause__.__cause__, expected)
        assert saved(store)["rotation"]["submission"]["state"] == "accepted"
        with pytest.raises(SigningPaused):
            identity.sign(b"local activation failed")
        return
    if lag in {"rejected", "algorithm-mismatch", "invalid-preparation", "prepare-denied"}:
        with pytest.raises(FoundryError):
            identity.rotate()
        document = saved(store)
        assert not document["signingPaused"]
        assert "rotation" not in document and "rotationIntent" not in document
        assert document["lastRotationIntent"]["id"]
        if lag == "rejected":
            assert document["lastRotation"]["submission"]["state"] == "rejected"
        assert identity.sign(b"old key still active")
        assert create("billing-agent", **args).sign(b"reopened")
        identity.active()
        return
    if lag in {"invalid-acceptance", "rejected-changed-key", "rejected-log-unavailable"}:
        with pytest.raises(FoundryError) as failed_restore:
            identity.rotate()
        if lag in {"rejected-changed-key", "rejected-log-unavailable"}:
            assert failed_restore.value.resumable
        document = saved(store)
        assert document["signingPaused"] and document["rotation"]
        with pytest.raises(SigningPaused):
            identity.sign(b"unsafe to restore")
        return
    result = identity.rotate()
    assert result.success and result.old_kid == old_key.kid
    assert result.new_kid != old_key.kid
    assert generated == [result.new_kid]
    assert all(call == calls[0] for call in calls)
    assert server.provider.jwk(result.old_kid) == old_key
    assert saved(store)["currentPublicKey"]["kid"] == result.new_kid
    assert identity.sign(b"ready")
    reopened = create("billing-agent", **args)
    assert reopened.sign(b"reopened")
    if lag.startswith("aws-"):
        assert reopened._facade.provider is not server.provider
        assert reopened._facade.provider.signing_key().kid == result.new_kid
        assert saved(store)["providerState"]["active_key_id"] != initial_ref
        assert kms._counter == 1


def test_rotation_before_active_does_not_generate(setup, monkeypatch):  # noqa: F811
    server, _, args = setup
    identity = create("billing-agent", **args)
    monkeypatch.setattr(server.provider, "generate_key", lambda: pytest.fail("must not generate"))
    with pytest.raises(Exception, match=r"call active\(\)"):
        identity.rotate()
