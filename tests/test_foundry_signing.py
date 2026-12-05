"""Concurrent application signing and budgeted rotation drain ordering."""

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from dnsid._verification_budget import verification_budget
from dnsid.foundry import FoundryDeadline, FoundryError, SigningPaused, create
from tests.test_foundry import setup  # noqa: F401


def test_rotation_drains_parallel_signatures_before_generation(setup, monkeypatch):  # noqa: F811
    server, _, args = setup
    identity = create("billing-agent", **args).active()
    old_kid = server.provider.signing_key().kid
    entered = [threading.Event(), threading.Event()]
    release = threading.Event()
    draining = threading.Event()
    generated = threading.Event()
    sign_key = server.provider.sign_key
    wait = identity._signer._condition.wait

    def blocked_sign(kid, payload):
        entered[0 if payload == b"raw" else 1].set()
        assert release.wait(5)
        return sign_key(kid, payload)

    def waiting(timeout=None):
        draining.set()
        return wait(timeout)

    def generate():
        generated.set()
        raise RuntimeError("stopped before generating a key")

    monkeypatch.setattr(server.provider, "sign_key", blocked_sign)
    monkeypatch.setattr(server.provider, "generate_key", generate)
    monkeypatch.setattr(identity._signer._condition, "wait", waiting)
    with ThreadPoolExecutor(max_workers=3) as pool:
        raw = pool.submit(identity.sign, b"raw")
        profile = pool.submit(identity._signer.sign_key, old_kid, b"profile")
        try:
            # Both remote calls must enter concurrently, not serialize on a signing lock.
            assert all(event.wait(2) for event in entered)
            rotation = pool.submit(identity.rotate)
            assert draining.wait(2)
            assert not rotation.done() and not generated.is_set()
            with pytest.raises(SigningPaused):
                identity.sign(b"new signatures are blocked")
        finally:
            release.set()
        assert raw.result(timeout=2) and profile.result(timeout=2)
        with pytest.raises(FoundryError) as failure:
            rotation.result(timeout=2)
        assert isinstance(failure.value.__cause__, RuntimeError)
        assert generated.is_set()


def test_rotation_drain_honors_deadline_with_a_blocked_provider(setup, monkeypatch):  # noqa: F811
    server, _, args = setup
    identity = create("billing-agent", **args).active()
    entered, release = threading.Event(), threading.Event()
    sign_key = server.provider.sign_key

    def blocked_sign(kid, payload):
        entered.set()
        assert release.wait(5)
        return sign_key(kid, payload)

    monkeypatch.setattr(server.provider, "sign_key", blocked_sign)
    monkeypatch.setattr(server.provider, "generate_key", lambda: pytest.fail("must drain first"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        signing = pool.submit(identity.sign, b"blocked")
        try:
            assert entered.wait(2)
            rotation = pool.submit(identity.rotate, timeout=0.05)
            with pytest.raises(FoundryDeadline):
                rotation.result(timeout=1)
            assert not signing.done()
            assert identity._signer.paused
        finally:
            release.set()
        assert signing.result(timeout=2)


def test_failed_signature_releases_drain_counter(setup, monkeypatch):  # noqa: F811
    server, _, args = setup
    identity = create("billing-agent", **args).active()

    def failed_sign(kid, payload):
        raise RuntimeError("provider failed")

    monkeypatch.setattr(server.provider, "sign_key", failed_sign)
    with pytest.raises(RuntimeError, match="provider failed"):
        identity.sign(b"failure")
    with verification_budget(0.05):
        identity._signer.pause_and_drain()
    assert identity._signer.paused
