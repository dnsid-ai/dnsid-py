"""Produce upgrade records with the pinned old SDK, never approximate its documents.

Run from an archived pre-registry checkout with this file copied into tests/.
All private keys are generated for the temporary test directory.
"""

import base64
import dataclasses
import datetime
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from dnsid import JWK, LogRef, SubmissionResult
from dnsid.foundry import FoundryDeadline, create
from tests.test_foundry import saved
from tests.test_foundry import setup as foundry_setup
from tests.test_key_rotation import FakeRotationRegistry, RotationProvider, _hooks, _manager
from tests.test_managed_issuance import begin
from tests.test_managed_issuance import setup as issuance_setup


def encode(value):
    if isinstance(value, JWK):
        return {"jwk": value.to_dict()}
    if isinstance(value, LogRef):
        return {"logRef": str(value)}
    if isinstance(value, bytes):
        return {"bytes": base64.b64encode(value).decode()}
    if isinstance(value, datetime.datetime):
        return {"datetime": value.isoformat()}
    if dataclasses.is_dataclass(value):
        return {field.name: encode(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {key: encode(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [encode(item) for item in value]
    return value


def export(directory):
    directory.mkdir(parents=True, exist_ok=True)
    shared, store, registry, _ = issuance_setup.__wrapped__()
    registry.result = SubmissionResult("pending")
    issuance = begin(shared)
    assert not hasattr(issuance, "registry_api")
    records = {
        "issuance": encode(issuance),
        "issuance_keys": shared["key_provider"]._store.to_dict(),
    }
    provider = RotationProvider()
    registry = FakeRotationRegistry("pending")
    hooks, _, _ = _hooks()
    with _manager(provider) as manager:
        rotation = manager.rotate_operational_key(registry, idempotency_key="old-rotation", **hooks)
    assert not hasattr(rotation, "registry_api")
    records["rotation"] = encode(rotation)
    records["rotation_keys"] = {
        kid: {
            "private": base64.b64encode(private.private_bytes(
                serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )).decode(),
            "public": key.to_dict(),
        }
        for kid, (private, key) in provider._keys.items()
    }
    for complete in (False, True):
        label = "complete" if complete else "pending"
        work = directory / label
        work.mkdir()
        server, store, arguments = foundry_setup.__wrapped__(work)
        if not complete:
            server.submit_error = TimeoutError("lost submission")
        with create("billing-agent", **arguments) as identity:
            if complete:
                identity.active()
            else:
                try:
                    identity.active(timeout=0.05)
                except FoundryDeadline:
                    pass
        operation = saved(store)
        assert "registryApi" not in operation and "registryApi" not in operation["issuance"]
        assert bool(operation["issuance"].get("complete")) == complete
        records[label] = {
            "operation": operation,
            "keys": arguments["key_provider"]._store.to_dict(),
            "entity": server.entity._store.to_dict(),
            "entries": [encode(entry.data) for entry in server.history],
        }
    path = directory / "records.json"
    path.write_text(json.dumps(records))
    path.chmod(0o600)


if __name__ == "__main__":
    export(Path(sys.argv[1]))
