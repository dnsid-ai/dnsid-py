"""Shared management-target and proof-observation checks for durable workflows."""

from __future__ import annotations

from .._verification_budget import verification_operation
from ..exceptions import ArgumentError
from ..models import JWK, RegistryConfig
from ..registry_client import _registry_target
from .prepared import PreparedC2spTlogEvent
from .reader import C2spTlogReader
from .stream_verifier import state_hash


def management_context(
    client: object, reference: str, reader: C2spTlogReader | None,
    *, entity_key: JWK | None = None, saved_url: str | None = None,
    saved_api: str | None = None, saved_mode: str | None = None,
) -> RegistryConfig:
    """Validate the effective contract and original target before side effects."""
    target = _registry_target(client)
    mode = "proof_observation" if target.api == "v2" else "keyed_replay"
    if saved_url is not None and (saved_url, saved_api, saved_mode) != (
        target.registry_url, target.api, mode,
    ):
        raise ArgumentError("registry recovery target or confirmation mode changed")
    if target.api == "v2":
        if not isinstance(reader, C2spTlogReader) or reader.parsed.lr != reference or (
            reader.parsed.entry_index is not None
        ):
            raise ArgumentError(
                "registry v2 requires a proof-verifying reader bound to the saved lr"
            )
        if entity_key is None and reader._options.entity_key is None and (
            reader._trusted_entity_key is None
        ):
            raise ArgumentError(
                "registry v2 confirmation requires an independently trusted entity key"
            )
    return target


@verification_operation
def validate_rotation_preparation(
    reader: C2spTlogReader, prepared: PreparedC2spTlogEvent, previous_key: JWK,
) -> None:
    """Check stateless preparation against independently verified predecessor state."""
    from ..exceptions import ValidationError

    domain = str(prepared.envelope["fqdn"])
    history = reader._load_complete_history(domain, require_fresh=True)
    previous = history.current_stream_events[-1]
    keys = previous.post_keys
    if previous.event.event_type in {"REVOCATION", "RETIREMENT"} or keys is None or (
        keys[1].kid != previous_key.kid or keys[1].thumbprint() != previous_key.thumbprint()
    ):
        raise ValidationError("rotation does not extend the active operational key")
    sequence = previous.chain["seq"]
    if not isinstance(sequence, int):
        raise ValidationError("verified predecessor is missing its sequence")
    expected = {
        "seq": sequence + 1,
        "prev_event_id": previous.event_id,
        "prev_state_hash": state_hash({
            "fqdn": domain, "status": "ACTIVE", "entity_thumb": keys[0].thumbprint(),
            "operational_thumb": keys[1].thumbprint(),
        }),
    }
    if any(prepared.envelope.get(name) != value for name, value in expected.items()):
        raise ValidationError("rotation preparation does not extend verified lifecycle history")
