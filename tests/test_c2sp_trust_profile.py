"""DNSid C2SP trust-profile parsing and registry binding."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace

import pytest

from dnsid.c2sp_tlog import (
    C2spTlogParseError,
    C2spTlogVerificationError,
    C2spTlogVerificationOptions,
    ScanStreamSource,
    create_c2sp_tlog_verification_registry,
    parse_c2sp_tlog_trust_profile,
)
from dnsid.c2sp_tlog.stream_bundle import _FetchedStreamBundleSource
from dnsid.exceptions import ArgumentError

_POLICY = (
    "log log.example+3db4ee08+AcqTrBcFGHBx1nuDx/8O/oEI6OxFMFdddyaHkzPb2r58\n"
    "witness primary witness.example+da76602f+BG56HN0psLeP0Tr0xVmP7/TvKpcWbjym8uT7/M2AUFvx\n"
    "quorum primary\n"
)
_KEYS = [
    "dnsid-stream-bundle+dfa43feb+AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "dnsid-stream-bundle+85e03385+AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
]


def _verifier_key(name: str, payload: bytes) -> str:
    key_id = hashlib.sha256(name.encode() + b"\n" + payload).hexdigest()[:8]
    return f"{name}+{key_id}+{base64.b64encode(payload).decode()}"


def _document(**overrides: object) -> bytes:
    profile: dict[str, object] = {
        "version": 1,
        "scope": "public",
        "log_prefix": "https://log.example",
        "tlog_policy": _POLICY,
        "bundle_verifier_keys": _KEYS,
    }
    profile.update(overrides)
    return json.dumps(profile).encode()


def test_catalog_rejects_duplicate_origins_and_mixed_bundle_requirements():
    from dnsid.c2sp_tlog import (
        DnsidManagedVerificationOptions,
        create_dnsid_managed_verification_registry,
    )
    from dnsid.c2sp_tlog.managed_verification_registry import _DEVELOPMENT_TRUST_PROFILE

    profile = parse_c2sp_tlog_trust_profile(_document(bundle_verifier_keys=[]))
    alternate = parse_c2sp_tlog_trust_profile(_document(
        scope="testnet", log_prefix="http://log.example", bundle_verifier_keys=[],
    ))
    for profiles in ([], [profile, profile], [profile, alternate]):
        with pytest.raises(ArgumentError):
            create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
                trust_profiles=profiles,
            ))
    with pytest.raises(ArgumentError, match="duplicate"):
        create_dnsid_managed_verification_registry(DnsidManagedVerificationOptions(
            additional_profiles=[parse_c2sp_tlog_trust_profile(_DEVELOPMENT_TRUST_PROFILE)],
        ))
    with pytest.raises(ArgumentError, match="bundle"):
        create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
            trust_profiles=[profile], require_stream_bundle=True,
        ))


@pytest.mark.parametrize("policy", [
    "quorum none\n",
    _POLICY.replace("quorum primary", "quorum none"),
    _POLICY.replace("quorum primary", "quorum absent"),
    _POLICY.replace("witness.example+da76602f+BG", "witness.example+da76602f+AG"),
    _POLICY.replace("log.example+3db4ee08+Ac", "log.example+3db4ee08+Bc"),
])
def test_invalid_public_policy_rejected_at_construction(policy):
    profile = parse_c2sp_tlog_trust_profile(_document(bundle_verifier_keys=[]))
    invalid = replace(profile, policy_document=policy.encode())
    with pytest.raises(ArgumentError, match="invalid c2sp-tlog trust profile"):
        create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
            trust_profiles=[invalid],
        ))


def test_policy_work_bounds_apply_to_unused_groups_and_repeated_subtrees():
    from dnsid.c2sp_tlog import parse_c2sp_policy_file

    chain = ["group g0 all primary"] + [f"group g{i} all g{i-1}" for i in range(1, 33)]
    repeated = ["group r0 all primary", "group r1 all primary"]
    repeated += [f"group r{i} all r{i-1} r{i-2}" for i in range(2, 25)]
    directives = [f"group w{i} any primary" for i in range(4096)]
    for extra in (chain, repeated, directives,
                  ["group many all " + " ".join(["primary"] * 4097)]):
        with pytest.raises(C2spTlogVerificationError):
            parse_c2sp_policy_file(_POLICY + "\n".join(extra))


def test_discovery_requires_exclusive_bounded_configuration():
    from dnsid.c2sp_tlog import C2spScanLimits

    for settings in (
        {"discovery": False}, {"max_bundle_lifetime_ms": None},
        {"trust_profiles": []}, {"bundle_verifier_keys": []}, {"policy_document": b""},
        {"policy_url": ""}, {"scan_limits": C2spScanLimits(max_entry_bundle_bytes=16_777_473)},
    ):
        options = {"discovery": True, "max_bundle_lifetime_ms": 60_000} | settings
        with pytest.raises(ArgumentError):
            create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(**options))


def test_profile_accepts_rotation_keys_and_constrains_registry() -> None:
    profile = parse_c2sp_tlog_trust_profile(_document())
    assert len(profile.bundle_verifier_keys) == 2
    registry = create_c2sp_tlog_verification_registry(
        C2spTlogVerificationOptions(
            trust_profiles=[profile], max_bundle_lifetime_ms=300_000
        )
    )
    reader = registry.new_reader("c2sp-tlog:public:https://log.example#stream")
    assert isinstance(reader._source, _FetchedStreamBundleSource)
    assert isinstance(reader._source._fallback, ScanStreamSource)
    with pytest.raises(C2spTlogVerificationError, match="trust profile"):
        registry.new_reader("c2sp-tlog:public:https://other.example#stream")
    with pytest.raises(ArgumentError, match="exactly one"):
        create_c2sp_tlog_verification_registry(
            C2spTlogVerificationOptions(
                trust_profiles=[profile],
                policy_document=profile.policy_document,
                max_bundle_lifetime_ms=300_000,
            )
        )
    with pytest.raises(ArgumentError, match="mutually exclusive"):
        create_c2sp_tlog_verification_registry(
            C2spTlogVerificationOptions(
                trust_profiles=[profile],
                bundle_verifier_keys=[],
                max_bundle_lifetime_ms=300_000,
            )
        )
    with pytest.raises(ArgumentError, match="max_bundle_lifetime_ms"):
        create_c2sp_tlog_verification_registry(
            C2spTlogVerificationOptions(trust_profiles=[profile])
        )


@pytest.mark.parametrize(
    "document",
    [
        _document(extra=True),
        _document(version=2),
        _document(log_prefix="https://log.example/"),
        _document(log_prefix="https://other.example"),
        _document(bundle_verifier_keys=[_KEYS[0], _KEYS[0]]),
        _document(bundle_verifier_keys=[_KEYS[0].replace("dnsid-stream-bundle", "other")]),
        _document(bundle_verifier_keys=[_KEYS[0].replace("dfa43feb", "00000000")]),
        _document(
            tlog_policy=_POLICY.replace(
                _POLICY.splitlines()[0],
                "log " + _verifier_key("log.example", base64.b64decode(_KEYS[0].split("+", 2)[2])),
            ),
            bundle_verifier_keys=[_KEYS[0]],
        ),
        (
            b'{"version":1,"version":1,"scope":"public",'
            b'"log_prefix":"https://log.example","tlog_policy":"x",'
            b'"bundle_verifier_keys":[]}'
        ),
    ],
)
def test_profile_rejects_invalid_documents(document: bytes) -> None:
    with pytest.raises((C2spTlogParseError, C2spTlogVerificationError)):
        parse_c2sp_tlog_trust_profile(document)
