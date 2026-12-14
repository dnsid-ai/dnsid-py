"""Verify advertised roots through signed records, real histories and retained stores."""

import asyncio
import base64
import datetime
import json
import threading

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from dnsid import (
    JWKS,
    DnsidConfig,
    DnsIdTxtRecord,
    IdentityConfig,
    IdentityManager,
    IdentityManagerDependencies,
    TrustedEntity,
    VerificationCode,
    VerificationConfig,
    VerificationError,
)
from dnsid._utils import b64url_encode
from dnsid._verification_budget import verification_budget
from dnsid.c2sp_tlog import (
    C2spCheckpointStoreError,
    C2spTlogError,
    C2spTlogReader,
    C2spTlogTransportError,
    C2spTlogVerificationOptions,
    InMemoryCheckpointStore,
    create_c2sp_tlog_verification_registry,
    parse_c2sp_tlog_trust_profile,
)
from dnsid.models import AgentStatus, TLSCertificate, TransportConfig, TXTRecord
from tests import test_c2sp_migration as migration
from tests.conftest import MockDNSResolver, RealKeyProvider
from tests.test_c2sp_resource_fetcher import _mock_fetcher
from tests.test_config_loading import _tls_server

DOMAIN = "agent.example.com"
GI = "example.com"
FIRST = "first.example"
SECOND = "second.example:8443/path"
PROFILE = "/dnsid-trust-profile"


class Site:
    def __init__(self, monkeypatch, bundles, origins=(FIRST, SECOND)):
        self.now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
        monkeypatch.setattr(migration, "_NOW", self.now)
        monkeypatch.setattr(migration, "_DOMAIN", DOMAIN)
        self.logs = logs = migration._Logs.create()
        first, second = origins
        logs.lr = lambda name: f"c2sp-tlog:testnet:https://{second if name == 'second' else first}#{name}"
        self.first = logs.issuance("first", gi=GI)
        self.target = logs.migration("second", self.first, 0, domain=DOMAIN)
        self.bundles = bundles
        self.fetcher = migration._Fetcher(migration._profile_resources(logs, bundles))
        self.store = InMemoryCheckpointStore(max_discovery_origins=2)
        self.registry = self.new_registry()
        self.record = DnsIdTxtRecord(
            v="dnsid-draft-01", gi=GI, ek=f"https://{GI}/entity.jwks",
            ku=f"https://{DOMAIN}/agent.jwks", lr=self.target, su=f"https://{DOMAIN}/status",
            identity_fqdn=DOMAIN,
        )
        self.record.sg = b64url_encode(logs.entity_private.sign(self.record.canonical().encode()))
        tls = TLSCertificate(not_after=self.now + datetime.timedelta(days=1),
                             san_dns_names=[DOMAIN, GI])

        def keys(url, **kwargs):
            key = logs.operational_key if url == self.record.ku else logs.entity_key
            return JWKS([key]), tls

        async def async_keys(manager, url, **kwargs):
            return keys(url)

        async def async_status(manager, *args, **kwargs):
            return AgentStatus("ACTIVE", self.now)

        monkeypatch.setattr("dnsid.manager._fetch_jwks", keys)
        monkeypatch.setattr(IdentityManager, "_async_fetch_key_set", async_keys)
        monkeypatch.setattr(IdentityManager, "_async_fetch_status", async_status)
        monkeypatch.setattr("dnsid.manager._fetch_strict_json_status",
                            lambda *args, **kwargs: AgentStatus("ACTIVE", self.now))

    def new_registry(self, **options):
        return create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
            discovery=True, resource_fetcher=self.fetcher, trusted_checkpoint_store=self.store,
            checkpoint_freshness_ms=60_000, max_bundle_lifetime_ms=60_000, **options,
        ))

    def manager(self, trusted=None, *, local=False):
        resolver = MockDNSResolver({f"_dnsid.{DOMAIN}": [
            TXTRecord(strings=[self.record.serialize().encode()], ttl=60),
        ]})
        deps = IdentityManagerDependencies(dns_resolver=resolver, log_registry=self.registry)
        config = DnsidConfig(verification=VerificationConfig(
            trusted_entities=trusted, status_check_interval=datetime.timedelta(seconds=10),
        ))
        provider = None
        if local:
            config.identity = IdentityConfig(domain=DOMAIN, governance_id=GI,
                                             log_ref=self.target, status_url=self.record.su)
            provider = RealKeyProvider("operational", {
                "operational": (self.logs.operational_private, self.logs.operational_key),
            })
        return IdentityManager(config, provider, deps)

    def assert_empty(self, manager):
        assert manager._cache.get(DOMAIN) is None
        assert self.store.get(FIRST) is self.store.get(SECOND) is None
        assert self.store._discovery_count == 0

    def assert_requests(self, times=1):
        assert sorted(self.fetcher.calls) == sorted(list(self.fetcher.resources) * times)


@pytest.fixture(params=[False, True], ids=["scanner", "bundle"])
def site(request, monkeypatch):
    return Site(monkeypatch, request.param)


async def verify(manager, asynchronous):
    if asynchronous:
        return await manager.async_verify_domain(DOMAIN)
    return manager.verify_domain(DOMAIN)


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("signature", ["", b64url_encode(bytes(64))])
async def test_authenticate_before_discovery(site, asynchronous, signature):
    site.record.sg = signature
    async with site.manager() as manager:
        with pytest.raises(VerificationError) as error:
            await verify(manager, asynchronous)
        assert error.value.code == (VerificationCode.SIGNATURE_INVALID if signature
                                    else VerificationCode.RECORD_INVALID)
        assert not site.fetcher.calls
        site.assert_empty(manager)


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("trusted", [[], [TrustedEntity("other.example")],
                                     [TrustedEntity(GI, [b64url_encode(bytes(32))])]])
async def test_denied_migration_then_accepted(site, asynchronous, trusted):
    async with site.manager(trusted) as denied:
        for attempt in (1, 2):
            with pytest.raises(VerificationError) as error:
                await verify(denied, asynchronous)
            assert error.value.code == VerificationCode.COUNTERPARTY_NOT_ACCEPTED
            site.assert_empty(denied)
            site.assert_requests(attempt)
    async with site.manager() as manager:
        result = await verify(manager, asynchronous)
        assert site.store._discovery_count == 2
        assert all(site.store.get(o).discovery_scope == "testnet" for o in (FIRST, SECOND))
        assert (await verify(manager, asynchronous)).domain == DOMAIN
        site.assert_requests(3)
        manager.verify_log_evidence(result)
        manager.load_domain_log(result)
        site.assert_requests(5)


def test_local_confirmation_does_not_bypass_counterparty_acceptance(site):
    with site.manager([], local=True) as manager:
        assert manager.verify_local_publication().domain == DOMAIN
        assert site.store._discovery_count == 2
        with pytest.raises(VerificationError) as error:
            manager.verify_domain(DOMAIN)
        assert error.value.code == VerificationCode.COUNTERPARTY_NOT_ACCEPTED
        site.assert_requests()


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("clock_back", [False, True])
async def test_expiry_while_waiting_for_publication(site, monkeypatch, asynchronous, clock_back):
    # Only the predecessor expires. No target write may start before checking it.
    earlier = site.now - datetime.timedelta(seconds=5)
    monkeypatch.setattr(migration, "_NOW", earlier)
    if not clock_back:
        resources = migration._profile_resources(site.logs, site.bundles)
        site.fetcher.resources.update({k: v for k, v in resources.items() if FIRST in k})
    async with site.manager() as manager:
        accept = manager._accept_verification

        def after_acceptance(*args, **kwargs):
            result = accept(*args, **kwargs)
            delta = -1 if clock_back else (26 if site.bundles else 56)
            monkeypatch.setattr(C2spTlogReader, "_now_ms",
                                staticmethod(lambda: (site.now.timestamp() + delta) * 1000))
            return result

        monkeypatch.setattr(manager, "_accept_verification", after_acceptance)
        reason = "future" if clock_back else ("expired" if site.bundles else "stale")
        with pytest.raises(VerificationError, match=reason) as error:
            await verify(manager, asynchronous)
        assert error.value.category == "INVALID_EVIDENCE" and not error.value.transient
        site.assert_empty(manager)
        site.assert_requests()


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_partial_publication_is_preserved_and_reconciled(site, monkeypatch, asynchronous):
    advance = site.store.verify_and_advance

    def fail_second(candidate, check):
        if candidate.origin == FIRST:
            raise C2spCheckpointStoreError("store unavailable")
        advance(candidate, check)

    async with site.manager() as manager:
        monkeypatch.setattr(site.store, "verify_and_advance", fail_second)
        with pytest.raises(VerificationError) as error:
            await verify(manager, asynchronous)
        assert error.value.category == "CHECKPOINT_STORE_ERROR"
        assert manager._cache.get(DOMAIN) is None
        committed = site.store.get(SECOND)
        assert committed.discovery_scope == "testnet"
        assert site.store.get(FIRST) is None and site.store._discovery_count == 1
        monkeypatch.setattr(site.store, "verify_and_advance", advance)
        await verify(manager, asynchronous)
        site.assert_requests(2)
        assert site.store.get(SECOND) == committed and site.store._discovery_count == 2


def test_cancel_before_first_write(site, monkeypatch):
    cancel = threading.Event()
    advance = site.store.verify_and_advance

    def interrupt(candidate, check):
        cancel.set()
        advance(candidate, check)

    monkeypatch.setattr(site.store, "verify_and_advance", interrupt)
    with site.manager() as manager, verification_budget(cancelled=cancel):
        with pytest.raises(VerificationError) as error:
            manager.verify_domain(DOMAIN)
        assert error.value.code == VerificationCode.DEADLINE_EXCEEDED
        cancel.clear()
        site.assert_empty(manager)
        site.assert_requests()


@pytest.mark.asyncio
async def test_cancel_async_publication_worker(site, monkeypatch):
    started = threading.Event()
    release = threading.Event()
    advance = site.store.verify_and_advance

    def wait(candidate, check):
        started.set()
        assert release.wait(5)
        advance(candidate, check)

    monkeypatch.setattr(site.store, "verify_and_advance", wait)
    async with site.manager() as manager:
        task = asyncio.create_task(manager.async_verify_domain(DOMAIN))
        try:
            assert await asyncio.to_thread(started.wait, 5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            release.set()
    site.assert_empty(manager)
    site.assert_requests()


@pytest.mark.asyncio
async def test_concurrent_denied_and_accepted_are_isolated(site, monkeypatch):
    barrier = threading.Barrier(2)
    fetch = site.fetcher.fetch_bounded

    def concurrent_fetch(url, maximum):
        if url == f"https://{FIRST}{PROFILE}":
            barrier.wait(5)
        return fetch(url, maximum)

    monkeypatch.setattr(site.fetcher, "fetch_bounded", concurrent_fetch)
    async with site.manager([]) as denied, site.manager() as accepted:
        rejected, result = await asyncio.gather(
            denied.async_verify_domain(DOMAIN), accepted.async_verify_domain(DOMAIN),
            return_exceptions=True,
        )
        assert rejected.code == VerificationCode.COUNTERPARTY_NOT_ACCEPTED
        assert denied._cache.get(DOMAIN) is None
        assert result.domain == accepted._cache.get(DOMAIN).domain == DOMAIN
        assert site.store._discovery_count == 2
        site.assert_requests(2)


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("fault", ["LOG_ROLLBACK", "LOG_FORK", "LOG_INCONSISTENT"])
async def test_rotating_roots_cannot_reset_continuity(site, monkeypatch, asynchronous, fault):
    logs = site.logs
    reader = site.registry.new_reader(site.first)

    async def read():
        args = (DOMAIN, site.first + "@0", logs.entity_key)
        limits = dict(max_depth=2, max_events=4, max_response_bytes=100_000,
                      seen_log_references=frozenset())
        if asynchronous:
            return await reader.async_rebuild_history_through(*args, **limits)
        return reader.rebuild_history_through(*args, **limits)

    if fault == "LOG_ROLLBACK":
        logs.terminate(site.first)
    for _ in range(2):
        site.fetcher.resources = migration._profile_resources(logs, site.bundles)
        await read()
    retained = site.store.get(FIRST)
    assert retained.tree_size == (2 if fault == "LOG_ROLLBACK" else 1)
    if fault == "LOG_ROLLBACK":
        logs.entries[site.first].pop()
    else:
        monkeypatch.setattr(migration, "_NOW", site.now - datetime.timedelta(seconds=1))
        logs.issuance("first", gi=GI)
        if fault == "LOG_INCONSISTENT":
            logs.terminate(site.first)
    site.fetcher.resources = migration._profile_resources(logs, site.bundles)
    tile = f"https://{FIRST}/tile/0/000.p/2"
    if site.bundles and fault == "LOG_INCONSISTENT":
        site.fetcher.resources[tile] = b"".join(map(migration.leaf_hash, logs.entries[site.first]))
    with pytest.raises(VerificationError) as error:
        await read()
    assert error.value.category == fault and not error.value.transient
    assert site.store.get(FIRST) == retained and site.store._discovery_count == 1
    assert site.fetcher.calls.count(f"https://{FIRST}{PROFILE}") == 3
    if site.bundles:
        assert not any("/checkpoint" in url or "/tile/entries" in url for url in site.fetcher.calls)
        assert (tile in site.fetcher.calls) == (fault == "LOG_INCONSISTENT")


@pytest.mark.asyncio
async def test_scope_race_and_reopening_store(site, monkeypatch):
    other = migration._Logs.create()
    other.lr = lambda name: site.first.replace("testnet", "private-other")
    lr = other.issuance("first", gi=GI)
    fetcher = migration._Fetcher(migration._profile_resources(other, site.bundles))
    registry = create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
        discovery=True, resource_fetcher=fetcher, trusted_checkpoint_store=site.store,
        max_bundle_lifetime_ms=60_000,
    ))
    barrier = threading.Barrier(2)
    advance = site.store.verify_and_advance

    def race(candidate, check):
        barrier.wait(5)
        advance(candidate, check)

    monkeypatch.setattr(site.store, "verify_and_advance", race)

    async def bind(reg, ref, logs):
        await reg.new_reader(ref).async_verify_bilateral_binding(
            site.record, logs.entity_key, logs.operational_key,
        )

    calls = [(site.registry, site.first, site.logs), (registry, lr, other)]
    results = await asyncio.gather(*(bind(*args) for args in calls), return_exceptions=True)
    assert results.count(None) == 1
    winner = results.index(None)
    assert results[1 - winner].category == "CHECKPOINT_STORE_ERROR"
    retained = site.store.get(FIRST)
    assert retained.discovery_scope == ("testnet", "private-other")[winner]
    assert site.store._discovery_count == 1
    monkeypatch.setattr(site.store, "verify_and_advance", advance)
    if not winner:
        site.fetcher = fetcher
    with pytest.raises(VerificationError) as error:
        await bind(site.new_registry(), *calls[1 - winner][1:])
    assert error.value.category == "CHECKPOINT_STORE_ERROR"
    assert site.store.get(FIRST) == retained


def test_failed_migration_does_not_authorize_fetched_predecessor(site):
    # Validly signed migration names a predecessor with the wrong governance ID.
    site.logs.issuance("first", gi="other.example")
    site.fetcher.resources = migration._profile_resources(site.logs, site.bundles)
    with site.manager() as manager:
        with pytest.raises(VerificationError) as error:
            manager.verify_domain(DOMAIN)
        assert error.value.code == VerificationCode.LOG_ERROR
        site.assert_requests()
        site.assert_empty(manager)


@pytest.mark.parametrize("fault", ["scope", "log_prefix", "origin", "version", "extra",
                                   "duplicate", "key", "role", "complexity", "quorum"])
def test_invalid_advertised_profiles_are_permanent(site, fault):
    url = f"https://{SECOND}{PROFILE}"
    profile = json.loads(site.fetcher.resources[url])
    policy = profile["tlog_policy"]
    if fault == "scope":
        profile["scope"] = "public"
    elif fault == "log_prefix":
        profile["log_prefix"] += "/other"
    elif fault == "origin":
        profile["tlog_policy"] = policy.replace(SECOND, FIRST)
    elif fault == "version":
        profile["version"] = 2
    elif fault == "extra":
        profile["credentials"] = "not permitted"
    elif fault == "key":
        profile["bundle_verifier_keys"] = ["invalid"]
    elif fault == "role":
        log = policy.split()[1].split("+", 2)[2]
        witness = policy.splitlines()[1].split()[2].split("+", 2)[2]
        overlap = base64.b64encode(b"\x04" + base64.b64decode(log)[1:]).decode()
        profile["tlog_policy"] = policy.replace(witness, overlap)
    elif fault == "complexity":
        profile["tlog_policy"] += "group many all " + "w " * 4097 + "\n"
    elif fault == "quorum":
        profile["tlog_policy"] = policy.replace("quorum w", "quorum none")
    data = json.dumps(profile).encode()
    site.fetcher.resources[url] = b'{"version":1,' + data[1:] if fault == "duplicate" else data
    with site.manager() as manager:
        with pytest.raises(VerificationError) as error:
            manager.verify_domain(DOMAIN)
        assert error.value.code == VerificationCode.LOG_ERROR and not error.value.transient
        site.assert_empty(manager)
        if fault == "quorum":
            assert len(site.fetcher.calls) > 1  # testnet permits none, lifecycle needs a timestamp.
        else:
            assert site.fetcher.calls == [url]


@pytest.mark.parametrize("allowed", [False, True])
def test_authenticated_record_uses_exact_private_https_paths(tmp_path, monkeypatch, allowed):
    requests = []
    responses = {}
    with _tls_server(tmp_path, responses, requests) as (url, ca):
        origin = url.split("/")[2]
        site = Site(monkeypatch, False, (f"{origin}/nested/first", f"{origin}/nested/second"))
        for resource, data in site.fetcher.resources.items():
            responses[httpx.URL(resource).raw_path.decode()] = data
        transport = TransportConfig(
            ca_bundle_path=ca, private_address_hosts=frozenset({"localhost"} if allowed else set()),
        )
        with create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
            discovery=True, transport_config=transport, trusted_checkpoint_store=site.store,
            max_bundle_lifetime_ms=60_000,
        )) as site.registry, site.manager() as manager:
            if allowed:
                manager.verify_domain(DOMAIN)
                assert sorted(requests) == sorted((path, None) for path in responses)
                assert site.store._discovery_count == 2
            else:
                with pytest.raises(VerificationError) as error:
                    manager.verify_domain(DOMAIN)
                assert not error.value.transient and requests == []
                site.assert_empty(manager)


@pytest.mark.parametrize("status", [302, 404, 503, "timeout", "oversized"])
def test_discovery_transport_classification_and_no_fallback(monkeypatch, status):
    site = Site(monkeypatch, False)
    requests = []

    def response(request):
        requests.append(str(request.url))
        if status == "timeout":
            raise httpx.ReadTimeout("read timed out")
        if status == "oversized":
            return httpx.Response(200, content=bytes(129))
        return httpx.Response(status, headers={"Location": "https://other.example"})

    with _mock_fetcher(httpx.MockTransport(response)) as site.fetcher:
        site.registry = site.new_registry(max_policy_bytes=128)
        with site.manager() as manager:
            with pytest.raises(VerificationError) as error:
                manager.verify_domain(DOMAIN)
            assert error.value.code == VerificationCode.LOG_ERROR
            assert error.value.transient == (status in (503, "timeout"))
            assert requests == [f"https://{SECOND}{PROFILE}"]
            site.assert_empty(manager)


def test_required_bundle_and_bad_selectors_do_not_consume_capacity(monkeypatch):
    site = Site(monkeypatch, False)
    registry = site.new_registry(require_stream_bundle=True)
    for lr in (site.first.replace("https:", "http:"), site.target + "@0",
               site.target.replace("second.example", "SECOND.example"), site.first + "#x"):
        with pytest.raises(C2spTlogError):
            registry.new_reader(lr)
    assert not site.fetcher.calls
    for lr in (site.first, site.target):
        with pytest.raises(VerificationError, match="bundle keys"):
            registry.new_reader(lr).preload_history(DOMAIN, site.logs.entity_key)
    assert site.fetcher.calls == [f"https://{o}{PROFILE}" for o in (FIRST, SECOND)]
    assert site.store._discovery_count == 0


def test_capacity_recovery_preserves_ownership_and_existing_trust(site):
    site.store.max_discovery_origins = 1
    with site.manager() as manager:
        with pytest.raises(VerificationError, match="capacity") as error:
            manager.verify_domain(DOMAIN)
        assert error.value.category == "CHECKPOINT_STORE_ERROR"
        assert manager._cache.get(DOMAIN) is None
    retained = site.store.get(SECOND)
    assert retained.discovery_scope == "testnet" and site.store.get(FIRST) is None
    site.store.max_discovery_origins = 2
    site.registry = site.new_registry()
    with site.manager() as manager:
        manager.verify_domain(DOMAIN)
        manager.refresh_domain(DOMAIN)
        assert site.store.get(SECOND) == retained and site.store._discovery_count == 2
        site.assert_requests(3)


def test_discovery_and_pinned_cache_and_ownership_are_separate(site):
    with site.manager() as manager:
        manager.verify_domain(DOMAIN)
        site.assert_requests()
        retained = site.store.get(FIRST)
        profiles = [parse_c2sp_tlog_trust_profile(data)
                    for url, data in site.fetcher.resources.items() if url.endswith(PROFILE)]
        site.registry = create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
            trust_profiles=profiles, resource_fetcher=site.fetcher,
            trusted_checkpoint_store=site.store, max_bundle_lifetime_ms=60_000,
        ))
        site.fetcher.calls.clear()
        with site.manager() as pinned:
            with pytest.raises(VerificationError) as error:
                pinned.verify_domain(DOMAIN)
            assert error.value.category == "CHECKPOINT_STORE_ERROR"
            assert pinned._cache.get(DOMAIN) is None
        assert site.fetcher.calls and not any(url.endswith(PROFILE) for url in site.fetcher.calls)
        assert site.store.get(FIRST) == retained
        assert manager.verify_domain(DOMAIN).domain == DOMAIN


@pytest.mark.parametrize("catalog", [False, True])
def test_checkpoint_signed_only_by_another_policy_log(monkeypatch, catalog):
    site = Site(monkeypatch, False)
    logs = site.logs
    a, b, witness = (ed25519.Ed25519PrivateKey.generate() for _ in range(3))
    quorum = "witness w " + migration._verifier_key("migration-witness", b"\x04", witness)
    quorum += "\nquorum w\n"
    lines = [f"log {migration._verifier_key(origin, bytes([1]), key)}\n"
             for origin, key in [(FIRST, a), (SECOND, b)]]
    if catalog:
        profiles = []
        for origin, line in zip((FIRST, SECOND), lines, strict=True):
            doc = json.loads(site.fetcher.resources[f"https://{origin}{PROFILE}"])
            doc["tlog_policy"] = line + quorum
            profiles.append(parse_c2sp_tlog_trust_profile(json.dumps(doc).encode()))
        trust = {"trust_profiles": profiles}
    else:
        trust = {"policy_document": ("".join(lines) + quorum).encode()}
    registry = create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
        **trust, resource_fetcher=site.fetcher, trusted_checkpoint_store=site.store,
    ))
    if catalog:
        with pytest.raises(C2spTlogError):
            registry.new_reader(site.first.replace(FIRST, "unknown.example"))
    assert not site.fetcher.calls
    signed = migration._checkpoint(FIRST, logs.entries[site.first], b, witness)
    site.fetcher.resources[f"https://{FIRST}/checkpoint"] = signed.replace(
        f"— {FIRST} ".encode(), f"— {SECOND} ".encode(),
    )
    with pytest.raises(VerificationError, match="log signature") as error:
        registry.new_reader(site.first).preload_history(DOMAIN, logs.entity_key)
    assert not error.value.transient
    assert not any(url.endswith(PROFILE) for url in site.fetcher.calls)
    assert site.store.get(FIRST) is site.store.get(SECOND) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_predecessor_timeout_remains_transient(site, monkeypatch, asynchronous):
    fetch = site.fetcher.fetch_bounded

    def timeout(url, maximum):
        if url == f"https://{FIRST}{PROFILE}":
            site.fetcher.calls.append(url)
            raise C2spTlogTransportError("predecessor unavailable", transient=True)
        return fetch(url, maximum)

    monkeypatch.setattr(site.fetcher, "fetch_bounded", timeout)
    async with site.manager() as manager:
        with pytest.raises(VerificationError) as error:
            await verify(manager, asynchronous)
        assert error.value.transient and error.value.code == VerificationCode.LOG_ERROR
        assert isinstance(error.value.__cause__, C2spTlogTransportError)
        assert site.fetcher.calls[-1] == f"https://{FIRST}{PROFILE}"
        site.assert_empty(manager)


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_migration_in_one_log_uses_one_snapshot(monkeypatch, asynchronous):
    site = Site(monkeypatch, False, (FIRST, FIRST))
    logs = site.logs
    logs.entries[site.target] = logs.entries.pop(site.first) + logs.entries[site.target]
    site.fetcher.resources = migration._profile_resources(logs, False)
    async with site.manager() as manager:
        await verify(manager, asynchronous)
        assert site.fetcher.calls.count(f"https://{FIRST}{PROFILE}") == 1
        assert site.store.get(FIRST).tree_size == 2 and site.store._discovery_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_lost_comparison_rechecks_winning_checkpoint(site, monkeypatch, asynchronous):
    advance = site.store.verify_and_advance

    def competing_write(candidate, check):
        from dataclasses import replace

        advance(replace(candidate, root_hash=bytes(32)), lambda stored: None)
        advance(candidate, check)

    monkeypatch.setattr(site.store, "verify_and_advance", competing_write)
    async with site.manager() as manager:
        with pytest.raises(VerificationError) as error:
            await verify(manager, asynchronous)
        assert error.value.category == "LOG_FORK"
        assert site.store.get(SECOND).root_hash == bytes(32)
        assert site.store.get(FIRST) is None and site.store._discovery_count == 1
        assert manager._cache.get(DOMAIN) is None
        site.assert_requests()


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_missing_peer_after_verified_chain_discards_admission(site, asynchronous):
    site.record.fl = "mtls"
    site.record.sg = b64url_encode(site.logs.entity_private.sign(site.record.canonical().encode()))
    async with site.manager() as manager:
        with pytest.raises(VerificationError) as error:
            await verify(manager, asynchronous)
        assert error.value.code == VerificationCode.TLS_ERROR
        site.assert_requests()
        site.assert_empty(manager)


def test_preload_outside_authenticated_chain_cannot_admit_an_origin(site, monkeypatch):
    other = migration._Logs.create()
    other.lr = lambda name: "c2sp-tlog:testnet:https://unrelated.example#other"
    lr = other.issuance("other", gi=GI)
    site.fetcher.resources.update(migration._profile_resources(other, site.bundles))
    with site.manager() as manager:
        verify_identity = manager._verify_identity_evidence

        def with_unrelated_preload(*args, **kwargs):
            site.registry.new_reader(lr).preload_history(DOMAIN, other.entity_key)
            return verify_identity(*args, **kwargs)

        monkeypatch.setattr(manager, "_verify_identity_evidence", with_unrelated_preload)
        with pytest.raises(VerificationError, match="outside verified chain"):
            manager.verify_domain(DOMAIN)
        assert site.store.get("unrelated.example") is None
        site.assert_empty(manager)
        site.assert_requests()


@pytest.mark.asyncio
async def test_async_cancellation_requested_before_dispatch(site, monkeypatch):
    async with site.manager() as manager:
        accept = manager._accept_verification

        def cancel(*args, **kwargs):
            result = accept(*args, **kwargs)
            asyncio.current_task().cancel()
            return result

        monkeypatch.setattr(manager, "_accept_verification", cancel)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.create_task(manager.async_verify_domain(DOMAIN))
    site.assert_empty(manager)
    site.assert_requests()
