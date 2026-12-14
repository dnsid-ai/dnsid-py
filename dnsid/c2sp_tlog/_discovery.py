"""Lazy, operation-scoped trust for an explicitly selected HTTPS log."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from .._admission import Admission, RequiresIsolation, current
from .._verification_budget import remaining_seconds
from ..exceptions import ArgumentError
from ..registry import LogRegistry
from .checkpoint_store import CheckpointStore, TrustedCheckpoint, _stored_checkpoint
from .errors import C2spCheckpointStoreError, C2spTlogVerificationError
from .lr import parse_c2sp_tlog_lr
from .reader import C2spTlogReader, _verification_boundary
from .resource_fetcher import (
    C2spBoundedResourceFetcher,
    async_fetch_bounded_bytes,
    fetch_bounded_bytes,
)
from .trust_profile import parse_c2sp_tlog_trust_profile
from .verification_registry import (
    C2spTlogVerificationOptions,
    create_c2sp_tlog_verification_registry,
)

Verify = Callable[[TrustedCheckpoint | None], None]


class StagedStore(CheckpointStore):
    """Verify provisionally, then recheck under the real store's publication lock."""

    def __init__(self, store: CheckpointStore, scope: str) -> None:
        self.store = store
        self.scope = scope
        self.pending: list[tuple[TrustedCheckpoint, Verify]] = []
        self.evidence: list[tuple[str, Callable[[], None]]] = []

    def _owned(self, stored: TrustedCheckpoint | None, origin: str) -> TrustedCheckpoint | None:
        checked = _stored_checkpoint(stored, origin, self.scope)
        return replace(checked, discovery_scope=None) if checked else None

    def get(self, origin: str) -> TrustedCheckpoint | None:
        if self.pending:
            return self.pending[-1][0]
        return self._owned(self.store.get(origin), origin)

    def put(self, checkpoint: TrustedCheckpoint) -> None:
        raise C2spCheckpointStoreError("discovery cannot seed checkpoint state")

    def verify_and_advance(self, candidate: TrustedCheckpoint, verify: Verify) -> None:
        observed = self.get(candidate.origin)
        verify(observed)

        def recheck(stored: TrustedCheckpoint | None) -> None:
            actual = self._owned(stored, candidate.origin)
            if observed is not None and actual is None:
                raise C2spCheckpointStoreError("stored discovery checkpoint disappeared")
            if actual != observed:
                verify(actual)

        self.pending.append((candidate, recheck))

    def check(self) -> None:
        if self.pending:
            candidate, recheck = self.pending[0]
            recheck(self.store.get(candidate.origin))

    def check_evidence(self, chain: set[str]) -> None:
        if len(self.evidence) != len(self.pending):
            raise C2spTlogVerificationError("unverified discovery checkpoint")
        for lr, check in self.evidence:
            if lr not in chain:
                raise C2spTlogVerificationError("discovery checkpoint outside verified chain")
            check()

    def publish(self, check_evidence: Callable[[], None]) -> None:
        for candidate, recheck in self.pending:
            def verify(stored: TrustedCheckpoint | None, check: Verify = recheck) -> None:
                remaining_seconds()
                check(stored)
                # A competing writer may have held the lock or forced new proof work.
                check_evidence()

            self.store.verify_and_advance(replace(candidate, discovery_scope=self.scope), verify)


class Discovery:
    def __init__(
        self,
        registry: LogRegistry,
        options: C2spTlogVerificationOptions,
        fetcher: C2spBoundedResourceFetcher,
        store: CheckpointStore,
    ) -> None:
        self.registry = registry
        self.options = options
        self.fetcher = fetcher
        self.store = store

    def _scope(self, reader: C2spTlogReader) -> Admission:
        scope = current.get()
        if scope is not None and scope.shared:
            raise RequiresIsolation
        if scope is None or scope.closed:
            raise C2spCheckpointStoreError("missing or closed discovery admission scope")
        if reader._admission_token is not None and reader._admission_token is not scope.token:
            raise C2spCheckpointStoreError("discovery reader lost its admission scope")
        return scope

    def _bind(self, reader: C2spTlogReader, data: bytes | None) -> C2spTlogReader:
        session = self._scope(reader)
        ref = reader.parsed
        key = (self, ref.scope, ref.log_prefix)
        if data is not None:
            profile = parse_c2sp_tlog_trust_profile(data)
            if (profile.scope, profile.log_prefix) != (ref.scope, ref.log_prefix):
                raise C2spTlogVerificationError("advertised trust profile selector mismatch")
            if self.options.require_stream_bundle and not profile.bundle_verifier_keys:
                raise C2spTlogVerificationError("advertised profile lacks required bundle keys")
            store = session.stores.setdefault(
                (id(self.store), ref.origin), StagedStore(self.store, ref.scope)
            )
            if store.scope != ref.scope:
                raise C2spCheckpointStoreError("conflicting discovery scopes for one origin")
            session.catalog[key] = create_c2sp_tlog_verification_registry(
                replace(
                    self.options,
                    trust_profiles=[profile],
                    trusted_checkpoint_store=store,
                )
            )
        if reader not in session.readers:
            bound = session.catalog[key].new_reader(reader.lr)
            if not isinstance(bound, C2spTlogReader):
                raise C2spTlogVerificationError("incompatible discovered reader")
            bound._options.migration_reader_factory = self.registry.new_reader
            bound._staged = session.stores[id(self.store), ref.origin]
            bound._trusted_entity_key = reader._trusted_entity_key
            bound._profile_bytes = len(data) if data is not None else 0
            session.readers[reader] = bound
        return session.readers[reader]

    def resolve(self, reader: C2spTlogReader) -> C2spTlogReader:
        ref = reader.parsed
        data = None
        if (self, ref.scope, ref.log_prefix) not in self._scope(reader).catalog:
            data = fetch_bounded_bytes(
                self.fetcher, ref.log_prefix + "/dnsid-trust-profile", self.options.max_policy_bytes
            )
        return self._bind(reader, data)

    async def async_resolve(self, reader: C2spTlogReader) -> C2spTlogReader:
        ref = reader.parsed
        data = None
        if (self, ref.scope, ref.log_prefix) not in self._scope(reader).catalog:
            data = await async_fetch_bounded_bytes(
                self.fetcher,
                ref.log_prefix + "/dnsid-trust-profile",
                self.options.max_policy_bytes,
            )
        return self._bind(reader, data)


class _AdvertisedReader(C2spTlogReader):
    # Managed rotation and issuance recovery call this internal history entry point.
    _load_complete_history = _verification_boundary(C2spTlogReader._load_complete_history)

    def __init__(self, lr: str, discovery: Discovery) -> None:
        self.parsed = parse_c2sp_tlog_lr(lr)
        if self.parsed.entry_index is not None or not self.parsed.log_prefix.startswith("https://"):
            raise C2spTlogVerificationError("discovery requires a bound HTTPS log reference")
        scope = current.get()
        if scope is not None:
            if scope.shared:
                raise RequiresIsolation
            # Losing manager context must never turn a nested read into direct approval.
            self._admission_token = scope.token
        self.lr = lr
        self._discovery = discovery
        self._trusted_entity_key = None


def register_discovery(
    registry: LogRegistry,
    options: C2spTlogVerificationOptions,
    fetcher: C2spBoundedResourceFetcher,
    store: CheckpointStore,
) -> None:
    limit = getattr(store, "max_discovery_origins", None)
    if type(limit) is not int or limit < 1:
        raise ArgumentError("discovery requires a scope-aware store with finite capacity")
    discovery = Discovery(registry, options, fetcher, store)
    registry._requires_isolation = True
    registry.register("c2sp-tlog", lambda lr: _AdvertisedReader(lr, discovery))
