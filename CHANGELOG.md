
## [0.43.1] - 2026-12-22

### Documentation

- docs: use one unkeyed registration call for v1 and v2 in the issuance example ([#186](https://github.com/dnsid-ai/dnsid-py/pull/186))


## [0.43.0] - 2026-12-16

### Chores

- refactor!: remove Known Foundry from the DNSid SDK ([#184](https://github.com/dnsid-ai/dnsid-py/pull/184))


## [0.42.0] - 2026-12-16

### Features

- feat: expose key source, log trust, registry and domain helpers ([#181](https://github.com/dnsid-ai/dnsid-py/pull/181))
- feat: expose entity key verification, log history and recovery APIs ([#183](https://github.com/dnsid-ai/dnsid-py/pull/183))


## [0.41.0] - 2026-12-16

### Features

- feat: expose load_document for decoded deployment configuration ([#179](https://github.com/dnsid-ai/dnsid-py/pull/179))


## [0.40.0] - 2026-12-15

**[Upgrade guide](https://github.com/dnsid-ai/dnsid-py/blob/main/UPGRADING-0.40.0.md)** — Check pinned profiles, Live registration and OIDC verification before upgrading.

### Chores

- chore(deps): update workflow pins and group Dependabot updates ([#175](https://github.com/dnsid-ai/dnsid-py/pull/175))

### Documentation

- docs: document safe upgrades to v0.40.0 and key recovery precautions ([#178](https://github.com/dnsid-ai/dnsid-py/pull/178))

### Features

- feat: continue Foundry Live creation without the registration proof exchange (#151) ([#152](https://github.com/dnsid-ai/dnsid-py/pull/152))
- feat(foundry): add id.rotate() for E7 operational key rotation ([#154](https://github.com/dnsid-ai/dnsid-py/pull/154))
- feat: support C2SP trust catalogs and opt-in advertised log discovery ([#172](https://github.com/dnsid-ai/dnsid-py/pull/172))
- feat(registry)!: align Live creation and ISSUANCE with compliance #86 ([#173](https://github.com/dnsid-ai/dnsid-py/pull/173))
- feat: add RFC 9449 DPoP proofs and opt-in OIDC token binding ([#177](https://github.com/dnsid-ai/dnsid-py/pull/177))
- feat(foundry): default to managed log trust when omitted ([#170](https://github.com/dnsid-ai/dnsid-py/pull/170))


## [0.39.1] - 2026-12-09

### Bug Fixes

- fix: align verification and recovery with compliance design ([#164](https://github.com/dnsid-ai/dnsid-py/pull/164))


## [0.39.0] - 2026-12-08

### Features

- feat: allow low-level log transports and add registry issuance example ([#158](https://github.com/dnsid-ai/dnsid-py/pull/158))


## [0.38.0] - 2026-12-07

### Bug Fixes

- fix: compare record and redirect hosts in canonical form ([#145](https://github.com/dnsid-ai/dnsid-py/pull/145))
- fix(registry): follow the settled v2 contract ([#157](https://github.com/dnsid-ai/dnsid-py/pull/157))

### Chores

- chore(deps): bump anchore/sbom-action from 0.24.2 to 0.24.3 ([#128](https://github.com/dnsid-ai/dnsid-py/pull/128))
- chore(deps): bump pyasn1 from 0.6.4 to 0.6.5 ([#117](https://github.com/dnsid-ai/dnsid-py/pull/117))
- chore(deps): bump astral-sh/setup-uv from 10.2.0 to 10.4.0 ([#115](https://github.com/dnsid-ai/dnsid-py/pull/115))
- chore(deps): bump actions/upload-artifact from 7.0.1 to 7.0.2 ([#64](https://github.com/dnsid-ai/dnsid-py/pull/64))
- chore(deps): bump actions/download-artifact from 8.0.1 to 8.0.2 ([#63](https://github.com/dnsid-ai/dnsid-py/pull/63))

### Documentation

- docs: remove private issue citation from revocation reason ([#147](https://github.com/dnsid-ai/dnsid-py/pull/147))

### Features

- feat(registry)!: open server api ([#155](https://github.com/dnsid-ai/dnsid-py/pull/155))

### Testing

- test: cover registry server compatibility and legacy recovery ([#156](https://github.com/dnsid-ai/dnsid-py/pull/156))


## [0.37.0] - 2026-11-24

### Bug Fixes

- fix: bind AWS public reads to selected regional ARN ([215603a](https://github.com/dnsid-ai/dnsid-py/commit/215603a84d30e1b06f241cd3610ddc5bd60b31ae))
- fix: accept public IPv4 behind the well-known NAT64 prefix in the SSRF guard ([#139](https://github.com/dnsid-ai/dnsid-py/pull/139))
- fix(ci): use the default uv version for release generation ([#142](https://github.com/dnsid-ai/dnsid-py/pull/142))
- fix: support alternate registry lifecycle responses ([#143](https://github.com/dnsid-ai/dnsid-py/pull/143))
- fix: clarify generated WBA migration notes and KMS links ([#144](https://github.com/dnsid-ai/dnsid-py/pull/144))

### Features

- feat: add the Known logs to the managed verification catalog ([#133](https://github.com/dnsid-ai/dnsid-py/pull/133))
- feat!: migrate WBA to draft-01; draft-00 peers are incompatible. Remove `WebBotAuthConfig.signature_agent_type` and `WebBotAuthVerificationOptions.discovery_type`; URL overrides must specify the full directory URL. `include_signature_agent=False` and `signature_agent=False` now raise `ArgumentError`. See [migration notes](https://github.com/dnsid-ai/dnsid-py/blob/main/README.md#migrating-wba-from-draft-00-to-draft-01) ([#141](https://github.com/dnsid-ai/dnsid-py/pull/141))

### Other

- Support policyViolation revocation reason ([#134](https://github.com/dnsid-ai/dnsid-py/pull/134))

### Testing

- test: characterize single-cloud multi-region keys ([8c335f5](https://github.com/dnsid-ai/dnsid-py/commit/8c335f5f24e46575996ca0d1af3673351e2081c8))
- test: prove AWS Ed25519 RAW size boundary ([acfbc7b](https://github.com/dnsid-ai/dnsid-py/commit/acfbc7b55056c467d4fc45c5f74bf26cf412fdb2))
- test: preserve existing AWS native open compatibility ([68f4219](https://github.com/dnsid-ai/dnsid-py/commit/68f42196838cef5e0ab348ad2207c7a1eb0b42ee))
- test: prove F1 KMS fault boundaries ([1c5f2f1](https://github.com/dnsid-ai/dnsid-py/commit/1c5f2f152439148f23e644354b3323fdda89ac4e))


## [0.36.0] - 2026-11-11

### Features

- feat: trust new stream-bundle keys and add the staging log to the managed catalog ([#130](https://github.com/dnsid-ai/dnsid-py/pull/130))


## [0.35.0] - 2026-11-10

### Features

- feat: offline AWS/GCP KMS-first setup and explicit GCP creation (#58) ([#126](https://github.com/dnsid-ai/dnsid-py/pull/126))
- Feat/known foundry create ([#125](https://github.com/dnsid-ai/dnsid-py/pull/125))
- feat: trust dnsid-dev's secret-held stream-bundle key ([#129](https://github.com/dnsid-ai/dnsid-py/pull/129))


## [0.34.0] - 2026-11-06

### Features

- feat: ship Google KMS support through the gcp extra ([#123](https://github.com/dnsid-ai/dnsid-py/pull/123))


## [0.33.0] - 2026-11-06

### Bug Fixes

- fix: address security review findings from PR #118 ([#119](https://github.com/dnsid-ai/dnsid-py/pull/119))
- fix: release and document optional Google KMS distribution ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))

### Features

- feat: add optional Google KMS runtime distribution ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- feat: implement Google KMS local key lifecycle and distribution checks ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- feat: add optional Google KMS Ed25519 key provider ([#121](https://github.com/dnsid-ai/dnsid-py/pull/121))

### Testing

- test: specify Google KMS runtime and configuration contracts ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- test: add provisional GCP provider lifecycle contracts ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- test: assert successful public GCP lifecycle operations ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- test: cover GCP integrity failures and actual configured composition ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- test: guard Google KMS release wiring and failed generation ([#56](https://github.com/dnsid-ai/dnsid-py/pull/56))
- test: strengthen local provider startup warning proof (#57) ([#122](https://github.com/dnsid-ai/dnsid-py/pull/122))


## [0.32.1] - 2026-11-05

### Bug Fixes

- fix(c2sp): fail closed on JSON nesting resource limits (DEV-035) ([#113](https://github.com/dnsid-ai/dnsid-py/pull/113))
- fix: use public-key thumbprints for AWS KMS JWK identifiers ([#118](https://github.com/dnsid-ai/dnsid-py/pull/118))

### Other

- Pin shared security workflow to v1.4.0 and enable codeql-actions ([#111](https://github.com/dnsid-ai/dnsid-py/pull/111))


## [0.32.0] - 2026-10-28

### Chores

- ci(security): bump shared workflow to v1.3.0; consolidate CodeQL ([#107](https://github.com/dnsid-ai/dnsid-py/pull/107))

### Documentation

- docs: describe negotiated response signatures in release notes ([#110](https://github.com/dnsid-ai/dnsid-py/pull/110))

### Features

- feat: negotiated RFC 9421 response signatures and ASGI ResponseSigningMiddleware; signature bases now derive @target-uri with "/" for an empty path and serialize Inner List members selected by ;key ([#108](https://github.com/dnsid-ai/dnsid-py/pull/108))


## [0.31.0] - 2026-10-27

### Bug Fixes

- fix: reject DER ES256, oversized P-256 coordinates and small-order Ed25519 keys ([#99](https://github.com/dnsid-ai/dnsid-py/pull/99))
- fix: sort TXT canonical form by tag name and reject trailing newlines ([#97](https://github.com/dnsid-ai/dnsid-py/pull/97))
- fix: reject a root dot in the ku and ek hosts ([#98](https://github.com/dnsid-ai/dnsid-py/pull/98))
- fix(deps): require dnspython 2.9.0 to resolve security audit ([#106](https://github.com/dnsid-ai/dnsid-py/pull/106))

### Chores

- ci(security): pin shared workflow to v1.2.0 and drop duplicate lint/test ([#103](https://github.com/dnsid-ai/dnsid-py/pull/103))
- refactor: remove prepared-event log reference header dependency ([#105](https://github.com/dnsid-ai/dnsid-py/pull/105))

### Features

- feat(c2sp): verify checkpoint consistency with hash tiles ([#104](https://github.com/dnsid-ai/dnsid-py/pull/104))


## [0.30.0] - 2026-10-23

### Bug Fixes

- fix: persist managed rotation recovery before lifecycle work ([#94](https://github.com/dnsid-ai/dnsid-py/pull/94))
- fix(async)!: pool verification HTTP clients per event loop ([#96](https://github.com/dnsid-ai/dnsid-py/pull/96))

### Chores

- ci: install from uv.lock (--locked), not fresh pip resolution ([#91](https://github.com/dnsid-ai/dnsid-py/pull/91))
- chore: standardize legal entity naming ([#95](https://github.com/dnsid-ai/dnsid-py/pull/95))


## [0.29.1] - 2026-10-21

### Bug Fixes

- fix(ci): refresh lockfile when preparing releases ([#90](https://github.com/dnsid-ai/dnsid-py/pull/90))

### Chores

- chore(deps): refresh uv.lock to match pyproject (dnsid 0.29.0) ([#87](https://github.com/dnsid-ai/dnsid-py/pull/87))
- ci: add security scanning via shared github-actions workflow ([#55](https://github.com/dnsid-ai/dnsid-py/pull/55))
- chore(deps): bump certifi from 2026.7.22 to 2026.10.19 ([#89](https://github.com/dnsid-ai/dnsid-py/pull/89))


## [0.29.0] - 2026-10-20

### Chores

- ci: track main for SDK compliance workflow ([#86](https://github.com/dnsid-ai/dnsid-py/pull/86))

### Features

- feat(async)!: Add async verification hot path and migrate A2A middleware ([#60](https://github.com/dnsid-ai/dnsid-py/pull/60))

### Other

- Align SDK signer bindings and rotation recovery with design ([#59](https://github.com/dnsid-ai/dnsid-py/pull/59))


## [0.28.0] - 2026-10-19

### Bug Fixes

- fix!: enforce checkpoint continuity and trusted storage contracts ([#73](https://github.com/dnsid-ai/dnsid-py/pull/73))
- fix: classify absent DNSid records as record not found ([#75](https://github.com/dnsid-ai/dnsid-py/pull/75))
- fix: bound OIDC token reads and preserve missing DoH TTL ([#77](https://github.com/dnsid-ai/dnsid-py/pull/77))
- fix: revalidate HTTP caches only on explicit identity refresh ([#78](https://github.com/dnsid-ai/dnsid-py/pull/78))
- fix: classify checkpoint contract changes as breaking for releases ([#79](https://github.com/dnsid-ai/dnsid-py/pull/79))


## [0.27.0] - 2026-10-16

### Bug Fixes

- fix: align Web Bot Auth with published WG draft 00 ([#67](https://github.com/dnsid-ai/dnsid-py/pull/67))
- fix: harden WBA directory timing and rotation verification ([#69](https://github.com/dnsid-ai/dnsid-py/pull/69))
- fix: raise dnspython minimum to 2.8 ([#72](https://github.com/dnsid-ai/dnsid-py/pull/72))

### Features

- feat: add the partner log to the managed verification catalog ([#34](https://github.com/dnsid-ai/dnsid-py/pull/34))


## [0.26.0] - 2026-10-14

### Bug Fixes

- fix: preserve parsed empty optional TXT tags ([#57](https://github.com/dnsid-ai/dnsid-py/pull/57))

### Features

- feat: implement DNSid WBA request and directory verification ([#61](https://github.com/dnsid-ai/dnsid-py/pull/61))


## [0.25.0] - 2026-10-12

### Documentation

- docs: add trust policy setup example ([#54](https://github.com/dnsid-ai/dnsid-py/pull/54))

### Features

- feat: server-compatible SDK registration groundwork ([#52](https://github.com/dnsid-ai/dnsid-py/pull/52))


## [0.24.0] - 2026-10-07

### Chores

- chore(deps): bump urllib3 from 2.7.0 to 2.8.0 ([#45](https://github.com/dnsid-ai/dnsid-py/pull/45))
- chore(deps): bump taiki-e/install-action from 2.87.16 to 2.87.23 ([#47](https://github.com/dnsid-ai/dnsid-py/pull/47))

### Features

- feat: implement unified registry registration contract ([#48](https://github.com/dnsid-ai/dnsid-py/pull/48))


## [0.23.2] - 2026-09-30

### Bug Fixes

- fix: run A2A example with short local .test domains ([#42](https://github.com/dnsid-ai/dnsid-py/pull/42))
- fix: leftover sandbox example ([#44](https://github.com/dnsid-ai/dnsid-py/pull/44))


## [0.23.1] - 2026-09-29

### Chores

- chore(deps): bump github/codeql-action/analyze ([#21](https://github.com/dnsid-ai/dnsid-py/pull/21))
- chore(deps): bump github/codeql-action/init ([#18](https://github.com/dnsid-ai/dnsid-py/pull/18))
- chore(deps): bump anchore/sbom-action ([#20](https://github.com/dnsid-ai/dnsid-py/pull/20))
- chore(deps): bump github/codeql-action/autobuild ([#17](https://github.com/dnsid-ai/dnsid-py/pull/17))
- chore(deps): bump taiki-e/install-action from 2.87.12 to 2.87.16 ([#19](https://github.com/dnsid-ai/dnsid-py/pull/19))


## [0.23.0] - 2026-09-28

### Features

- feat!: re-pin the managed production trust entry to the new log.dnsid.ai keys ([#35](https://github.com/dnsid-ai/dnsid-py/pull/35))


## [0.22.1] - 2026-09-25

### Bug Fixes

- fix: pin current development C2SP log trust ([#30](https://github.com/dnsid-ai/dnsid-py/pull/30))

### Documentation

- docs: correct SDK examples, contracts, and generated reference ([#32](https://github.com/dnsid-ai/dnsid-py/pull/32))


## [0.22.0] - 2026-09-24

### Chores

- Security/python pass ([#27](https://github.com/dnsid-ai/dnsid-py/pull/27))
- security: pin prepared entity events to expected identity ([#29](https://github.com/dnsid-ai/dnsid-py/pull/29))

### Features

- feat!: configuration loading per design 12 (loaders parse, constructors default) ([#26](https://github.com/dnsid-ai/dnsid-py/pull/26))


## [0.21.0] - 2026-09-23

### Features

- feat!: explicit private_address_hosts, no implicit .test ([#24](https://github.com/dnsid-ai/dnsid-py/pull/24))


## [Unreleased]

### Breaking

- Configuration loading follows SDK design 12 (loaders parse; constructors default). New module `dnsid.config_loading`: `load_environment`, `load_file`, `load_cli_directory`, `merge_loaded_config`, `construct_identity_manager`, `identity_manager_from_environment`, `identity_manager_from_dnsid`, `identity_manager_from_file`, `registry_client_from_environment`. Removed `dnsid.environment` (`config_from_environment`, `key_store_path_from_environment`), `dnsid.cli_config` (`config_from_cli_directory`, `identity_manager_from_cli_directory`), and `LocalKeyProvider.from_environment`.
- Loaders no longer substitute a `noop:0` log reference or derive `status_url` from `server_url`/`DNSID_REGISTRY_URL`; a local identity now needs `DNSID_LOG_REF` and `DNSID_STATUS_URL` (or the persisted CLI values) or construction fails with `ArgumentError`.
- `identity_manager_from_dnsid()` with no directory reads `~/.dnsid` and no longer consults `DNSID_CONFIG_DIR`. Under `dnsid local run` use `identity_manager_from_environment()`, which takes keys from `DNSID_CONFIG_DIR`.
- `DNSID_API_KEY` is no longer included in `LoadedConfig` or merged configuration; `registry_client_from_environment()` reads the secret directly and passes it to the registry client.
- `load_file()` now rejects mistyped identity, verification, and transport members (including explicit `null`) before construction.
- `IdentityConfig` fields default to `""` (absent); `VerificationConfig.dnssec_mode` defaults to `None` (resolves to `AUTO` at construction); `RegistryConfig.registry_url` defaults to `""` (the `RegistryClient` constructor applies the loopback default).
- New variables: `DNSID_PUBLISH_PROFILE`, `DNSID_CAPABILITIES_URL`, `DNSID_LOG_POLICY_URL`, `DNSID_LOG_POLICY_FILE`, `DNSID_LOG_TRUST_PROFILE_FILE`, `DNSID_CONFIG_DIR`. `DNSID_PUBLIC_URL`, `DNSID_AGENT_PORT`, `DNSID_AGENT_NAME` are no longer read by the SDK.
- `.test` names are no longer implicitly allowed to resolve to loopback/private addresses; configure `TransportConfig.private_address_hosts={".test"}` (or `DNSID_PRIVATE_HOSTS=.test`) explicitly.
- A `private_address_hosts` match may now resolve only to loopback or private-use (RFC 1918/4193) addresses; link-local, multicast, reserved, unspecified, and mixed public+non-public resolutions are rejected. IP-literal URLs are never exempted.
- The C2SP verification factory's built-in resource fetcher now honours `transport_config.private_address_hosts` instead of stripping it.
- `IdentityManager` type-checks `IdentityConfig` and `TransportConfig` fields at construction and rejects an unsupported `publish_profile`, invalid `max_key_age`, or non-HTTPS `status_url`/`ek_url`/`ku_url`/`capabilities_url` with `ArgumentError` before any network work (previously surfaced on first publish).
- `IdentityManager` rejects `private_address_hosts` entries that are not a bare hostname or leading-dot suffix (IP literals, ports, schemes, paths, credentials, empty) with `ArgumentError`, and rejects a non-empty set when `https_fetcher` is injected.

### Features

- `load_environment` reads `DNSID_PRIVATE_HOSTS` (comma-separated) into `TransportConfig.private_address_hosts`.


## [0.20.0] - 2026-09-22

### Features

- feat: verify against a private registry such as dnsid local ([#22](https://github.com/dnsid-ai/dnsid-py/pull/22))


## [0.19.4] - 2026-09-22

### Chores

- ci: publish to PyPI via trusted publishing; document GitHub install fallback ([#11](https://github.com/dnsid-ai/dnsid-py/pull/11))

### Other

- perf: Preload lifecycle history concurrently with the ku fetch ([#16](https://github.com/dnsid-ai/dnsid-py/pull/16))


## [0.19.3] - 2026-09-21

### Other

- registry: accept sandbox environment in agent registration ([#13](https://github.com/dnsid-ai/dnsid-py/pull/13))


## [0.19.2] - 2026-09-21

### Bug Fixes

- fix: set correct codeowners ([#3](https://github.com/dnsid-ai/dnsid-py/pull/3))

### Chores

- Bump taiki-e/install-action from 2.87.11 to 2.87.12 ([#1](https://github.com/dnsid-ai/dnsid-py/pull/1))
- ci: sign release PR commits via GitHub API ([#5](https://github.com/dnsid-ai/dnsid-py/pull/5))
- ci: sign regenerated-docs commits via GitHub API ([#7](https://github.com/dnsid-ai/dnsid-py/pull/7))
- Chore/public release cleanup ([#10](https://github.com/dnsid-ai/dnsid-py/pull/10))

### Documentation

- docs: describe registration positively ([#9](https://github.com/dnsid-ai/dnsid-py/pull/9))

### Features

- Add release-readiness check from dnsid-sdk-compliance ([#4](https://github.com/dnsid-ai/dnsid-py/pull/4))

### Other

- perf(manager): run post-sg identity and status work concurrently in verify_domain ([#6](https://github.com/dnsid-ai/dnsid-py/pull/6))
- registry: default register_agent environment to production ([#8](https://github.com/dnsid-ai/dnsid-py/pull/8))
- examples(validate-domain): support the local registry via dnsid local env ([#12](https://github.com/dnsid-ai/dnsid-py/pull/12))


## [0.19.1] - 2026-09-15

### Chores

- chore: add copyright line to NOTICE header ([#188](https://github.com/dnsid-ai/dnsid-py/pull/188))

### Other

- Feedback/ssrf suffix allowlist and design shoulds ([#230](https://github.com/dnsid-ai/dnsid-py/pull/230))


## [0.19.0] - 2026-09-15

### Bug Fixes

- fix: persist local key stores atomically under a transaction lock ([#223](https://github.com/dnsid-ai/dnsid-py/pull/223))
- fix: thumbprint kids for generated keys; registration id, JWK.from_dict, cancel_agent, typed registry errors ([#225](https://github.com/dnsid-ai/dnsid-py/pull/225))
- fix: read the peer TLS certificate from httpx's network stream ([#227](https://github.com/dnsid-ai/dnsid-py/pull/227))

### Chores

- chore(deps): bump taiki-e/install-action from 2.85.13 to 2.87.11 ([#228](https://github.com/dnsid-ai/dnsid-py/pull/228))

### Features

- feat: add durable checkpoint trust and recovery diagnostics ([#224](https://github.com/dnsid-ai/dnsid-py/pull/224))
- feat: consolidate DnsidConfig and add counterparty acceptance ([#229](https://github.com/dnsid-ai/dnsid-py/pull/229))


## [0.18.0] - 2026-09-09

### Bug Fixes

- fix: bind Live proof reissue to original key ([#211](https://github.com/dnsid-ai/dnsid-py/pull/211))
- fix: align verification and C2SP  ([#214](https://github.com/dnsid-ai/dnsid-py/pull/214))


## [0.17.0] - 2026-09-03

### Bug Fixes

- fix: enforce stream bundle policy in ReadEvent ([#202](https://github.com/dnsid-ai/dnsid-py/pull/202))
- fix: log evidence url policy ([#203](https://github.com/dnsid-ai/dnsid-py/pull/203))
- fix: close status and C2SP verifier gaps ([#205](https://github.com/dnsid-ai/dnsid-py/pull/205))
- fix: check in uv.lock file ([#207](https://github.com/dnsid-ai/dnsid-py/pull/207))
- fix: close predecessor verification gaps ([#208](https://github.com/dnsid-ai/dnsid-py/pull/208))

### Chores

- chore(deps): bump taiki-e/install-action from 2.85.10 to 2.85.13 ([#189](https://github.com/dnsid-ai/dnsid-py/pull/189))

### Features

- Add security baseline config ([#197](https://github.com/dnsid-ai/dnsid-py/pull/197))
- feat: add C2SP tlog trust profiles ([#199](https://github.com/dnsid-ai/dnsid-py/pull/199))
- feat: verify C2SP migrations recursively ([#206](https://github.com/dnsid-ai/dnsid-py/pull/206))
- feat: align registry client with Live API ([#209](https://github.com/dnsid-ai/dnsid-py/pull/209))
- feat: add production trust profile ([#210](https://github.com/dnsid-ai/dnsid-py/pull/210))

### Other

- perf: use C2SP stream bundles by default ([#201](https://github.com/dnsid-ai/dnsid-py/pull/201))


## [0.16.0] - 2026-08-27

### Features

- feat: expose runtime integration helpers ([#196](https://github.com/dnsid-ai/dnsid-py/pull/196))

### Other

- perf: coalesce verification and reuse HTTP connections ([#193](https://github.com/dnsid-ai/dnsid-py/pull/193))


## [0.15.0] - 2026-08-24

### Bug Fixes

- fix(examples): point validate-domain at a live sandbox domain ([#182](https://github.com/dnsid-ai/dnsid-py/pull/182))
- fix: trust testnet log policy URL from environment ([#191](https://github.com/dnsid-ai/dnsid-py/pull/191))
- fix: enforce mTLS verification correctness ([#192](https://github.com/dnsid-ai/dnsid-py/pull/192))

### Chores

- chore(deps): bump taiki-e/install-action from 2.85.5 to 2.85.10 ([#180](https://github.com/dnsid-ai/dnsid-py/pull/180))
- chore(deps): bump actions/attest-build-provenance from 4.1.1 to 4.2.2 ([#181](https://github.com/dnsid-ai/dnsid-py/pull/181))
- ci: fix never-running compliance gate; call the extracted compliance repo ([#184](https://github.com/dnsid-ai/dnsid-py/pull/184))
- chore: point CODEOWNERS at the sdk-maintainers team ([#187](https://github.com/dnsid-ai/dnsid-py/pull/187))

### Documentation

- Document SDK security operations guidance ([#179](https://github.com/dnsid-ai/dnsid-py/pull/179))
- docs: align signed-commits wording with actual enforcement ([#186](https://github.com/dnsid-ai/dnsid-py/pull/186))

### Features

- feat: add c2sp-tlog verification registry ([#190](https://github.com/dnsid-ai/dnsid-py/pull/190))


## [0.14.0] - 2026-08-07

### Bug Fixes

- fix: load authoritative publication configuration ([#169](https://github.com/dnsid-ai/dnsid-py/pull/169))
- fix: enforce authoritative publication key age ([#170](https://github.com/dnsid-ai/dnsid-py/pull/170))
- fix: align HTTP signatures with corrected profile ([#171](https://github.com/dnsid-ai/dnsid-py/pull/171))
- fix: a2a stuff ([#172](https://github.com/dnsid-ai/dnsid-py/pull/172))

### Chores

- chore(deps): bump taiki-e/install-action from 2.85.2 to 2.85.5 ([#161](https://github.com/dnsid-ai/dnsid-py/pull/161))
- ci: auto-regenerate reference docs on PR branches ([#173](https://github.com/dnsid-ai/dnsid-py/pull/173))
- chore: add NOTICE ([#174](https://github.com/dnsid-ai/dnsid-py/pull/174))

### Features

- feat!: remove dnsid-testpy package command ([#167](https://github.com/dnsid-ai/dnsid-py/pull/167))
- feat: prepare for public release ([#163](https://github.com/dnsid-ai/dnsid-py/pull/163))
- feat: add revoke ops ([#176](https://github.com/dnsid-ai/dnsid-py/pull/176))


## [0.13.0] - 2026-08-03

### Features

- feat: align registry and verifier APIs ([#164](https://github.com/dnsid-ai/dnsid-py/pull/164))

### Chores

- chore: adopt Apache-2.0 licensing and harden package/release publishing ([#163](https://github.com/dnsid-ai/dnsid-py/pull/163))


## [0.12.1] - 2026-08-03

### Chores

- chore: harden public release surface ([#160](https://github.com/dnsid-ai/dnsid-py/pull/160))


## [0.12.0] - 2026-07-31

### Bug Fixes

- fix: align c2sp lifecycle semantics ([#157](https://github.com/dnsid-ai/dnsid-py/pull/157))
- fix: add support for es256 ([#158](https://github.com/dnsid-ai/dnsid-py/pull/158))

### Chores

- chore(deps): bump taiki-e/install-action from 2.83.4 to 2.85.2 ([#143](https://github.com/dnsid-ai/dnsid-py/pull/143))
- chore(deps): bump actions/checkout from 7.0.0 to 7.0.1 ([#142](https://github.com/dnsid-ai/dnsid-py/pull/142))

### Documentation

- docs: fix method-heading rendering and Sphinx role leaks in the reference ([#154](https://github.com/dnsid-ai/dnsid-py/pull/154))

### Features

- feat: close SDK design conformance gaps ([#156](https://github.com/dnsid-ai/dnsid-py/pull/156))
- feat: enforce public C2SP transport guarantees ([#159](https://github.com/dnsid-ai/dnsid-py/pull/159))


## [0.11.0] - 2026-07-29

### Bug Fixes

- fix: preserve pre-1.0 breaking release bumps ([#152](https://github.com/dnsid-ai/dnsid-py/pull/152))
- fix: bugs identified during compliance testing ([#153](https://github.com/dnsid-ai/dnsid-py/pull/153))

### Documentation

- docs: generated API reference, Google docstrings, py.typed ([#148](https://github.com/dnsid-ai/dnsid-py/pull/148))

### Features

- feat: export all application profiles at package root (TS-SDK parity) ([#151](https://github.com/dnsid-ai/dnsid-py/pull/151))
- feat!: revise DNSSEC verification policy ([#150](https://github.com/dnsid-ai/dnsid-py/pull/150))


## [0.10.0] - 2026-07-28

### Features

- feat: enforce strict lifecycle state machine ([#146](https://github.com/dnsid-ai/dnsid-py/pull/146))


## [0.9.1] - 2026-07-27

### Bug Fixes

- fix: updates to address design conformance ([#144](https://github.com/dnsid-ai/dnsid-py/pull/144))


## [0.9.0] - 2026-07-27

### Bug Fixes

- fix: update to account for new design doc version handling ([#134](https://github.com/dnsid-ai/dnsid-py/pull/134))

### Other

- Align/compliance complete ([#141](https://github.com/dnsid-ai/dnsid-py/pull/141))


## [0.8.0] - 2026-07-22

### Bug Fixes

- fix: refuse v=DNSid1 signature verification (parse-only, fail-safe) ([#115](https://github.com/dnsid-ai/dnsid-py/pull/115))
- Fix DNSid1 signing canonicalization: sort all tags alphabetically (v= last) for dnsid-draft-01/DNSid1 ([#117](https://github.com/dnsid-ai/dnsid-py/pull/117))
- fix: SSRF host-pinning for su URL and restore VERIFY_X509_STRICT (#17, #18) ([#119](https://github.com/dnsid-ai/dnsid-py/pull/119))
- fix: allow registry-hosted su URLs; keep fetch-time SSRF bounds (revisits #17) ([#121](https://github.com/dnsid-ai/dnsid-py/pull/121))

### Chores

- chore: add security policy and ops docs ([#118](https://github.com/dnsid-ai/dnsid-py/pull/118))
- chore(deps): bump actions/setup-python from 6.3.0 to 7.0.0 ([#124](https://github.com/dnsid-ai/dnsid-py/pull/124))
- chore(deps): bump taiki-e/install-action from 2.83.2 to 2.83.4 ([#125](https://github.com/dnsid-ai/dnsid-py/pull/125))

### Features

- feat: registry challenge flow and a2a example port to the current testnet ([#120](https://github.com/dnsid-ai/dnsid-py/pull/120))
- feat(c2sp-tlog): C2SP tile-log binding with DNSid1 lifecycle verification ([#122](https://github.com/dnsid-ai/dnsid-py/pull/122))
- feat(core): entity-key foundation — entity KeyProvider, GetEntityKeySet, split event signing ([#126](https://github.com/dnsid-ai/dnsid-py/pull/126))
- feat(core): exact DNSid1 publication — entity-key signing, publish_profile, DNSid1 wire version ([#127](https://github.com/dnsid-ai/dnsid-py/pull/127))
- feat(core): DNSid1 profile support matrix + strict sg verification ([#128](https://github.com/dnsid-ai/dnsid-py/pull/128))
- feat(core): StatusUnavailable taxonomy; logchk/non-revocation become operation policy ([#129](https://github.com/dnsid-ai/dnsid-py/pull/129))
- feat(core): record-signing evidence retention + DomainLog lifecycle replay rules ([#130](https://github.com/dnsid-ai/dnsid-py/pull/130))
- feat(core): managed operational key rotation — supersede, registry prepare/submit, typed results ([#131](https://github.com/dnsid-ai/dnsid-py/pull/131))
- feat(wba): WBA profile conformance — Signature-Agent Dictionary, 64-byte nonces, directory serving ([#132](https://github.com/dnsid-ai/dnsid-py/pull/132))
- feat(core): interface & conformance metadata cleanup (LogReader, domain_boundary, DNSID_CONFIG_DIR, C2SP spec pins) ([#133](https://github.com/dnsid-ai/dnsid-py/pull/133))


## [0.7.0] - 2026-07-13

### Bug Fixes

- fix: validate() rejects malformed lr values locally with ValidationError ([#107](https://github.com/dnsid-ai/dnsid-py/pull/107))
- fix(jwks): reject encryption-only keys and duplicate kid values ([#109](https://github.com/dnsid-ai/dnsid-py/pull/109))

### Chores

- ci: expand test matrix to Python 3.11, 3.12, and 3.13 ([#112](https://github.com/dnsid-ai/dnsid-py/pull/112))
- chore(deps): bump taiki-e/install-action from 2.82.9 to 2.83.2 ([#113](https://github.com/dnsid-ai/dnsid-py/pull/113))

### Documentation

- docs: publish Python runtime and dependency compatibility matrix ([#110](https://github.com/dnsid-ai/dnsid-py/pull/110))

### Features

- feat(parse): accept submitted-spec wire literal v=DNSid1 (#106) ([#108](https://github.com/dnsid-ai/dnsid-py/pull/108))


## [0.6.0] - 2026-07-10

### Bug Fixes

- fix(parse): per-version required-tag dispatch; ek only on two-key profiles ([#99](https://github.com/dnsid-ai/dnsid-py/pull/99))
- fix(verify): branch verify_domain on single-key profiles; validate() rejects prohibited tags ([#99](https://github.com/dnsid-ai/dnsid-py/pull/99))
- fix: resolve __all__ gap for IssuanceEvent and update stale README examples ([#34](https://github.com/dnsid-ai/dnsid-py/pull/34))

### Chores

- ci: gate PRs on cross-SDK compliance ([#100](https://github.com/dnsid-ai/dnsid-py/pull/100))

### Documentation

- docs(security): expand SECURITY.md + add CodeQL scanning (#89) ([#95](https://github.com/dnsid-ai/dnsid-py/pull/95))
- docs: document signed commit setup ([#97](https://github.com/dnsid-ai/dnsid-py/pull/97))

### Features

- feat: enforce full pairwise ek≠ku RFC 7638 thumbprint distinctness ([#98](https://github.com/dnsid-ai/dnsid-py/pull/98))

### Testing

- test(verify): cover dnsid-draft01 alias end-to-end in verify_domain ([#32](https://github.com/dnsid-ai/dnsid-py/pull/32))
- test(verify): assert version stored as-is; neutral alias docstring ([#32](https://github.com/dnsid-ai/dnsid-py/pull/32))
- test(verify): assert single-key profile fetches ku JWKS exactly once ([#32](https://github.com/dnsid-ai/dnsid-py/pull/32))
- test(verify): cover dnsid-draft01 alias end-to-end in verify_domain (#32) ([#103](https://github.com/dnsid-ai/dnsid-py/pull/103))


## [0.5.0] - 2026-07-09

### Bug Fixes

- fix(verify): accept spec-conformant detached compact JWS sg= (#74) ([#85](https://github.com/dnsid-ai/dnsid-py/pull/85))

### Features

- feat(registry-client): authenticated RegistryClient support (#46) ([#92](https://github.com/dnsid-ai/dnsid-py/pull/92))
- feat(issuance): dual-signed bilateral binding + unconditional step-5 check (#76) ([#90](https://github.com/dnsid-ai/dnsid-py/pull/90))
- feat: draft-01 two-key model (ek tag; verify sg via ek, not ku) ([#77](https://github.com/dnsid-ai/dnsid-py/pull/77))


## [0.4.3] - 2026-07-09

### Bug Fixes

- fix(parse): reject required tags with empty values ([#78](https://github.com/dnsid-ai/dnsid-py/pull/78))
- fix(parse): reject required tags with empty values (#78) ([#81](https://github.com/dnsid-ai/dnsid-py/pull/81))
- fix(utils): strip trailing dot after UTS#46 mapping ([#79](https://github.com/dnsid-ai/dnsid-py/pull/79))
- fix(parse): reject cross-version tags ek/oi on draft-01-20260504 ([#80](https://github.com/dnsid-ai/dnsid-py/pull/80))

### Documentation

- docs: add quickstart guide and SDK reference documentation ([#68](https://github.com/dnsid-ai/dnsid-py/pull/68))


## [0.4.2] - 2026-06-30

### Bug Fixes

- fix: validate JWT claim types and reject duplicate Signature-Input labels ([#61](https://github.com/dnsid-ai/dnsid-py/pull/61))
- fix: web bot auth JWT claim-type validation and Signature-Input dedup ([#65](https://github.com/dnsid-ai/dnsid-py/pull/65))


## [0.4.1] - 2026-06-30

### Chores

- chore: reference LICENSE.txt from pyproject and fix casing ([#62](https://github.com/dnsid-ai/dnsid-py/pull/62))

### Other

- WBA signer: bridge DNSid RFC 9421 to Web Bot Auth spec ([#63](https://github.com/dnsid-ai/dnsid-py/pull/63))


## [0.4.0] - 2026-06-29

### Chores

- chore(deps): bump taiki-e/install-action from 2.81.10 to 2.82.2 ([#52](https://github.com/dnsid-ai/dnsid-py/pull/52))
- chore(deps): bump actions/checkout from 6.0.3 to 7.0.0 ([#51](https://github.com/dnsid-ai/dnsid-py/pull/51))
- chore(deps): bump taiki-e/install-action from 2.82.2 to 2.82.6 ([#59](https://github.com/dnsid-ai/dnsid-py/pull/59))
- chore(deps): bump actions/setup-python from 6.2.0 to 6.3.0 ([#60](https://github.com/dnsid-ai/dnsid-py/pull/60))

### Features

- feat: add convenience initializer from DNSid CLI config files ([#53](https://github.com/dnsid-ai/dnsid-py/pull/53))
- feat: add web bot auth support ([#57](https://github.com/dnsid-ai/dnsid-py/pull/57))
- feat: rename CLI binary from `dnsid` to `dnsid-testpy` ([#37](https://github.com/dnsid-ai/dnsid-py/pull/37))


## [0.3.0] - 2026-06-18

### Bug Fixes

- fix: remove dead code in config_from_environment and mark status_url … ([#50](https://github.com/dnsid-ai/dnsid-py/pull/50))

### Chores

- chore(deps): bump taiki-e/install-action from 2.81.8 to 2.81.10 ([#41](https://github.com/dnsid-ai/dnsid-py/pull/41))

### Features

- feat(version): accept dnsid-draft01 as primary wire version, treat da… ([#33](https://github.com/dnsid-ai/dnsid-py/pull/33))
- feat(examples): add validate-domain example and fix status endpoint c… ([#40](https://github.com/dnsid-ai/dnsid-py/pull/40))
- Add private DNSid evaluation license ([#39](https://github.com/dnsid-ai/dnsid-py/pull/39))
- Add programmatic OIDC token minting ([#43](https://github.com/dnsid-ai/dnsid-py/pull/43))
- feat: add oidc support ([#42](https://github.com/dnsid-ai/dnsid-py/pull/42))
- feat: add create_if_missing to LocalKeyProvider.load and local key pr… ([#44](https://github.com/dnsid-ai/dnsid-py/pull/44))
- feat: add AWS KMS-backed KeyProvider ([#48](https://github.com/dnsid-ai/dnsid-py/pull/48))
- feat: default server/base URL to https://api.dnsid.ai ([#49](https://github.com/dnsid-ai/dnsid-py/pull/49))

### Other

- Design conformance ([#30](https://github.com/dnsid-ai/dnsid-py/pull/30))


## [0.2.0] - 2026-06-10

### Chores

- ci: pin GitHub Actions to immutable commit SHAs [#19]
- refactor: split IdentityManager into core + application profiles ([#15](https://github.com/dnsid-ai/dnsid-py/pull/15))

### Features

- feat(cli): add dnsid CLI entry-point with resolve/sign/verify ([#22](https://github.com/dnsid-ai/dnsid-py/pull/22))
- feat: implement optional JWK alg and narrow algorithm allowlist ([#24](https://github.com/dnsid-ai/dnsid-py/pull/24))


## [0.1.1] - 2026-05-29

### Bug Fixes

- fix(workflow): updated workfloww ([#7](https://github.com/dnsid-ai/dnsid-py/pull/7))
- fix(workflow): check version existence ([#8](https://github.com/dnsid-ai/dnsid-py/pull/8))
- fix(workflow): dropped twine ([#9](https://github.com/dnsid-ai/dnsid-py/pull/9))
- fix(api): design deviations ([#10](https://github.com/dnsid-ai/dnsid-py/pull/10))
- fix(workflow): add CHANGELOG.md so git-cliff --prepend does not fail [#11]
- fix(workflow): add CHANGELOG.md so git-cliff --prepend does not fail … ([#11](https://github.com/dnsid-ai/dnsid-py/pull/11))
