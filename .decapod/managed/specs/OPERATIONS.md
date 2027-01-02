# Operations

## Optional Local CI Failure Triage Operations (issue #230)

- **No-model baseline vs. authorized local loopback triage (`tools/proof/local_ci_assist.py`, `docs/ci-model-boundary-inventory.md`)**: Deterministic CI runs (`tools/proof/check.py`, `.github/workflows/{rust-contract,decapod-validate,release}.yml`) operate completely model-free. Operators may optionally inspect a completed check report locally via `--mode baseline` (zero network I/O) or `--mode assist --authorize-local-assist --authorized-by <actor> --protocol openai|ollama --endpoint http://127.0.0.1:<port> --model <local-model-id> --max-context-bytes 8192 --timeout-seconds 15 --max-output-tokens 256 --report <path>`.
- **Safe operational degradation**: Local runtime unavailability (`endpoint_unavailable`), timeouts (`timeout`), HTTP `4xx`/`5xx` (`http_error`), oversized bodies (`response_too_large`), malformed JSON (`malformed_response`), and model false-acceptance claims (`false_acceptance_attempt`) never mask deterministic check failures or mutate candidate evidence; exit codes reflect the underlying deterministic report (`0` pass, `1` fail), while policy/authorization/redirect refusals fail closed with exit `2`.
- **Proof-controller image parity & source-inventory reconciliation (`tools/proof/Containerfile`, `.decapod/config.toml`)**: Pinned to `ghcr.io/decapodlabs/decapod:v0.208.0-debian@sha256:0837aa593f995fe642b5b197a9d0b2f169950a2c88a7e092579c096dbabe740a` matching the `v0.208.0` managed entrypoints and `.decapod/managed/Dockerfile.decapod`, and reconciles `[proof.required_profile].reviewed_sources_digest` (`sha256:9354140267d8388a31bcf8bbad095b84a98944bcf87caa0a58b15016860e8fe8`) for already-accepted `dactyl-db 0.30.3` (`54e7b06`) while keeping `[[proof.commands]]`, `reviewed_commands_digest`, and `tools/proof/check.py` unchanged.

## Memoria Sidecar Lift-and-Shift ETL Cutover Operations (issue #215)

- **Verified `decapod state migrate` & `decapod state verify` receipt**: The legacy repository SQLite store (`/Users/arx/src/dactyl/.decapod/data/decapod.db`, `66,895,872` bytes / `63.8 MiB`, SHA-256 `924be579251a2bd01ca954b9db9a73a581acedd369a1d94a4fc802354fb8ae07`) was migrated via `decapod state migrate --verify` into the sibling bare Git sidecar `../dactyl.decapod` (synced to private `DecapodLabs/dactyl.decapod` via `refs/decapod/*:refs/decapod/*`, `40` initial refs verified via `git ls-remote`) and Plane 4 `.decapod/data/witnesses.db`:
  - **Table & digest parity**: `36` of `36` SQLite tables exported and verified (`verified_ok: true`, `backup_sha256_intact: true`, `0` row-count mismatches, `0` canonical SHA-256 mismatches, all `4` live query checks passing at cutover).
  - **Row migration & bloat reclamation**: `131,073` source rows -> `18,013` durable exported rows (`113,060` ephemeral broker read-telemetry rows reclaimed from `events`, `47,855,263` bytes / `45.6 MiB` estimated bloat removed); `61` active tasks, `15` archived completed tasks, and `2` policy approvals preserved verbatim.
  - **Storage reduction**: Retired active `66,895,872`-byte SQLite store replaced by `1,929,963` bytes of initial sidecar Git objects (`1,430,883` bytes packed after remote push — a `97.1%`–`97.9%` active state payload reduction) with zero recreated `.decapod/data/decapod.db`.
- **Operational verification & container validation mounts**: Operators inspect control-plane health with `decapod state status --format json` (confirming `physical_state_backend: "sidecar"`, `resolved_backend: "local (memoria sidecar)"`, `legacy_sqlite_bytes: null`) and `decapod state verify --format json`. Local and CI container runs using `tools/proof/Containerfile` (`v0.204.0-debian`) must bind-mount both the repository checkout and its sibling `../dactyl.decapod` bare sidecar (or their common parent directory, as configured in `.github/workflows/decapod-validate.yml`) with `safe.directory` configured for both paths.
- **Non-destructive rollback**: The pre-cutover SQLite file is preserved unmodified and gitignored at `.decapod/data/decapod.db.pre-v1-backup` (SHA-256 `924be579251a2bd01ca954b9db9a73a581acedd369a1d94a4fc802354fb8ae07`). If an operator ever needs to revert to legacy SQLite on a host, run `decapod state rollback` after quiescing writers rather than manually deleting sidecar refs or overwriting backups.

## Memoria control request sizing

Each typed request has a 1,572,864-byte serialized ceiling. Set a lower limit through `ResourceBudget::with_max_control_request_bytes` for smaller endpoints. `max_wire_bytes` remains an upper bound in both directions. A local `payload_too_large` requires the caller to reduce staged payloads while keeping ref publication atomic. Retain the exact original operation for any uncertain post-send outcome.

## Strict `dactyl -

> memoria` release cascade operations (`cicd_01mat5hqnwhgdtd6`)

- **Linear release propagation chain (`dactyl -> memoria -> decapod -> darkmatter`)**: Following `cargo publish` in `.github/workflows/release.yml`, `Release (Publish)` dispatches `repository_dispatch` (`upstream-release-published`, `decapodlabs.release_cascade.v1`) exclusively to `DecapodLabs/memoria` using a GitHub App token scoped solely to `repositories: memoria` (`CASCADE_APP_*` with `GH_APP_*` fallback). `DecapodLabs/dactyl` never dispatches directly to `DecapodLabs/decapod`; `DecapodLabs/memoria` absorbs the published `dactyl-db` release first and then cascades downstream to `DecapodLabs/decapod`, eliminating diamond `dactyl-db` version skew between `decapod`'s direct and `memoria`-transitive dependencies.
- **Manual re-emission & non-blocking degradation**: Operators may re-emit the cascade manually via `workflow_dispatch` (with optional `tag` input) targeting solely `DecapodLabs/memoria`. If cascade credentials are unavailable or lack installation permission on `DecapodLabs/memoria`, the step records `skipped_unconfigured` / `::notice::` in the job summary without failing crate publication, and `memoria`'s scheduled reconciliation still converges from crates.io and GitHub Releases.
- **Proof controller pin & CI sidecar mount (`tools/proof/Containerfile`, `.github/workflows/decapod-validate.yml`)**: Pinned to `ghcr.io/decapodlabs/decapod:v0.204.0-debian@sha256:08a8b9349fadfd33035b49b28fb1a03a12bd0e2fb4f9d65e42581ab0627c58ea` in parity with the `v0.204.0` managed entrypoints and `.decapod/managed/Dockerfile.decapod`, and `.github/workflows/decapod-validate.yml` mounts `$(dirname "$PWD")` so non-root CI runners can create the sibling `<repo>.decapod` Memoria sidecar state repo without failing with `Permission denied (os error 13)`.

## Release-only PR CI operations without `CHANGE_EVENT` spoofing (`code_01mars81vajw6v6x`)

- **Metadata-only `release-please` PR path (`.github/workflows/decapod-validate.yml`)**: When `release_pr` proves that a `release-please--*` / `release-plz-*` (or `release`-labeled) PR touches solely regular `100644` files in `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}`, `Decapod Validate` skips the containerized `decapod validate --refresh-specs` and spec-drift steps (avoiding both `SPEC_REVIEW_DISPOSITION_MISMATCH` and `CI_CHANGE_CONTEXT_INVALID`) and executes `Verify governance and entrypoints untouched (verified release-only PR)` against `.decapod`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, and `CODEX.md`, while `.github/workflows/rust-contract.yml` continues testing all feature combinations, clippy, fmt, and `cargo audit` on the PR.
- **Normal PR and `push` to `main` operations**: Every ordinary PR (and any release-labeled PR that touches any disallowed path or changes file mode) evaluates `release_only=false` and executes the full containerized `decapod validate --refresh-specs` with truthful `CHANGE_EVENT: ${{ github.event_name }}`, `DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1`, empty `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES`, and `Ensure no spec or entrypoint drift`. Mainline `push` runs execute full `decapod validate --refresh-specs` with `CHANGE_EVENT: push` and `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES: 1`.

## Cross-repo release cascade emission and release-only PR CI operations (`cicd_01maqagthrk9s10n`)

- **Post-publish cascade dispatch (`.github/workflows/release.yml`)**: Following `cargo publish`, `Release (Publish)` automatically notifies `DecapodLabs/memoria` and `DecapodLabs/decapod` via `repository_dispatch` (`upstream-release-published`, `decapodlabs.release_cascade.v1`). Operators may re-emit a cascade manually through `workflow_dispatch` (with optional `tag` input). If cross-repo GitHub App credentials (`CASCADE_APP_ID`/`CASCADE_APP_PRIVATE_KEY` or `GH_APP_ID`/`GH_APP_PRIVATE_KEY`) lack installation on a target repository, the workflow records `skipped_unconfigured` / `::notice::` in the job summary without failing crate publication, and downstream scheduled reconciliation workflows still converge independently from crates.io and GitHub Releases.
- **Automated `release-please` PR validation (`.github/workflows/decapod-validate.yml`)**: Metadata-only `release-please--*` / `release-plz-*` PRs modifying strictly `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}` now clear `Decapod Validate` without hitting `SPEC_REVIEW_DISPOSITION_MISMATCH`, while `Rust Contract` still tests the exact crate changes and any mixed-file or ordinary feature PR stays under strict immutable `pull_request` governance and zero-drift checks.

## Disposable Linux recovery executor semantics and controller alignment (issue #189)

- **Required disposable recovery filesystem contract (`tools/proof/check.py`, `src/adapter/sqlite/recovery/tests.rs`)**: Full local and CI Rust contract qualification requires an independently maintained Linux executor whose disposable temporary filesystem (`TMPDIR` / `/tmp`) provides plain unlabelled metadata (zero kernel-injected `security.*`, `trusted.*`, or unsupported `system.*` xattrs), preserves directory `setgid` (`0o2770`) and regular file modes (`0o600`/`0o640`/`0o660`), supports `fchown` ownership preservation and atomic `renameat2(..., RENAME_NOREPLACE)`, and supports `user.*`, `system.posix_acl_access`, and `system.posix_acl_default` extended attributes for negative custody verification.
- **Operator triage of incompatible executors**: On SELinux-enforcing Podman VMs (where `/tmp` attaches `security.selinux`) or attached macOS `virtiofs` shared mounts (which strip directory `setgid` or lack POSIX ACLs), `tools/proof/check.py` and the Rust recovery tests fail closed with `failure_class = "executor_incompatible"` (`EXECUTOR_INCOMPATIBLE[reasons=...]`) and record the exact `exercised_semantics` matrix separately from `product_failure`. Operators qualify candidates on an unlabelled Linux ARM64 executor (such as Apple Container `localhost/dactyl-proof:0.183.0-debian` or GitHub Actions `ubuntu-24.04-arm`).
- **Controller & inventory pin (`tools/proof/Containerfile`, `.decapod/config.toml`)**: Aligns `tools/proof/Containerfile` to `ghcr.io/decapodlabs/decapod:v0.183.0-debian@sha256:7609c9e8c4f374abe2564c57edbdabf47fcc0502d319e578b835982a47eb8ed5` matching the managed entrypoints and `.decapod/managed/Dockerfile.decapod`, and reconciles `[proof.required_profile].reviewed_sources_digest` (`sha256:c33a3cbacaf53121bc90ca4bd374ae7b50fcaf3c8d147bde98dc1a52ffffa291`) for accepted `dactyl-db 0.26.0` (`Cargo.toml`/`Cargo.lock`).

## Current registry and consumer handoff (issue 94)

Native proof disables incremental caches and dev/test debug information through
the reviewed `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0` and
`CARGO_PROFILE_TEST_DEBUG=0` execution environment. Repeated source snapshots
otherwise exhausted the shared host disk with disposable build artifacts.
These [Cargo profile settings](https://doc.rust-lang.org/cargo/reference/profiles.html)
control caches and debugging information; debug assertions, overflow checks,
optimization levels, toolchain paths and all 17 required checks retain their
existing settings. No test is filtered or converted into a skipped check, and
the published crate manifest and consumers' build profiles are unchanged.
The command-contract digest is explicitly re-reviewed for this environment
change; complete exact-candidate validation remains required.

The official 0.16.0 archive matches sparse-index SHA-256 `af724e4a561da93c4cf9bf8ca63f25c6d227bee6a49318fdbd5dbf7bc93083ca` and source `7d539730f9f3218f58f244c284c529c5b19967fb`. `docs/registry-handoff.md` records an executed clean crates.io consumer on Rust/Cargo 1.85.0 with SQLite, Neon and Supabase enabled, no Git/path patch, public connector/session/RPC types compiled and Quinn 0.11.19 resolved. This establishes registry compilation, not hosted runtime acceptance; complete candidate feature tests remain independently required.

README.md documents the accepted 0.16.0 API, Rust/Cargo 1.85 and the distinction between logical connectors, explicit ambient service routes and native RPC. DATASTORE_TOKEN is remote-only and required by the Supabase service. Package metadata already names SQLite, Neon and Supabase; exact registry/checksum/package and clean registry-consumer observations are recorded above, while hosted provider qualification and subsequent consumer rollout retain their own evidence requirements. Decapod has adopted registry =0.14.0, completing its security handoff in issue 1638; a future SDK upgrade requires separate consumer validation. A GitHub release or path-based package proof cannot establish registry-consumer execution or hosted readiness. Normal release automation retains publication authority; this documentation work neither publishes nor deploys.

## Capacity, dogfooding inventory, and recovery guardrails (issue 101)

`docs/datastore/dogfooding-inventory.json` records read-only physical snapshot metrics from the repository's `.decapod/data/decapod.db` (`13,344,768` apparent bytes across `3,258` pages; `events` holds `18,941` rows and `94.3%` of live allocated B-tree bytes). Operators and callers use `ResourceBudget` (`docs/datastore/resource-budgets.md`) and `Connection::visit_rows` to prevent unbounded single-call memory or HTTP payload growth while applying caller-level concurrency limits across multiple connections. When `DactylError::mutation_outcome()` returns `MutationOutcome::Uncertain` after a remote transport, timeout, or post-send response failure, callers must reconcile persisted state or supply an idempotency key rather than blindly replaying non-idempotent writes. Explicit SQLite `recover_from_dump_reload` now streams table data through one staging transaction and one reused C-ABI prepared `INSERT` per table, avoiding `32x` JSON BLOB memory amplification during incident recovery.

## Operational Readiness Checklist
- [ ] On-call ownership defined.
- [ ] SLOs and alert thresholds defined.
- [ ] Dashboards for latency/errors/throughput are live.
- [ ] Runbooks linked for all Sev1/Sev2 alerts.
- [ ] Rollback plan validated.
- [ ] Capacity guardrails documented.

## Deployment Model
Describe the operational runtime model, scheduling, and system deployment architecture.

## Service Level Objectives
| SLI | SLO Target | Measurement Window | Owner |
|---|---|---|---|
| Availability | 99.9% | 30d | TBD |
| P95 latency | TBD | 7d | TBD |
| Error rate | < 1% | 7d | TBD |

## Monitoring
| Signal | Metric | Threshold | Alert |
|---|---|---|---|
| Traffic | requests/sec | baseline drift | warn |
| Latency | p95/p99 | threshold breach | page |
| Reliability | error ratio | threshold breach | page |
| Saturation | cpu/memory/queue depth | sustained high | page |

## Health Checks
- Liveness:
- Readiness:
- Dependency health:
- Synthetic transaction:

## SQLite maintenance runbook

1. Call `Connection::verify_integrity()` and record the typed result. Treat
   `Corrupt` as a storage incident; do not retry `REINDEX` or mutate the live
   file as an automatic response. Busy/locked/unavailable outcomes require
   contention or filesystem triage instead.
2. For a live snapshot, call `Connection::backup(destination)`. The online
   backup includes committed WAL state through SQLite and does not require
   copying the source main file, `-wal`, or `-shm` independently. Verify the
   returned destination before handing it to another process.
3. For explicit corruption recovery, stop/quiesce cooperating writers, close
   all other Dactyl connections, choose an unused archive path in the database
   directory, and call `recover_from_dump_reload(RecoveryOptions::new(...,
   RecoveryJournalMode::Delete))`. The result records the active path, archive
   path, preserved metadata, and DELETE journal mode.
4. Reopen through the normal `Connection` API and run
   `verify_integrity()` again. The original database and sidecars remain at
   the reported archive path for forensic recovery. If activation or rollback
   reports a failure, preserve all named paths and escalate rather than
   deleting or recreating the store.

This runbook is online for backup but quiesced for replacement. Dactyl uses a
bounded SQLite exclusive transaction and same-process handle tracking, but it
cannot coordinate arbitrary external writers or guarantee advisory locks over
unreliable bind mounts/filesystems. Re-enabling WAL after recovery is a
separate explicit operation and is outside replacement atomicity.

## Incident Response
- Detection:
- Triage:
- Mitigation:
- Communication:
- Post-mortem:

## Rollout Strategy
- Blue/green deployment:
- Canary release:
- Rolling update:
- Feature flags:

## Release Synchronization
Release preparation starts from fetched `origin/main` in an isolated managed
worktree. `CHANGELOG.md` distinguishes unpublished compatibility guidance from
published versions. The accepted manifest requires Rust/Cargo 1.85 and patched
inactive Quinn resolution; downstream applications must refresh their own
lockfiles and run their own audits. This metadata requirement does not activate
HTTP/3 or alter Dactyl's Rust API, wire contract or backend authorization.

`.github/workflows/release.yml` runs release-please on main-branch pushes.
Maintainers review and merge its version/changelog PR; only a run reporting
`release_created` proceeds to `cargo publish`. A successful workflow with
publication steps skipped is not evidence that a crate was published. Verify
both the GitHub release and crates.io version before upgrading consumers.

### Governed Release Please Qualification Protocol (issue #173)
Metadata-only Release Please PRs (`Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`)
cannot pass Decapod validation on their own because they lack authored living-spec
updates (`FINGERPRINT_ONLY_SPECS`, `#172`), inherit `main`'s prior workstream
`change_id` (`#181`), carry stale `spec_reviews` from the previous feature PR
(`SPEC_REVIEW_DISPOSITION_MISMATCH`, `#188`), and leave `origin/main` with a stale
`reviewed_sources_digest`. Operators and agents qualify generated release PRs via
`tools/release/qualify_release_candidate.py` (`docs/release-qualification.md`):
1. `inspect` validates that `origin/main..candidate` changes only `Cargo.toml`,
   `Cargo.lock`, and `CHANGELOG.md`, enforces strict advancing semver parity across
   all three files, and records exact SHA-256 provenance digests.
2. `plan-commands` emits the non-bypassing Decapod sequence to port the three
   generated files byte-for-byte into a fresh isolated worktree using 1-file
   checkpointed commits (`Decapod-Checkpoint` trailers).
3. `render-spec-update --apply` records a deterministic
   `### Release Qualification: dactyl-db vX.Y.Z` entry under
   `

## Release Qualification Ledger` strictly before generated `<!-

- decapod:... -->`
   blocks so `OPERATIONS.md` carries a material authored diff without touching
   generated attestations.
4. After reconciling `reviewed_sources_digest` (preserving `reviewed_commands_digest`),
   running `decapod rpc --op specs.refresh`, and recording honest 4-spec reviews
   (`OPERATIONS.md` `updated`; `ARCHITECTURE.md`, `INTERFACES.md`, `SECURITY.md`
   `unchanged`), `verify-preservation` fails closed on byte mutation, disallowed
   paths, command-contract drift, inherited `change_id`, review-disposition mismatch,
   fingerprint-only specs, or multi-file commits before `decapod validate` runs.
5. When `Cargo.toml`/`Cargo.lock` advance the `repo.pr-readiness.v1` source
   inventory, legitimate kernel-adjudicated proof-contract transitions are preserved
   without injecting redundant extra approval ceremonies; where repository policy
   requires a maintainer receipt, it is consumed explicitly via
   `decapod govern policy consume` rather than bypassing validation. Normal
   `.github/workflows/release.yml` automation retains external GitHub Release and
   crates.io publication authority.

## Release Qualification Ledger

### Release Qualification: dactyl-db v0.28.0 (baseline)

- **Accepted baseline**: `origin/main` (`v0.28.0`, commit `101dd91bf708c461f18eab396457254c153184e7`), with `.decapod/config.toml` `reviewed_sources_digest = "sha256:6fe4631f97d0de342d4fd3baf5073de9722b14f8132e8d6a63579279115179c9"`, `reviewed_commands_digest = "sha256:17e776d1efd258822c76b0d908b27d4b0fc1a6b7d2097842a58205ae69f3d5a4"`, and `tools/proof/Containerfile` pinned to `ghcr.io/decapodlabs/decapod:v0.183.0-debian@sha256:7609c9e8c4f374abe2564c57edbdabf47fcc0502d319e578b835982a47eb8ed5`.

When a release-worthy compatibility change was merged without a recognized
release unit, a meaningful conventional `fix!` preparation commit can carry the
documented `Release-As: 0.14.0` footer to request the next release PR. It leaves
`Cargo.toml` version changes to release-please and does not authorize a direct
release, privileged workflow dispatch or downstream dependency adoption.
This path follows the [release-please version override contract](https://github.com/googleapis/release-please#how-do-i-change-the-version-number).
Merged-PR body commit overrides are unsupported for plain merges.

**CI/CD Notes**:
- `tools/proof/Containerfile` and the accepted validation entrypoints pin the independent published Decapod controller to `0.183.0` (`ghcr.io/decapodlabs/decapod:v0.183.0-debian@sha256:7609c9e8c4f374abe2564c57edbdabf47fcc0502d319e578b835982a47eb8ed5`). Full `decapod validate` runs the unchanged reviewed Rust proof through `tools/proof/check.py`, including locked and lock-free consumer checks on Rust 1.85; preparation only fetches dependencies.
- The `Pages` workflow (`.github/workflows/pages.yml`) splits artifact preparation into a `build` job (`actions/checkout@v4`, `actions/configure-pages@v5`, `actions/upload-pages-artifact@v3` for `docs`) and deployment into a downstream `deploy` job (`needs: build`, `actions/deploy-pages@v4`), eliminating the same-job `No artifacts named "github-pages" were found` failure (`#45328247416`). Live github.io hosting still requires the repository Pages source to be GitHub Actions. The connector report is also readable from the tree at `docs/whitepapers/dactyl-sqlite-connector.md` alongside `docs/trust-and-egress-inventory.md`.

## Local SQLite operations

The local route path is an ordinary SQLite database. Operators may use standard SQLite backup, integrity-check, and journal/WAL tooling appropriate to the configured SQLite mode; Dactyl does not add sidecar storage.

| Artifact | Meaning | Recovery |
|---|---|---|
| `$ROUTE` | SQLite database file | use a SQLite-compatible backup or restore procedure |
| SQLite journal/WAL files | SQLite-managed durability state | let SQLite recover them; do not treat them as Dactyl artifacts |
| `OpenOptions::lock_timeout` | SQLite busy timeout | retry or surface the typed busy/locked error; Dactyl does not retry |

Read-only opens never create or mutate a database. Existing SQLite files are opened directly; there is no migration/import command in Dactyl. Decapod remains responsible for explicit schema and migration policy.

## Logical connector and managed-session operations

Per-workspace `LogicalConnector` resolution (`src/connector.rs`) holds no process-global cache, background worker, or durable token file. Callers checkpoint pending one-time auth exchanges, token rotations, and mutating account actions (`Register`, `Checkout`, `Manage`) before dispatch; if Dactyl returns `code = Some("outcome_unknown")` after sending a mutating or one-time request, operators/callers must reconcile account or session status before re-attempting rather than replaying blindly. Failed cloud profile discovery never degrades to local SQLite. Offline synthetic HTTP and local SQLite proofs do not attest hosted Supabase Auth, live Propodus Edge Functions, or PostgreSQL pooler availability (`unavailable` until exercised in deployment).

## Capacity Planning
- Traffic patterns:
- Resource utilization:
- Scaling triggers:

## Logging
Use `tracing` + `tracing-subscriber` with structured JSON output and request correlation ids.

## Secrets Management
| Secret | Source | Rotation | Consumer |
|---|---|---|---|
| External service auth material | managed runtime configuration | periodic | runtime services |
| Artifact signing material | managed signing service/local secure store | periodic | release pipeline |

## Security Testing
| Test Type | Cadence | Tooling |
|---|---|---|
| SAST | each PR | language linters/scanners |
| Dependency scan | each PR + weekly | supply-chain tools |
| DAST/pentest | scheduled | external/internal |

## Compliance and Audit
- Regulatory scope:
- Audit evidence location:
- Exception process:

## Pre-Promotion Security Checklist
- [ ] Threat model updated for changed surfaces.
- [ ] Auth/authz tests pass.
- [ ] Dependency vulnerability scan reviewed.
- [ ] No unresolved critical/high security findings.

<!-- decapod:capability-overlay:background-processing:start -->

Generated capability obligations: `background-processing` is declared for this project. These are decisions and proof requirements, not claims of implemented behavior. Resolve each against project source and tests; record unsupported or non-applicable mechanisms explicitly.

## Background Processing Operations Overlay

### Queue Visibility
- Queue depth, processing rate, and latency MUST be monitored
- If a dead-letter queue exists, define visibility and alerting obligations for it
- Worker health and processing rate metrics required

### Shutdown Behavior
- Graceful shutdown: stop accepting new work, finish current job
- Drain behavior and timeout MUST be selected for the deployment
- Termination and requeue behavior MUST be selected and proven for the deployment

### Worker Health
- Worker liveness and readiness probes
- Queue depth alerts for backpressure detection
- Processing latency percentiles (p50, p95, p99)
<!-- decapod:capability-overlay:background-processing:end -->

<!-- decapod:capability-overlay:persistent-state:start -->

Generated capability obligations: `persistent-state` is declared for this project. These are decisions and proof requirements, not claims of implemented behavior. Resolve each against project source and tests; record unsupported or non-applicable mechanisms explicitly.

## Persistent State Operations Overlay

### Backup & Recovery
- Backup scope, schedule, retention, and restore evidence MUST be selected for the project
- Recovery point objectives MUST be explicit project decisions, not assumed values
- Recovery time objectives MUST be explicit project decisions, not assumed values
- Restore verification cadence MUST be recorded with the operational proof plan

### Migration Operations
- All schema changes via migration files
- Migration rollback procedures documented
- Migration downtime and availability effects MUST be declared; zero downtime requires project-specific proof
- Migration health checks and rollback triggers
<!-- decapod:capability-overlay:persistent-state:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (4): `.github/workflows/decapod-validate.yml`, `.github/workflows/pages.yml`, `.github/workflows/release.yml`, `.github/workflows/rust-contract.yml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `a4202d33ef953e4079c5a727e9902f2ecfa31b87f1e4c81c38bd760c0783c8b9`
- Significant implementation surfaces: `.github/` (4 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `contracts/` (2 files), `examples/` (1 files), `src/` (27 files), `tests/` (46 files), `tools/` (9 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
