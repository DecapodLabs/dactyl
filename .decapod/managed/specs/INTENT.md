# Intent

## Optional local open-weight CI assistance qualification and boundary controls (issue #230)

- **Zero mandatory model paths across deterministic CI, proof, release, and crate surfaces (`docs/ci-model-boundary-inventory.md`, `docs/trust-and-egress-inventory.md`)**: Inventories every GitHub Actions workflow (`.github/workflows/{rust-contract,decapod-validate,release,pages}.yml`), proof/release script (`tools/proof/*`, `tools/release/*`), and Rust observation/receipt module (`src/`) to establish that deterministic checks, gates, artifacts, signed candidate evidence, invalidation, and admission have zero model dependencies and remain completely untouched.
- **Single optional, advisory-only local triage boundary (`tools/proof/local_ci_assist.py`, `tools/proof/test_local_ci_assist.py`)**: Provides a strictly model-neutral, Python 3 stdlib-only helper (`--mode baseline` default with zero network calls; `--mode assist` opt-in with explicit `--authorize-local-assist` and `--authorized-by <actor>`) scoped solely to read-only failure triage of secret-scrubbed, byte-bounded deterministic check reports over loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`). Enforces fail-closed refusal of non-loopback hosts, non-HTTP schemes, URL userinfo, `:cloud` remote model tags, HTTP `3xx` redirects, and ambient cloud provider API keys; captures explicit local model identity/version/digest; flags false-acceptance pass/approval claims on failing deterministic reports without ever altering `effective_verdict`, candidate report SHA-256, or exit codes (`grants_verification_authority = false`, `verified_outcome_unchanged = true`, `candidate_evidence_unchanged = true`).
- **Proof-container controller parity (`tools/proof/Containerfile`)**: Advances the immutable Decapod controller digest in `tools/proof/Containerfile` to `ghcr.io/decapodlabs/decapod:v0.208.0-debian@sha256:0837aa593f995fe642b5b197a9d0b2f169950a2c88a7e092579c096dbabe740a` matching the evaluating Decapod `0.208.0` entrypoints and `.decapod/managed/Dockerfile.decapod` while keeping `src/`, `Cargo.toml`, `Cargo.lock`, `tools/proof/check.py`, and `.github/workflows/*` untouched.

## Strict `dactyl -

> memoria` release cascade topology (`cicd_01mat5hqnwhgdtd6`)

- **Linear single-downstream cascade emission (`.github/workflows/release.yml`)**: Restricts `Release (Publish)` post-publish cascade token minting (`CASCADE_APP_*` and `GH_APP_*` fallback) strictly to `repositories: memoria` and narrows `TARGETS` exclusively to `("DecapodLabs/memoria",)`, removing direct `dactyl -> decapod` dispatch. Any `feat:` or `fix:` merge on `main` triggers `googleapis/release-please-action@v4`, merges a release PR (`steps.release.outputs.release_created == 'true'`), publishes `dactyl-db` to crates.io (`cargo publish`), and dispatches `upstream-release-published` (`decapodlabs.release_cascade.v1`) exclusively to `DecapodLabs/memoria`. `DecapodLabs/memoria` then absorbs the new `dactyl-db`, releases, and cascades into `DecapodLabs/decapod` (which cascades to `darkmatter`), preserving the strict linear `dactyl -> memoria -> decapod -> darkmatter` chain and preventing diamond `dactyl-db` version skew between `decapod`'s direct `dactyl-db` dependency and its transitive `memoria` dependency.
- **Contract verification, proof-profile reconciliation, and `v0.204.0` controller alignment (`tests/release_configuration.rs`, `tools/release/test_release_workflows.py`, `.decapod/config.toml`, `tools/proof/Containerfile`)**: Adds positive and negative assertions confirming `repositories: memoria` and `TARGETS = ("DecapodLabs/memoria",)` while rejecting `repositories: memoria,decapod` and `DecapodLabs/decapod` in `.github/workflows/release.yml`, reconciles `[proof.required_profile].reviewed_sources_digest` without changing Rust library source or `[[proof.commands]]`, and pins `tools/proof/Containerfile` to `ghcr.io/decapodlabs/decapod:v0.204.0-debian@sha256:08a8b9349fadfd33035b49b28fb1a03a12bd0e2fb4f9d65e42581ab0627c58ea` matching the refreshed release-bound entrypoints and `.decapod/managed/Dockerfile.decapod`.

## Release-only PR validation alignment without `CHANGE_EVENT=push` spoofing (`code_01mars81vajw6v6x`)

- **Truthful provider event binding in `.github/workflows/decapod-validate.yml`**: Removes the `CHANGE_EVENT=push` spoof and local `git checkout -B main` rewrite introduced earlier for `release-please` PRs, matching the verified portfolio pattern (`amnion#59`, `darkmatter#179`, `pincher#69`, `memoria#246`) because `decapod validate` (`validate.rs`) unconditionally rejects `CHANGE_EVENT=push` on a GitHub Actions `pull_request` event (`CI_CHANGE_CONTEXT_INVALID: supplied event differs from the provider event`).
- **Explicit release-only governance-boundary check vs. full normal-PR validation**: Preserves the fail-closed immutable `CHANGE_BASE..CHANGE_HEAD` `release_pr` classifier (`{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}` regular `100644` `M`/`A` files only, gated on `release-please--*` / `release-plz-*` branch prefix or `release` label). Verified release-only PRs skip `Prepare the reviewed Rust proof environment`, `Decapod Validate`, and `Ensure no spec or entrypoint drift` (`if: steps.release_pr.outputs.release_only != 'true'`) and instead execute an explicit `if: steps.release_pr.outputs.release_only == 'true'` check confirming `.decapod/` and root agent entrypoints (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`) are untouched relative to `CHANGE_BASE`. `Rust Contract` (`.github/workflows/rust-contract.yml`) continues running unconditionally on every PR, and every normal PR or `push` to `main`/`master` runs full `decapod validate --refresh-specs` with truthful `CHANGE_EVENT: ${{ github.event_name }}` and `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES: ${{ github.event_name == 'push' && '1' || '' }}`.
- **Workflow test & proof-profile reconciliation (`tools/release/test_release_workflows.py`, `.decapod/config.toml`)**: Updates `tools/release/test_release_workflows.py` to verify no `CHANGE_EVENT=push` spoof remains and exercises both the immutable classifier and the release-only `.decapod/` + root-entrypoint boundary check against positive and negative temporary Git repos, while reconciling `[proof.required_profile].reviewed_sources_digest` without touching Rust source or `[[proof.commands]]`.

## Cross-repo release cascade emission and immutable release-only PR validation (`cicd_01maqagthrk9s10n`)

- **Post-publish cross-repo release cascade emitter (`.github/workflows/release.yml`)**: Extends `Release (Publish)` immediately after `Publish to crates.io` succeeds (when `steps.release.outputs.release_created == 'true'`, and also runnable manually via `workflow_dispatch`) to mint a scoped GitHub App token (`CASCADE_APP_*` -> `GH_APP_*`, `repositories: memoria,decapod`) and dispatch `repository_dispatch` (`event_type: "upstream-release-published"`) to `DecapodLabs/memoria` and `DecapodLabs/decapod` carrying `{ schema_version: "decapodlabs.release_cascade.v1", source_repo: "DecapodLabs/dactyl", package: "dactyl-db", tag, version, commit_sha }`. Missing credentials or cross-repo dispatch permission denials emit clean `::notice::` diagnostics and never fail crate publication.
- **Immutable-diff release-only PR handling (`.github/workflows/decapod-validate.yml`)**: Resolves the `SPEC_REVIEW_DISPOSITION_MISMATCH` failure observed on metadata-only `release-please` PR `#212` (`chore(main): release 0.30.0`) by classifying `release_only` from the immutable `CHANGE_BASE..CHANGE_HEAD` Git diff: strictly `true` only when the PR branch starts with `release-please--` or `release-plz-` (or carries the `release` label) AND every changed path is a regular (`100644`) file within `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}`. Verified release-only PRs validate under `CHANGE_EVENT=push` + `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES=1` while `Rust Contract` still tests the crate changes and normal PRs enforce strict `CHANGE_EVENT=pull_request` + `DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1` + zero-drift checks.
- **Workflow contract and classifier verification (`tools/release/test_release_workflows.py`, `tests/release_configuration.rs`, `.decapod/config.toml`)**: Verifies YAML validity, non-blocking cascade invariants, expression-injection hygiene, and positive/negative immutable-diff classifier behavior without modifying any Rust runtime source or weakening `[[proof.commands]]`.

## Capability-first README front door, cryptographic reference-vector qualification, and v0.203.2 proof-container alignment (`docs_01mapq08kqffmty8`)

- **Capability-first public onboarding (`README.md`)**: Leads `README.md` with a plain-English statement of what `dactyl-db` provides—one small Rust datastore surface over local SQLite, Vercel Neon, and managed Supabase HTTP/RPC with explicit resource budgets and truthful mutation-outcome classification—before exposing `Connection::inspect_snapshot(SnapshotLimits, callback)` API mechanics under `

## Bounded local diagnostics`, and updates the Decapod release badge to `v0.203.2`.
- **Independent cryptographic reference-vector and mutation qualification (`tests/crypto_reference_vectors.rs`)**: Qualifies Dactyl's unconditional pure-Rust SHA-256 (`memoria_sha256_hex`), strict RFC 4648 base64 (`memoria_base64_encode`/`memoria_base64_decode`), append-only action-receipt hash chains (`ActionReceiptAppendRequest`, `ActionReceiptEnvelope`, `GENESIS_RECEIPT_CHAIN_HASH`), exact-numeric v2 receipt codec (`encode_receipt_numeric_payload_v2`/`decode_receipt_numeric_payload_v2`), and (`supabase`) `decapod_req` v1 request-binding hashes against NIST FIPS 180-4 and RFC 4648 Section 10 test vectors, dual-implementation `sha2::Sha256` cross-checks across block boundaries, and single-field tamper/mutation negative controls with zero runtime API changes and zero new dependencies.
- **Proof-container release alignment (`tools/proof/Containerfile`)**: Advances the pinned immutable Decapod controller digest in `tools/proof/Containerfile` to `ghcr.io/decapodlabs/decapod:v0.203.2-debian@sha256:1648838b5f7b496ef0b25133f7e6db2e26a0776a799f3499be5ccb43cfd729c7` while preserving `tools/proof/check.py` and `[[proof.commands]]` untouched.

## Memoria S3-style object, ledger, archive, and CAS-ref cloud transport (issue #210)

- **First-class `<data handler>` transport for Memoria object, ledger, archive, and CAS-ref workflows (`src/memoria_transport.rs`, `src/cloud.rs`, `src/connector.rs`, `src/http_pool.rs`, `src/lib.rs`)**: Equips `dactyl-db` with an unconditional, zero-extra-dependency `memoria.object-store.v1` wire contract (backward-compatible with `memoria.supabase-native.v1`) so Memoria cloud persistence moves through typed S3-style binary objects (up to `1 MiB` per object), atomic CAS ref mutations (`refs/...`), append-only hash-chained ledgers, sealed chunked archives (`mmba0002`, `mmba0001`, `tar.gz`, `snapshot_v1`), indexed record lookups, and version-monotonic adjacency edges without turning Dactyl into a memory state machine, policy engine, or silent SQLite fallback.
- **End-to-end pure-Rust content and chain verification with zero new Cargo crates**: Reuses `src/action_receipt.rs`'s pure-Rust FIPS 180-4 SHA-256 alongside a strict pure-Rust RFC 4648 base64 codec inside `src/memoria_transport.rs` so `MemoriaObject::decode_verified_bytes`, `MemoriaLedgerEntry::verify_integrity`, `MemoriaLedgerPage::verify_against_query`, and `MemoriaReadResponse::from_control_response` fail closed on any tampered byte, length mismatch, or broken hash chain across all 8 Cargo feature combinations and Rust `1.85.0` MSRV while keeping `Cargo.toml`, `Cargo.lock`, and local SQLite zero-egress isolation intact.
- **Explicit write/readback/reconciliation separation**: Commits (`memoria_commit*`) execute as `OperationKind::Write` (`ObservationSource::DirectResponse`) with zero automatic write replays and classify outcomes into `MemoriaCommitDisposition::{Committed, DuplicateIdempotent, Conflict, Denied, Retryable, Unavailable, Unknown}`; reads (`memoria_read*`) and post-uncertainty readbacks (`memoria_reconcile_commit*`) execute as `OperationKind::Read` (`ObservationSource::ServerReadback`) eligible for opt-in `ReadRetryPolicy` retries; and `LogicalConnector::local` refuses all cloud Memoria calls locally with `AdapterErrorKind::Capability` (`cloud_connector_required`) and zero network egress.

## Paired-reference transport conformance and bounded resource-reference receipt integrity (issue #168)

- **Existing envelope sufficiency & zero API expansion (`tests/paired_reference_conformance_168.rs`, `docs/relation-and-reference-transport.md`)**: Qualifies Dactyl's existing read-only transport, receipt, and observation envelopes (`StorageContext`, `Operation::read`, coherent read-only SQLite `Connection::atomic`, `Connection::visit_rows`, `CloudConnector::{control_request_with_attempt_async, stream_action_receipts_async, reconcile_action_receipt_async, read_observation_async}`, `ResourceBudget`, `ReadRetryPolicy`, and `OperationalDisposition`) for `DecapodLabs/dactyl#168` and `DecapodLabs/decapod#2394` with zero public API changes because no transport envelope incompatibility was reproduced.
- **Interleaved same-label / distinct-revision conformance across delay, cancellation, and generation change**: Exercises two exact immutable references sharing the identical display label (`src/auth/policy.rs`) with distinct revisions (`REV_A`, `REV_B`) against a serial baseline oracle across both local SQLite and signed Cloud HTTP/RPC backends. Verifies delayed responses, explicit mid-flight cancellation (with `ScanOutcome.complete == false` on SQLite and clean HTTP pool permit release under `max_in_flight = 2` on Cloud), fail-closed stale-generation refusal after advancing the observation generation and display-label pointer to `REV_C`, zero implicit latest substitution, zero cross-reference mixing, zero auto-retries on conflict/auth/stale codes, historical receipt survival across transient writer retirement, and byte-for-byte preservation of retained local SQLite files on Cloud refusals.

## First-party Cloud origin cutover, unactivated-repository enrollment diagnostics, MFA contract, and zero-SQLite round-trips (issue #165)

- **First-party default Cloud origin cutover (`src/connector.rs`, `src/cloud.rs`)**: Live read-only probe of `GET https://api.decapodlabs.ai/functions/v1/decapod-onboarding/config` (HTTP `200`, verified `2026-12-10` and `2026-12-14`) advertises `"version":1,"project_origin":"https://api.decapodlabs.ai","schema":"dactyl_api"`. `DEFAULT_CLOUD_ORIGIN` now binds directly to `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`) so fresh `backend = "cloud"` repositories discover `https://api.decapodlabs.ai` consistently with automatic `#167` strict DPoP enforcement on protected requests and zero fallback to legacy hostnames (`goyxpcmxetztjlrrcwew.supabase.co`) or local SQLite.
- **Structured unactivated-repository enrollment diagnostics (`src/connector.rs`, `src/error.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: Exports canonical `FIRST_PARTY_WEBAPP_ORIGIN` (`"https://decapodlabs.ai"`), `CLOUD_SIGNUP_URL` (`"https://decapodlabs.ai/signup/"`), `canonical_signup_url`, and `CloudEnrollmentDiagnostic`. When a caller holds a valid origin-scoped human session for `https://api.decapodlabs.ai` on an unactivated repository, `OperationalDisposition::enrollment_diagnostic` and `DactylError::enrollment_diagnostic` return a structured diagnostic pointing to `https://decapodlabs.ai/signup/` (or `?repo=<org>%2F<repo>`) with `requires_reauthentication() == false` so callers preserve active identity/session rather than forcing redundant login, while temporary service unavailability (`429`/`503`/timeout/transport) and `401` authentication failures never convert into enrollment diagnostics.
- **Hosted workspace denial agreement, fail-closed checks, and `operation_id` retention (`src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, `tests/cloud_origin_enrollment_165.rs`)**: Preserves typed denials when equivalent HTTP headers (`Decapod-Cloud-Reason-Code`, `Decapod-Cloud-Error-Code`, `Decapod-Cloud-Attempt-Id`, `Decapod-Cloud-Operation-Id`) and JSON error/provenance fields agree, fails closed with `AdapterErrorKind::Protocol` (`provenance_conflict`) when either disagrees, and retains `operation_id` across `CloudResponseMetadata::operation_id()` and `OperationalDisposition::operation_id()` for read-only reconciliation.
- **MFA enrollment, challenge, rejected-code, fresh-retry, and unenroll transport (`DecapodLabs/decapod#2042`, `src/connector.rs`, `src/cloud.rs`)**: Adds secret-redacted `MfaFactorSummary`, `MfaTotpEnrollment`, `MfaChallenge`, and sync/async factor management methods (`list_mfa_factors*`, `enroll_mfa_totp*`, `challenge_mfa_factor*`, `verify_mfa_challenge*`, `unenroll_mfa_factor*`) plus allowlisted MFA error codes so callers handle first enrollment, rejected/expired codes, fresh explicit retry challenges, superseded factor removal, and uncertain verification reconciliation without exposing TOTP setup keys, URIs, QR payloads, OTP codes, or session tokens in connector diagnostics. Offline loopback tests (`tests/cloud_origin_enrollment_165.rs`) prove zero SQLite artifact creation across discovery, enrollment refusal, MFA step-up, state read/write round-trips, and stale/foreign/revoked session or unsupported-backend rejections; Dactyl remains a transport carrier rather than a governance authority or proof engine.

## Governed Release Please candidate qualification (issue #173)

- **Reusable fail-closed qualification helper (`tools/release/qualify_release_candidate.py`, `tools/release/test_qualify_release_candidate.py`, `docs/release-qualification.md`)**: Establishes a zero-dependency, fail-closed workflow for composing automated metadata-only Release Please PRs (`Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`) with governed living-spec prose, refreshed projections, honest 4-spec reviews, and strict 1-file-per-commit `Decapod-Checkpoint` history. Addresses all four ungoverned release-PR failure modes observed across `#172` (`FINGERPRINT_ONLY_SPECS`), `#181` (inherited governance `change_id`), and `#188` (`SPEC_REVIEW_DISPOSITION_MISMATCH` and stale `origin/main` `reviewed_sources_digest`) without altering Rust library source, weakening any Decapod validation gate, adding a redundant human approval layer beyond kernel-adjudicated session-native policy and external provider controls, or bypassing `.github/workflows/release.yml` publication authority.
- **Release configuration contract (`tests/release_configuration.rs`)**: Extends `tests/release_configuration.rs` (MSRV `1.85.0` pure Rust across all Cargo feature subsets) to verify `Cargo.toml`/`Cargo.lock`/`CHANGELOG.md` version synchronization against `CARGO_PKG_VERSION`, `.github/workflows/release.yml` `release_created` publish gating, `.decapod/config.toml` proof-contract integrity, `tools/proof/Containerfile` immutable `@sha256:` pinning, and fail-closed/zero-bypass invariants of `tools/release/qualify_release_candidate.py` and `docs/release-qualification.md`.

## SQLite recovery executor compatibility and custody semantics reporting (issue #189)

- **Preserve fail-closed MAC/ACL custody refusal (`src/adapter/sqlite/recovery.rs`)**: `is_unsupported_extended_attribute` and `reject_extended_metadata` continue refusing `security.*` (including kernel-attached `security.selinux`), `trusted.*`, file `system.posix_acl_access`, directory `system.posix_acl_default`, other `system.*` attributes, and oversized (`ERANGE`) xattr lists with `AdapterErrorKind::Capability` / `"recovery_metadata_unsupported"`. Dactyl never weakens or bypasses extended-metadata refusal to accommodate SELinux-labeled container temporary mounts.
- **Distinguish executor filesystem incompatibility from product failures (`src/adapter/sqlite/recovery/tests.rs`, `tests/sqlite_maintenance.rs`, `tools/proof/check.py`)**: Both the Rust recovery suite (`RecoveryFixtureSemantics`, `RecoveryFailureClass`, `probe_recovery_fixture_semantics`, `classify_recovery_outcome`) and the reviewed offline proof harness (`probe_recovery_executor_semantics`, `classify_check_failure`, `recovery-executor-semantics` check, `failure_summary`) probe the disposable recovery filesystem, record which storage semantics are actually exercised, and classify kernel security labels, stripped directory setgid (`0o2770`), or missing POSIX ACL / `RENAME_NOREPLACE` / `user.*` xattr support as `executor_incompatible` separately from `product_failure` (or `mixed_executor_and_product_failure`).
- **Keep positive and negative custody cases in the required gate**: Incompatible executors still exit non-zero and never pass the required gate; `extended_acl_is_rejected_without_changing_original_or_directory` no longer silently skips `OPNOTSUPP`, and full contract qualification runs on an independently maintained unlabelled Linux executor whose disposable recovery filesystem supports all asserted custody semantics.

## Relation, bounded adjacency, and opaque resource-reference transport qualification (issues #166, #168, #177)

- **No second graph or evidence API (`docs/relation-and-reference-transport.md`, `tests/relation_and_reference_transport_166_168.rs`)**: Qualifies Dactyl's existing `StorageContext`, `Operation::{read, write, schema}`, `Connection::{read, visit_rows, atomic, atomic_with_attempt, inspect_snapshot, append_action_receipt, reconcile_action_receipt, stream_action_receipts}`, `ResourceBudget`, `OperationalDisposition`, and `CloudConnector` contracts for Decapod `#2277`, `#166`, and `#168` without exposing a direct `dactyl graph` or `evidence.*` surface, policy interpreter, or second storage engine. Agent-facing graph and evidence access remains gated through Decapod CLI/RPC domain admission.
- **SQLite read-only `atomic()` single-snapshot coherence (`src/adapter/sqlite/mod.rs`)**: Wraps read-only `Connection::atomic(&[Operation::read(...), ...])` batches in a drop-safe `BEGIN DEFERRED` .. `ROLLBACK` read snapshot so multi-query snapshot-revision + bounded-adjacency or snapshot + event-suffix reads observe one exact SQLite snapshot without write-lock contention or mixed-generation torn reads under concurrent writers, establishing local parity with single-transaction remote `/batch` reads.
- **Portable `#166`/`#168` Cloud error allowlist & fail-closed dispositions (`src/http_pool.rs`, `src/error.rs`)**: Preserves typed remote refusal, staleness, scope, and reference-integrity codes (`capability_unsupported`, `stale_cursor`, `cursor_expired`, `cursor_version_mismatch`, `cursor_scope_mismatch`, `snapshot_changed`, `snapshot_stale`, `generation_mismatch`, `reference_not_found`, `reference_redacted`, `reference_expired`, `reference_digest_mismatch`) with exact `AdapterErrorKind`, `MutationOutcome`, `OperationalAction`, and `ServiceOutcomeClass` mappings, zero automatic read retries on stale/denied/capability codes, and zero silent local SQLite fallback. Client/storage/transport support for `#177` exact-numeric v2 receipts is already shipped in `dactyl-db 0.25.0`; live Propodus, hosted PostgreSQL, and released Decapod CLI/RPC consumer end-to-end acceptance remain explicitly external and unattested here.

## Bounded request and mutation outcomes across temporary service transitions (issue #183)

- **Portable four-way service outcome classification (`src/error.rs`, `src/connector.rs`, `src/http_pool.rs`, `src/lib.rs`)**: Cleanly separates permanently denied or capacity-limited refusals (`ServiceOutcomeClass::DeniedOrCapacityLimited`), transient service unavailability (`ServiceOutcomeClass::TransientUnavailable`), stale state requiring a fresh authoritative read (`ServiceOutcomeClass::StaleStateRequiresFreshRead`), and unknown mutation outcomes after dispatch (`ServiceOutcomeClass::UncertainOutcome`) on `OperationalDisposition`. Permission, authentication, revocation, and capacity/quota refusals never escalate to `OperationalAction::Retry` even if a remote recovery envelope advertises `RecoverableWithinAuthority`.
- **Bounded, opt-in read-only retries without blind write replay (`src/budget.rs`, `src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: Adds `ReadRetryPolicy` on `ResourceBudget` (defaulting to `ReadRetryPolicy::disabled()` in `ResourceBudget::v1()`, with `ReadRetryPolicy::bounded()` opt-in). Only provably side-effect-free read-only operations (`OperationKind::Read`, non-mutating reads, reconciliation readbacks, and `AccountOperation::is_safe_read_retry()` variants) may retry with jittered exponential backoff or valid `Retry-After` hints strictly capped by `request_timeout`, `max_delay`, and a shared pool-wide retry amplification budget. Mutating operations, one-time auth exchanges, and authority renewals are never automatically retried; payload-bound `DPoP` proofs are re-signed fresh per read retry without mutating or auto-renewing bearer tokens; and Cloud failures never fall back silently to local SQLite.
- **Truthful pre-dispatch vs. post-commit disconnect separation & proof (`tests/bounded_service_transitions_183.rs`)**: Pre-dispatch TCP/TLS connection failures (`is_connect()`) surface `MutationOutcome::NotAttempted` (`ObservationSource::LocalPreflight`) without auto-replaying writes, whereas post-dispatch or post-commit socket drops remain fail-closed `MutationOutcome::Uncertain` (`ServiceOutcomeClass::UncertainOutcome`, `OperationalAction::Reconcile`) until independently reconciled via fresh readback. Loopback and async tests verify `429`/`503` with valid, absent, malformed, duplicate, IMF-fixdate, and oversized `Retry-After` headers, duplicate/reordered acknowledgements, authority revocation, stale-generation readback recovery, concurrent retry-amplification bounds, shared per-origin cooldowns, and cancellation permit safety.

## Authenticated PR merge observations, versioned cleanup effect receipts, and owned runner retirement (issue #164)

- **Authenticated, fail-closed forge merge observation (`src/forge_observation.rs`, `src/lib.rs`)**: Provides a versioned (`FORGE_OBSERVATION_SCHEMA_VERSION = 1`), digest-bound pull-request observation schema (`PullRequestObservation`, `MergeObservationState::{Open, Draft, ClosedUnmerged, Merged, Unknown}`, `MergeMethodObserved`, `ObservationUnknownReason`, `CacheProvenance`, `RequiredCheckObservation` with `same_name_collision`, `BranchProtectionObservation`) and optional `ForgeObservationClient` built on `SharedHttpClient` (`redirect::Policy::none()`, `retry::never()`). Unverified caller hints always fail closed into `Unknown(UnverifiedInput)`, PR API reads never claim `alternate_merge_paths_blocked_proven = true`, redirects (`301`/`307`/`308`), auth/rate-limit/transport faults, ambiguous same-name heads, stale `304` caches, and `head.sha != expected_candidate_sha` mismatches all surface explicit `Unknown` reasons rather than guessing merge state.
- **Versioned cleanup effect receipts reusing `#163` (`src/cleanup_receipt.rs`, `src/lib.rs`)**: Defines `CleanupEffectReceipt` (`CLEANUP_RECEIPT_SCHEMA_VERSION = 1`, `CLEANUP_RECEIPT_KIND = "dactyl.cleanup_effect.v1"`) and bridges both forge observations and cleanup effects directly onto Dactyl's existing `#163` append-only action receipt stream (`ActionReceiptAppendRequest`, `ActionReceiptEnvelope`, `Connection::{append,reconcile,stream}_action_receipt*`) with zero new `AccountOperation` variants and zero duplicate receipt transports. Strict validation enforces truthful host-vs-guest byte accounting (`GuestTrimOnlyNotHostReclaimed` MUST carry `host_reclaimed_bytes == None`), independent post-delete readback for `CompletedVerified`/`AlreadyAbsentIdempotent`, and `stop_before_delete_verified == Some(true)` for running containers.
- **Daemonless, ownership-verified runner and scratch retirement (`src/runner_cleanup.rs`)**: Supplies `org.dactyl.*` ownership labels, the `RunnerBackendDriver` trait, shared `retire_owned_resource` / `retire_and_record*` orchestrators, and four bounded native drivers (`LocalScratchDriver`, `DockerDriver`, `PodmanDriver`, `AppleContainerDriver`) that verify task-exclusive ownership, protect `.git`, durable evidence, active locks, and named/shared/external volumes, enforce exact Podman rootless/rootful store scope matching, and never run global prunes, VM resets, or raw disk image unlinks.

## Live billing error allowlist and `ResourceLimits` mutation classification (`bugs_01m8yews0bqmxa23`)

- **Closed allowlist parity with Propodus live billing, merchant firewall, and bootstrap-workspace boundary (`src/http_pool.rs`)**: Allowlists all 24 caller-facing Propodus billing, merchant-firewall, and obsolete-bootstrap error codes (`quote_stale`, `live_sale_disabled`, `billing_amendment_pending`, `billing_reconciliation_pending`, `billing_quote_unavailable`, `billing_portal_conflict`, `billing_binding_conflict`, `billing_catalog_conflict`, `billing_environment_conflict`, `billing_api_version_conflict`, `billing_event_conflict`, `billing_graph_ambiguous`, `billing_graph_limit`, `billing_response_invalid`, `continuation_not_found`, `paid_order_mismatch`, `paid_period_mismatch`, `tax_configuration_required`, `unpaid_subscription`, `obsolete_bootstrap_workspace`, `merchant_not_ready`, `merchant_identity_mismatch`, `statement_descriptor_invalid`, `product_isolation_violation`) in `allowlisted_cloud_code` and `cloud_error_kind_for_code` so live billing failures surface exact typed `AdapterErrorKind` categories and redacted public codes rather than being dropped by the closed allowlist.
- **Conservative mutation classification for `AccountOperation::ResourceLimits` (`src/connector.rs`, `docs/cloud-connectors.md`)**: Classifies `AccountOperation::ResourceLimits` (`resource-limits`) as mutating (`is_mutating() == true`), matching `Manage`, `BillingOveragePolicy`, and `OrgAdmins`, because Propodus's `/resource-limits` endpoint performs both reads and mutating limit/overage writes (`set_limit`, `reset_limit`, etc.); post-send transport loss or bare `5xx` without server `pre_dispatch` non-commit proof now attaches `outcome_unknown` and `MutationOutcome::Uncertain` instead of treating ambiguous mutations as clean reads.

## Durable idempotent action receipts and bounded streaming with replay integrity (issue #163)

- **Truthful, domain-agnostic receipt transport (`src/action_receipt.rs`, `src/adapter/sqlite/receipts.rs`, `src/adapter/supabase.rs`, `src/cloud.rs`, `src/lib.rs`)**: Equips Dactyl with versioned (`ACTION_RECEIPT_ENVELOPE_VERSION = 1`), append-only, hash-chained action receipt persistence and bounded cursor streaming across both Local SQLite and Cloud HTTP/RPC so downstream consumers (such as Decapod `#2145` and read-only projections like Darkmatter) share identical logical ordering, deterministic `request_digest` / `envelope_digest` integrity, and truthful status custody without turning Dactyl into a policy engine, execution scheduler, or cryptographic attestation authority.
- **Explicit uncertainty & idempotency preservation**: Distinguishes `Admitted`, `Started`, `Completed`, `Failed`, `Denied`, `TimedOut`, `Interrupted`, and `OutcomeUnknown` (`is_terminal()`, `is_uncertain()`, `is_confirmed_completed()`), never converting uncertain or non-terminal outcomes into `Completed`. Exact `(stream_id, action_nonce, attempt_id)` replays return `DuplicateIdempotent`, mutated requests under the same key fail closed with `IdempotencyConflict`, dropped-ack mutations remain `MutationOutcome::Uncertain` -> `OperationalAction::Reconcile` until resolved by independent `reconcile_action_receipt` readback, and Cloud routes never fall back silently to local SQLite.
- **Bounded streaming & explicit tamper/gap refusal**: `stream_action_receipts` enforces both item (`MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS`) and byte (`MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES`) backpressure limits alongside strict sequence contiguity and hash-chain verification, failing closed with typed codes (`receipt_schema_mismatch`, `receipt_cursor_gap`, `receipt_cursor_mismatch`, `receipt_sequence_regression`, `receipt_stream_truncated`, `receipt_payload_too_large`, `outcome_integrity_failed`, `idempotency_conflict`).

## Exact request proof input

Dactyl gives the caller-owned device signer the digests of the target and
serialized body that the transport sends. A nonce challenge can refresh the
proof while preserving the bytes and authority of the original request.

## Nested-host fan-out and host-neutral Cloud transport acceptance (issue #135)

- **Zero runtime product changes in `src/`**: Current released `dactyl-db 0.22.0` (`dc74f72a`) already satisfies the `2026-11-28` host-neutral and nested-host fan-out Cloud pilot transport requirements without introducing agent-specific routing, provider token brokerage, or domain authorization policy inside Dactyl.
- **End-to-end nested-host fan-out fixture (`tests/nested_host_fanout_135.rs`)**: Proves that authorized Engineer A can dispatch a parent task and delegate independent child tasks while Engineer B resumes on a separate authenticated host, carrying only opaque `StorageContext` and per-request `OperationAttempt`/`EffectProvenance` metadata across interleaved reads, concurrent claims, lost-ack after commit (`MutationOutcome::Uncertain` + `OperationalAction::Reconcile`), fresh-host restart reconciliation (`ObservationSource::ServerReadback`), mid-pilot grant/session revocation, spoofed child-session/provider-label refusal, cross-repo task-transfer refusal, replayed cross-tenant reviewer receipt refusal, secret redaction in `Debug`/`Display`, and zero implicit local SQLite fallback even when a valid local SQLite database is retained on disk.

## Guarantee matrix & released connector claim qualification (issue #158)

- **Compact tier guarantee matrix (`docs/guarantee-matrix.md`, `docs/cloud-failure-conformance.md`)**: Separates what local SQLite (`Backend::Local`), authenticated Cloud transport (`ObservationSource::DirectResponse` via TLS, `DPoP`, correlation tokens, and server metadata), and independently reconciled effects (`ObservationSource::ServerReadback` + independent observer) do and do not establish. Documents exact `dactyl-db 0.21.0` registry-artifact vs. accepted-source (`0e7213a4`) parity, remaining endpoint trust assumptions, and honest `unavailable` non-proven classification for skipped/private PostgreSQL and hosted native profiles.
- **Controlled negative qualification & clean `0.21.0` consumer proof (`tests/released_claim_qualification_158.rs`)**: Exercises protocol-conformant inaccurate authenticated `committed_observed` claims alongside `0`-row independent observers and `ServerReadback` `NotAttempted`, valid correlation envelopes with `accepted_not_committed` / `not_attempted`, missing provenance (`UnsupportedProvenance` and post-send `503` without blind retry), stale/mismatched digests/attempts/origins/nonces, and a standalone clean `dactyl-db = "=0.21.0"` crates.io consumer on Rust `1.85.0` against disposable local SQLite and loopback Cloud observers without altering runtime transport or domain policy.

## Unambiguous operational disposition for retry, reconcile, or stop (issue #150)

- **Composite machine-readable disposition (`src/error.rs`, `src/lib.rs`, `tests/operational_disposition_150.rs`)**: Exports unconditional `OperationalAction::{Retry, InspectAndDecide, Reconcile, Stop}` and `OperationalDisposition` via `DactylError::operational_disposition` and `DactylError::operational_disposition_with_context`. Callers (including Decapod consumers) derive the exact next step from typed error facts, `OperationKind`, `OperationAttempt`, and bounded `CloudResponseMetadata` (`EffectProvenance`, `#138` `CloudRecoveryFacts` / Propodus `048`, and `Retry-After`) without parsing displayed error strings, preserving unknown metadata as `None`, keeping `not_attempted`/`rolled_back`/`uncertain` distinct, and never authorizing blind replay of an uncertain write even when `is_retryable()` is true or `after_send` `recoverable_within_authority` is reported.
- **Reduced English-text dependence (`src/error.rs`, `src/adapter/{sqlite,neon,supabase}`)**: Replaces remote/local disambiguation heuristics (`contains("rejected request")`, `contains("HTTP status")`, English authentication substrings) with typed local budget/capability code matching and consistent `local preflight:` marking across SQLite, Neon, and Supabase adapters while keeping all existing public APIs and `MutationOutcome` contracts backward-compatible.

## Commercial cloud entitlement, reservation, recovery-facts, and origin live-test contract (issue #138)

- **Allowlist & Propodus `#268` (`048`) recovery-facts alignment (`src/http_pool.rs`, `src/connector.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, `src/lib.rs`)**: Extends the Supabase transport's closed response-code allowlist with Propodus commercial enrollment, repository reservation, collaborator seat-policy, admin/custody, physical tenant lifecycle, and `#268` recovery-facts error codes (`service_unavailable`, `grant_stale_generation`, `device_session_required`, `reconciliation_required`, `remote_creation_recovery_required`, `effect_not_observed`, `reconciliation_not_ready`, `seat_limit`, `seat_limit_reached`, etc.) while continuing to reject arbitrary untrusted wire strings. Parses bounded, same-origin `error.recovery` metadata into `CloudRecoveryFacts` (`RecoveryActionCategory`, `ExecutionPhase`, `missing_fact`, `authority_freshness`, `grant_generation`, `session_generation`, `attempt_ref` redacted in `Debug`, `retry_after_seconds <= 3600`) on `CloudResponseMetadata::recovery()`, prevents `401 use_dpop_nonce` auto-retries on `after_send` or `outcome_unknown` recovery responses, and marks mutating `outcome_unknown` / `after_send` recoverable failures as `MutationOutcome::Uncertain`.
- **Live `https://api.decapodlabs.ai` qualification gap (`2026-11-26`)**: Live probes confirm `/functions/v1/decapod-onboarding/readyz` (`200`), `/auth/providers` (`200`), `DPoP-Nonce` headers, and `error.recovery` envelopes on `cloud-query`/`cloud-control`/`/decapod/<org>/<repo>/query` (`400`/`401`), but `GET https://api.decapodlabs.ai/functions/v1/decapod-onboarding/config` still advertises `"project_origin":"https://goyxpcmxetztjlrrcwew.supabase.co"`, failing Dactyl's origin-pinned discovery check (`CloudConnector::discover`). `DEFAULT_CLOUD_ORIGIN` therefore remains `"https://goyxpcmxetztjlrrcwew.supabase.co"` while `FIRST_PARTY_CLOUD_ORIGIN` stays staged until server-side `project_origin` and OAuth `browser_url` match `https://api.decapodlabs.ai`.

## Project-opted safe local database maintenance policy (Decapod #1568)

- **Narrow `[governance.db_maintenance]` opt-in (`.decapod/config.toml`)**: Opts the `dactyl-db` repository into Decapod's project-scoped local agent database maintenance policy (`enabled = true`) with only the safe diagnostic, lock-contention, and bounded online-backup capability slice (`allowed = ["db.inspect", "db.verify", "db.lock.diagnose", "db.lock.retry", "db.lock.release_own", "db.backup"]`), explicitly omitting `db.recover` (reserved for repository `owner` repair authority under Decapod `#1590`).

## Permanent trust & zero-egress gate, advisory remediation, and Pages fix (issue #1944)

- **Zero-egress local SQLite & negative-control transport gate (`#1944`)**: Formalizes and tests Dactyl's zero-egress local SQLite contract, fail-closed HTTPS/literal-loopback endpoint validation across both `NeonAdapter` and `SupabaseAdapter`, and redirect/cross-origin rejection across all HTTP adapters in `docs/trust-and-egress-inventory.md` and `tests/trust_and_egress.rs`.
- **Security advisory remediation (`RUSTSEC-2026-0538`, `RUSTSEC-2026-0592`)**: Constrains inactive `quinn-udp` (`>=0.5.16, <0.6` under `[target.'cfg(any())'.dependencies]`) and active `url` (`>=2.5.9, <3`) in `Cargo.toml` and `Cargo.lock`, keeps `rustix` at `1.1.6`, and adds `cargo audit` to `.github/workflows/rust-contract.yml`.
- **GitHub Pages deployment fix**: Splits `.github/workflows/pages.yml` into separate `build` (`actions/configure-pages@v5`, `actions/upload-pages-artifact@v3`) and `deploy` (`needs: build`, `actions/deploy-pages@v4`) jobs so `deploy-pages@v4` reliably finds the uploaded `github-pages` artifact.

## Phase 4 transport load, fairness, cancellation, and regression baseline (issue #144)

- **Aggregate pool limits, cancellation, and FIFO sync/async fairness (`#144`)**: Hardens `src/http_pool.rs`, `src/adapter/neon/mod.rs`, and `src/cloud.rs` so `RequestLimit` enforces FIFO arrival-order slot handoff across synchronous and asynchronous callers without barging or thundering-herd wakeups, drops/cancellations forward granted slots cleanly via `WaiterGuard`, and pre-send `request_timeout` expirations (including after permit acquisition prior to `.send()`) classify consistently as `AdapterErrorKind::Timeout` + `MutationOutcome::NotAttempted`.
- **Reproducible load baseline & Propodus policy boundary (`docs/transport-load-baseline.md`, `tests/transport_load_fairness_144.rs`)**: Documents aggregate pool bounds (`MAX_PROCESS_IN_FLIGHT = 64`, `MAX_LIVE_POOLS = 64`, `MAX_ASYNC_RUNTIMES_PER_POOL = 16`, `http_max_in_flight` `1..=64`), confirms `request_timeout` covers queueing + execution, preserves Dactyl's boundary against tenant admission policy (owned by Propodus), and records sustained/burst fixed-seed latency (`p50`/`p95`/`p99` total, service, queue), active/idle connections, cross-platform FD/RSS deltas, result/wire bytes, and regression thresholds.

## Cross-layer transport fault injection, commit-ack loss reconciliation, and origin cutover resilience (issues #143, #138)

- **Adversarial fault-injection and reference-model campaign (`#143`)**: `tests/transport_fault_reconciliation_143.rs` exercises an instrumented SQLite-backed loopback HTTP/Edge/RPC fault proxy across explicit barriers (pre-send refusals and pool-slot saturation, server admission refusals, pre-commit rollbacks/5xx, commit-ack socket drop, truncated `2xx` responses, late-commit and pre-commit timeouts, connection resets, duplicated JSON bodies, duplicate provenance headers, reordered `attempt_id`/`scope_ref`/`operation_kind` responses, same-key/different-payload `IdempotencyConflict`, `401 use_dpop_nonce` before-effect vs after-effect retry guards, `429` with `Retry-After` and `accepted_not_committed`, mid-flight policy-generation revocations, and bounded reconciliation readback) plus a 12-seed deterministic campaign proving `0` duplicate commits, `0` false rollback/commit classifications, `0` unauthorized commits, and exact `request_id`/`attempt_id`/`policy_generation` correlation.
- **Origin cutover resilience (`#138`)**: Preserves `DEFAULT_CLOUD_ORIGIN` (`"https://goyxpcmxetztjlrrcwew.supabase.co"`) and the no-local-fallback guarantee while testing stale cross-origin discovery profiles, `supabase.co` <-> `api.decapodlabs.ai` coexistence, DPoP `htu` host/path mismatch refusal, unsafe redirect refusal, and commit-ack loss during cutover without resending mutations to the new origin.
- **Transport & classification fixes**: Hardens `src/http_pool.rs`, `src/adapter/supabase.rs`, and `src/cloud.rs` for post-effect `use_dpop_nonce` non-retry, non-2xx `EffectStatus::Uncertain` `MutationOutcome` alignment, pre-send pool/worker `NotAttempted` classification, unadvertised mutating decode fault provenance, `Decapod-Cloud-Request-Id` fault correlation, and `403` DPoP/credential error classification.

## Differential SQLite/Cloud contract hardening and versioned wire compatibility matrix (issues #145, #146)

- **Differential SQLite vs. Cloud contract histories (`#145`)**: `tests/differential_contract.rs` executes deterministic seeded generated operation histories (typed rows, nulls, Unicode, binary/hex blobs, `i64::MIN`/`i64::MAX`/`0`/`-1` boundary integers, `ORDER BY` tie-breaking, generated keys, predicates, mixed read/write batches, CAS/constraint conflicts, keyset cursor pagination, atomic rollback, and malformed/oversized/non-finite inputs) against a pure-Rust reference model, real local `SqliteAdapter`, and a real HTTP `SupabaseAdapter` wire server speaking canonical `dactyl_api` RPC, device-gateway, and legacy service envelopes, with delta-debugging minimal counterexample shrinking, independent storage readback, and explicit non-normalizing capability-refusal checks.
- **Versioned wire and resource-budget compatibility across release skew (`#146`)**: `docs/wire-compatibility-matrix.md` and recorded fixtures under `tests/fixtures/wire_compat/` + `tests/wire_compatibility.rs` document and enforce compatibility rules for `PROVENANCE_CONTRACT_VERSION`, `STORAGE_CONTEXT_VERSION`, `RESOURCE_BUDGET_VERSION`, `SUPABASE_RPC_CONTRACT_VERSION`, `DeploymentProfile`, auth/token envelopes, sync/async parity, and `#138` `https://api.decapodlabs.ai` DPoP `htu` binding across release skew.
- **Hardened driver defects**: `src/rows.rs` rejects out-of-range `u64 > i64::MAX` values in `Parameter::deserialize` instead of wrapping to negative `i64`; `src/adapter/sqlite/mod.rs` enforces `sqlite3_stmt_readonly` on `read`, `visit_rows`, and `OperationKind::Read` queries, guards `last_insert_rowid` on `affected_rows > 0` so 0-row `INSERT OR IGNORE` never leaks stale keys, and rejects non-finite `Parameter::Real` values before execution.

## Staged first-party custom origin cutover readiness (issue #138)

- **Explicit opt-in first-party origin without premature default flip (`#138`)**: `DEFAULT_CLOUD_ORIGIN` (`src/connector.rs`) remains safely pinned to `"https://goyxpcmxetztjlrrcwew.supabase.co"` until live Supabase custom-domain TLS activation, OAuth callback migration, and server-advertised `project_origin` discovery are independently proven. `src/connector.rs`, `src/cloud.rs`, and `src/lib.rs` add unconditional staged exports `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`), `FIRST_PARTY_AUTH_PATH` (`"/auth"`), `FIRST_PARTY_REPO_PATH_PREFIX` (`"/decapod"`), `LogicalTarget::first_party_cloud()`, `LogicalConnector::first_party_cloud()` / `first_party_cloud_async()`, and origin-bound `canonical_auth_url()` / `canonical_repository_url(org, repo)` helpers without altering default `/functions/v1/decapod-onboarding/*` wire routing.

## Runtime-aware HTTP pool budgets, per-operation effect provenance, and onboarding/admin operations (issues #134, #140)

- **Runtime-aware pooled transport and `ResourceBudget` concurrency limits (`#134`)**: `ResourceBudget` (`src/budget.rs`) adds `http_max_in_flight` (default `16`, valid `1..=64`), `http_max_idle_per_host` (default `32`, valid `0..=64`), and `http_idle_timeout` (default `15s`, non-zero) via `with_http_pool_limits`. `src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, and `src/adapter/neon/mod.rs` share weak-cached `SharedHttpClient` pools with runtime-aware sync pooling (direct `reqwest::blocking::Client` outside Tokio; off-runtime worker init/exec only when called inside Tokio) plus native non-blocking `*_async` operations (`CloudConnector`, `LogicalConnector`, `Connection`, and `Adapter`) using per-runtime pooled `reqwest::Client` instances and `tokio::sync::Notify` permits while keeping Rust `1.85.0` MSRV and `Cargo.toml`/`Cargo.lock` dependencies unchanged.
- **Per-operation authorization and effect provenance (`#140`)**: `src/connector.rs`, `src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, `src/adapter/mod.rs`, and `src/lib.rs` carry versioned (`PROVENANCE_CONTRACT_VERSION = 1`), origin- and auth-bound `EffectProvenance` (`EffectStatus::{NotAttempted, Refused, CommittedObserved, RolledBack, Uncertain, UnsupportedProvenance}`, `DecisionOutcome::{Allowed, Refused}`, `ObservationSource::{DirectResponse, ServerReadback, LocalPreflight, TransportFault}`) and `OperationAttempt` identity across `Connection::write_with_attempt*`, `atomic_with_attempt*`, `CloudConnector` / `LogicalConnector` `*_with_attempt*`, and separate idempotent `reconcile_operation*` / `reconcile_control_attempt*` (`ReconciliationObservation`). Mutating operations never auto-retry post-send disconnects; readback reconciliation leaves earlier `Uncertain` client failure metadata immutable while surfacing same-attempt/different-digest `AdapterErrorKind::IdempotencyConflict`, and local SQLite retains full policy-free compatibility.
- **Propodus onboarding & organizational admin operations**: `AccountOperation` (`src/connector.rs`) adds `RepositoryEnroll` (`"repository-enroll"`, mutating), `ResourceLimits` (`"resource-limits"`, mutating since `/resource-limits` handles both reads and limit/overage writes), `OrgAdmins` (`"org-admins"`, mutating), `OrgRecovery` (`"org-recovery"`, mutating), `PolicyTemplates` (`"policy-templates"`, mutating), and `OrgUpgrades` (`"org-upgrades"`, mutating). `AccountOperation::requires_human_bearer()` requires human `Bearer` tokens across all onboarding/admin operations except `DeviceRefresh` and `DeviceRevoke`, rejecting `dpc_at_` device session tokens and invalid/missing credentials locally before dispatch (`AdapterErrorKind::Authentication` / `Protocol`, `MutationOutcome::NotAttempted`, `EffectStatus::NotAttempted`).

## Wave 2 Decapod Cloud Edge gateway, RFC 9449 retry, billing overage, runtime selector, and multi-org conformance (issues #132, #133, #136, #137, #138, #139)

- **Proof profile & runtime selector reconciliation (`#137`)**: `.decapod/config.toml` reconciles `[proof.required_profile].reviewed_sources_digest` (`sha256:635177a3b555fa2d1f95a28c13c87515cacbc1e73c4a627c6d4c981a8f1db665`) against accepted `dactyl-db 0.18.0` and pins `tools/proof/Containerfile` to `decapod =0.162.1` (which ships release-only inventory transition qualification so routine crate cuts clear `#137` without `policy.db`) while keeping `Cargo.toml`/`Cargo.lock`, `.github/workflows/*`, `reviewed_commands_digest`, and `DEFAULT_CLOUD_ORIGIN = "https://goyxpcmxetztjlrrcwew.supabase.co"` unchanged. `Backend::datastore()` and `Datastore::as_str()` (`src/lib.rs`) map logical workspace backends directly to runtime datastores without reading process environment variables.
- **Billing overage and error preservation (`#132`)**: `AccountOperation` adds `BillingOveragePolicy` (`"billing-overage-policy"`, mutating), `DeviceKeys` (`"device-keys"`, read), `DeviceSessions` (`"device-sessions"`, read), `DeviceSession` (`"device-session"`, mutating), and `DeviceRefresh` (`"device-refresh"`, mutating); `CloudResponseMetadata` exposes bounded `retry_after()`; HTTP `429` preserves `quota_exceeded` and `overage_cap_exhausted` as `AdapterErrorKind::Quota` (keeping `rate_limited` as `RateLimited`); HTTP `403` preserves `provider_disabled`, `mfa_step_up_required`, and `repo_access_denied` as `Authorization`; and HTTP `401` preserves `device_key_expired` and `refresh_reuse_detected` as `Authentication`.
- **Bounded single-retry `use_dpop_nonce` (`#133`)**: When a `RequestProofSigner` emits `AuthScheme::DPoP` and the server responds with HTTP `401` (`use_dpop_nonce` body code or `WWW-Authenticate: DPoP error="use_dpop_nonce"`) plus a single valid bounded `DPoP-Nonce` header, `CloudConnector` and `SupabaseRpc` notify `observe_nonce`, re-sign once, retry at most once per logical call, surface final response headers in `CloudResponseMetadata`, stop on double challenges, and never retry `AuthScheme::Bearer` or ambiguous post-send `outcome_unknown` failures.
- **Edge gateway routing and event conformance (`#136`)**: Opt-in `.with_device_gateway()` routes `AuthScheme::DPoP` datastore and control RPCs through `/functions/v1/decapod-onboarding/{cloud-query,cloud-batch,cloud-control}` (with HTTP `404` fallback on `cloud-control` to `/functions/v1/propodus-onboarding/cloud-control`), enforces gateway-side Bearer vs DPoP requirements per `AccountOperation` while retaining legacy `/rest/v1/rpc/*` behavior when disabled, and adds `tasks` + `events` (`dactyl_event_v1`) post-state `WITH event_params(...)` conformance to `tests/fixtures/supabase-service-schema.sql` and `tests/supabase_service.rs`.
- **Multi-org/multi-repo single-origin isolation (`#138`, `#139`)**: Wire tests prove multiple organizations and repositories operate concurrently over a single trusted origin without credential leakage, redirect following, cross-tenant state mixing, or SQLite fallback.

## Decapod Cloud transport, caller-supplied DPoP, and extended conformance (issues #127, #128, #129)

Dactyl exposes two primary logical workspace targets: local SQLite (`LogicalTarget::local`) and Decapod Cloud (`LogicalTarget::cloud`, backed by native Supabase RPC). For `dactyl-db 0.18.0`, Dactyl adds:
- A narrow synchronous `RequestProofSigner` trait (`src/connector.rs`, `src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, `src/lib.rs`) receiving `(method, canonical_url, access_token_sha256, nonce)` so callers can attach RFC 9449 `DPoP` proofs (`Authorization: DPoP <token>` + `DPoP: <proof>`) or explicit `Bearer` compatibility mode (`RequestProof::bearer()`) across `DatastoreRoute::supabase_rpc`, `CloudConnector::control_request`, and `CloudConnector::account_request` (and `LogicalConnector`). Dactyl remains free of key generation, OS keystore custody, browser flows, and identity/billing policy.
- Fixed onboarding actions `DeviceChallenge`, `DeviceEnroll`, `DeviceStepUp`, and `DeviceRevoke` on `AccountOperation`, preserving `is_mutating()` (`DeviceChallenge` non-mutating; enrollment/step-up/revocation mutating with `outcome_unknown` / `MutationOutcome::Uncertain` on post-dispatch loss).
- Canonical `/functions/v1/decapod-onboarding` discovery/handoff/account routes with bounded HTTP `404` fallback to legacy `/functions/v1/propodus-onboarding` during cutover, plus redacted bounded `Decapod-Cloud-*`, `Sunset`, `Deprecation`, and `DPoP-Nonce` header capture in `CloudResponseMetadata`.
- Extended native/backend-neutral conformance (`tests/conformance.rs`, `tests/supabase_rpc.rs`, `tests/control_rpc.rs`, `tests/cloud_connector.rs`, `tests/resource_budgets.rs`) covering atomic lease-fencing CAS batches, bounded cursor pagination over compact operational stores, opaque commit-bound proof-transition `control_request` envelopes, deterministic `401`/`403`/`409`/`413`/`429`/`5xx` outcome classification, and a 250-way concurrent burst verifying bounded connection reuse (`<= 32` active slots), zero FD leaks, and strict `ResourceBudget` timeout enforcement.

## Existing Supabase provider qualification (issue 91)

Dactyl provides a small generic Rust datastore and managed-auth transport over SQLite, explicit Neon/Supabase HTTP services and native Supabase RPC. The third provider is implemented in accepted source; issue 91 now aggregates remaining qualification rather than recreating it. docs/supabase-service.md separates the compatibility /query and /batch route from logical Backend::Cloud discovery and native RPC. Propodus is the private SQL/Auth/onboarding infrastructure boundary; no generic Go task server is required. Decapod owns local/cloud UX and durable private user-session custody. Issues 70, 79, 85 and 94 respectively own hosted execution, capability inventory, adversarial proof and registry handoff. Published source and synthetic tests never imply managed OAuth, pooler-mode or deployment acceptance.

## Resource budgets, streaming reads, and catalog predicates (issue 101)

Dactyl measures its repository-local dogfooding database (`docs/datastore/dogfooding-inventory.json`) and bounds per-operation and per-batch resource growth across SQLite, Neon, and Supabase through an additive, versioned `ResourceBudget` (`RESOURCE_BUDGET_VERSION = 1` in `src/budget.rs`), `Connection::open_with_budget` / `Connection::visit_rows`, single-statement local catalog predicates (`Connection::has_table`, `Connection::has_column`), and explicit `FailureOrigin` / `MutationOutcome` classification (`src/error.rs`). Existing `OpenOptions { access_mode, lock_timeout }` struct literals, `Rows` / `Row` callers, `SnapshotLimits`, `DactylError` / `AdapterErrorKind` variants, and Neon / Supabase wire envelopes remain source- and wire-compatible. Dactyl continues to own only physical execution and local maintenance; schema meaning, content-addressed component tables, retry/idempotency policy, and cross-connection concurrency limits remain caller-owned.

## Supported consumers and dependency resolution

Dactyl keeps the same datastore and managed-session APIs while requiring Rust
and Cargo 1.85 in this next-0.x-minor proposal. The prior inactive Quinn upper
bound kept Cargo 1.75 resolution possible but prevented a consumer from selecting
the patched protocol package. `Cargo.toml` now requires quinn-proto >=0.11.19
without enabling HTTP/3. Both the repository and a fresh consumer lock must meet
that floor; the full existing feature, lint, package and MSRV proof remains
required through `tools/proof/check.py`. No package publication or hosted rollout
is established by this change.

## Bounded diagnostic snapshots

The `dactyl-db` crate provides consistent, bounded physical reads for Decapod's
native storage inventory. Callers retain semantic schema and history ownership.
Snapshot inspection requires a dedicated read-only handle; unsupported remote
adapters fail explicitly without introducing a second schema or maintenance path.

## Logical backend access and user sessions

Applications expose per-workspace local/cloud selection; Dactyl resolves SQLite
or the native Supabase connector through `Backend`, `LogicalTarget`,
`LogicalConnector`, `DatastoreRoute::for_backend`, and `CloudConnector` in
`src/lib.rs`, `src/connector.rs`, and `src/cloud.rs` without ambient environment
variables or process-global connector state. Portable connector, session, and
account types (`LogicalTarget`, `LogicalConnector`, `AuthenticationSecrets`,
`AuthenticationStart`, `UserSession`, `AccountOperation`, `ScmProvider`,
`ScmCredential`, `DEFAULT_CLOUD_ORIGIN`) compile across all Cargo feature
combinations so consumers never re-gate session/account models. Propodus names
the IaC for the hosted backend. Dactyl discovers its public deployment profile,
fails closed without SQLite fallback when discovery or compilation fails, and
transports managed Auth requests, account readiness/billing requests
(`Register`, `Status`, `Quote`, `Checkout`, `Manage`, `Portal`), and
current-user RPC credentials. The application retains browser interaction,
durable pending-flow state and private session custody. Ordinary cloud authority
is the authenticated Supabase user and active assigned seat within the
tenant/project. Linked code-host identities and separately scoped governance
grants remain backend policy; repository permissions are not mirrored as
ordinary data authority. Post-send transport or truncation failures on mutating
or one-time requests surface `outcome_unknown` so callers never blindly replay
ambiguous writes. Offline connector/auth fixtures (`tests/logical_connector.rs`,
`tests/cloud_connector.rs`) establish local SQLite and synthetic HTTP transport
behavior only; `local_postgres`, `hosted_supabase`, and `live_propodus` OAuth,
checkout, and deployed profile availability remain separate rollout evidence and
are recorded as `unavailable` when unexercised.

## Secure shared-directory SQLite recovery

Explicit SQLite recovery supports intentionally shared Unix storage without exposing rebuild contents. Dactyl owns fresh private same-filesystem staging; callers retain filesystem policy and must quiesce clients and filesystem writers. No automatic repair or consumer integration is added.

## Product Outcome
- Establish Dactyl as the small application-layer database provider for read/write-heavy apps, targeted for the v0.7.0 release. The same normalized reads, explicit writes, opaque atomic batches, and access modes must work against a real local SQLite file and remote Vercel Neon without exposing backend handles or adding database administration behavior.

## What This Project Is
dactyl-db is a Rust application driver over a real local SQLite file and remote Vercel Neon. Dactyl selects the physical route, binds application values, delegates SQL execution and file durability to SQLite, forwards remote requests with a versioned opaque storage context, and normalizes rows, write results, atomic results, schema projections, and typed failures. Database administration, schema ownership, migration order, query planning, analytics, retries, idempotency, tenancy, authorization, and business intelligence remain outside the crate.

Issue #88 adds one deliberately narrow physical-storage responsibility: Dactyl
defines explicit verification, online backup, and logical dump/reload recovery
for local SQLite. It does not auto-repair on startup or expose raw SQLite or
Decapod-specific recovery behavior. Operators select recovery explicitly,
preserve the original file and sidecars, and receive typed, auditable results.

Key operating facts:
- **Primary languages**: Rust
- **Detected surfaces**: not detected yet

## Product View
```mermaid
flowchart LR
  U[Primary User] --> P[dactyl-db]
  P --> O[User-visible Outcome]
  P --> G[Proof Gates]
  G --> E[Evidence Artifacts]
```

## Inferred Baseline
- Repository: dactyl-db
- Product type: not classified yet
- Primary languages: Rust
- Detected surfaces: not detected yet

## Scope
| Area | In Scope | Proof Surface |
|---|---|---|
| Core workflow | Define a concrete user-visible workflow | Acceptance criteria + tests |
| Data contracts | Document canonical inputs/outputs | [INTERFACES.md](./INTERFACES.md) and schema checks |
| Delivery quality | Block promotion on broken proof surfaces | [VALIDATION.md](./VALIDATION.md) blocking gates |

## Non-Goals (Falsifiable)
| Non-goal | How to falsify |
|---|---|
| Feature creep beyond the primary outcome | Any PR adds capability not tied to outcome criteria |
| Shipping without evidence | Missing validation artifacts for promoted changes |
| Ambiguous ownership boundaries | Missing owner/system-of-record in interfaces |

## Constraints
- Technical: runtime, dependency, and topology boundaries are explicit.
- Operational: deployment, rollback, and incident ownership are defined.
- Security/compliance: sensitive data handling and authz are mandatory.
- Context boundary: Decapod owns the meaning of `StorageContext`; Propodus owns
  membership and repository authorization; Dactyl validates only the envelope
  and forwards it to Neon.

## Acceptance Criteria (must be objectively testable)
- [x] Local SQLite proves the backend-neutral fixture matrix in `tests/storage_fixtures.rs`: parameterized reads/writes, explicit keys, conditional CAS/zero-row updates, atomic state-plus-event commit and rollback, read-only rejection, typed constraint errors, concurrent scoped writes, deterministic `DROP` cleanup, and storage-context no-op when cloud tenancy fields are present or absent.
- [x] The same fixture cases run through the Neon adapter against an executing in-process mock; live Propodus/Vercel Neon is recorded as `unavailable` unless `DACTYL_LIVE_PROPODUS_ROUTE` is set, and a skipped live backend is never reported as passed.
- [x] Remote query and atomic requests preserve the versioned opaque context; local operations remain context-neutral; missing remote context fails closed with typed authentication/protocol errors; remote authorization denials surface as `AdapterErrorKind::Authorization`.
- [x] The local route opens real SQLite files through the optional `sqlite` feature. Existing files open unchanged; read/write creation, read-only access, SQLite locking/journaling, typed errors, and the backend-neutral schema projection are covered by tests.
- [x] Issue #77's revised connector requirement is proved by `tests/sqlite_existing.rs`: the checked-in Decapod fixture opens without conversion, preserves catalog and values, accepts updates, reopens successfully, and covers NULL/REAL/blob/generated-key and missing/read-only behavior.
- [x] Issue #88's local maintenance contract is proved by `tests/sqlite_maintenance.rs`: healthy verification, WAL/SHM-aware online backup, damaged-index detection where `REINDEX` fails, verified logical recovery, metadata/data preservation, DELETE journal-mode behavior, atomic archive conflict handling, same-process open-connection refusal, and bounded lock errors.
- [x] The additive maintenance methods remain local-only; the Neon contract returns typed capability errors without network calls.
- [ ] Live Propodus/Vercel Neon deployment, route translation, and provider CAS/`version_conflict` proof remain a follow-up issue.
- [ ] Non-functional targets are met (latency, reliability, cost, etc.).
- [ ] Validation gates pass and artifacts are attached.
- [ ] `cargo test` passes for unit/integration coverage
- [ ] `cargo clippy -- -D warnings` passes with no denied lints
- [ ] `cargo fmt --check` passes on the repo

## Epistemic Custody Fields

### Active Assumptions
- [ ] List any assumptions made to proceed.
- [ ] Flag assumptions that require future verification.

### Confidence & Risk Level
- **Confidence**: Low/Medium/High (Rationale: )
- **Risk**: Low/Medium/High (Impact of wrong assumptions: )

### Measured vs Inferred Facts
| Fact | Source (Provenance) | Type (Measured/Inferred) |
|---|---|---|
| | | |

### Unresolved Contradictions
- [ ] List any evidence that conflicts with current assumptions or intent.

### Deferred Questions
- [ ] Questions to be answered later.

### Stop Conditions
- [ ] Explicit conditions under which the agent should stop and ask for help.

### Proof Required Before Completion
- [ ] Specific evidence needed to prove the outcome is met.

## Tradeoffs Register
| Decision | Benefit | Cost | Review Trigger |
|---|---|---|---|
| Simplicity vs extensibility | Faster iteration | Potential rework | Feature set expands |
| Strict gates vs dev speed | Higher confidence | More upfront discipline | Lead time regressions |

## First Implementation Slice
- [x] Define the smallest user-visible workflow: one parameterized application read and one parameterized application write.
- [x] Define the shared route, parameter, row, affected-count, and error contracts.
- [x] Postpone schema administration, migrations, transactions, query analysis, retries, and business intelligence.

## Open Questions (with decision deadlines)
| Question | Owner | Deadline | Decision |
|---|---|---|---|
| Which interfaces are versioned at launch? | TBD | YYYY-MM-DD | |
| Which non-functional target is hardest to hit? | TBD | YYYY-MM-DD | |

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `authentication`
- `background-processing`
- `event-driven`
- `external-integrations`
- `infrastructure-management`
- `persistent-state`
- `public-api`
- `scheduled-jobs`
- `secrets-handling`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 92 across `.github/` (4), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `contracts/` (2), `examples/` (1), `src/` (27), `tests/` (46), `tools/` (9)
- Core modules: 19 | Workflows: 4 | Integration targets: 43
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `a4202d33ef953e4079c5a727e9902f2ecfa31b87f1e4c81c38bd760c0783c8b9`
- Significant implementation surfaces: `.github/` (4 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `contracts/` (2 files), `examples/` (1 files), `src/` (27 files), `tests/` (46 files), `tools/` (9 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Supabase provider boundary (issue 91)

Add an opt-in third provider selected at connection construction. Existing
SQLite and Neon configurations, features, defaults and operation contracts stay
compatible. Supabase clients use authenticated HTTPS with user bearer credentials
and the opaque versioned StorageContext. Database passwords and service-role
keys belong exclusively to a separately authorized service/operator boundary.
No native Postgres transport, deployment, data migration, or identity policy is
introduced by the client adapter.

## Native read-only batch boundary

The generic native connector selects a separate physically read-only atomic batch boundary. Identity issuance and effective authorization remain service-owned; local and legacy transports retain their existing contracts.

## Authenticated control transport (issue 123)

The public connector also carries opaque single-argument native control RPCs for
applications using their existing managed user session. Repository-access
status/delegation/revocation/evaluation remain Propodus policy, independently
enforced against verified identity and accepted policy. A transport success or
caller owner label is never authority. No billing route, policy interpreter or
local fallback is introduced; existing SQL and owner-repair batch consumers
retain their contracts. Source readiness, registry release and deployed
authorization acceptance are separate outcomes.

## Verifiable legacy numeric receipts

A compatible reader can independently verify the digest of a legacy numeric receipt and its exact replay.

## Exact typed receipt numbers

Readers can preserve wide integers, finite fractions and signed zero when an explicitly versioned protocol sends a receipt payload through a generic JSON carrier.

## Explicit numeric receipt continuity

Preserve wide integers and finite binary64 payload values across supported SQLite and signed Cloud paths with independently verifiable receipts.
