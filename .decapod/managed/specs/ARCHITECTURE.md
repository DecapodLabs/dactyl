# Architecture

## Optional local open-weight CI assistance boundary (issue #230)

- **Strict separation from crate and required proof gates (`docs/ci-model-boundary-inventory.md`, `docs/trust-and-egress-inventory.md`)**: Leaves `src/`, `Cargo.toml`, `Cargo.lock`, `tools/proof/check.py`, and all four GitHub Actions workflows (`.github/workflows/{rust-contract,decapod-validate,release,pages}.yml`) completely model-free and unmodified. Documents all 0-model-call deterministic verification, observation, receipt, and release surfaces alongside the single admitted optional boundary (operator-initiated read-only failure triage of completed deterministic check reports).
- **Stdlib-only loopback triage architecture (`tools/proof/local_ci_assist.py`)**: Compatible with Python 3.9+ and 3.11+ with zero third-party packages. Computes exact candidate report SHA-256 and deterministic pass/fail verdict directly from the report JSON (`tools/proof/check.py` schema or boolean `passed` reports) before any network action. In `--mode baseline`, exits immediately with zero network sockets. In `--mode assist`, validates explicit authorization, `:cloud`-free model ID, and strict `http://` loopback URL (`127.0.0.1`, `localhost`, `[::1]`, zero userinfo/query/fragment), recursively redacts secrets across raw report strings and sensitive fields (`redact_structure` + `redact_secrets`) **prior to** UTF-8 byte truncation (`--max-context-bytes`, default `8192`), dispatches directly via `http.client.HTTPConnection` (ignoring proxy env vars, never emitting `Authorization` headers, refusing all `3xx` redirects fail-closed, capping responses to `128 KiB`), probes loopback metadata (`/v1/models` for `openai`, `/api/tags` + `/api/show` for `ollama`) within the total `--timeout-seconds` budget, and evaluates advisory output through `detect_false_acceptance` while keeping `grants_verification_authority = false` and `effective_verdict` immutable.
- **Controller image parity (`tools/proof/Containerfile`)**: Pins `decapod-release` to `ghcr.io/decapodlabs/decapod:v0.208.0-debian@sha256:0837aa593f995fe642b5b197a9d0b2f169950a2c88a7e092579c096dbabe740a` for zero-drift CI evaluation without changing `tools/proof/check.py` or `[[proof.commands]]`.

## Repository Control-Plane Memoria Sidecar Topology (issue #215)

- **Four-plane control-plane separation (`.decapod/config.toml`)**: `DecapodLabs/dactyl` retains `[repo].backend = "local"` and explicitly binds `[state]` (`backend = "sidecar"`, `suffix = ".decapod"`, `remote_url = "https://github.com/DecapodLabs/dactyl.decapod.git"`, `private_only = true`), separating the four repository control-plane surfaces:
  - **Plane 1 (Product Repository — `DecapodLabs/dactyl`)**: Rust library source (`src/`), integration/contract tests (`tests/`), proof tooling (`tools/`), CI workflows (`.github/workflows/*`), `.decapod/config.toml`, `.decapod/governance.json`, release-bound agent entrypoints, and living specs (`.decapod/managed/specs/*.md`).
  - **Planes 2 & 3 (Memoria Bare Git Sidecar — private `DecapodLabs/dactyl.decapod`, local bare checkout `../dactyl.decapod`)**: Content-addressed Git refs (`refs/decapod/*`) holding the knowledge/governance archive (Plane 2) and active task/lease/policy frontier (Plane 3), replacing the retired `63.8 MiB` (`66,895,872` bytes) SQLite `.decapod/data/decapod.db` store.
  - **Plane 4 (Host-Local Witness Store — `.decapod/data/witnesses.db`)**: Untracked, gitignored per-host SQLite store holding ephemeral action witnesses and local execution telemetry isolated from both Plane 1 and the synced sidecar repo.
- **Preserved `dactyl-db 0.30.2` library & proof contract**: Zero public Rust API, adapter, dependency, `tools/proof/Containerfile`, or `.github/workflows/*` changes are introduced. `[proof.required_profile].reviewed_sources_digest` in `.decapod/config.toml` is reconciled to `sha256:ed0c2b91f7244549a677f5c28d8c6ab450180c93ec1a5dcaced7569fdb99e3a9` for accepted `dactyl-db 0.30.2` (`2f5df16`, `Cargo.toml`/`Cargo.lock`) while keeping `[proof.repository_contract].reviewed_commands_digest`, `[[proof.commands]]`, and `tools/proof/check.py` untouched.

## Bounded Memoria transport

The typed client binds the complete control envelope to the request budget. The direct RPC and device gateway share a bounded JSON serializer that counts the envelope, base64 expansion and metadata before signing. The general wire budget continues to govern response reads. Immutable Git objects can be staged in batches before an atomic ref operation. Dactyl leaves the choice of staging and reconciliation strategy to the caller.

## Strict `dactyl -

> memoria` cascade topology and `v0.204.0` proof-controller parity (`cicd_01mat5hqnwhgdtd6`)

- **Single-target cascade dispatch preventing diamond `dactyl-db` skew (`.github/workflows/release.yml`)**: `Release (Publish)` retains the `on.push.branches: [main]` trigger, `googleapis/release-please-action@v4` (`release-type: rust`, `target-branch: main`), and `steps.release.outputs.release_created`-gated `cargo publish`. After `Publish to crates.io` completes (or on manual `workflow_dispatch`), both `Mint cascade GitHub App token (CASCADE_APP)` and `Mint cascade GitHub App token (GH_APP fallback)` mint least-privilege installation tokens scoped solely to `owner: DecapodLabs`, `repositories: memoria` (`continue-on-error: true`), and `Emit upstream-release-published cascade` sets `TARGETS = ("DecapodLabs/memoria",)` with all `::notice::` diagnostics scoped strictly to `DecapodLabs/memoria`. Eliminating direct `dactyl -> decapod` dispatch enforces the linear `dactyl -> memoria -> decapod -> darkmatter` propagation chain so `DecapodLabs/decapod` receives `dactyl-db` upgrades only after `DecapodLabs/memoria` has published a matching release, preventing dual-version diamond `dactyl-db` skew in `decapod`'s Cargo dependency graph.
- **Fail-closed contract tests (`tests/release_configuration.rs`, `tools/release/test_release_workflows.py`)**: Both `tests/release_configuration.rs::release_workflow_emits_non_blocking_cross_repo_cascade` and `tools/release/test_release_workflows.py::TestDactylWorkflows::test_release_workflow_cascade_contract_and_safety` verify the post-publish ordering, `repositories: memoria`, and `TARGETS = ("DecapodLabs/memoria",)` while explicitly failing if `repositories: memoria,decapod` or `DecapodLabs/decapod` reappears in `.github/workflows/release.yml`. Because `.github/workflows/release.yml` is declared `ci_only = true` in `[[proof.repository_contract.source_coverage]]`, it is not overlaid from accepted base during dual-root Pass-1 verification of `rust-contract`, keeping Rust and Python workflow tests aligned.
- **Immutable `v0.204.0` proof controller parity, CI sidecar parent mount, & source-inventory reconciliation (`tools/proof/Containerfile`, `.github/workflows/decapod-validate.yml`, `.decapod/config.toml`)**: Advances `tools/proof/Containerfile` from `v0.203.2-debian` to the published multi-arch OCI index digest `ghcr.io/decapodlabs/decapod:v0.204.0-debian@sha256:08a8b9349fadfd33035b49b28fb1a03a12bd0e2fb4f9d65e42581ab0627c58ea` to match the `v0.204.0` entrypoints and `.decapod/managed/Dockerfile.decapod`; updates `.github/workflows/decapod-validate.yml` to bind-mount `PARENT_DIR="$(dirname "$PWD")"` (`-v "${PARENT_DIR}:${PARENT_DIR}"`) and declare `safe.directory` for both `$PWD` and `${PWD}.decapod` so `decapod v0.204.0` running under `--user "$(id -u):$(id -g)"` can initialize the sibling `<repo>.decapod` Memoria sidecar state repo without hitting `Permission denied (os error 13)` on fresh CI checkouts; and reconciles `[proof.required_profile].reviewed_sources_digest` (`sha256:d72842cd4fa0dbf9d8e54b99524c19ad220b8ec30a23c3bf8932be1cfe2f2b08`) for `.github/workflows/{release,decapod-validate}.yml` and accepted `v0.30.1` `Cargo.toml`/`Cargo.lock` without modifying `tools/proof/check.py`, `[[proof.commands]]`, or `[proof.repository_contract].reviewed_commands_digest`.

## Truthful provider-event binding and release-only boundary step (`code_01mars81vajw6v6x`)

- **No event spoofing in `.github/workflows/decapod-validate.yml`**: The `Classify release-only PR diff` step (`id: release_pr`) emits solely `release_only` (`true` or `false`) after checking immutable `git diff --no-ext-diff --no-textconv --no-renames --raw "${CHANGE_BASE}..${CHANGE_HEAD}"` for `old_mode == :100644` (`M`) or `:000000` (`A`), `new_mode == 100644`, and paths strictly within `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}`. `Decapod Validate` always binds `CHANGE_EVENT: ${{ github.event_name }}` and `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES: ${{ github.event_name == 'push' && '1' || '' }}` so `decapod validate` never encounters `CI_CHANGE_CONTEXT_INVALID`.
- **Mutual-exclusion step gating (`steps.release_pr.outputs.release_only`)**: When `release_only == 'true'`, `Verify governance and entrypoints untouched (verified release-only PR)` runs `git diff --exit-code "${CHANGE_BASE}" "${CHANGE_HEAD}" -- .decapod AGENTS.md CLAUDE.md GEMINI.md CODEX.md` while skipping the Docker proof build, `Decapod Validate`, and `Ensure no spec or entrypoint drift`; when `release_only != 'true'`, full containerized `decapod validate --refresh-specs` and (on `pull_request`) `Ensure no spec or entrypoint drift` execute as before, and `.github/workflows/rust-contract.yml` remains unconditional.
- **Dual-root Pass-1 test boundary (`tools/release/test_release_workflows.py`, `tests/release_configuration.rs`, `.decapod/config.toml`)**: Because `decapod validate` overlays accepted-base `.github/workflows/decapod-validate.yml` during dual-root Pass-1 verification of `rust-contract`, `.github/workflows/decapod-validate.yml` contract and classifier assertions live in `tools/release/test_release_workflows.py` while `tests/release_configuration.rs` continues validating `release.yml`, `Cargo.toml`/`Cargo.lock`/`CHANGELOG.md`, `qualify_release_candidate.py`, and `.decapod/config.toml` digest well-formedness; `.decapod/config.toml` reconciles only `[proof.required_profile].reviewed_sources_digest`.

## Cross-repo release cascade and immutable-diff release-only CI classification (`cicd_01maqagthrk9s10n`)

- **Non-blocking release cascade emission (`.github/workflows/release.yml`)**: Keeps `googleapis/release-please-action@v4` and `cargo publish` strictly gated on `steps.release.outputs.release_created`. Adds credential detection (`CASCADE_APP_ID`/`CASCADE_APP_PRIVATE_KEY` with fallback to `GH_APP_ID`/`GH_APP_PRIVATE_KEY`), `continue-on-error: true` App token minting via `actions/create-github-app-token@v2` (`owner: DecapodLabs`, `repositories: memoria,decapod`), and a stdlib Python emitter executing after `Publish to crates.io` (or on `workflow_dispatch`) that resolves strict semver release metadata and POSTs `upstream-release-published` dispatches to `DecapodLabs/memoria` and `DecapodLabs/decapod` without interpolating `${{ inputs.* }}` or `${{ github.event.* }}` into shell strings and without ever failing the release job if cross-repo permissions are absent.
- **Fail-closed release-only PR classifier (`.github/workflows/decapod-validate.yml`)**: Adds `Classify release-only PR diff` ahead of `Decapod Validate` inspecting `git diff --no-ext-diff --no-textconv --no-renames --raw "${CHANGE_BASE}..${CHANGE_HEAD}"`. Any non-empty diff outside `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}`, any non-`100644` file mode (e.g. symlink or executable bit), any status outside `M`/`A`, or any PR lacking both an eligible branch prefix (`release-please--*` / `release-plz-*`) and `release` label classifies `release_only=false` and enforces strict `CHANGE_EVENT=pull_request` + `DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1` + zero-drift checks. Only verified metadata-only release PRs bind local `main` to `CHANGE_HEAD` and validate under `CHANGE_EVENT=push` + `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES=1`, preserving `Rust Contract` execution and zero runtime library changes.
- **Proof-profile reconciliation (`.decapod/config.toml`)**: Reconciles `[proof.required_profile].reviewed_sources_digest` for the updated `.github/workflows/{release,decapod-validate}.yml` while keeping `[proof.repository_contract].reviewed_commands_digest`, `[[proof.commands]]`, `tools/proof/check.py`, and `[[proof.repository_contract.source_coverage]]` unchanged.

## Cryptographic reference-vector qualification and proof-container controller parity (`docs_01mapq08kqffmty8`)

- **Zero runtime library or dependency changes (`tests/crypto_reference_vectors.rs`)**: Exercises Dactyl's existing unconditional pure-Rust SHA-256/base64, action-receipt hash-chain, and exact-numeric v2 codecs across all 8 Cargo feature combinations (`--no-default-features`, `sqlite`, `neon`, `supabase`, pairwise, `--all-features`) and Rust `1.85.0` MSRV, while gating independent `sha2`/`base64` cross-implementation and `decapod_req` v1 wire-binding checks behind `#[cfg(feature = "supabase")]` to preserve local `sqlite` zero-egress and zero-HTTP crate isolation.
- **Immutable `v0.203.2` proof controller parity (`tools/proof/Containerfile`)**: Pins `tools/proof/Containerfile` to the published multi-arch OCI index digest of `ghcr.io/decapodlabs/decapod:v0.203.2-debian` (`sha256:1648838b5f7b496ef0b25133f7e6db2e26a0776a799f3499be5ccb43cfd729c7`) so `.github/workflows/decapod-validate.yml` evaluates the candidate with the exact same Decapod release that generated the repository's entrypoints, manifest, and living-spec attestations.

## Memoria object, ledger, archive, and CAS-ref transport boundary (issue #210)

- **Zero-dependency unconditional verification core (`src/memoria_transport.rs`, `src/action_receipt.rs`)**: Exposes `pub(crate) fn sha256_bytes` from `src/action_receipt.rs` and implements strict RFC 4648 standard base64 encoding/decoding (rejecting whitespace, URL-safe alphabets, invalid lengths, misplaced padding, and non-canonical trailing pad bits) directly in `src/memoria_transport.rs` with zero `reqwest`, `std::net`, `std::env`, `sha2`, `base64`, or `libloading` imports. Every binary object (`MemoriaObject::decode_verified_bytes`) and every ledger entry/page (`compute_memoria_ledger_entry_sha256`, `MemoriaLedgerEntry::verify_integrity`, `MemoriaLedgerPage::verify_against_query`) is verified client-side before returning data to callers, failing closed with `AdapterErrorKind::Corrupt` (`content_digest_mismatch` or `ledger_chain_mismatch`) on any discrepancy.
- **Backward-compatible `memoria.object-store.v1` / `memoria.supabase-native.v1` control-RPC wiring (`src/cloud.rs`, `src/connector.rs`, `src/http_pool.rs`, `src/error.rs`)**: `CloudConnector::{memoria_commit*, memoria_read*, memoria_reconcile_commit*}` delegates through `control_request_internal*` (`SupabaseAdapter`) to carry caller-supplied RPC identifiers (defaulting via `MemoriaTransportConfig` to `DEFAULT_MEMORIA_WRITE_RPC` / `DEFAULT_MEMORIA_READ_RPC`), `OperationAttempt` attempt/request-digest headers, payload-bound `DPoP` (`decapod_req` v1) + single pre-execution `401 use_dpop_nonce` retry, and `ResourceBudget` wire/timeout/read-retry limits. `MemoriaCommitRequest::to_control_body` and `MemoriaReadRequest::to_control_body` emit compatibility aliases (`project_id`, `expected_oid`, `new_oid`) alongside canonical `memoria.object-store.v1` fields, and `MemoriaCommitResponse::from_control_response` handles both HTTP `409 ref_cas_conflict` and native `cas_conflict: true` envelopes cleanly.
- **Closed error allowlist, post-send reconciliation, and local zero-egress refusal**: `src/http_pool.rs` allowlists all 10 Memoria wire error codes (`content_digest_mismatch`, `object_too_large`, `object_already_exists`, `object_not_found`, `ref_cas_conflict`, `ledger_idempotency_conflict`, `ledger_chain_mismatch`, `archive_conflict`, `memoria_quota_exceeded`, `memoria_backend_unavailable`) with exact `AdapterErrorKind` mappings; `src/error.rs` includes `ref_cas_conflict` in `is_stale_state_code` so CAS conflicts never escalate to blind retry; `MemoriaCommitReconciliation::verify_readback` distinguishes `Committed`, `NotApplied`, `Diverged`, and `Uncertain` from independent readbacks without replaying writes; and `LogicalConnector` fails closed locally on `ConnectorKind::Local` with `cloud_connector_required`.

## Evidence-integrity readback, denominator, timeout, and uncertainty hardening

- **Observation tenant/project/payload digest & denominator verification (`src/observation.rs`, `tests/evidence_integrity_audit.rs`)**: `ObservationPublishReceipt::validate_against_request`, `ObservationUnitReadback::{verify_matches_request, verify_matches_receipt}`, and `ObservationReadback::from_control_response` enforce `project_id` and `organization_id` matching, unconditional 40-hex `tree_sha` validation, canonical payload-against-`content_digest` SHA-256 verification, valid SHA/digest formatting across `available_revisions` and `available_units`, and denominator consistency (`returned <= revisions_total`, unpaginated `returned < revisions_total => revisions_truncated`, `next_revisions_cursor.is_some() => revisions_truncated`).
- **Forge observation anti-spoofing, check-run denominator, timeout, and `304` revalidation (`src/forge_observation.rs`)**: `normalize_github_pr_observation` requires `base.repo.full_name`, server-supplied numeric `number`, and `query.base_ref`/`query.head_ref` parity; `parse_github_check_runs` fails closed when `total_count > check_runs.len()` (`PaginationLimitExceeded`) or any check run omits a non-empty `name`; `ForgeObservationClient` fails closed instead of swallowing timeouts/HTTP errors on `/check-runs` when `fetch_checks = true`; `revalidate_304_against_cache` checks `query.base_ref` and missing requested auxiliary observations; and `PullRequestObservation::from_action_receipt_envelope` verifies `envelope.effect_digest` against `observation_digest` (or `None` when `Unknown`).
- **Receipt whitespace rejection, container error classification, and post-send uncertainty (`src/action_receipt.rs`, `src/cleanup_receipt.rs`, `src/runner_cleanup.rs`, `src/adapter/neon/mod.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: Rejects whitespace-only fields in action receipts, cleanup ownership tags/targets, and forge queries; prevents container runtime/context/socket errors containing `"not found"` from being coerced into `exists = false` (`AlreadyAbsentIdempotent`/`CompletedVerified`) and requires explicit boolean `State.Running` and single-element inspect arrays; marks Neon mutating HTTP `500..=599` responses and post-HTTP-200 receipt append validation failures in `CloudConnector` and `SupabaseAdapter` as `MutationOutcome::Uncertain`.

## First-party Cloud origin cutover, enrollment diagnostics, header/JSON agreement, and MFA transport (issue #165)

- **Default origin binding & canonical signup routing (`src/connector.rs`, `src/cloud.rs`, `src/error.rs`)**: `DEFAULT_CLOUD_ORIGIN` aliases `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`), eliminating legacy `goyxpcmxetztjlrrcwew.supabase.co` defaults while keeping origin-pinned `DeploymentProfile` matching (`profile.project_origin == selected_origin`), automatic `#167` strict DPoP enforcement on first-party protected routes, no-redirect HTTP policies, and zero SQLite fallback. `canonical_signup_url` and `CloudConnector`/`LogicalConnector::canonical_signup_url` validate `<org>/<repo>` segments via `validate_canonical_path_segment` before formatting `https://decapodlabs.ai/signup/?repo=<org>%2F<repo>` (or falling back safely to `https://decapodlabs.ai/signup/`). `OperationalDisposition::enrollment_diagnostic` gates `CloudEnrollmentDiagnostic` strictly on `ServiceOutcomeClass::DeniedOrCapacityLimited`, `error_kind != Some(AdapterErrorKind::Authentication)`, and `is_unactivated_repository_code(code)`, ensuring `TransientUnavailable`, `StaleStateRequiresFreshRead`, `UncertainOutcome`, and `Authentication` failures never misroute into enrollment or re-login.
- **Header-vs-JSON denial & `operation_id` agreement (`src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: `parse_header_provenance`, `parse_json_provenance`, `raw_json_error_code`, `raw_json_operation_id`, and `bind_response_provenance` cross-check `Decapod-Cloud-Error-Code`, `Decapod-Cloud-Reason-Code`, JSON `provenance.reason_code`, and non-2xx JSON error envelope codes alongside `Decapod-Cloud-Attempt-Id`, `Decapod-Cloud-Operation-Id`, JSON `provenance.{attempt_id,operation_id}`, and JSON `{operation_id, error.operation_id}`. Agreeing headers and JSON preserve the typed denial and record `operation_id` on `CloudResponseMetadata::operation_id()` and `OperationalDisposition::operation_id()`; any disagreement fails closed with `AdapterErrorKind::Protocol` (`provenance_conflict`) while still preserving the caller's `OperationAttempt` identifier for read-only reconciliation.
- **Stateless human-bearer MFA transport (`src/connector.rs`, `src/cloud.rs`)**: Routes `list_mfa_factors*` (`GET /auth/v1/user`), `enroll_mfa_totp*` (`POST /auth/v1/factors`), `challenge_mfa_factor*` (`POST /auth/v1/factors/{id}/challenge`), `verify_mfa_challenge*` (`POST /auth/v1/factors/{id}/verify`), and `unenroll_mfa_factor*` (`DELETE /auth/v1/factors/{id}`) exclusively through `RequestAuthPolicy::human_bearer()` (rejecting `dpc_at_` device tokens and invalid OTP codes before dispatch), keeping mutating challenge/verify/enroll/unenroll calls non-retrying (`allow_read_retry = false`) with `MutationOutcome::Uncertain` on post-send transport loss so callers reconcile before replaying.

## Bounded revision-bound observation transport boundary (issue #193)

- **Zero-dependency preflight & digest verification core (`src/observation.rs`)**: Reuses `src/action_receipt.rs::{write_canonical_json, sha256_prefixed}` so canonical payload digesting, request digesting, strict 40-hex `commit_sha`/`tree_sha`/`predecessor_sha` validation, embedded subject consistency (`commit_sha_mismatch`, `tree_sha_mismatch`), and 256 KiB payload / 4 KiB completeness bounds run identically across all Cargo feature sets including `--no-default-features` and `sqlite` (zero network/HTTP/crypto crate leakage).
- **Truthful write-vs-readback separation (`src/cloud.rs`, `src/observation.rs`, `src/http_pool.rs`, `tests/observation_transport_193.rs`)**: `CloudConnector::publish_observation_unit*` executes as `OperationKind::Write` (`ObservationSource::DirectResponse`) with zero automatic retries and verifies every returned receipt's `project_id`, `schema_version`, `unit_kind`, `commit_sha`, `tree_sha`, `predecessor_sha`, `unit_key`, `content_digest`, and `payload_bytes` against the originating request—downgrading tampered or malformed receipts to `ObservationPublishDisposition::Unknown` (`outcome_integrity_failed` / `invalid_observation_receipt`). `CloudConnector::read_observation*` and `reconcile_observation_unit*` execute as `OperationKind::Read` (`ObservationSource::ServerReadback`) supporting bounded keyset revision pagination (`revisions_cursor`, `revisions_limit`) and independent digest/subject readback reconciliation after post-commit interruptions. Dactyl owns only generic bounded transport; routing authority, observation producers, and domain policy remain caller/service-owned.

## First-party strict request-proof routing and retry invariant (issue #167)

- **Origin-bound & opt-in strict proof policy (`src/connector.rs`, `src/supabase_rpc.rs`, `src/adapter/supabase.rs`, `src/cloud.rs`)**: `is_first_party_cloud_origin` (feature-independent, zero HTTP-crate dependency) checks exact `https://api.decapodlabs.ai` (`:443`) origin match. `SupabaseRpcConfig::requires_request_proof()` propagates through `CloudConnector::requires_request_proof()`, `LogicalConnector::requires_request_proof()`, `SupabaseAdapter::open` (`require_dpop_proof` covering both `SupabaseRpc` and raw `DatastoreRoute::supabase` routes on `FIRST_PARTY_CLOUD_ORIGIN`), `call_supabase_control_rpc_with_attempt`, `CloudConnector::account_auth_policy`, and `CloudConnector::protected_auth_policy` (`reconcile_operation*` and `revoke_session*`). Non-first-party origins keep legacy compatibility unless `.with_strict_request_proof()` is explicitly opted in, and unauthenticated discovery/bootstrap/OAuth token flows continue to use `RequestAuthPolicy::none()`.
- **Retry anti-downgrade & wire qualification (`src/http_pool.rs`, `tests/first_party_dpop_167.rs`)**: `re_sign_auth_for_retry` fails closed with `AdapterErrorKind::Authentication` (`"device_proof_required"`) if a signer returns `RequestProof::bearer()` (`next_dpop.is_none()`) on a bounded transient read retry of a DPoP-authenticated request, while `with_dpop_nonce_retry*` preserves `401 use_dpop_nonce` without sending a Bearer retry. `allowlisted_cloud_code` and `cloud_error_kind_for_code` allowlist remote `"device_proof_required"` (`Authentication`). `tests/first_party_dpop_167.rs` verifies preflight zero-traffic rejection, independent wire-level `decapod_req` v1 (`target_sha256` including exact query bytes and `body_sha256`) validation, fresh `jti` on nonce retry, and credentialless bootstrap/local SQLite compatibility; live hosted Propodus and released Decapod CLI/RPC consumer verification remain external.

## Read-only SQLite snapshot coherence and portable `#166`/`#168` transport error boundary

- **Deferred read snapshot in `SqliteAdapter::atomic` (`src/adapter/sqlite/mod.rs`)**: When an `atomic()` batch contains only `OperationKind::Read` operations (`!mutates`), `SqliteAdapter::atomic` opens a `BEGIN DEFERRED` transaction guarded by a stack-scoped `ReadSnapshotGuard` whose `Drop` always issues `ROLLBACK`. All read operations in the batch share one `DecodedResultTracker` (`ResourceBudget`) and one MVCC/WAL SQLite snapshot across both `AccessMode::ReadOnly` and `AccessMode::ReadWrite` connections, releasing the snapshot cleanly on success, budget refusal, read-only violation, or unwind without acquiring a write lock.
- **Closed Cloud error allowlist & stale-state disposition guard (`src/http_pool.rs`, `src/error.rs`)**: `allowlisted_cloud_code` and `cloud_error_kind_for_code` allowlist and classify `capability_unsupported` (`Capability`, `NotAttempted`), `stale_cursor`/`cursor_expired`/`snapshot_changed`/`snapshot_stale`/`generation_mismatch` (`Conflict`), `cursor_version_mismatch` (`Protocol`), `cursor_scope_mismatch` and `reference_redacted` (`Authorization`), `reference_not_found` and `reference_expired` (`NotFound`), and `reference_digest_mismatch` (`Corrupt`). `DactylError::operational_disposition_with_context` includes `stale_cursor`, `cursor_expired`, `snapshot_changed`, `snapshot_stale`, `generation_mismatch`, and `receipt_cursor_mismatch` in `is_stale_state_code` so stale-snapshot/cursor conflicts always produce `OperationalAction::InspectAndDecide` (`ServiceOutcomeClass::StaleStateRequiresFreshRead`) and never escalate to automatic `Retry` even if a remote recovery envelope advertises `RecoverableWithinAuthority`.
- **Qualification boundary (`tests/relation_and_reference_transport_166_168.rs`, `docs/relation-and-reference-transport.md`)**: Verifies local SQLite concurrent-writer snapshot coherence, bounded 1–2-hop/dense/cyclic adjacency pagination, dual-stream `(stream, seq)` atomic graph+event rollback, v1/v2 (`#177`) opaque resource-reference receipt continuity across transient connection retirement, loopback DPoP Cloud error-code preservation with `ReadRetryPolicy::bounded()` (zero auto-retries, zero SQLite fallback), and lost-ack `ServerReadback` reconciliation, while keeping live Propodus/PostgreSQL and released Decapod CLI/RPC consumer acceptance explicitly external.

## Bounded request and mutation outcomes across service transitions (issue #183)

- **Portable four-way outcome classifier & strict `Retry-After` boundary (`src/error.rs`, `src/connector.rs`, `src/http_pool.rs`)**: `OperationalDisposition::outcome_class()` exposes a strict bijection between `OperationalAction` and `ServiceOutcomeClass::{DeniedOrCapacityLimited, TransientUnavailable, StaleStateRequiresFreshRead, UncertainOutcome}`. `src/connector.rs::parse_retry_after_seconds` strictly parses RFC 9110 `delay-seconds` (`1*DIGIT`) and IMF-fixdate `HTTP-date` (`GMT`) values in pure Rust with zero external dependencies, clamping valid hints to `MAX_RETRY_AFTER_SECONDS = 3600` and rejecting negative, signed (`+5`), non-numeric, invalid-calendar, or duplicate `Retry-After` headers as `None` in `http_pool::extract_response_metadata`. `DactylError::operational_disposition_with_context` guards against authority/capacity escalation so `Authentication`, `Authorization` (outside explicit stale-generation readback codes like `grant_stale_generation`), `Quota`, and contract refusals remain `DeniedOrCapacityLimited` / `Stop` even if remote recovery metadata claims `RecoverableWithinAuthority`.
- **Pool-wide retry amplification guard & permit-safe read retry loop (`src/budget.rs`, `src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: `SharedHttpClient` embeds a `RetryAmplificationGuard` enforcing both a per-pool sliding-window retry budget (`ReadRetryPolicy::retry_budget_per_window` over `retry_window`), a process-wide ceiling (`MAX_PROCESS_RETRIES_PER_WINDOW = 128` with atomic rollback on denial), and bounded per-origin `Retry-After` cooldowns (`MAX_COOLDOWN_ORIGINS = 64`). `execute_with_bounded_read_retry` and `execute_with_bounded_read_retry_async` acquire `RequestPermit` per attempt and drop it prior to any backoff sleep so retrying or cancelled async tasks never starve healthy callers or leak permits. Each retry attempt invokes `re_sign_auth_for_retry` to produce a fresh payload-bound `DPoP` proof (`RequestProofIntegrity` digests preserved, latest observed `DPoP-Nonce` attached, bearer token untouched). Valid `Retry-After` hints exceeding `max_delay` or remaining deadline stop immediately rather than retrying early.
- **Pre-dispatch connect failure vs. post-dispatch uncertainty (`src/cloud.rs`, `src/adapter/supabase.rs`)**: `send_auth_once*` and `send_once*` inspect `reqwest::Error::is_connect()` so pre-dispatch TCP/TLS connection failures (prior to HTTP request transmission) record `EffectStatus::NotAttempted` / `ObservationSource::LocalPreflight` (`MutationOutcome::NotAttempted`) without auto-retrying mutations, while any post-connect disconnect, truncated body, reordered provenance, or ambiguous `5xx` on a mutation remains fail-closed `MutationOutcome::Uncertain` (`ServiceOutcomeClass::UncertainOutcome`, `OperationalAction::Reconcile`).

## Authenticated forge observation, cleanup receipt bridge, and native runner retirement (issue #164)

- **Pure observation core + pooled HTTP client (`src/forge_observation.rs`)**: Unconditional (`--no-default-features`) schema, GitHub REST normalization (`normalize_github_pr_observation`), anti-spoofing guards (`RepositoryIdentity` full-name and `repo_id` binding, `expected_candidate_sha` verification, `same_name_collision` check-run detection, `alternate_merge_paths_blocked_proven = false`), deterministic canonical SHA-256 `observation_digest` (reusing `src/action_receipt.rs::{write_canonical_json, sha256_prefixed}`), and `#163` receipt bridging (`to_action_receipt_request`, `from_action_receipt_envelope`). Under `#[cfg(any(feature = "neon", feature = "supabase"))]`, `ForgeObservationClient` acquires `SharedHttpClient` (`Policy::none()`, `retry::never()`), enforces bounded pagination (`<= 5` pages), performs strict `If-None-Match` / `304 Not Modified` cache revalidation (`revalidate_304_against_cache`, else `Unknown(StaleCache)`), and runs both sync (with Tokio helper-thread offload) and native async queries.
- **Truth-bounded cleanup receipt contract (`src/cleanup_receipt.rs`)**: Unconditional schema defining `RunnerBackendKind`, `RunnerStoreScope`, `ResourceOwnerScope`, `RetentionClass`, `OwnershipTag`, `CleanupTarget`, `ObservedResourceState`, `ReclaimMeasurementTruth`, `ReclaimedBytesReport`, `CleanupEffectOutcome`, and `CleanupEffectReceipt`. `CleanupEffectReceipt::validate()` enforces `GuestTrimOnlyNotHostReclaimed => host_reclaimed_bytes.is_none()`, `CompletedVerified | AlreadyAbsentIdempotent => independent_readback_performed && !post_state.exists`, running-container `stop_before_delete_verified == Some(true)`, and deterministic `effect_digest` integrity before bridging to `#163` (`Completed`, `Denied`, `Failed`, `OutcomeUnknown`).
- **Shared retirement state machine & four native drivers (`src/runner_cleanup.rs`)**: `retire_owned_resource` executes fail-closed ownership/retention gates -> pre-inspect -> verified container stop (for running containers) -> delete -> mandatory independent post-readback, while `retire_and_record*` persists receipts onto `Connection` (Local SQLite or Cloud HTTP/RPC with zero silent fallback). `LocalScratchDriver` enforces absolute-path containment inside canonical `authorized_scratch_roots`, component-by-component symlink and Unix `dev()` mount-crossing rejection, `.git`/`.dactyl-active.lock`/durable-evidence preservation, `.dactyl-ownership.json` sidecar matching, deduplicated physical `st_blocks * 512` accounting, and POSIX `df -k -P` headroom checks. `DockerDriver`, `PodmanDriver` (with `podman info --format json` rootless UID vs. rootful verification and typed `rootless_permission_denied`), and `AppleContainerDriver` (`UnsupportedBackend` on non-macOS; native `container` CLI on macOS) execute bounded subprocesses (`--volumes=false`, zero global prune, zero VM reset, zero disk unlink) and report `GuestTrimOnlyNotHostReclaimed`.

## Live billing error normalization and `ResourceLimits` mutation boundary (`bugs_01m8yews0bqmxa23`)

- **Shared Cloud error-code allowlist and status-aware classification (`src/http_pool.rs::{allowlisted_cloud_code, cloud_error_kind_for_code}`)**: Both `CloudConnector` (`src/cloud.rs`) and `SupabaseAdapter` (`src/adapter/supabase.rs`) share the static allowlist and kind mapper. Extending them with the 24 Propodus live billing (`billing.js`), merchant-firewall (`merchant-firewall.js`), and bootstrap-workspace (`accounts.js` / SQL `049`) codes preserves zero-allocation `&'static str` allowlisting and maps each code consistently with Propodus HTTP statuses: `Conflict` for `409` quote/catalog/binding/portal/environment/event/order/period/merchant/descriptor/product conflicts, status-aware `Unavailable` (`5xx`) / `Conflict` (non-`5xx`) for `billing_quote_unavailable`, `billing_reconciliation_pending`, `billing_graph_ambiguous`, and `billing_graph_limit`, `Unavailable` for `503` `live_sale_disabled`, `tax_configuration_required`, and `merchant_not_ready`, `Protocol` (`FailureOrigin::MalformedResponse`, non-retryable) for `503` `billing_response_invalid`, `NotFound` for `404` `continuation_not_found`, and `Authorization` for `unpaid_subscription` and `403` `obsolete_bootstrap_workspace`.
- **Unified mutating dispatch for `AccountOperation::ResourceLimits` (`src/connector.rs`, `src/cloud.rs`)**: Adding `AccountOperation::ResourceLimits` to `AccountOperation::is_mutating()` routes `resource-limits` requests through Dactyl's mutating provenance (`OperationKind::Write`) and post-send uncertainty guards in `handle_cloud_response` (`src/cloud.rs`), attaching `outcome_unknown` + `MutationOutcome::Uncertain` on post-send socket drops or bare `5xx` responses while still honoring explicit server `pre_dispatch` recovery or `Refused`/`NotAttempted`/`RolledBack` provenance.

## Action receipt envelope, SQLite ledger, and Cloud HTTP/RPC transport (issue #163)

- **Zero-dependency canonical receipt core (`src/action_receipt.rs`)**: Compiled unconditionally across all Cargo feature combinations (including `--no-default-features` and `sqlite`, preserving zero-egress isolation from `reqwest`/`sha2`). Implements pure-Rust FIPS 180-4 SHA-256 and canonical key-sorted JSON serialization so `ActionReceiptAppendRequest::request_digest()` and `ActionReceiptEnvelope::compute_envelope_digest(...)` produce byte-identical `sha256:<64-hex>` digests across platforms and backends. `ActionReceiptEnvelope::verify_integrity` and `ActionReceiptPage::validate_against_cursor` enforce schema version, sequence contiguity, predecessor hash-chain linkage from `GENESIS_RECEIPT_CHAIN_HASH`, digest integrity, truncation detection, and byte/item backpressure limits.
- **Append-only SQLite persistence (`src/adapter/sqlite/receipts.rs`)**: Persists receipts in `dactyl_action_receipts` (`PRIMARY KEY (stream_id, sequence)`, `UNIQUE (stream_id, action_nonce, attempt_id)`) inside `BEGIN IMMEDIATE` transactions. Existing keys with identical `request_digest` return `DuplicateIdempotent`; differing digests roll back and return `IdempotencyConflict`. `reconcile_action_receipt` and `stream_action_receipts` execute inside read-only snapshot transactions without DDL so `AccessMode::ReadOnly` connections verify persisted chains cleanly.
- **Authenticated Cloud HTTP/RPC parity (`src/adapter/supabase.rs`, `src/cloud.rs`, `src/http_pool.rs`)**: `SupabaseAdapter` (behind `Connection`) and `CloudConnector` expose symmetric sync and async `append_action_receipt*`, `reconcile_action_receipt*`, and `stream_action_receipts*` operations over `/rest/v1/rpc/dactyl_receipt_{append,reconcile,stream}_v1`, device-gateway `/functions/v1/decapod-onboarding/cloud-receipt-*` / `cloud-control`, or explicit `/receipts/*` routes. Every append/reconcile carries `OperationAttempt` headers, DPoP + `RequestProofIntegrity` bindings, and `ObservationSource::ServerReadback` on reconciliation; client-side validation refuses altered statuses, gapped/reordered/truncated pages, and tampered digests with zero silent SQLite fallback. Unsupported adapters (`NeonAdapter`) fail closed locally with `AdapterErrorKind::Capability` (`unsupported_action_receipts`).

## Transport-owned request integrity

The HTTP transport computes the target and body digests before signing and
holds them with the prepared request. Blocking and async nonce retries
reuse the same digests when requesting a fresh device proof.
The Cloud connector and Supabase adapter share the public refusal code
inventory so a binding failure carries consistent typed transport facts.

## Nested-host fan-out transport boundary (issue #135)

- **Strict separation of responsibilities (`tests/nested_host_fanout_135.rs`)**: Verifies that Dactyl remains a host-neutral transport and conservative mutation-outcome driver while Propodus owns human/repository admission and Decapod owns governed parent/child task authority. No child-session scheduler, provider-name authentication shortcut, or prompt interpretation exists in `src/`.
- **Multi-principal, restart, and zero-fallback invariants**: Exercises separate authenticated principals (`eng-a` and `eng-b`) with distinct `RequestProofSigner` device signers over loopback `device_gateway` (`cloud-query`, `cloud-batch`, `cloud-control`, `operation-status`) alongside a retained local SQLite file (`#[cfg(all(feature = "sqlite", feature = "supabase"))]`), proving atomic CAS claims under concurrency, immutable prior `Uncertain` client metadata across host restart readbacks, fail-closed revocation and scope/receipt refusals, and byte-for-byte immutability of retained local SQLite state.

## Released claim qualification & guarantee matrix architecture (issue #158)

- **Transport claim vs. persistence boundary (`docs/guarantee-matrix.md`, `tests/released_claim_qualification_158.rs`)**: Preserves strict architectural separation between client-observed preflight (`LocalPreflight`), authenticated server direct assertions (`DirectResponse`), separate idempotent readbacks (`ServerReadback`), and independent database state observers without modifying Dactyl's transport or adding domain/governance logic inside `dactyl-db`.
- **Negative fixture coverage & `0.21.0` artifact alignment (`tests/released_claim_qualification_158.rs`, `tools/proof/Containerfile`)**: Verifies all 8 Cargo feature combinations (`default`, `sqlite`, `neon`, `supabase`, pairwise, `--all-features`) across local SQLite read-only observers and controlled loopback DPoP proxies, aligns `tools/proof/Containerfile` (`decapod =0.166.5`) with the evaluating controller release while leaving `tools/proof/registry_consumer.py` (`0.17.0` `#94` control baseline) intact, and pins crates.io `dactyl-db 0.21.0` archive provenance against `0e7213a4`.

## Operational disposition & typed preflight/outcome boundary (issue #150)

- **`src/error.rs` (`OperationalAction`, `OperationalDisposition`, `DactylError::operational_disposition*`)**: Combines `AdapterErrorKind`, typed error codes, `FailureOrigin`, `MutationOutcome`, `OperationKind`, `OperationAttempt`, and `CloudResponseMetadata` (`EffectStatus`, `ObservationSource`, `#138` `CloudRecoveryFacts`, `request_id`, `attempt_id`/`attempt_ref`, `request_digest`, bounded `Retry-After` / `retry_after_seconds`) into a single machine-readable disposition:
  - `Retry`: failed `OperationKind::Read` with transient fault or `RecoverableWithinAuthority`, or `Write`/`Schema` proved `NotAttempted` (preflight, server `EffectStatus::NotAttempted`/`Refused`, or `ExecutionPhase::PreDispatch`) with transient fault or `RecoverableWithinAuthority`.
  - `InspectAndDecide`: cleanly `RolledBack` transient/conflict errors or `RecoveryActionCategory::RefreshReconcileState` (when not `Uncertain`).
  - `Reconcile`: `Uncertain` mutations (`MutationOutcome::Uncertain`, `EffectStatus::{Uncertain, CommittedObserved}`, `RecoveryActionCategory::OutcomeUnknown`, or `ExecutionPhase::AfterSend` + `RecoverableWithinAuthority` on mutations), including retryable `Timeout`/`Unavailable` faults, preserving `attempt_id`/`request_digest`/`request_id`.
  - `Stop`: `Authentication`, `Authorization`, `Quota`, `Capability`, `ReadOnly`, `Constraint`, `Query`, `InvalidOperation`, `Value`, `Corrupt`, `Protocol`, `NotFound`, `Cancellation`, `Storage`, `IdempotencyConflict`, `RequiresHumanAction`, `DeniedPermanentlyForScope`, and non-adapter errors.
- **Typed classification across adapters (`src/adapter/sqlite/mod.rs`, `src/adapter/neon/mod.rs`, `src/adapter/supabase.rs`, `src/error.rs`)**: `SqliteAdapter::atomic` `BEGIN IMMEDIATE` pre-transaction failures, `ensure_writable`, `visit_rows_budgeted` read-only refusals, `recover_from_dump_reload` read-only refusals, and Neon/Supabase preflight credential/context checks emit structured `local preflight:` markers and typed codes, allowing `DactylError::failure_origin()` and `DactylError::mutation_outcome()` to classify budget and capability errors by typed code without English substring checks.

## Commercial cloud allowlist and Propodus `#268` recovery-facts extension (issue #138)

- **`src/http_pool.rs::{allowlisted_cloud_code, cloud_error_kind_for_code, parse_error_recovery, extract_error_recovery}`, `src/connector.rs::CloudRecoveryFacts`, `src/cloud.rs`, & `src/adapter/supabase.rs`**: Expands the static allowlist matched against untrusted JSON error envelopes (`error.code` / `error_code` / `code` / `error`) and shares `cloud_error_kind_for_code` across both `CloudConnector` and `SupabaseAdapter` so Propodus onboarding, commercial, custody, tenant lifecycle, and `#268` recovery codes (`service_unavailable`, `grant_stale_generation`, `device_session_required`, `reconciliation_required`, `remote_creation_recovery_required`, `effect_not_observed`, `reconciliation_not_ready`, etc.) pass cleanly as `&'static str` with consistent `AdapterErrorKind` classification. `parse_error_recovery` validates `version == 1`, `classification`/`action_category` (`RecoveryActionCategory`), `dispatch_phase`/`execution_phase` (`ExecutionPhase`), bounded snake-case `missing_fact`/`authority_freshness`, `grant_generation`, `session_generation`, `attempt_ref`, and `retry_after_seconds <= 3600` on same-origin error envelopes into `CloudResponseMetadata::recovery()`, while `can_retry_dpop_nonce` and `handle_cloud_response`/`handle_supabase_response` prevent auto-retry and enforce `MutationOutcome::Uncertain` on `after_send` / `outcome_unknown` mutations.
- **Live `api.decapodlabs.ai` gap**: Retained `DEFAULT_CLOUD_ORIGIN = "https://goyxpcmxetztjlrrcwew.supabase.co"` because live `https://api.decapodlabs.ai/functions/v1/decapod-onboarding/config` returns `project_origin = "https://goyxpcmxetztjlrrcwew.supabase.co"`.

## Local database maintenance governance configuration (Decapod #1568)

- **`.decapod/config.toml` (`[governance.db_maintenance]`)**: Enables project-opted local SQLite maintenance for authenticated workspace agents via `enabled = true` and `allowed = ["db.inspect", "db.verify", "db.lock.diagnose", "db.lock.retry", "db.lock.release_own", "db.backup"]`. This policy applies strictly to Decapod's local control-plane SQLite store inside claimed isolated worktrees without modifying `dactyl-db` crate runtime behavior or exposing `db.recover`.

## Permanent trust & zero-egress boundary (issue #1944)

- **Shared endpoint policy (`src/http_pool.rs`, `src/adapter/neon/mod.rs`, `src/adapter/supabase.rs`, `src/lib.rs`)**: Centralizes `validate_endpoint` in `src/http_pool.rs` so both `NeonAdapter::new_with_options_and_budget` and `SupabaseAdapter::new` (as well as `DatastoreRoute::validate` for `Datastore::Neon` and `Datastore::Supabase`) enforce HTTPS-only URLs (permitting plain `http://` solely for parsed `IpAddr::is_loopback()` literals) without embedded credentials, query strings, or fragments.
- **Neon origin & redirect guard (`src/adapter/neon/mod.rs`)**: `NeonAdapter` pins `expected_origin` at open time and invokes `verify_response_origin` in both `send_neon_request` and `send_neon_request_async`, rejecting `300..400` redirects and cross-origin responses before decoding bodies (marking mutating failures `MutationOutcome::Uncertain`).
- **Callsite inventory (`docs/trust-and-egress-inventory.md`, `tests/trust_and_egress.rs`)**: Inventories every `reqwest`, `SharedHttpClient`, `libloading`, and `std::env::var` surface in `src/` and enforces at test time that `sqlite` remains isolated from HTTP/TLS crates and every transport/env callsite is documented.

## FIFO mixed sync/async transport pool limits, cancellation handoff, and baseline (issue #144)

- **`src/http_pool.rs` (`RequestLimit`, `LimitState`, `WaiterGuard`, `SharedHttpClient`)**: Replaces unordered `Condvar` + `Notify::notify_waiters()` signaling with a FIFO `VecDeque<WaiterEntry>` waiter queue (`WaiterWake::Sync(Arc<(Mutex<bool>, Condvar)>)` and `WaiterWake::Async(Arc<tokio::sync::Notify>)`). Contended callers enqueue in arrival order (`state.waiters.is_empty()` prevents hot-caller barging), `RequestSlot::drop` transfers slot ownership directly to the oldest ungranted waiter without thundering-herd wakeups, and `WaiterGuard::drop` removes cancelled/timed-out waiters and forwards any already-granted slot to the next waiter when an async future is dropped between handoff and next poll.
- **`src/adapter/neon/mod.rs` & `src/cloud.rs` (pre-send deadline boundary)**: `send_neon_request` and `send_neon_request_async` obtain `blocking_client()` / `async_client()` prior to computing `deadline` and acquiring `_permit` (matching `src/adapter/supabase.rs`), and `neon/mod.rs` plus `send_auth_once` / `send_auth_once_async` (`src/cloud.rs`) return `MutationOutcome::NotAttempted` (`EffectStatus::NotAttempted`, `ObservationSource::LocalPreflight` on cloud channels) when `deadline` expires before `request.send()`.
- **Baseline & policy boundary (`docs/transport-load-baseline.md`, `tests/transport_load_fairness_144.rs`)**: Measures queue vs. service time, `p50`/`p95`/`p99`, active/idle sockets, cross-platform open FDs/RSS, and aggregate `64`-slot / `64`-pool bounds across sustained and faulted burst workloads without introducing tenant admission scheduling in Dactyl.

## Cross-layer transport fault reconciliation and origin cutover resilience (issues #143, #138)

- **`src/http_pool.rs`, `src/adapter/supabase.rs`, & `src/cloud.rs` (`#143`, `#138`)**:
  - `with_dpop_nonce_retry` and `with_dpop_nonce_retry_async` (`src/http_pool.rs`) gate single-retry `401` `use_dpop_nonce` challenges on `can_retry_dpop_nonce`, refusing to retry whenever `MutationOutcome::Uncertain` or `EffectStatus::{Uncertain, CommittedObserved}` provenance is already present.
  - Non-2xx mutating responses in `handle_supabase_response` (`src/adapter/supabase.rs`) and `handle_cloud_response` (`src/cloud.rs`) propagate `mark_remote_uncertain` / `post_send_error` whenever provenance attests `EffectStatus::Uncertain` (including `401`/`409`/`429` `accepted_not_committed` responses outside `408`/`5xx`), and `is_missing_onboarding_function` refuses `404` legacy fallback if `MutationOutcome::Uncertain` was observed.
  - `handle_supabase_response` (`rpc && ctx.validate_rows` failure paths), `decode_write_response`, and `decode_atomic_response` record `EffectProvenance::transport_fault` (`EffectStatus::Uncertain`) on mutating decode/budget failures when server provenance was unadvertised, and `cloud.rs` preserves same-origin `Decapod-Cloud-Request-Id` on `fault_metadata` and post-header malformed-response fault paths (`http_pool::provenance_fault` preserves it when `origin_bound`).
  - Pre-send pool saturation/client initialization/worker-spawn errors in `src/http_pool.rs`, `src/adapter/supabase.rs` (`prefix_local_preflight`), and `src/cloud.rs` emit `"local preflight: ..."` messages so `DactylError::mutation_outcome()` returns `MutationOutcome::NotAttempted` consistently with `ObservationSource::LocalPreflight`.
  - `tests/transport_fault_reconciliation_143.rs` runs an instrumented SQLite-backed loopback HTTP fault proxy and 12-seed x 24-step campaign proving zero duplicate commits, zero false rollback/committed classifications, zero unauthorized commits under mid-flight policy revocation, and `#138` origin cutover resilience across `goyxpcmxetztjlrrcwew.supabase.co` <-> `api.decapodlabs.ai`.

## Differential contract verification and wire compatibility hardening (issues #145, #146)

- **`src/rows.rs` & `src/adapter/sqlite/mod.rs` (`#145`, `#146`)**: `Parameter::deserialize` (`visit_u64`) uses `i64::try_from` to fail closed on out-of-range unsigned integers (`> i64::MAX`) instead of silently wrapping. `SqliteAdapter` validates finite `Parameter::Real` values in `check_parameters` preflight before statement preparation or transaction start, verifies `sqlite3_stmt_readonly` in `visit_rows_budgeted` so `read`, `visit_rows`, and `WITH ... INSERT` read-batch operations cannot mutate durable state, and emits `GeneratedKey::Integer` in `execute_write` only when `affected_rows > 0`.
- **Differential & skew proof surfaces**: `tests/differential_contract.rs` pairs `ReferenceModel`, `SqliteAdapter`, and an independent SQLite-backed HTTP `dactyl_api` RPC/gateway/legacy server with `shrink_counterexample` delta-debugging and independent read-only observer readbacks. `docs/wire-compatibility-matrix.md` and `tests/wire_compatibility.rs` (with recorded JSON fixtures in `tests/fixtures/wire_compat/`) verify additive-vs-breaking skew, version floors, downgrade refusal, unknown enum refusal, stale-origin discovery refusal, and `https://api.decapodlabs.ai` DPoP `htu` parity across sync and async connectors.

## Staged first-party custom origin cutover (issue #138)

- **`src/connector.rs`, `src/cloud.rs`, & `src/lib.rs` (`#138`)**: `DEFAULT_CLOUD_ORIGIN` remains `"https://goyxpcmxetztjlrrcwew.supabase.co"` while `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`), `FIRST_PARTY_AUTH_PATH` (`"/auth"`), and `FIRST_PARTY_REPO_PATH_PREFIX` (`"/decapod"`) provide explicit opt-in staging primitives via `LogicalTarget::first_party_cloud()`, `LogicalConnector::first_party_cloud()` / `first_party_cloud_async()`, and origin-bound `canonical_auth_url()` / `canonical_repository_url(org, repo)`. `validate_canonical_path_segment` rejects empty, oversized (`>128`), traversal (`.`, `..`), slash, query, fragment, percent-encoded, and whitespace inputs before constructing `/decapod/<org>/<repo>`. Existing discovery origin-matching (`profile.project_origin == selected_origin`), no-redirect HTTP policies, `validate_start` `/functions/v1/{decapod,propodus}-onboarding/begin` path enforcement, and DPoP `htu` canonical URL signing remain strictly bound to the selected origin.

## Runtime-aware HTTP pool budgets, per-operation effect provenance, and onboarding/admin auth enforcement (issues #134, #140)

- **`src/budget.rs` & `src/http_pool.rs` (`#134`)**: `SharedHttpClient` pools are keyed by `PoolSettings::from(ResourceBudget)` (`connect_timeout`, `http_max_in_flight`, `http_max_idle_per_host`, `http_idle_timeout`), gated by both per-budget `RequestLimit` (`Condvar` + `tokio::sync::Notify`) and a `64`-slot process ceiling (`MAX_PROCESS_IN_FLIGHT`), with lazy `blocking_client()` and per-`tokio::runtime::Id` `async_clients` (bounded to `16` runtimes per pool). `in_tokio_runtime()` avoids spawning helper threads for synchronous callers outside Tokio, while native `*_async` execution paths in `src/cloud.rs`, `src/adapter/neon/mod.rs`, `src/adapter/supabase.rs`, and `src/lib.rs` run directly on the active Tokio runtime without blocking worker handoffs (`read_bounded_body_async`, `with_dpop_nonce_retry_async`).
- **`src/connector.rs`, `src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, `src/lib.rs` (`#140`)**: `build_attempt_headers` attaches `Idempotency-Key`, `Decapod-Cloud-Attempt-Id`, `Decapod-Cloud-Provenance-Version: 1`, `Decapod-Cloud-Request-Digest` (SHA-256 of outbound request payload when omitted by direct writes, or explicit caller digest on readback), `Decapod-Cloud-Operation-Kind`, and optional `Decapod-Cloud-Scope-Ref`. `bind_response_provenance` merges `Decapod-Cloud-*` HTTP headers with parsed JSON `provenance` envelopes, enforces `response_url.origin() == expected_origin.origin()` (rejecting redirects `300..400`), auth scheme parity, operation kind, attempt ID, digest parity (`idempotency_conflict` on readback digest mismatch / `provenance_digest_mismatch` on direct mismatch), and caller scope ref, downgrades truncated/partial or malformed `2xx` bodies to `EffectStatus::Uncertain` (`ObservationSource::TransportFault`) even if headers claim `committed_observed`, preserves explicit non-commit server proofs (`NotAttempted`, `Refused`, `RolledBack`) on errors, and emits `UnsupportedProvenance` when servers do not advertise contract v1.
- **`src/cloud.rs`, `src/connector.rs`, & `src/error.rs` (human-Bearer preflight & admin actions)**: `AccountOperation` maps `RepositoryEnroll`, `ResourceLimits`, `OrgAdmins`, `OrgRecovery`, `PolicyTemplates`, and `OrgUpgrades` under `/functions/v1/decapod-onboarding/<action>` (with missing-function `404` fallback to `propodus-onboarding`). `CloudConnector::account_auth_policy` routes all human-required operations as `Bearer`-only under `.with_device_gateway()` (`RequestAuthPolicy::human_bearer()`), while `prepare_cloud_request` (`record_preflight`) enforces `require_human_bearer` before dispatch (rejecting `dpc_at_` device tokens and empty/malformed credentials) and normalizes local preflight adapter rejections (`"local preflight: ..."`) so `DactylError::mutation_outcome()` consistently returns `MutationOutcome::NotAttempted` alongside `EffectStatus::NotAttempted`.

## Wave 2 gateway auth policy, bounded nonce retry, runtime selector, and error classification (issues #132, #133, #136, #137, #138, #139)

- `src/lib.rs` defines `Backend::datastore(self) -> Datastore` and `Datastore::as_str(self) -> &'static str`, grounding `DatastoreRoute::sqlite` and `DatastoreRoute::supabase_rpc` in the logical backend without consulting ambient `DATASTORE`.
- `src/http_pool.rs` centralizes RFC 9449 challenge detection (`has_dpop_nonce_challenge`), bounded single-retry execution (`with_dpop_nonce_retry`), strict single-value `DPoP-Nonce` extraction (`validate_dpop_nonce` also rejects `"` and `\`), and `Retry-After` header capture alongside existing `DPoP-Nonce`, `Sunset`, `Deprecation`, and `Decapod-Cloud-*` metadata. Both normal `DPoP <token>` headers and managed `Bearer <user-jwt>` + `DPoP <proof>` (`managed_bearer_proof = true`) flows reuse this single helper without duplicating retry state machines.
- `src/cloud.rs` and `src/connector.rs` add `.with_device_gateway()` / `.uses_device_gateway()` propagating through `LogicalConnector`, `CloudConnector`, `CloudConnector::route`, and `SupabaseRpcConfig`. When `device_gateway` is enabled, `CloudConnector::account_auth_policy` routes account/billing/`DeviceChallenge`/`DeviceKeys`/`DeviceSessions`/`DeviceStepUp` with `Bearer`-only auth, enforces `Bearer` + `DPoP` on `DeviceEnroll`/`DeviceSession` (retrying `use_dpop_nonce` while keeping `Bearer`), requires `DPoP` on `DeviceRefresh`, allows caller-selected `Bearer` or `DPoP` on `DeviceRevoke`, and falls back from `decapod-onboarding/cloud-control` to `propodus-onboarding/cloud-control` only on missing-function `404` (`None | Some("not_found")`).
- `src/adapter/supabase.rs` routes `device_gateway` data calls to `/functions/v1/decapod-onboarding/cloud-query` and `/cloud-batch` using flat `VersionedRequest` bodies and control calls to `{gateway_prefix}/cloud-control` using `{"version":1,"function":...,"request":...}`, requires `dpop_header.is_some()` preflight (`device_proof_required`, `MutationOutcome::NotAttempted` via `src/error.rs`), and executes requests inside `with_dpop_nonce_retry`.
- Error mapping in both `src/cloud.rs` and `src/adapter/supabase.rs` preserves HTTP `429` `quota_exceeded`/`overage_cap_exhausted` as `AdapterErrorKind::Quota`, maps `provider_disabled`/`mfa_step_up_required`/`repo_access_denied` to `Authorization` and `device_key_expired`/`refresh_reuse_detected` to `Authentication`, and maps `project_not_found`/`member_not_found`/`invitation_not_found`/`flow_not_found` (`NotFound`) so domain `404`s never trigger legacy function fallback.

## Bounded HTTP connection pool and DPoP signing pipeline

`src/http_pool.rs` provides a weak-cached, Tokio-safe `SharedHttpClient` (`reqwest::blocking::Client` with `pool_max_idle_per_host(32)`, `pool_idle_timeout(15s)`, `redirect::Policy::none()`, `retry::never()`, and a plain-thread `Drop` joiner so dropping inside Tokio runtimes never panics and zero daemon threads survive client drop) alongside a bounded 32-slot `RequestPermit` concurrency gate enforcing `ResourceBudget` `request_timeout` deadlines. Both `src/adapter/supabase.rs` and `src/cloud.rs` canonicalize target URLs (stripping query and fragment), compute RFC 9449 `ath` (`URL_SAFE_NO_PAD(Sha256(token))`), invoke `RequestProofSigner::sign_request` synchronously prior to dispatch, attach `Authorization: DPoP <token>` + `DPoP: <proof>` (or `Bearer` compatibility), capture bounded `DPoP-Nonce`, `Sunset`, `Deprecation`, and `Decapod-Cloud-*` headers into redacted `CloudResponseMetadata`, and notify `RequestProofSigner::observe_nonce` on any valid `DPoP-Nonce` response header.

## Resource budget and streaming execution boundary (issue 101)

`src/budget.rs` centralizes `ResourceBudget` (`v1`), bounded JSON request serialization (`BoundedVecWriter`), chunked HTTP response reading (`read_bounded_body` without trusting `Content-Length`), recursive JSON nesting guards (`MAX_JSON_DEPTH = 64`), and `DecodedResultTracker` (charging column metadata, row overhead, and `32x` BLOB `serde_json::Value::Array` expansion with checked `u64` arithmetic before `Row` materialization). `src/adapter/sqlite/mod.rs` enforces preflight and pre-allocation result charges, implements `visit_rows_budgeted` with deterministic native `Statement` finalization on early stop or error, and answers `has_table` / `has_column` in one bound SQLite catalog query. `src/adapter/sqlite/recovery.rs` wraps staging table copies in one `BEGIN IMMEDIATE` ... `COMMIT` transaction and reuses a single prepared `INSERT` per table (`sqlite3_reset` + `sqlite3_clear_bindings`) via direct C-ABI column binds. `src/adapter/neon/mod.rs` and `src/adapter/supabase.rs` run bounded blocking HTTP on dedicated named worker threads (`dactyl-neon-http`, `dactyl-supabase-http`) safe inside Tokio runtimes, reject catalog predicates locally without network I/O, and mark post-send mutating failures as `MutationOutcome::Uncertain`.

## HTTP dependency compatibility boundary

The Neon, Supabase and managed-auth implementations retain their existing
reqwest blocking transport and bounded execution. An optional constraint under
`target.'cfg(any())'` requires patched quinn-proto during Cargo resolution but
never compiles or activates HTTP/3. The obsolete quinn-udp compatibility cap is
removed. Other active HTTP/IDNA/TLS bounds remain unchanged. Patched Quinn's
Rand manifests use Edition 2024, so the complete dependency-resolution contract
now requires Cargo/Rust 1.85 even for consumers that do not use HTTP/3.

## Snapshot inspection boundary

`src/inspection.rs` exposes limits and a callback-scoped reader without changing
the owned row API. `src/adapter/sqlite/inspection.rs` owns one read transaction,
scoped native progress/length limits, incremental row decoding and cleanup on
all exits. Decapod interprets records and computes domain inventory; Dactyl
does not adopt its schema, migrate data or collect semantic evidence.

## Logical connector and authentication boundary

`src/connector.rs` defines the unconditional per-workspace `LogicalTarget`,
`LogicalConnector`, and portable redacted session/account types so local and
cloud workspaces can be resolved, isolated, and opened side-by-side without
process-global caches, ambient environment variables, or downstream
`#[cfg(feature = "supabase")]` branching. Local `LogicalConnector` handles open
SQLite routes and fail closed with `Capability`
(`cloud_connector_required`) if cloud auth/account methods are
called. `src/cloud.rs` resolves a public versioned deployment profile from a
trusted origin and builds the existing native `SupabaseRpcConfig`. Failed cloud
discovery or disabled `supabase` compilation never falls back to local SQLite.
Discovery carries no user credential and cannot redirect the selected origin.
Managed Auth and onboarding requests use fixed same-origin paths through Dactyl;
application callbacks/browser interaction and private session persistence remain
caller-owned. The hosted runtime is Supabase Auth, PostgreSQL/RPC and deployed
functions, provisioned by Propodus IaC. No additional Propodus task server is
required.

The separate account channel accepts an `AccountOperation` (`Register`,
`Status`, `Quote`, `Checkout`, `Manage`, `Portal`), an opaque JSON body, the
current Supabase bearer and optional explicit `ScmCredential`. Fixed provider
and host metadata accompany only that linking credential. A managed sign-in
provider token may be Google and is never inferred to be an SCM credential.
Untrusted connector HTTP responses enforce bounded JSON nesting
(`MAX_JSON_DEPTH = 64`), map HTTP `409` to `Conflict`, and extract allowlisted
public error codes across Propodus (`error.code`), Supabase GoTrue v2
(`error_code`), and OAuth2 (`error`). All connector HTTP disables redirects and
retries; post-send failures or oversized responses on mutating/one-time calls
attach `outcome_unknown` so callers preserve pending checkpoints instead of
replaying ambiguous mutations.

## Secure shared-directory SQLite recovery

SQLite recovery is isolated in adapter/sqlite/recovery.rs. It creates a 0700 child directory and 0600 rebuild/journal, uses PERSIST during rebuilding and DELETE for final activation, preserves supported mode/owner/group, and uses atomic no-replace moves with inode checks. Both affected directories are synced. Rollback retains private diagnostics and never recursively cleans unknown entries.

## Direction
library

## What This Project Is
dactyl-db is a small Rust application driver: one normalized operation surface over a real local SQLite file and Vercel Neon. It is not a database-administration layer and does not reimplement SQLite.

The one maintenance exception is a narrow, explicit local-storage contract:
Dactyl can verify a SQLite file, make an online-backup snapshot, and perform a
quiesced logical dump/reload replacement. These operations remain physical
storage primitives; callers own repair policy, operator authorization,
migration meaning, and when to invoke them.

Architectural principles:
- **Simplicity**: Keep components focused and reusable.
- **Modularity**: Clearly defined interface boundaries and dependency separation.
- **Reliability**: Graceful failure handling and thorough verification.
- **Backend-neutrality**: local and Neon adapters receive the same SQL, parameters, operation kinds, opaque atomic batches, and optional caller-owned context; backend-specific handles remain private.
- **Context separation**: the physical `DatastoreRoute` remains distinct from the versioned opaque `StorageContext`. Local storage ignores cloud-only payloads, while Neon forwards the validated envelope without interpreting its fields.

## Current Facts
- Runtime/languages: Rust
- Detected surfaces/framework hints: to be confirmed
- Product type: to be confirmed

## Architecture Map
This project's architecture consists of the following key layers/directories:
- `src/`: Main source directory containing primary logic.
- `tests/`: Integration and unit test suite.

## Data Flows
- The application supplies SQL, bound values, and caller-owned schema operations.
- Dactyl selects the local or Neon adapter and enforces the operation/access boundary.
- For Neon, Dactyl validates the context envelope, attaches it to `/query` and
  `/batch`, and fails closed before transport when it is absent or malformed.
- The adapter returns normalized rows, explicit write results, typed errors, or an ordered atomic result.
- A local maintenance call uses the same private SQLite connection seam: live
  backup uses SQLite's online-backup API, verification uses full
  `integrity_check`, and recovery builds a validated sibling before atomic
  activation. Neon reports typed capability errors for local maintenance.

## Strongest Existing Primitives
- Define the strongest existing primitives in the codebase (e.g., helper utilities, base controllers, data access layers).

## Topology
```mermaid
flowchart LR
  C[Client] --> G[API Gateway]
  G --> S[Service Core]
  S --> W[Workers]
  S --> DB[(Primary Datastore)]
  W --> Q[(Queue)]
```

## Store Boundaries
```mermaid
flowchart LR
  I[Inbound Requests] --> C[Core Logic]
  C --> W[(Write Store)]
  C --> R[(Read Store)]
```

## Happy Path Sequence
```mermaid
sequenceDiagram
  participant C as Client
  participant G as API
  participant D as Domain
  participant DB as Datastore
  C->>G: Request
  G->>D: Validate + execute
  D->>DB: Read or write SQL
  DB-->>D: Rows or affected count
  D-->>G: Domain result
  G-->>C: Response + trace_id
```

## Error Path
```mermaid
sequenceDiagram
  participant Client
  participant Service
  participant Store
  Client->>Service: Request
  Service->>Store: Database Query
  Store--xService: Error/Timeout
  Service-->>Client: Typed Error / Recovery Instructions
```

## Execution Path
- Ingress parse + validation:
- Policy/interlock checks:
- Core execution + persistence:
- Verification and artifact emission:

## Concurrency and Runtime Model
- Execution model: each free `read` / `write` call constructs a short-lived adapter for the ambient route and drops it on return; explicit `Connection` scopes several application operations to one route.
- Isolation boundaries: Dactyl keeps no process-global cache and exposes no backend handle. Each local connection owns a private mutex-protected SQLite handle; SQLite's pager, lock, journal, busy timeout, and transaction machinery provide file isolation. `Connection::atomic` commits only after every operation succeeds.
- Backpressure strategy: owned by the backend or Neon service; Dactyl does not retry or schedule work.
- Shared state synchronization: each local handle is mutex-protected; a
  process-local path registry rejects recovery while another Dactyl handle is
  open, and recovery also uses SQLite's bounded exclusive transaction. Dactyl
  does not claim cross-process protection for idle handles, arbitrary external
  writers, or unreliable mounted filesystems.

## Deployment Topology
- Runtime units: none (library).
- Region/zone model: n/a.
- Rollout strategy: library releases via release-plz.
- Rollback trigger and blast-radius scope: callers pin a dactyl version; breaking changes are recorded in CHANGELOG.md.

## Data and Contracts
- Inbound contracts (application calls): `read`, `write_result`, `atomic`, `OpenOptions`, `StorageContext`, and owned row/result values.
- Outbound dependencies (datastores/queues/external APIs): optional runtime-loaded host SQLite and Neon/Propodus HTTP transport. The local C-ABI loader is isolated behind the private adapter module; no SQLite wrapper or bundled SQLite implementation is compiled into consumers.
- Data ownership boundaries: callers own schema definitions and migration policy; Decapod owns context meaning; Propodus owns cloud authorization; Dactyl executes only the documented caller-supplied schema subset and physical atomicity.
- Schema evolution + migration policy: outside Dactyl's scope.

### Issue #77 Direct SQLite Proof Boundary
- The local connector opens the caller-selected SQLite file through Dactyl's private runtime-loaded C ABI. `DACTYL_SQLITE_LIBRARY` is an explicit escape hatch for hosts whose shared-library name is not in the platform defaults; the crate does not bundle SQLite or expose the backend handle.
- The release proof must exercise an actual host SQLite runtime, verify the backend-neutral contract and existing-file compatibility, and keep the loader dependency-free from `rusqlite` and `libsqlite3-sys`. Neon/Vercel deployment parity and Decapod adoption remain cross-repository work owned by Propodus and Decapod.

## ADR Register
| ADR | Title | Status | Rationale | Date |
|---|---|---|---|---|
| ADR-001 | Ambient-env routing contract (DATASTORE/DATASTORE_ROUTE/DATASTORE_TOKEN) | Accepted | Single authoritative selector; no init(); per-call adapters for session isolation (dactyl #26) | 2026-08-01 |
| ADR-002 | Thin application API: read(sql, params) + write(sql, params) | Accepted | One uniform read/write surface for SQLite and Neon; administration remains outside the crate (dactyl #47) | 2026-08-01 |
| ADR-003 | Backend-neutral Adapter trait | Proposed | New backends (redis, mysql, cassandra) add one module + one DATASTORE arm; public surface unchanged | 2026-08-01 |
| ADR-004 | Pure-Rust local engine with opaque atomic batches | Superseded | The handwritten snapshot engine was removed when Issue #77 required existing SQLite file compatibility. Opaque batches remain part of the public contract, but SQLite owns execution and durability. | 2026-08-11 |
| ADR-005 | Opaque storage-context forwarding | Accepted | Keep physical route configuration and cloud tenancy separate: Dactyl validates only a versioned envelope, ignores it locally, forwards it to Neon, and leaves authorization semantics to Propodus (#64) | 2026-08-11 |
| ADR-006 | Local fixture completeness before live Propodus | Accepted | Issues #57 and #64 are complete for the local store and the offline Neon mock: CAS is a zero-row observation, concurrent writers share a file lock, cleanup is `DROP`, and live Vercel Neon/Propodus proof is a separate deployment issue | 2026-08-12 |
| ADR-007 | Dactyl-owned snapshot format, not a SQLite file header | Superseded | The snapshot and its sidecars were removed; the local route now opens the requested SQLite file directly. | 2026-08-12 |
| ADR-008 | Explicit pure-Rust SQLite-to-Dactyl import for issue #77 | Superseded | The revised Issue #77 scope requires direct compatibility, so the importer and custom reader were removed. | 2026-08-12 |
| ADR-009 | Real SQLite local connector for issue #77 | Accepted | Use the smallest suitable SQLite binding behind the private adapter, preserve the existing backend-neutral API, and leave schema/migration policy outside Dactyl. | 2026-08-13 |
| ADR-010 | Explicit SQLite maintenance through the existing adapter seam | Accepted | Add typed `verify_integrity`, online `backup`, and dump/reload recovery methods to `Connection`; validate and fsync temporary files before activation, preserve the original plus sidecars, require same-process quiescence, and always activate logical recovery in DELETE journal mode. | 2026-09-09 |

## Delivery Plan (first 3 slices)
- Slice 1 (ship first):
- Slice 2:
- Slice 3:

## Risks and Mitigations
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Contract drift across components | Medium | High | Spec + schema checks in CI |
| Runtime saturation under peak load | Medium | High | Capacity model + load tests |

<!-- decapod:capability-overlay:persistent-state:start -->

Generated capability obligations: `persistent-state` is declared for this project. These are decisions and proof requirements, not claims of implemented behavior. Resolve each against project source and tests; record unsupported or non-applicable mechanisms explicitly.

## Persistent State Architecture Overlay

### State Ownership
- Each entity type MUST have a designated state owner
- State ownership boundaries MUST be explicitly documented
- Cross-boundary state access MUST go through defined interfaces

### Transaction Boundaries
- Multi-entity mutation atomicity and partial-failure treatment MUST be documented and proven for the selected store
- Transaction boundaries MUST be documented in ARCHITECTURE.md
- Document compensation or other partial-failure treatment if distributed operations exist

### Storage Abstraction
- Storage ownership, consistency behavior, and access boundaries MUST be explicit
- Portability or swappable implementations are project decisions, not universal requirements
- Migration and rollback treatment MUST match the selected storage technology
<!-- decapod:capability-overlay:persistent-state:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Core modules (19): `action_receipt`, `adapter`, `budget`, `cleanup_receipt`, `cloud`, `connector`, `contract`, `error`, `forge_observation`, `http_pool`, `inspection`, `lib`, `memoria_transport`, `observation`, `receipt_numeric_v2`, `rows`, (+3 more)
- Plugin/extension modules (0): none detected
- Build manifests (1): `Cargo.toml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `9616984a8b99f66464eff28ad4f786626912b559cc749f940d951d314620815e`
- Significant implementation surfaces: `.github/` (4 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `contracts/` (2 files), `examples/` (1 files), `src/` (27 files), `tests/` (46 files), `tools/` (9 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Supabase service adapter (issue 91)

The provider selector and transport are separate concepts: SQLite uses Local;
Neon and Supabase use Http. Supabase is an opt-in private adapter behind the same
Connection read/write/atomic facade. It requires HTTPS, explicit authentication,
and context before a request; has bounded network/body budgets; refuses redirects;
and never falls back to local storage. A service route is not a Supabase REST URL
or a PostgreSQL connection string. Physical transactions, PostgreSQL connection
modes and authorization are service implementation responsibilities and must be
proved separately from synthetic HTTP fixtures.

## Native read-only batch boundary

Native read-only batches select dactyl_read_batch_v1; the service marks read query/batch wrappers STABLE and PostgREST owns the physical transaction. Dactyl owns no PostgreSQL pool and never retries an unknown mutation outcome.

## Opaque control RPC seam (issue 123)

`LogicalConnector::control_request` delegates cloud calls through
`CloudConnector` to `adapter::supabase::control_request`. The native adapter
shares `rpc_headers` and the bounded HTTP worker with datastore query/batch
execution, bypassing datastore result-shape decoding only for opaque control
JSON. A fixed validated origin/schema and one identifier select the native
function; the request is one opaque JSON `request` argument. Managed bearer
validation occurs before dispatch. ResourceBudget bounds wire bytes and
deadlines; shared JSON depth, no-redirect/no-retry and redacted errors remain.
Explicit OperationKind governs acknowledgement uncertainty only, not server
permissions or transaction access mode. Mutations include audit writes and
return outcome_unknown plus MutationOutcome::Uncertain after ambiguous loss.

## Legacy receipt numeric integrity

The version-one receipt digest commits to the numeric spelling emitted by the legacy JSON serializer. Keep the published v1 commitments authoritative for existing chains.

## Structured receipt number transport

The opt-in v2 payload codec carries a zero-shaped JSON value and an ordered list of typed numeric words. It restores typed numbers after a JSON carrier normalizes its numbers. Version-one receipt commitments remain authoritative for existing chains.

## Versioned exact numeric receipt envelopes

Bind the selected receipt profile to its request and envelope digests. Shared chain verification accepts authentic historical version-one commitments alongside explicitly selected numeric receipts.
