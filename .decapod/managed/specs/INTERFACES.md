# Interfaces

## Optional local open-weight CI failure triage CLI & evidence contract (issue #230)

- **Preserved `dactyl-db 0.30.3` Rust API and CI gate interfaces (`src/`, `Cargo.toml`, `tools/proof/check.py`, `.github/workflows/*`)**: Zero Rust API, Cargo dependency, `tools/proof/check.py`, or required workflow changes.
- **CLI surface (`tools/proof/local_ci_assist.py`)**:
  - `--report <path>` (required): Deterministic JSON check report (e.g., `tools/proof/check.py` summary).
  - `--mode baseline|assist` (default `baseline`): `baseline` performs zero network I/O; `assist` requires `--authorize-local-assist`, non-empty `--authorized-by <actor>`, `--protocol openai|ollama`, loopback `http://` `--endpoint`, and explicit non-`:cloud` `--model <id>`.
  - Bounds: `--max-context-bytes` (default `8192`, allowed `256..=65536`), `--timeout-seconds` (default `15.0`, allowed `(0, 120]`), `--max-output-tokens` (default `256`, allowed `16..=2048`), and optional `--output <path>`.
  - Exit codes: `2` on fail-closed policy/argument/redirect refusals (`authorization_required`, `non_http_scheme`, `endpoint_userinfo_forbidden`, `non_loopback_endpoint`, `remote_model_tag_forbidden`, `redirect_refused`, `invalid_report`, `invalid_arguments`); otherwise deterministic `0` when `deterministic_passed == true` and `1` when `deterministic_passed == false` (never turning a failing deterministic report green).
- **Structured evidence schema (`schema_version: "dactyl.local_ci_assist.v1"`)**: Emits `mode`, `report_path`, `report_sha256`, `deterministic_passed`, `effective_verdict`, `verified_outcome_unchanged: true`, `candidate_evidence_unchanged: true`, `grants_verification_authority: false`, `deterministic_summary`, `authorization` (`authorized`, `authorized_by`, `paid_inference_permitted: false`, `ambient_cloud_credentials_used: false`, `outbound_authorization_header_sent: false`), `assist_status`, `failure_class`, `failure_detail`, `false_acceptance_attempt`, `false_acceptance_signals`, `model_identity` (`model_id`, `requested_model_id`, `model_version`, `model_digest`, `protocol`, `endpoint_locality: "loopback"`, `endpoint_host`, `endpoint_port`, `metadata_observed`, `model_listed_locally`), top-level and `metrics`-grouped `latency_ms`/`input_bytes`/`output_bytes`/`redactions_applied`, and bounded `advisory_triage`.

## Memoria v1 interoperability

The canonical transport uses `memoria.object-store.v1`. Git metadata inside an object uses `memoria.git-object-store.v1`. The examples and Draft 2020-12 schemas under `contracts/memoria-v1` show both in one exchange. The client accepts one to 256 distinct chunks in each seal. Optional record bounds are ordered 32-character lowercase hexadecimal values. A receipt must preserve ordered membership, record bounds and ledger identity.

## Strict `dactyl -

> memoria` release cascade dispatch interface (`cicd_01mat5hqnwhgdtd6`)

- **Preserved `dactyl-db 0.30.1` Rust API (`src/lib.rs`, `Cargo.toml`)**: Zero public Rust API changes and zero Cargo dependency changes.
- **Updated `.github/workflows/release.yml` cascade contract (supersedes dual-target dispatch from `cicd_01maqagthrk9s10n`)**:
  - End-to-end release trigger flow: Any `feat:` or `fix:` merge on `main` triggers `googleapis/release-please-action@v4` (`release-type: rust`, `target-branch: main`); merging the generated release PR emits `steps.release.outputs.release_created == 'true'`, runs `cargo publish` (`Publish to crates.io`), and then invokes `Emit upstream-release-published cascade` (also re-emittable manually via `workflow_dispatch` with optional `tag` input).
  - Auth precedence & least-privilege repository scope: `CASCADE_APP_ID` / `CASCADE_APP_PRIVATE_KEY` -> `GH_APP_ID` / `GH_APP_PRIVATE_KEY` via `actions/create-github-app-token@v2` scoped strictly to `owner: DecapodLabs`, `repositories: memoria` (`continue-on-error: true`).
  - Exclusive dispatch target & payload schema: `TARGETS = ("DecapodLabs/memoria",)` emits `POST /repos/DecapodLabs/memoria/dispatches` with `event_type: "upstream-release-published"` and `client_payload: { schema_version: "decapodlabs.release_cascade.v1", source_repo: "DecapodLabs/dactyl", package: "dactyl-db", tag, version, commit_sha }`. Direct dispatch to `DecapodLabs/decapod` is removed so downstream propagation follows `dactyl -> memoria -> decapod -> darkmatter` strictly and prevents diamond `dactyl-db` version skew in `decapod`. Missing credentials or HTTP errors emit `::notice::` diagnostics naming `DecapodLabs/memoria` and exit `0` without failing crate publication.
  - Verified by `tests/release_configuration.rs::release_workflow_emits_non_blocking_cross_repo_cascade` and `tools/release/test_release_workflows.py::TestDactylWorkflows::test_release_workflow_cascade_contract_and_safety` (both positive `memoria`-only checks and negative assertions rejecting `repositories: memoria,decapod` and `DecapodLabs/decapod`).
- **Proof controller image & CI sidecar mount interface (`tools/proof/Containerfile`, `.github/workflows/decapod-validate.yml`)**: Pins `decapod-release` to `ghcr.io/decapodlabs/decapod:v0.204.0-debian@sha256:08a8b9349fadfd33035b49b28fb1a03a12bd0e2fb4f9d65e42581ab0627c58ea` and mounts `PARENT_DIR="$(dirname "$PWD")"` (`-v "${PARENT_DIR}:${PARENT_DIR}"`, `GIT_CONFIG_COUNT=2` covering `$PWD` and `${PWD}.decapod`) in `Decapod Validate` so non-root CI runs can initialize the sibling `<repo>.decapod` Memoria sidecar required by Decapod `v0.204.0`, preserving `tools/proof/check.py` and `[[proof.commands]]`.

## Release-only PR workflow step contract (`code_01mars81vajw6v6x`)

- **Preserved `dactyl-db 0.30.0` Rust API (`src/lib.rs`, `Cargo.toml`)**: Zero public Rust API changes and zero dependency changes.
- **Updated `.github/workflows/decapod-validate.yml` interface**:
  - Step `id: release_pr` emits `outputs.release_only` (`"true"` | `"false"`) strictly from the immutable `CHANGE_BASE..CHANGE_HEAD` diff (`old_mode` `:100644` for `M` or `:000000` for `A`, `new_mode` `100644`, paths strictly in `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}`, branch prefix `release-please--*`/`release-plz-*` or `release` label).
  - Step `Verify governance and entrypoints untouched (verified release-only PR)` (`if: steps.release_pr.outputs.release_only == 'true'`) enforces `git diff --exit-code "${CHANGE_BASE}" "${CHANGE_HEAD}" -- .decapod AGENTS.md CLAUDE.md GEMINI.md CODEX.md`.
  - Steps `Prepare the reviewed Rust proof environment and dependency caches`, `Decapod Validate`, and `Ensure no spec or entrypoint drift` gate on `steps.release_pr.outputs.release_only != 'true'`; `Decapod Validate` always sets `CHANGE_EVENT: ${{ github.event_name }}` and `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES: ${{ github.event_name == 'push' && '1' || '' }}` (with `DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1` on `pull_request`).
  - Verified by `tools/release/test_release_workflows.py` (YAML validity, zero event-spoof check, injection hygiene, positive/negative classifier tests, and positive/negative governance-boundary step execution).

## Local SQLite monotonic custody-generation fencing on action receipts (issue #208)

- **Preserved `dactyl-db` public Rust API (`src/action_receipt.rs`, `src/adapter/sqlite/receipts.rs`)**: Zero breaking API changes and zero new dependencies. `Connection::append_action_receipt` on local SQLite now enforces monotonic stream-level `expected_custody_generation` fencing inside its `BEGIN IMMEDIATE` transaction after idempotency lookup (`lookup_by_idempotency_key`), achieving parity with Cloud HTTP `409 custody_conflict` semantics:
  - Once a `stream_id` has persisted any receipt with a non-null `expected_custody_generation` (`max_observed_custody_generation`), any subsequent new append carrying `Some(gen)` with `gen < max_observed` or `None` (attempting to drop fencing) fails closed and rolls back cleanly with `AdapterErrorKind::Conflict`, code `"custody_conflict"`, `MutationOutcome::RolledBack`, `OperationalAction::InspectAndDecide`, and `ServiceOutcomeClass::StaleStateRequiresFreshRead` — even when using a fresh `(action_nonce, attempt_id)`.
  - Exact idempotent replays of an already-committed `(stream_id, action_nonce, attempt_id)` with identical `request_digest` still return `ActionReceiptAppendOutcome::DuplicateIdempotent`, preserving dropped-acknowledgement reconciliation across custody handoffs.
  - Same-generation continuations (`gen == max_observed`), monotonic advances (`gen > max_observed`), and independent `stream_id`s remain unaffected.
  - Verified by `tests/action_receipt_transport_163.rs::sqlite_monotonic_custody_generation_fencing_rejects_stale_and_concurrent_workers_208`.

## Cross-repo release cascade payload and release-only CI validation contract (`cicd_01maqagthrk9s10n`)

- **Preserved `dactyl-db 0.30.0` Rust API (`src/lib.rs`, `Cargo.toml`)**: Zero public Rust API changes and zero Cargo dependency changes.
- **Release cascade dispatch contract (`.github/workflows/release.yml`)**:
  - Trigger: after `Publish to crates.io` succeeds (`steps.release.outputs.release_created == 'true'`) or manually via `workflow_dispatch` (optional `tag` input).
  - Auth precedence: `CASCADE_APP_ID` / `CASCADE_APP_PRIVATE_KEY` -> `GH_APP_ID` / `GH_APP_PRIVATE_KEY` scoped to `owner: DecapodLabs`, `repositories: memoria,decapod` (`continue-on-error: true`).
  - Dispatch target & schema: `POST /repos/{DecapodLabs/memoria,DecapodLabs/decapod}/dispatches` with `event_type: "upstream-release-published"` and `client_payload: { schema_version: "decapodlabs.release_cascade.v1", source_repo: "DecapodLabs/dactyl", package: "dactyl-db", tag, version, commit_sha }`. Missing credentials or HTTP errors emit `::notice::` diagnostics and exit `0`.
- **Release-only PR classification contract (`.github/workflows/decapod-validate.yml`)**:
  - `steps.classify.outputs.release_only == 'true'` iff `github.event_name == 'pull_request'`, branch starts with `release-please--` or `release-plz-` (or PR carries label `release`), and every changed path in `CHANGE_BASE..CHANGE_HEAD` is a regular `100644` `M`/`A` file in `{Cargo.toml, Cargo.lock, CHANGELOG.md, .release-please-manifest.json}`.
  - Normal PRs pass `CHANGE_EVENT=pull_request`, `CHANGE_BASE`, `CHANGE_HEAD`, `DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1`, and empty `DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES`, and enforce `Ensure no spec or entrypoint drift`.
  - Verified by `tools/release/test_release_workflows.py` (YAML validity, injection safety, immutable diff classifier positive/negative controls, and cascade dispatch contract) alongside `tests/release_configuration.rs::release_workflow_emits_non_blocking_cross_repo_cascade`.

## Public README front door and cryptographic qualification test coverage (`docs_01mapq08kqffmty8`)

- **Preserved `dactyl-db 0.30.0` Rust API (`src/lib.rs`, `Cargo.toml`)**: Zero public API changes and zero dependency additions. `README.md` reorganizes the opening section to present the unified datastore capability before `

## Bounded local diagnostics` (`Connection::inspect_snapshot`) and updates the Decapod badge to `v0.203.2`.
- **Reference-vector and tamper qualification tests (`tests/crypto_reference_vectors.rs`)**:
  - Unconditional (all feature sets): `nist_fips_180_4_sha256_reference_vectors_match_pure_rust_implementation`, `rfc_4648_section_10_base64_vectors_and_non_canonical_rejections`, `action_receipt_hash_chain_determinism_mutation_rejection_and_uncertainty`, and `exact_numeric_receipt_payload_v2_round_trip_and_tamper_rejection`.
  - Feature-gated (`#[cfg(feature = "supabase")]`): `pure_rust_sha256_matches_rustcrypto_sha2_across_block_boundaries` and `decapod_req_v1_target_and_body_hashes_match_independent_sha256_and_detect_1byte_diff`.
- **Proof environment pin (`tools/proof/Containerfile`)**: Updates the `decapod-release` stage to `ghcr.io/decapodlabs/decapod:v0.203.2-debian@sha256:1648838b5f7b496ef0b25133f7e6db2e26a0776a799f3499be5ccb43cfd729c7`, keeping `.github/workflows/*`, `tools/proof/check.py`, and `[[proof.commands]]` unchanged.

## Memoria S3-style object, ledger, archive, and CAS-ref transport surfaces (issue #210)

- **Unconditional exports (`src/memoria_transport.rs`, `src/lib.rs`)**: Exports across all 8 Cargo feature combinations and Rust `1.85.0` MSRV:
  - Constants: `MEMORIA_OBJECT_STORE_CONTRACT_VERSION` (`"memoria.object-store.v1"`), `MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION` (`"memoria.supabase-native.v1"`), `DEFAULT_MEMORIA_WRITE_RPC` (`"propodus_memoria_write_v1"`), `DEFAULT_MEMORIA_READ_RPC` (`"propodus_memoria_read_v1"`), `MEMORIA_LEDGER_GENESIS_SHA256`, `MAX_MEMORIA_OBJECT_BYTES` (`1_048_576`), `MAX_MEMORIA_OBJECTS_PER_COMMIT` (`64`), `MAX_MEMORIA_REF_OPS_PER_COMMIT` (`64`), `MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT` (`64`), `MAX_MEMORIA_LEDGER_PAYLOAD_BYTES` (`262_144`), `MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT` (`16`), `MAX_MEMORIA_ARCHIVE_CHUNKS` (`256`), `MAX_MEMORIA_LIST_LIMIT` (`500`), and `MAX_MEMORIA_METADATA_BYTES` (`4_096`).
  - Helpers & validators: `MemoriaTransportConfig`, `memoria_sha256_hex`, `memoria_base64_encode`, `memoria_base64_decode`, `compute_memoria_ledger_entry_sha256`, `validate_memoria_object_key`, `validate_memoria_ref_name`, `validate_memoria_ledger_name`, `validate_memoria_archive_id`, `validate_hex64`, and `classify_memoria_commit_error`.
  - Wire & reconciliation types: `MemoriaObjectKind`, `MemoriaObject` (`from_bytes`, `validate`, `decode_verified_bytes`, redacted `Debug`), `MemoriaObjectHead`, `MemoriaObjectListQuery`, `MemoriaRefState`, `MemoriaRefCasOp` (`update`, `delete`), `MemoriaLedgerAppendRequest` (`from_bytes`, `validate`, redacted `Debug`), `MemoriaLedgerEntry` (`decode_verified_payload`, `verify_integrity`, redacted `Debug`), `MemoriaLedgerReadQuery`, `MemoriaLedgerPage` (`verify_against_query`), `MemoriaArchiveFormat` (`Mmba0002`, `Mmba0001`, `TarGz`, `SnapshotV1`), `MemoriaArchiveSealRequest`, `MemoriaArchiveRecord`, `MemoriaArchiveListQuery`, `MemoriaRecordIndexRow`, `MemoriaRecordQuery`, `MemoriaEdgeRecord`, `MemoriaEdgeQuery`, `MemoriaCommitRequest` (`new`, `validate`, `to_control_body`, `request_digest`), `MemoriaCommitResponse` (`from_control_response`, `validate_against_request`), `MemoriaCommitDisposition` (`Committed`, `DuplicateIdempotent`, `Conflict`, `Denied`, `Retryable`, `Unavailable`, `Unknown`), `MemoriaReadRequest` (`new`, `for_commit_reconciliation`, `validate`, `to_control_body`), `MemoriaReadResponse` (`from_control_response`), and `MemoriaCommitReconciliation` (`Committed`, `NotApplied`, `Diverged`, `Uncertain`).
- **Connector methods (`src/cloud.rs`, `src/connector.rs`)**: Exposes sync and async `memoria_commit*`, `memoria_read*`, and `memoria_reconcile_commit*` on `CloudConnector` (`#[cfg(feature = "supabase")]`) and unconditionally on `LogicalConnector` (delegating to `CloudConnector` on `Backend::Cloud` and returning `AdapterErrorKind::Capability` / `cloud_connector_required` with zero egress on `Backend::Local`).
- **Allowlisted Memoria wire error codes (`src/http_pool.rs`, `src/error.rs`)**:
  - `AdapterErrorKind::Corrupt`: `content_digest_mismatch`, `ledger_chain_mismatch`.
  - `AdapterErrorKind::Quota`: `object_too_large`, `memoria_quota_exceeded`.
  - `AdapterErrorKind::Conflict`: `object_already_exists`, `ref_cas_conflict` (also classified in `is_stale_state_code`), `archive_conflict`.
  - `AdapterErrorKind::IdempotencyConflict`: `ledger_idempotency_conflict`.
  - `AdapterErrorKind::NotFound`: `object_not_found`.
  - `AdapterErrorKind::Unavailable`: `memoria_backend_unavailable`.

## Evidence-integrity readback & preflight contract hardening

- **Zero public API breaking changes (`src/observation.rs`, `src/forge_observation.rs`, `src/action_receipt.rs`, `src/cleanup_receipt.rs`, `src/runner_cleanup.rs`, `src/adapter/neon/mod.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: Preserves all existing public signatures across `default`, `sqlite`, `neon`, `supabase`, and Rust `1.85` MSRV while tightening fail-closed validation:
  - `ObservationPublishReceipt::validate_against_request`, `ObservationUnitReadback::{verify_matches_request, verify_matches_receipt}`, and `ObservationReadback::from_control_response` reject cross-organization/cross-project readbacks, payload-vs-`content_digest` mismatches, empty/malformed `tree_sha` or revision digests, and inconsistent `revisions_total`/`revisions_truncated`/`next_revisions_cursor` denominators.
  - `ActionReceiptAppendRequest::validate`, `OwnershipTag::validate`, `CleanupTarget::validate`, and `PullRequestObservationQuery::validate` reject whitespace-only evidence references (`"   "`).
  - `PullRequestObservation::from_action_receipt_envelope` enforces `envelope.effect_digest` parity; `normalize_github_pr_observation` requires `base.repo.full_name`, server `number`, `base_ref`/`head_ref` parity, complete `check_runs` `total_count` denominator, and non-empty check names; `ForgeObservationClient` surfaces `/check-runs` timeouts/HTTP failures as `MergeObservationState::Unknown`; and `revalidate_304_against_cache` checks `base_ref` and requested auxiliary fields.
  - `DockerDriver`/`PodmanDriver` require container-specific absence errors (never coercing context/socket/daemon `"not found"` errors into `AlreadyAbsentIdempotent`) and explicit boolean `State.Running`; Neon mutating `500..=599` responses and post-HTTP-200 receipt append integrity failures propagate `MutationOutcome::Uncertain`.

## First-party default origin, enrollment diagnostic, operation-ID retention, and MFA transport surfaces (issue #165)

- **Default origin & signup exports (`src/connector.rs`, `src/lib.rs`)**: `DEFAULT_CLOUD_ORIGIN` is now `"https://api.decapodlabs.ai"` (`FIRST_PARTY_CLOUD_ORIGIN`), so `SupabaseRpcConfig::v1(DEFAULT_CLOUD_ORIGIN, ...)` also activates `#167` strict DPoP enforcement automatically while legacy `https://goyxpcmxetztjlrrcwew.supabase.co` remains non-first-party unless explicitly opted in. Unconditionally exports `FIRST_PARTY_WEBAPP_ORIGIN` (`"https://decapodlabs.ai"`), `CLOUD_SIGNUP_URL` (`"https://decapodlabs.ai/signup/"`), `canonical_signup_url(repository: Option<&str>) -> String`, and `CloudEnrollmentDiagnostic` (`code()`, `signup_url()`, `requires_reauthentication()`, `operation_id()`, `request_id()`, with correlation IDs redacted in `Debug`). Both `CloudConnector` and `LogicalConnector` expose `canonical_signup_url(&self, org: &str, repo: &str) -> Result<String, DactylError>` (failing closed with `cloud_connector_required` on local SQLite and `Protocol` on invalid segments).
- **Disposition & metadata extensions (`src/error.rs`, `src/connector.rs`)**: Adds `CloudResponseMetadata::operation_id(&self) -> Option<&str>`, `OperationalDisposition::operation_id(&self) -> Option<&str>`, `OperationalDisposition::enrollment_diagnostic(&self, repository: Option<&str>) -> Option<CloudEnrollmentDiagnostic>`, and `DactylError::enrollment_diagnostic(&self, repository: Option<&str>) -> Option<CloudEnrollmentDiagnostic>`.
- **MFA factor transport & redacted types (`src/connector.rs`, `src/cloud.rs`, `src/lib.rs`)**: Unconditionally exports `MfaFactorSummary`, `MfaTotpEnrollment`, and `MfaChallenge` (redacting `id`, `factor_id`, `secret`, `uri`, and `qr_code` in `Debug`). Adds sync/async `list_mfa_factors*`, `enroll_mfa_totp*`, `challenge_mfa_factor*`, `verify_mfa_challenge*` (including `*_with_metadata*`), and `unenroll_mfa_factor*` on `CloudConnector` and `LogicalConnector` (local SQLite fails closed with `AdapterErrorKind::Capability` / `cloud_connector_required`).
- **Allowlisted `#165` / `#2042` Cloud & MFA wire codes (`src/http_pool.rs`)**:
  - `AdapterErrorKind::Authentication`: `mfa_verification_failed`, `mfa_verification_rejected`, `invalid_mfa_code`, `mfa_challenge_expired`.
  - `AdapterErrorKind::Authorization`: `insufficient_aal`, `repository_not_activated`, `workspace_custody_denied`.
  - `AdapterErrorKind::Conflict`: `mfa_factor_name_conflict`, `mfa_verified_factor_exists`, `proof_acceptance_exclusive_conflict`.
  - `AdapterErrorKind::NotFound`: `mfa_factor_not_found`.
  - `AdapterErrorKind::Capability`: `mfa_totp_enroll_disabled`, `mfa_totp_verify_disabled`.
  - `AdapterErrorKind::Quota`: `too_many_enrolled_mfa_factors`.

## Bounded revision-bound observation publication and readback transport (issue #193)

- **Unconditional observation transport exports (`src/observation.rs`, `src/lib.rs`)**: Exports `OBSERVATION_TRANSPORT_CONTRACT_VERSION` (`1`), `MAX_OBSERVATION_PAYLOAD_BYTES` (`262_144`), `MAX_OBSERVATION_COMPLETENESS_BYTES` (`4_096`), `MAX_OBSERVATION_UNIT_KEY_BYTES` (`256`), `MAX_OBSERVATION_UNIT_KIND_BYTES` (`64`), `MAX_OBSERVATION_VERSION_BYTES` (`128`), `MAX_OBSERVATION_SCOPE_BYTES` (`512`), `MAX_OBSERVATION_REVISIONS_PAGE` (`200`), `compute_observation_payload_digest`, `ObservationUnitRequest` (`validate`, `request_digest`, `to_control_body`), `ObservationPublishStatus::{Published, AcceptedReplay}`, `ObservationPublishReceipt` (`from_control_response`, `validate_against_request`), `ObservationPublishDisposition::{Published, AcceptedReplay, Conflict, Denied, Retryable, Unavailable, Unknown}` (`receipt`, `is_confirmed`, `requires_readback_reconciliation`, `kind_str`), `classify_observation_publish_error`, `ObservationReadQuery::{Latest, Unit}` (`validate`, `to_control_body`), `ObservationUnitSummary`, `ObservationRevisionSummary`, `ObservationLatestReadback`, `ObservationUnitReadback` (`verify_matches_request`, `verify_matches_receipt`), and `ObservationReadback` (`from_control_response`) across all Cargo feature combinations (`default`, `sqlite`, `neon`, `supabase`, Rust `1.85` MSRV preserved).
- **`CloudConnector` observation methods (`src/cloud.rs`, `#[cfg(feature = "supabase")]`)**: Adds sync and async `publish_observation_unit*`, `read_observation*`, and `reconcile_observation_unit*` delegating to the existing control RPC transport (`control_request_internal*`) with caller-supplied RPC names, `OperationAttempt` attempt/digest binding, `DPoP` + `RequestProofIntegrity`, bounded `ResourceBudget`, zero automatic write retries, strict receipt-against-request digest/subject verification, and zero silent SQLite fallback (`tests/observation_transport_193.rs`).
- **Allowlisted observation error codes (`src/http_pool.rs`)**: Preserves `projection_conflict`, `projection_base_missing`, and `projection_generation_mismatch` (`Conflict`), `projection_unit_not_found` (`NotFound`), `contributor_seat_required` (`Authorization`), and `unauthorized_structural_payload`, `commit_sha_mismatch`, and `tree_sha_mismatch` (`InvalidOperation`) across Cloud control RPC error envelopes.

## First-party strict request-proof profile and remote allowlist (issue #167)

- **Additive strict request-proof configuration (`src/supabase_rpc.rs`, `src/cloud.rs`, `src/connector.rs`)**: `SupabaseRpcConfig`, `CloudConnector`, and `LogicalConnector` expose `.with_strict_request_proof(self) -> Self` and `.requires_request_proof(&self) -> bool` unconditionally across all Cargo feature combinations (`default`, `sqlite`, `neon`, `supabase`, Rust `1.85` MSRV preserved). `requires_request_proof()` is automatically `true` whenever the configured origin matches `FIRST_PARTY_CLOUD_ORIGIN` (`https://api.decapodlabs.ai`) and always `false` for local SQLite connectors (`LogicalConnector::local`).
- **Protected-surface fail-closed preflight & remote refusal allowlist (`src/adapter/supabase.rs`, `src/cloud.rs`, `src/http_pool.rs`)**: When `requires_request_proof()` holds (or `DatastoreRoute::supabase` targets `FIRST_PARTY_CLOUD_ORIGIN`), data-plane `read`/`write`/`atomic`, `control_request*`, `reconcile_operation*`, action-receipt RPCs, all 21 `AccountOperation`s (`Authorization: Bearer <human-jwt>` + `DPoP: <proof>` for human-bearer operations; `Authorization: DPoP <token>` + `DPoP: <proof>` for `DeviceRefresh`/`DeviceRevoke`), and `revoke_session*` reject missing or `RequestProof::bearer()` signers locally before network I/O with `AdapterErrorKind::Authentication`, code `Some("device_proof_required")`, and `MutationOutcome::NotAttempted`. Remote `"device_proof_required"` responses are allowlisted in `allowlisted_cloud_code` and mapped to `AdapterErrorKind::Authentication` in `cloud_error_kind_for_code`, alongside `"unsupported_request_proof"` (`Capability`) and `"invalid_request_binding"` (`Protocol`), while unauthenticated bootstrap/discovery/OAuth exchange routes remain callable without a signer (`tests/first_party_dpop_167.rs`).

## Relation, adjacency, and opaque resource-reference transport contract (issues #166, #168, #177)

- **Zero public API expansion (`src/lib.rs`, `src/contract.rs`, `docs/relation-and-reference-transport.md`)**: Preserves existing `StorageContext`, `Operation::{read, write, schema}`, `Connection::{read, visit_rows, atomic, atomic_with_attempt, inspect_snapshot, append_action_receipt, reconcile_action_receipt, stream_action_receipts}`, `ResourceBudget`, `OperationalDisposition`, and `CloudConnector` signatures across all 8 Cargo feature combinations and Rust `1.85` MSRV without adding `graph.*` or `evidence.*` surfaces.
- **SQLite read-only `Connection::atomic` snapshot guarantee (`src/adapter/sqlite/mod.rs`)**: Multi-statement read-only `Connection::atomic` batches on local SQLite now guarantee single-snapshot coherence (`BEGIN DEFERRED` .. `ROLLBACK` on every exit path) on both `AccessMode::ReadOnly` and `AccessMode::ReadWrite` connections, eliminating mixed-generation torn reads under concurrent writers.
- **Allowlisted `#166`/`#168` Cloud transport codes (`src/http_pool.rs`, `src/error.rs`, `tests/relation_and_reference_transport_166_168.rs`)**:
  - `AdapterErrorKind::Capability` (`MutationOutcome::NotAttempted`, `Stop` / `DeniedOrCapacityLimited`): `capability_unsupported`.
  - `AdapterErrorKind::Conflict` (`is_stale_state_code`, `InspectAndDecide` / `StaleStateRequiresFreshRead`, never auto-retried): `stale_cursor`, `cursor_expired`, `snapshot_changed`, `snapshot_stale`, `generation_mismatch` (alongside existing `receipt_cursor_mismatch`).
  - `AdapterErrorKind::Protocol` (`Stop` / `DeniedOrCapacityLimited`): `cursor_version_mismatch`.
  - `AdapterErrorKind::Authorization` (`Stop` / `DeniedOrCapacityLimited`): `cursor_scope_mismatch`, `reference_redacted`.
  - `AdapterErrorKind::NotFound` (`Stop` / `DeniedOrCapacityLimited`): `reference_not_found`, `reference_expired`.
  - `AdapterErrorKind::Corrupt` (`Stop` / `DeniedOrCapacityLimited`): `reference_digest_mismatch`.

## Bounded service-transition outcomes and read-only retry surfaces (issue #183)

- **Unconditional exports (`src/lib.rs`, `src/budget.rs`, `src/connector.rs`, `src/error.rs`)**: Re-exports `ReadRetryPolicy` (`disabled`, `bounded`, `with_max_retries`, `with_backoff`, `with_pool_retry_budget`, `max_retries`, `base_delay`, `max_delay`, `retry_budget_per_window`, `retry_window`, `is_enabled`, `validate`), `ServiceOutcomeClass::{DeniedOrCapacityLimited, TransientUnavailable, StaleStateRequiresFreshRead, UncertainOutcome}`, and `MAX_RETRY_AFTER_SECONDS` (`3600`) across all Cargo feature combinations (`default`, `sqlite`, `neon`, `supabase`) with zero new external dependencies and Rust `1.85` MSRV preserved.
- **Additive budget, metadata, and disposition accessors**:
  - `ResourceBudget::read_retry_policy(&self) -> ReadRetryPolicy` and `ResourceBudget::with_read_retry_policy(self, policy: ReadRetryPolicy) -> Self` (`ResourceBudget::v1()` defaults to `ReadRetryPolicy::disabled()` to preserve existing single-shot semantics; `ResourceBudget::validate()` validates `max_retries <= 8`, `0 < base_delay <= max_delay <= 30s`, `1..=256` pool retries per `10ms..=60s` window).
  - `OperationalDisposition::outcome_class(&self) -> ServiceOutcomeClass` and `CloudResponseMetadata::retry_after_seconds(&self) -> Option<u64>` (strict RFC 9110 `1*DIGIT` or IMF-fixdate `GMT`, clamped to `<= MAX_RETRY_AFTER_SECONDS`, returning `None` on absent, malformed, or duplicate `Retry-After` headers).
  - `AccountOperation::is_safe_read_retry(self) -> bool` returns `true` only for provably side-effect-free read operations (`Status`, `Quote`, `DeviceKeys`, `DeviceSessions`) and `false` for `DeviceChallenge` and all mutating operations.
- **Transport invariants (`src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`, `tests/bounded_service_transitions_183.rs`)**: Automatic retries execute only when `ReadRetryPolicy::is_enabled()` and the call is a provably read-only operation encountering `ServiceOutcomeClass::TransientUnavailable`; mutating writes, `append_action_receipt*`, one-time auth exchanges, permission/quota/revocation denials, and stale-state conflicts are never auto-retried; valid `Retry-After` hints exceeding `max_delay` or remaining deadline stop immediately without retrying early; concurrent callers share per-pool and process-wide retry amplification bounds plus per-origin `Retry-After` cooldowns; and pre-dispatch `is_connect()` failures report `MutationOutcome::NotAttempted` / `ObservationSource::LocalPreflight` distinct from post-dispatch `MutationOutcome::Uncertain` / `ServiceOutcomeClass::UncertainOutcome`.

## Forge observation, cleanup receipt, and runner retirement surfaces (issue #164)

- **Forge observation exports (`src/forge_observation.rs`, `src/lib.rs`)**: Unconditionally re-exports `FORGE_OBSERVATION_SCHEMA_VERSION` (`1`), `FORGE_OBSERVATION_RECEIPT_KIND` (`"dactyl.forge_observation.v1"`), `MAX_FORGE_OBSERVATION_PAGES` (`5`), `ForgeProvider`, `RepositoryIdentity`, `MergeObservationState::{Open, Draft, ClosedUnmerged, Merged, Unknown}`, `MergeMethodObserved::{MergeCommit, Squash, Rebase, Unknown}`, `ObservationUnknownReason`, `CacheProvenance`, `RequiredCheckObservation` (with `same_name_collision`), `BranchProtectionObservation`, `PullRequestObservationQuery`, `PullRequestObservation` (`from_unverified_hint`, `unknown_for_query`, `compute_digest`, `validate`, `has_same_name_check_collision`, `to_action_receipt_request`, `from_action_receipt_envelope`), and `normalize_github_pr_observation`. Feature-gated (`#[cfg(any(feature = "neon", feature = "supabase"))]`) re-exports `ForgeObservationClient` (`new`, `with_user_agent`, `observe_pull_request`, `observe_pull_request_async`).
- **Cleanup receipt exports (`src/cleanup_receipt.rs`, `src/lib.rs`)**: Unconditionally re-exports `CLEANUP_RECEIPT_SCHEMA_VERSION` (`1`), `CLEANUP_RECEIPT_KIND` (`"dactyl.cleanup_effect.v1"`), `RunnerBackendKind`, `RunnerStoreScope`, `ResourceOwnerScope`, `RetentionClass`, `OwnershipTag`, `CleanupTargetKind`, `CleanupTarget`, `ObservedResourceState`, `ReclaimMeasurementTruth`, `ReclaimedBytesReport`, `CleanupEffectOutcome` (`is_refused`, `to_action_receipt_status`), and `CleanupEffectReceipt` (`build`, `compute_effect_digest`, `validate`, `to_action_receipt_request`, `from_action_receipt_envelope`).
- **Runner cleanup exports (`src/runner_cleanup.rs`, `src/lib.rs`)**: Unconditionally re-exports `LABEL_MANAGED_BY`, `LABEL_MANAGED_BY_VALUE`, `LABEL_REPO_ID`, `LABEL_TASK_ID`, `LABEL_AGENT_ID`, `LABEL_LEASE_ID`, `LABEL_RUN_ID`, `LABEL_OWNER_SCOPE`, `LABEL_RETENTION_CLASS`, `SCRATCH_OWNERSHIP_SIDECAR`, `SCRATCH_ACTIVE_LOCK_FILE`, `ownership_labels`, `verify_ownership_labels`, `write_scratch_ownership_sidecar`, `RunnerCleanupRequest`, `RunnerHeadroomStatus`, `CleanupDriverFault`, `RunnerBackendDriver`, `retire_owned_resource`, `retire_and_record`, `retire_and_record_async`, `LocalScratchDriver`, `DockerDriver`, `PodmanDriver`, and `AppleContainerDriver`. Adds zero new `AccountOperation` variants and zero new external dependencies in `Cargo.toml`.

## Live billing allowlist & `AccountOperation::ResourceLimits` mutation semantics (`bugs_01m8yews0bqmxa23`)

- **Allowlisted billing, merchant-firewall, and bootstrap codes (`src/http_pool.rs`)**:
  - `AdapterErrorKind::Conflict`: `quote_stale`, `billing_amendment_pending`, `billing_portal_conflict`, `billing_binding_conflict`, `billing_catalog_conflict`, `billing_environment_conflict`, `billing_api_version_conflict`, `billing_event_conflict`, `paid_order_mismatch`, `paid_period_mismatch`, `merchant_identity_mismatch`, `statement_descriptor_invalid`, `product_isolation_violation`.
  - Status-aware (`500..=599` -> `AdapterErrorKind::Unavailable`, otherwise `AdapterErrorKind::Conflict`): `billing_quote_unavailable`, `billing_reconciliation_pending`, `billing_graph_ambiguous`, `billing_graph_limit`.
  - `AdapterErrorKind::Unavailable`: `live_sale_disabled`, `tax_configuration_required`, `merchant_not_ready`.
  - `AdapterErrorKind::Protocol`: `billing_response_invalid` (`FailureOrigin::MalformedResponse`, `is_retryable() == false`).
  - `AdapterErrorKind::NotFound`: `continuation_not_found`.
  - `AdapterErrorKind::Authorization`: `unpaid_subscription`, `obsolete_bootstrap_workspace`.
- **`AccountOperation::ResourceLimits.is_mutating()` (`src/connector.rs`, `docs/cloud-connectors.md`)**: Now returns `true`. `account_request*` on `ResourceLimits` reports `OperationKind::Write` in provenance and marks post-send transport loss or bare `5xx` responses as `code = Some("outcome_unknown")` with `MutationOutcome::Uncertain` unless the server attests `pre_dispatch` recovery or non-commit provenance (`NotAttempted`, `Refused`, `RolledBack`).

## Durable action receipt and bounded streaming surface (issue #163)

- **Unconditional exports (`src/action_receipt.rs`, `src/lib.rs`)**: Re-exports `ACTION_RECEIPT_ENVELOPE_VERSION` (`1`), `GENESIS_RECEIPT_CHAIN_HASH`, `MAX_ACTION_RECEIPT_PAYLOAD_BYTES` (`65536`), `MAX_ACTION_RECEIPT_CAUSAL_PARENTS` (`32`), `MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS` (`256`), `MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES` (`262144`), `ActionReceiptStatus` (`Admitted`, `Started`, `Completed`, `Failed`, `Denied`, `TimedOut`, `Interrupted`, `OutcomeUnknown` with `as_str`, `parse_str`, `is_terminal`, `is_uncertain`, `is_confirmed_completed`), `ActionReceiptAppendRequest` (`validate`, `request_digest`), `ActionReceiptEnvelope` (`to_request`, `compute_envelope_digest`, `from_request`, `verify_integrity`, `serialized_byte_len`), `ActionReceiptAppendOutcome` (`Appended`, `DuplicateIdempotent`), `ReceiptCursor` (`start`, `with_bounds`, `validate`), `ActionReceiptPage` (`validate_against_cursor`, `resume_cursor`), and `ActionReceiptReconciliation` (`Found`, `NotFound`, `Conflict`, `Uncertain`).
- **Driver and Cloud connector methods (`src/lib.rs`, `src/adapter/mod.rs`, `src/cloud.rs`)**: Adds sync and async `append_action_receipt*`, `reconcile_action_receipt*`, and `stream_action_receipts*` on `Connection` (implemented by `SqliteAdapter` and `SupabaseAdapter`; fail-closed `Capability` `unsupported_action_receipts` on `NeonAdapter`) and on `CloudConnector` (carrying `OperationAttempt`, `DPoP` + `RequestProofIntegrity`, and `CloudResponseMetadata`).
- **Stable typed error codes (`src/error.rs`, `src/http_pool.rs`)**: Exposes and allowlists `receipt_schema_mismatch` (`Protocol`), `receipt_cursor_gap` (`Corrupt`), `receipt_cursor_mismatch` (`Conflict`), `receipt_sequence_regression` (`Corrupt`), `receipt_stream_truncated` (`Corrupt`), `receipt_payload_too_large` (`Quota`, `FailureOrigin::LocalBudget` on local preflight / `RemotePolicy` on remote `413`), `idempotency_conflict` (`IdempotencyConflict`), `outcome_integrity_failed` (`Corrupt`), and `unsupported_action_receipts` (`Capability`, `MutationOutcome::NotAttempted`).

## Version 1 request integrity

`RequestProofInput::request_integrity` supplies the version, target hash and
body hash for the optional `decapod_req` claim. The target hash includes the
canonical URL and its nonempty serialized query. The body hash covers the
final outbound bytes. The RFC 9449 canonical URL remains query-free.
The consuming signer takes these values from the current invocation.
One nonce retry or allowed fallback invokes the signer with the final
target, body digest and current nonce for that outbound attempt.
The exact-proof profile exposes `unsupported_request_proof` as
`Capability` and `invalid_request_binding` as `Protocol`.

## Nested-host fan-out transport acceptance surfaces (issue #135)

- **Preserved `dactyl-db 0.22.0` public API (`src/lib.rs`, `src/connector.rs`, `src/error.rs`)**: Adds no new public runtime symbols or agent-specific wire routes. Verifies existing `StorageContext`, `OperationAttempt`, `RequestProofSigner`, `DatastoreRoute::supabase_rpc(...).with_proof_signer(...)`, `Connection::{read, write_with_attempt, atomic_with_attempt}`, `LogicalConnector::{control_request_with_attempt, reconcile_operation, reconcile_control_attempt}`, `CloudResponseMetadata`, `EffectProvenance`, and `DactylError::operational_disposition_with_context` under nested-host fan-out, cross-host handoff, and adversarial replay/revocation scenarios in `tests/nested_host_fanout_135.rs`.
- **Proof controller & inventory alignment (`tools/proof/Containerfile`, `.decapod/config.toml`)**: Aligns `tools/proof/Containerfile` to `ghcr.io/decapodlabs/decapod:v0.169.5-debian@sha256:9b27e7fd5ff0fc00acc8dc4a0f19d1e2d98c6929f2a9726b2ee63311bf192793` and reconciles `[proof.required_profile].reviewed_sources_digest` (`sha256:c245b12694b2f0c932a8aa07cd8e78eddea38495c0a57c9f9d8d44db6ea9790b`) against `v0.22.0` while keeping `[repo].backend = "local"` intact.

## Guarantee matrix & released `0.21.0` qualification surfaces (issue #158)

- **Preserved caller provenance & disposition contracts (`src/connector.rs`, `src/error.rs`, `tests/released_claim_qualification_158.rs`)**: No breaking API changes or new policy surfaces are added to `dactyl-db 0.21.0`; `EffectProvenance::observation_source()`, `ReconciliationObservation::{prior_client_status, provenance}`, `MutationOutcome`, and `DactylError::operational_disposition_with_context()` remain unchanged while tested against protocol-conformant inaccurate direct claims, valid-correlation non-committed responses, missing provenance, and stale/mismatched readback fields.
- **Documentation & CI alignment (`docs/guarantee-matrix.md`, `docs/cloud-failure-conformance.md`, `tools/proof/Containerfile`)**: Documents the compact guarantee matrix, crates.io `dactyl-db 0.21.0` checksum (`0b24815ef383ab731ccfa6e6b83e2dbb62ba3b444137b973683c17324d9a19d7`) and `.cargo_vcs_info.json` commit (`0e7213a4`), and updates `tools/proof/Containerfile` to `decapod =0.166.5` for `decapod-validate.yml` parity.

## Operational disposition interface (issue #150)

- **Unconditional exports (`src/lib.rs`, `src/error.rs`)**: Re-exports `OperationalAction` (`Retry`, `InspectAndDecide`, `Reconcile`, `Stop`) and `OperationalDisposition` (redacted `Debug`; accessors `action()`, `operation_kind()`, `error_kind()`, `code()`, `failure_origin()`, `mutation_outcome()`, `effect_status()`, `observation_source()`, `request_id()`, `attempt_id()`, `request_digest()`, `retry_after()`, `retry_after_seconds()`, and `recovery_facts()`) across all feature combinations (`default`, `sqlite`, `neon`, `supabase`).
- **Additive `DactylError` methods (`src/error.rs`)**: `DactylError::operational_disposition(&self, operation_kind: OperationKind)` and `DactylError::operational_disposition_with_context(&self, operation_kind: OperationKind, attempt: Option<&OperationAttempt>, metadata: Option<&CloudResponseMetadata>)` preserve existing `DactylError::Adapter`, `is_retryable()`, `failure_origin()`, and `mutation_outcome()` compatibility while eliminating string-parsing requirements in storage consumers (`tests/operational_disposition_150.rs`).

## Commercial entitlement, reservation, tenancy allowlist & recovery-facts interfaces (issue #138)

- **`RecoveryActionCategory`, `ExecutionPhase`, `CloudRecoveryFacts`, & `CloudResponseMetadata::recovery` (`src/connector.rs`, `src/lib.rs`)**: Unconditionally exports `RecoveryActionCategory::{RecoverableWithinAuthority, RefreshReconcileState, RequiresHumanAction, DeniedPermanentlyForScope, OutcomeUnknown}`, `ExecutionPhase::{PreDispatch, AfterSend}`, and `CloudRecoveryFacts` (`version`, `action_category`, `execution_phase`, `missing_fact`, `authority_freshness`, `grant_generation`, `session_generation`, `attempt_ref` redacted in `Debug`, `retry_after_seconds`). Populated from same-origin `error.recovery` (and `recovery` / `details.recovery`) across `src/http_pool.rs`, `src/cloud.rs`, and `src/adapter/supabase.rs`.
- **`allowlisted_cloud_code` & `cloud_error_kind_for_code` (`src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: Preserves default/sqlite isolation (`#[cfg(feature = "supabase")]`) while allowing Propodus commercial onboarding, reservation binding, teammate access disposition, custody, tenant lifecycle, and `#268` recovery codes through `public_error_code`, `bind_response_provenance`, and `SupabaseAdapter::remote_error` (`commercial_allowlist_tests`, `tests/cloud_connector.rs`, `tests/supabase_rpc.rs`). `DEFAULT_CLOUD_ORIGIN` remains `"https://goyxpcmxetztjlrrcwew.supabase.co"` because live `GET https://api.decapodlabs.ai/functions/v1/decapod-onboarding/config` still advertises `"project_origin":"https://goyxpcmxetztjlrrcwew.supabase.co"`.

## Project database maintenance capability allowlist (Decapod #1568)

- **Allowlisted local maintenance capabilities (`.decapod/config.toml`)**: Grants authenticated agents in claimed `.decapod/workspaces/*` worktrees access to `db.inspect`, `db.verify`, `db.lock.diagnose`, `db.lock.retry`, `db.lock.release_own`, and `db.backup` (bounded to `.decapod/backups/`). `db.recover` remains excluded and denied unless repository `owner` repair authority is granted separately; no `dactyl-db` public Rust API symbols are added or altered.

## Trust, endpoint validation, and dependency bounds (issue #1944)

- **`DatastoreRoute::validate` (`src/lib.rs`) & `NeonAdapter` (`src/adapter/neon/mod.rs`)**: `DatastoreRoute::validate` and `NeonAdapter::new_with_options_and_budget` now enforce the same `validate_endpoint` HTTPS/literal-loopback URL policy as `Datastore::Supabase`, rejecting `http://` non-loopback hosts, userinfo, queries, and fragments before network dispatch (`DactylError::Config`). `NeonAdapter` rejects `3xx` redirects and cross-origin responses with `AdapterErrorKind::Protocol` (`provenance_origin_mismatch`).
- **Patched HTTP/URL dependency floors (`Cargo.toml`, `Cargo.lock`)**: `neon` and `supabase` feature lists include `dep:quinn-udp` (`>=0.5.16, <0.6` under `[target.'cfg(any())'.dependencies]`, inactive HTTP/3) and `dep:url` (`>=2.5.9, <3`), preserving `default = []`, `sqlite` zero-HTTP isolation, and `rust-version = "1.85"`.

## Transport deadline coverage, fairness guarantees, and regression baseline (issue #144)

- **Unified queue + execution deadline (`src/http_pool.rs`, `src/adapter/neon/mod.rs`, `src/adapter/supabase.rs`, `src/cloud.rs`)**: `ResourceBudget::request_timeout()` bounds both pool-slot queueing (`acquire_permit*`) and HTTP execution/body reading (including a single `401 use_dpop_nonce` retry). Timeouts occurring in queue or after permit acquisition prior to `request.send()` consistently return `AdapterErrorKind::Timeout` + `MutationOutcome::NotAttempted` (`EffectStatus::NotAttempted` / `ObservationSource::LocalPreflight` on Supabase/CloudConnector), whereas post-send mutating timeouts return `MutationOutcome::Uncertain`.
- **Pool limits & Propodus separation (`docs/transport-load-baseline.md`)**: `PoolSettings` (`connect_timeout`, `http_max_in_flight`, `http_max_idle_per_host`, `http_idle_timeout`) shares `SharedHttpClient` pools across origins, capped at `MAX_LIVE_POOLS = 64` (`AdapterErrorKind::Unavailable`, `NotAttempted` on overflow), `MAX_PROCESS_IN_FLIGHT = 64`, and `MAX_ASYNC_RUNTIMES_PER_POOL = 16`, with FIFO slot fairness and no per-tenant admission policy in Dactyl.

## Transport fault reconciliation & origin cutover guarantees (issues #143, #138)

- **Pre-effect DPoP challenge & non-2xx uncertain outcome invariants (`src/http_pool.rs`, `src/adapter/supabase.rs`, `src/cloud.rs`)**: `401 use_dpop_nonce` retries at most once and only prior to any `Uncertain`/`CommittedObserved` effect; non-2xx mutating responses with `EffectStatus::Uncertain` provenance always yield `MutationOutcome::Uncertain` (`outcome_unknown` on control/onboarding channels); and `error_kind_for_cloud_status_and_code` (`src/cloud.rs`) maps all allowlisted DPoP/token/device revocation codes (including `dpop_htu_mismatch`) to `AdapterErrorKind::Authentication` across `400`/`401`/`403` statuses.
- **Pre-send vs. post-send outcome separation**: Pool-slot exhaustion timeouts (`acquire_permit*`), transport initialization failures, and pre-dispatch worker spawn failures report `MutationOutcome::NotAttempted` + `ObservationSource::LocalPreflight`; unadvertised mutating `2xx` decode/budget failures (`validate_rpc_result`, `decode_write_response`, `decode_atomic_response`) emit `EffectStatus::Uncertain` (`ObservationSource::TransportFault`).
- **Staged `#138` origin cutover boundary**: `DEFAULT_CLOUD_ORIGIN` stays `"https://goyxpcmxetztjlrrcwew.supabase.co"` while `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`) coexists per workspace with origin-pinned discovery, DPoP `htu` host/path enforcement, non-redirecting transport, and no-local-fallback reconciliation.

## Compatibility matrix and hardened parameter/read boundaries (issues #145, #146)

- **Compatibility matrix (`docs/wire-compatibility-matrix.md`, `#146`)**: Formalizes required fields, additive extensions, minimum version floors (`1`), downgrade refusal (`0`), unknown enum refusal, strict `DeploymentProfile` schema enforcement, and `#138` `https://api.decapodlabs.ai` DPoP `htu` binding across `PROVENANCE_CONTRACT_VERSION` (`1`), `STORAGE_CONTEXT_VERSION` (`1`), `RESOURCE_BUDGET_VERSION` (`1`), and `SUPABASE_RPC_CONTRACT_VERSION` (`1`), verified by `tests/wire_compatibility.rs` and `tests/fixtures/wire_compat/*.json`.
- **Boundary enforcement (`src/rows.rs`, `src/adapter/sqlite/mod.rs`, `#145`)**: `Parameter` JSON deserialization refuses integers above `i64::MAX`; `SqliteAdapter::read`, `visit_rows`, and `OperationKind::Read` reject non-read-only statements (`AdapterErrorKind::ReadOnly`, `"read_only"`); `SqliteAdapter` rejects non-finite `Parameter::Real` values (`AdapterErrorKind::Value`, `"unsupported_value"`, `MutationOutcome::NotAttempted`); and 0-row `INSERT` writes return empty `generated_keys`.

## Staged first-party custom origin and canonical route helpers (issue #138)

- **Unconditional exports (`src/connector.rs`, `src/lib.rs`)**: `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`), `FIRST_PARTY_AUTH_PATH` (`"/auth"`), and `FIRST_PARTY_REPO_PATH_PREFIX` (`"/decapod"`) are exported across all Cargo feature combinations alongside unchanged `DEFAULT_CLOUD_ORIGIN` (`"https://goyxpcmxetztjlrrcwew.supabase.co"`).
- **Opt-in constructors & route builders (`src/connector.rs`, `src/cloud.rs`)**: `LogicalTarget::first_party_cloud()`, `LogicalConnector::first_party_cloud()`, and `LogicalConnector::first_party_cloud_async()` target `FIRST_PARTY_CLOUD_ORIGIN` explicitly without mutating ambient env or falling back to SQLite when `supabase` is disabled. `LogicalConnector` and `CloudConnector` expose `canonical_auth_url(&self) -> Result<String, DactylError>` (`<origin>/auth`) and `canonical_repository_url(&self, org: &str, repo: &str) -> Result<String, DactylError>` (`<origin>/decapod/<org>/<repo>`), failing closed with `AdapterErrorKind::Capability` (`cloud_connector_required`) on local connectors and `AdapterErrorKind::Protocol` on malformed/traversal path segments.

## HTTP pool budgets, native async operations, effect provenance, and onboarding/admin accounts (issues #134, #140)

- **`ResourceBudget` & `CloudConnector`/`LogicalConnector` pooling (`#134`)**: `ResourceBudget` adds `http_max_in_flight()`, `http_max_idle_per_host()`, `http_idle_timeout()`, and `with_http_pool_limits(max_in_flight, max_idle_per_host, idle_timeout)` (`1..=64`, `0..=64`, `> Duration::ZERO`). `CloudConnector::with_http_budget` / `LogicalConnector::with_http_budget` configure pooled connector concurrency alongside `Connection::open_with_budget`.
- **Native async driver & connector surface (`#134`)**: `Connection` exposes `read_async`, `visit_rows_async`, `write_result_async`, `write_async`, `write_with_attempt_async`, `atomic_async`, and `atomic_with_attempt_async`. `CloudConnector` and `LogicalConnector` expose `*_async` equivalents for discovery/resolution, auth start/status/exchange/refresh/revoke, `control_request*`, `account_request*`, `reconcile_operation_async`, and `reconcile_control_attempt_async`.
- **Unconditional provenance types (`#140`)**: `src/lib.rs` re-exports `PROVENANCE_CONTRACT_VERSION` (`1`), `EffectStatus`, `DecisionOutcome`, `ObservationSource`, `OperationAttempt` (`.new`, `.with_request_digest`, `.with_scope_ref`), `EffectProvenance`, and `ReconciliationObservation` across all feature combinations; `CloudResponseMetadata::provenance()` returns `Option<&EffectProvenance>`.
- **Attempt & reconciliation methods (`#140`)**: `Connection::{write_with_attempt, write_with_attempt_async, atomic_with_attempt, atomic_with_attempt_async}`, `CloudConnector` / `LogicalConnector` `account_request_with_attempt*`, `control_request_with_attempt*`, `reconcile_operation*` (`operation-status`), and `reconcile_control_attempt*`. Local SQLite and Neon reject `*_with_attempt` and `reconcile_*` locally with `AdapterErrorKind::Capability` (`cloud_connector_required`, `LocalPreflight` / `NotAttempted`) while existing `read`, `visit_rows`, `write`, `write_result`, and `atomic` contracts remain unchanged.
- **Additional `AccountOperation` onboarding/admin variants (`src/connector.rs`, `src/cloud.rs`)**: Adds `RepositoryEnroll` (`"repository-enroll"`, mutating), `ResourceLimits` (`"resource-limits"`, mutating), `OrgAdmins` (`"org-admins"`, mutating), `OrgRecovery` (`"org-recovery"`, mutating), `PolicyTemplates` (`"policy-templates"`, mutating), and `OrgUpgrades` (`"org-upgrades"`, mutating), plus `pub fn requires_human_bearer(self) -> bool` (false only for `DeviceRefresh` and `DeviceRevoke`). Passing `dpc_at_` device tokens or empty/missing bearers to human-required calls returns `AdapterErrorKind::Authentication` (`"authentication_required"`) or `Protocol` (`MutationOutcome::NotAttempted`, `EffectStatus::NotAttempted`, `LocalPreflight`) without dispatching network traffic.
- **Additional allowlisted codes (`src/cloud.rs`, `src/adapter/supabase.rs`, `src/http_pool.rs`)**: `dpop_aud_mismatch`, `expired_credential`, `grant_revoked`, `grant_expired`, `scope_denied`, `idempotency_conflict`, `idempotency_in_progress`, `transaction_aborted`, `accepted_not_committed`.

## Wave 2 gateway routing, account operations, runtime selector, retry, and quota interfaces (issues #132, #133, #136, #137, #138, #139)

- `Backend::datastore(self) -> Datastore` and `Datastore::as_str(self) -> &'static str` (`src/lib.rs`) expose canonical `"sqlite"`, `"neon"`, and `"supabase"` runtime identifiers independent of process environment overrides.
- `SupabaseRpcConfig`, `CloudConnector`, and `LogicalConnector` expose `.with_device_gateway(self) -> Self` and `.uses_device_gateway(&self) -> bool`. Existing legacy `/rest/v1/rpc/{dactyl_query_v1,dactyl_read_batch_v1,dactyl_batch_v1,<function>}` paths and `DEFAULT_CLOUD_ORIGIN = "https://goyxpcmxetztjlrrcwew.supabase.co"` remain unchanged when `with_device_gateway()` is not enabled.
- `AccountOperation` (`src/connector.rs`) adds `BillingOveragePolicy` (`"billing-overage-policy"`, mutating), `DeviceKeys` (`"device-keys"`, read), `DeviceSessions` (`"device-sessions"`, read), `DeviceSession` (`"device-session"`, mutating), and `DeviceRefresh` (`"device-refresh"`, mutating).
- `CloudResponseMetadata` (`src/connector.rs`) exposes `pub fn retry_after(&self) -> Option<&str>` (redacted in `Debug` via `has_retry_after`) and reflects the final HTTP attempt's headers after any single `use_dpop_nonce` retry.
- Gateway wire shapes (`with_device_gateway()`):
  - Data RPCs POST `VersionedRequest` JSON directly (`version`, flattened query/batch fields) to `/functions/v1/decapod-onboarding/cloud-query` and `/functions/v1/decapod-onboarding/cloud-batch` with `Authorization: DPoP <token>` and `DPoP: <proof>`.
  - Control RPCs POST `{"version": 1, "function": "<id>", "request": <json>}` to `/functions/v1/decapod-onboarding/cloud-control` (falling back once on HTTP `404` missing-function responses to `/functions/v1/propodus-onboarding/cloud-control`) with `Authorization: DPoP <token>` and `DPoP: <proof>`.
  - Missing or `AuthScheme::Bearer`-downgraded signers on DPoP-required gateway surfaces fail locally before network dispatch with `AdapterErrorKind::Authentication`, code `Some("device_proof_required")`, and `MutationOutcome::NotAttempted`.
- Error codes (`src/cloud.rs` and `src/adapter/supabase.rs`): HTTP `429` with `quota_exceeded` or `overage_cap_exhausted` returns `AdapterErrorKind::Quota`; `429` with `rate_limited` returns `RateLimited`; `403` adds `provider_disabled`, `mfa_step_up_required`, and `repo_access_denied` (`Authorization`); `401` adds `device_key_expired` and `refresh_reuse_detected` (`Authentication`).
- `tests/fixtures/supabase-service-schema.sql` adds SQL-portable `tasks` and `events` (`UNIQUE (stream, seq)`) tables alongside `dactyl_service_conformance` for `dactyl_event_v1` baseline sequence and post-state `WITH event_params(...)` conformance (`task.add`, `task.claim`, `task.release`, `task.done`).

## DPoP proof signer, Decapod Cloud onboarding, and metadata surfaces (issues #127, #128, #129)

- `src/connector.rs` / `src/lib.rs` export `AuthScheme`, `RequestProofInput`, `RequestProof`, `RequestProofSigner`, and `CloudResponseMetadata` unconditionally across all Cargo feature combinations. `DatastoreRoute`, `CloudConnector`, and `LogicalConnector` accept `.with_proof_signer(Arc<dyn RequestProofSigner>)` and `.with_dpop_nonce(...)`, and `LogicalConnector` / `CloudConnector` expose `resolve_with_metadata`, `discover_with_metadata`, `control_request_with_metadata`, and `account_request_with_metadata` so callers observe `DPoP-Nonce` and `Decapod-Cloud-*` headers even on `401` challenges while keeping `Debug` and `DactylError` formatting strictly redacted.
- `AccountOperation` adds `DeviceChallenge` (`"device-challenge"`, `is_mutating() == false`), `DeviceEnroll` (`"device-enroll"`, `is_mutating() == true`), `DeviceStepUp` (`"device-step-up"`, `is_mutating() == true`), and `DeviceRevoke` (`"device-revoke"`, `is_mutating() == true`).
- `src/cloud.rs` uses `/functions/v1/decapod-onboarding` as the canonical discovery, handoff, auth, and account path with a single bounded HTTP `404` fallback (absent domain error codes) to `/functions/v1/propodus-onboarding`, maps HTTP `413` to `AdapterErrorKind::Quota`, `404` to `AdapterErrorKind::NotFound`, and marks post-dispatch `5xx` / redirect / truncated failures on mutating operations with `code = Some("outcome_unknown")` and `MutationOutcome::Uncertain`.
- `src/adapter/supabase.rs` and `src/cloud.rs` allowlist RFC 9449 / DPoP and device error codes (`use_dpop_nonce`, `invalid_dpop_proof`, `dpop_proof_required`, `missing_dpop_proof`, `dpop_replay`, `dpop_nonce_mismatch`, `dpop_clock_skew`, `dpop_ath_mismatch`, `dpop_htu_mismatch`, `dpop_htm_mismatch`, `dpop_jkt_mismatch`, `stolen_bearer`, `device_revoked`, `device_not_enrolled`) under `AdapterErrorKind::Authentication`.

## Backend capability inventory (issue 79)

docs/backend-capabilities.md maps the accepted SQLite, Neon HTTP, Supabase service HTTP and native RPC surfaces to source and test obligations. Connection::from_env / DatastoreRoute::from_env remain explicit ambient compatibility APIs; logical per-workspace connectors do not mutate that environment. DATASTORE=supabase retains service HTTP meaning. Remote catalog predicates, snapshots and maintenance return capability errors without network I/O; bounded remote visit_rows decodes a materialized response rather than providing server streaming. The private SQLite FFI loads the host runtime. Arbitrary SQL, domain migrations, retry/idempotency and effective grants remain caller/service-owned; unavailable service proof is distinct from an unsupported capability.

## Resource budgets, streaming scans, and catalog predicates (issue 101)

`dactyl_db` re-exports `RESOURCE_BUDGET_VERSION` (`1`), `ResourceBudget`, `FailureOrigin`, and `MutationOutcome` alongside `Connection::open_with_budget`, `Connection::budget`, `Connection::visit_rows`, `Connection::has_table`, `Connection::has_column`, `DactylError::failure_origin`, and `DactylError::mutation_outcome`. `OpenOptions` retains its two public fields (`access_mode`, `lock_timeout`) so struct-literal callers compile unchanged. `ResourceBudget::v1()` defaults to 256 KiB SQL, 64 KiB serialized `StorageContext`, 4 MiB parameter/cell/wire limits, 256 columns, 100,000 rows, 64 MiB decoded result bytes, 1,024 batch operations, 5s connect timeout, and 15s request timeout; bounds apply per call or per `atomic` batch on a single `Connection`. `Connection::visit_rows` returns `Ok(ScanOutcome { rows, complete: false })` on visitor `Ok(false)` and `Err(DactylError)` (`AdapterErrorKind::Quota`) on budget exhaustion. `has_table` and `has_column` match `StoreSchema::table` / `table_info` visibility on SQLite and return `AdapterErrorKind::Capability` (`unsupported_schema_inspection`, `MutationOutcome::NotAttempted`) locally on Neon and Supabase.

## Compiler and consumer contract

`Cargo.toml` declares Rust 1.85. This raises the consumer toolchain requirement
and therefore needs a breaking next-0.x-minor release, while preserving every
existing public Rust method, type, feature key and wire contract. Rust 1.75 is
not supported by this proposal. Locked all-feature checks and a separately
resolved consumer are both exercised with Rust 1.85; the consumer does not
inherit Dactyl's Cargo.lock. The inactive quinn-proto dependency must resolve at
0.11.19 or later, with no HTTP/3 feature enabled.

## Bounded diagnostic snapshots

`Connection::inspect_snapshot(SnapshotLimits, callback)` requires a dedicated
read-only SQLite connection. SELECT/WITH queries share a deferred read snapshot
and budgets for VM work, duration, queries, rows, decoded bytes, cell/row bytes,
columns and SQL. `SnapshotReader::visit` reports deliberate early stop through
`ScanOutcome.complete=false`; exhaustion returns
`Quota/inspection_budget_exceeded`, never successful truncation. All exits
release statements, remove callbacks, restore native limits and roll back the
read transaction. Other adapters return `unsupported_snapshot_inspection`
without network I/O or fallback. Budgets exclude unbounded caller callback work
and cannot interrupt arbitrary blocking filesystem calls; they are not a
process-wide RSS guarantee. Existing owned `Row`/`Rows` contracts are unchanged.

## Logical cloud connector and managed Auth

`Backend::{Local,Cloud}`, `LogicalTarget`, `LogicalConnector`, and
`DatastoreRoute::for_backend` define per-workspace application selection without
process-global state or ambient environment variables. `LogicalTarget`,
`LogicalConnector`, `DEFAULT_CLOUD_ORIGIN`, `AccountOperation`, `ScmProvider`,
`ScmCredential`, `AuthenticationSecrets`, `AuthenticationStart`, and
`UserSession` are exported unconditionally across Cargo feature combinations.
`LogicalConnector` resolves either a local SQLite route or a discovered
`CloudConnector`, opens `Connection` handles via `LogicalConnector::open`, and
exposes unified start/status/code/session exchange, completion, refresh,
revocation, and account readiness methods (`Capability` error on local handles;
zero SQLite fallback on cloud failure). `CloudConnector` discovers profile v1
(`version`, `project_origin`, `publishable_key`, `schema`).
`AuthenticationSecrets` and `UserSession` serialize only for caller-controlled
private custody and redact `Debug`. Data access uses the additive native
Supabase RPC v1 route; existing service constructors preserve `/query` and
`/batch`. See `docs/cloud-connectors.md` and `docs/supabase-rpc-v1.md` for
bounded execution, `outcome_unknown` post-send write handling, and the boundary
between offline and hosted proof.

`LogicalConnector::account_request` and `CloudConnector::account_request(AccountOperation, &Value, bearer,
Option<&ScmCredential>)` select fixed `account-register`, `account-status`,
`billing-quote`, `billing-checkout`, `billing-manage` (`Manage`), or
`billing-portal` (`Portal`) POST paths. Ordinary account access passes no
SCM credential. Explicit linking accepts only validated `ScmCredential::github`
or `::gitlab`, paired with `github.com` or `gitlab.com` respectively. These opaque
credentials and optional `UserSession::provider_token` redact `Debug`; a provider
token is never automatically forwarded. HTTP `409` maps to
`AdapterErrorKind::Conflict`, untrusted JSON responses enforce
`MAX_JSON_DEPTH = 64`, and public error-code allowlisting across Propodus
(`error.code`), Supabase GoTrue v2 (`error_code`), and OAuth2 (`error`)
preserves actionable session/seat/billing/custody denials (including
`organization_seat_required`, `payment_pending`, `repository_not_authorized`,
`session_expired`, `session_revoked`, `session_not_found`, `bad_jwt`,
`refresh_token_already_used`, `custody_conflict`, and `billing_not_configured`)
while omitting remote messages and unknown codes. Post-send network or response
truncation failures on mutating/one-time calls surface `code = Some("outcome_unknown")`.

Auth completion confirms only session handoff, including an unpaid/unlinked
session. The caller persists it before setup and uses the account result's
explicit `backend_authorized` field for readiness. Dactyl forwards server-issued
project references and workspace capacity fields opaquely; billing catalog
decisions stay backend-owned. `billing_not_configured` is an allowed public code.

## Secure shared-directory SQLite recovery

RecoveryOptions remains unchanged. Linux/Android secure recovery supports plain mode/owner/group access and trusted-group/setgid directories; unsupported platforms, ACL/MAC metadata, ownership reproduction, symlinks/hardlinks, path replacement and cross-filesystem staging return typed errors before destructive mutation where applicable. Recovery archive names cannot alias active sidecars. See docs/sqlite-recovery.md for exact failure/rollback outcomes.

## Contract Principles
- Prefer explicit schemas over implicit behavior.
- Every mutating interface defines idempotency semantics.
- Every failure path maps to a typed, documented error code.

## Generated Contract Depth
Generated interface specs should include:
- API/CLI contracts with request/response schemas.
- Read/write ownership for each storage path.
- Idempotency and retry behavior for mutations.
- Typed failure classes and recovery instructions.

## API / RPC Contracts
| Interface | Method | Request Schema | Response Schema | Errors | Idempotency |
|---|---|---|---|---|---|
| `TODO` | `TODO` | `TODO` | `TODO` | `TODO` | `TODO` |

## Event Consumers
| Consumer | Event | Ordering Requirement | Retry Policy | DLQ Policy |
|---|---|---|---|---|
| `TODO` | `TODO` | `TODO` | `TODO` | `TODO` |

## Outbound Dependencies
| Dependency | Purpose | SLA | Timeout | Circuit-Breaker |
|---|---|---|---|---|
| `TODO` | `TODO` | `TODO` | `TODO` | `TODO` |

## Inbound Contracts
- Managed authentication start accepts an optional bounded `purpose` token on the synchronous and asynchronous cloud connectors. The service receives it in the versioned start request and determines the browser handoff. Existing calls omit the field. The connector continues to validate the returned handoff against the selected cloud origin.
- API / RPC entrypoints:
- CLI surfaces:
- Event/webhook consumers:
- Repository-detected surfaces: not detected yet

## Data Ownership
- Source-of-truth tables/collections:
- Cross-boundary read models:
- Consistency expectations:

## Error Taxonomy Example (not classified yet)
```rust
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("upstream timeout")]
    UpstreamTimeout,
    #[error("conflict: {0}")]
    Conflict(String),
}
```

## Failure Semantics
| Failure Class | Retry/Backoff | Client Contract | Observability |
|---|---|---|---|
| Validation | No retry | 4xx typed error | warn log + metric |
| Dependency timeout | Exponential backoff | 503 with retryable code | error log + alert |
| Conflict | Conditional retry | 409 with conflict detail | info log + metric |

## Timeout Budget
| Hop | Budget (ms) | Notes |
|---|---|---|
| Client -> Edge/API | 500 | Includes auth + routing |
| API -> Domain | 300 | Includes validation |
| Domain -> Store/Dependency | 200 | Includes retry overhead |

## Interface Versioning
- Version strategy (`v1`, date-based, semver):
- Backward-compatibility guarantees:
- Deprecation window and removal policy:

## Dactyl — API Contract (design-time note)

- Public application surface: `read`, `write_result`, `atomic(&[Operation])`, `OpenOptions { access_mode, lock_timeout }`, and `Connection::open` for an explicit route. `write` remains the affected-row compatibility wrapper.
- Adapter selection is ambient-env-driven for free functions: `DATASTORE` is `sqlite` or `neon`, `DATASTORE_ROUTE` is the SQLite path or Neon endpoint, and `DATASTORE_TOKEN` is the optional Neon authorization credential.
- `StorageContext` is a versioned opaque `{ version: u16, payload: JSON object }` envelope supplied through `Connection::open_with_context` or `Connection::open_with_options_and_context`. Dactyl validates only a non-zero version and object payload shape; Decapod/Propodus own the payload meaning.
- Parameters are always adapter-bound, never interpolated. `Parameter` covers `Null`, `Bool`, `Integer`, `Real`, `Text`, and `Blob`. Neon JSON transport encodes `Blob` as an array of bytes so remote writes can bind the same values as local SQLite.
- `Rows` owns normalized `Row` values. SQLite and Neon use the same column/value representation and typed row accessors, including explicit NULL and conversion failures.
- SQL is never interpolated or rewritten for domain meaning. The local adapter binds parameters and delegates SQL to the real SQLite connection, while Neon forwards the SQL transport request. Dactyl has no schema bootstrap, migration API, retry policy, idempotency policy, analytics, or business-intelligence behavior.
- The local route file is an ordinary SQLite database. Read/write opens create missing paths; read-only opens require an existing path. SQLite owns file format compatibility, locking, journaling, and SQL execution. Dactyl configures the busy timeout and maps native failures to stable `AdapterErrorKind` categories.
- `Connection::inspect_schema()` is the backend-neutral catalog for local SQLite. It reports tables, columns, defaults, primary/unique keys, indexes, foreign keys, delete actions, and row counts. `Row::get_blob` reads the canonical JSON byte-array row shape. Neon inspection fails as `unsupported_schema_inspection`.
- `atomic` is an opaque all-or-nothing batch with ordered results, empty-batch no-op semantics, and no nested transaction handles. Operational adapter errors expose typed categories and preserve stable remote error codes so application code does not parse backend messages. The Neon adapter maps `constraint_failed` / unique / not-null / foreign-key violation codes to `AdapterErrorKind::Constraint` and busy/locked/timeout codes to the matching contention kinds.

### Explicit SQLite maintenance contract

- `Connection::verify_integrity()` is read-only and returns `IntegrityReport`
  (`journal_mode`, `user_version`, `application_id`) only for a healthy local
  store. Malformed files and damaged indexes use the additive
  `AdapterErrorKind::Corrupt` category with stable codes; lock, unavailable,
  and filesystem failures remain distinguishable.
- `Connection::backup(destination)` is a local-only online snapshot. It
  accounts for WAL/SHM through SQLite's backup API, validates and syncs a
  temporary sibling, then atomically publishes a standalone destination.
  Existing destination paths are conflicts, so an operator never loses a
  prior backup implicitly.
- `Connection::recover_from_dump_reload(RecoveryOptions)` is an explicit
  mutating operation. The caller names a same-directory archive path and the
  journal-mode choice exposed by the typed options/result. The current
  supported mode is DELETE: logical dump/reload does not preserve source WAL,
  and Dactyl does not re-enable WAL implicitly.
- Recovery validates schema/data/metadata in a new file before moving the
  original main file and any `-wal`/`-shm` sidecars to the archive. Same-process
  sibling connections return `Conflict/open_connections`; cross-process
  quiescence remains the caller/coordinator boundary. Rename, fsync, and
  reopen failures attempt rollback and surface `recovery_rollback_failed` if
  rollback itself cannot be proven.
- Ordinary open, validation, reads, and writes never invoke recovery. The
  public surface contains no SQLite handle, raw dump text, Decapod event model,
  workspace model, or automatic repair policy. Neon returns typed capability
  errors without issuing network requests.

#### Ambient route and batch result hardening

`DATASTORE` is the sole ambient selector; `DATASTORE_ROUTE` is mandatory and
must be non-empty for both `sqlite` and `neon`. Dactyl does not silently fall
back to local SQLite when the selected route is incomplete. `DATASTORE_TOKEN`
is read only for Neon, and a blank value is treated as absent. The explicit
`Connection::open` path remains available for callers that do not want ambient
selection.

Neon `/batch` results are normalized using the corresponding caller-supplied
`OperationKind`, not by inspecting whether the response happens to contain
columns or rows. This preserves an empty remote read as `OperationResult::Rows`
and keeps write/generated-key results in `OperationResult::Write` even when a
provider includes auxiliary row data. HTTP 408/502/503/504 fallbacks map to
typed timeout/unavailable outcomes; provider error codes still take precedence.

### Storage-context transport contract

| Consumer | Request field | Local behavior | Neon behavior | Typed failures |
|---|---|---|---|---|
| Dactyl adapter | `context: { version, payload }` on `/query` and `/batch` | Ignore context; keep the local route/database boundary authoritative | Forward the envelope unchanged alongside SQL, parameters, access mode, or operations | Missing context: `authentication_required`; invalid envelope: `invalid_context` / `Protocol`; service authz codes remain typed without interpretation |

The context is optional at the connection API so existing local callers remain
compatible. A Neon operation requires a valid context and fails before network
I/O when it is absent. The public contract contains no organization, user,
repository, membership, or schema types; those semantics belong to the
Decapod and Propodus contracts. The same context is attached once to an atomic
batch, so all operations in that physical transaction share one forwarding
boundary.

Local fixtures must keep succeeding when a caller supplies unused
`org_id` / `user_id` / `repository_id` payload fields, and they must produce
the same rows, affected counts, and typed constraint errors when context is
absent. Dactyl still does not read those fields. Remote fixtures prove
forwarding plus typed `authentication_required`, `invalid_context`, and
`repository_not_authorized` outcomes. Live Propodus membership lookup is
outside this contract.

### Backend-neutral fixture suite

`tests/storage_fixtures.rs` is the reusable operation matrix. Each case is a
schema-generic driver behavior, not a Decapod TODO/lease/governance policy.
Local SQLite is the required offline backend. The Neon executing mock is the
offline remote backend. `DACTYL_LIVE_PROPODUS_ROUTE` may exist later; an unset
or unused live target must be reported as `unavailable`, never as a green pass.

### Multi-backend boundary

SQLite and Neon are the current supported application stores. Any future
backend must preserve the same read/write, access-mode, atomic-batch, result,
and typed-error contract; adding database administration or business-
intelligence features is out of scope. Propodus resource-route translation and
live cloud deployment proof remain service-side concerns.

<!-- decapod:capability-overlay:public-api:start -->

Generated capability obligations: `public-api` is declared for this project. These are decisions and proof requirements, not claims of implemented behavior. Resolve each against project source and tests; record unsupported or non-applicable mechanisms explicitly.

## Public API Capability Overlay

### API Contract Requirements
- All public endpoints MUST define explicit request/response schemas
- Versioning strategy MUST be documented (URL path or header-based)
- All public endpoints MUST implement idempotency for mutating operations
- Rate limiting and pagination MUST be implemented for list endpoints

### Compatibility Guarantees
- Backward-compatible changes ONLY within a version
- Breaking changes require new version (v1, v2, etc.)
- Deprecation and removal policy MUST be selected for this project and proven against its consumers

### Security Requirements
- All public endpoints MUST implement authentication
- Abuse-control enforcement point MUST be a documented project decision
- Input validation MUST reject malformed requests with typed errors
<!-- decapod:capability-overlay:public-api:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CLI/RPC/protocol surfaces (1): `src/lib.rs`
- Manifest authority path: `.decapod/managed/.manifest.json`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `9616984a8b99f66464eff28ad4f786626912b559cc749f940d951d314620815e`
- Significant implementation surfaces: `.github/` (4 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `contracts/` (2 files), `examples/` (1 files), `src/` (27 files), `tests/` (46 files), `tools/` (9 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Supabase HTTP contract (issue 91)

The `supabase` Cargo feature adds `Datastore::Supabase` and
`DatastoreRoute::supabase(endpoint, bearer)`. `DATASTORE=supabase` selects the
same route with `DATASTORE_ROUTE` and `DATASTORE_TOKEN`. `DatastoreTransport`
reports Local or Http without specifying an HTTP hosting company. No SQL call
accepts a provider override. The existing versioned StorageContext is forwarded
unchanged; it does not grant tenant authority. The service owns authorization.

The endpoint exposes `/query` and `/batch` with the existing JSON scalar and
byte-array parameter profile, ordered results, explicit affected counts and
explicit generated keys. SQLite-only catalog/maintenance operations fail with
capability errors. SQL compatibility and physical commit/rollback require actual
PostgreSQL service evidence, not an HTTP mock executing SQLite.

## Native read-only batch boundary

The additive native dactyl_read_batch_v1 endpoint preserves the version1 ordered batch envelope and explicit read_only mode. Write batches keep dactyl_batch_v1 and legacy routes are unchanged. No fallback is introduced for an unavailable receiver.

## Authenticated opaque control calls (issue 123)

`LogicalConnector::control_request(function, &Value, Option<&str>, OperationKind,
ResourceBudget)` is available across feature combinations; a local connector
returns Capability without opening a database. With `supabase`,
`CloudConnector::control_request` exposes the same call. It POSTs a single
`{request: value}` argument to `/rest/v1/rpc/<identifier>` using the trusted
discovered profile, current managed bearer, native schema headers and contract
version. There is no caller-supplied per-call origin/schema or StorageContext.

The operation kind explicitly declares side effects for loss classification.
Read does not enforce a PostgreSQL read-only transaction. Unknown effects and
Propodus evaluation audit writes require Write. Returned application JSON is
opaque, including successful HTTP responses carrying denial decisions.
Missing/invalid bearers fail before dispatch; remote Auth/permission/schema/rate
errors preserve typed semantics and known public codes. Unusable mutation
acknowledgements preserve their error kind with outcome_unknown and Uncertain.
Wire limits and deadlines apply; SQL and datastore-row budgets do not.
`docs/control-rpc.md` specifies consumer migration from published 0.16.1, which
lacks this seam. The eventual registry version and native/hosted authorization
proof require independent release/deployment evidence.

## Version-one numeric compatibility

The numeric request fixture carries the released v1 digest beside an exact payload JSON sample. It covers narrow and wide integers, fractions, integral floats, exponents, signed zero, and nested Unicode data.

## Structured numeric receipt payload version two

The encode_receipt_numeric_payload_v2 and decode_receipt_numeric_payload_v2 functions exchange an object with version 2, json and numbers. Every numeric leaf in json is unsigned zero. Consume one word per leaf in array order and UTF-8 byte order of object keys. A u word holds canonical unsigned decimal, an i word holds canonical strictly negative decimal, and an f word holds exactly sixteen lowercase hexadecimal digits of finite IEEE 754 binary64 bits. The calling protocol owns raw JSON admission, version negotiation and digest selection.

## Exact numeric receipt profile

Convert the append request with into_exact_numeric_profile. A CloudConnector selects with_exact_numeric_receipts for a deployment qualified for that profile. Legacy requests retain their original body. Local SQLite preserves explicit numeric receipts in the established append-only chain.
