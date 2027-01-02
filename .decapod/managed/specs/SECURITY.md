# Security

## Local open-weight CI assistance boundary, secret redaction, and non-delegation controls (issue #230)

- **Zero model dependency in verification & release authority (`docs/ci-model-boundary-inventory.md`, `docs/trust-and-egress-inventory.md`)**: Confirms 0 model calls across `src/`, `tools/proof/check.py`, `tools/release/*`, and `.github/workflows/{rust-contract,decapod-validate,release,pages}.yml`. Optional local failure triage (`tools/proof/local_ci_assist.py`) always emits `grants_verification_authority = false` and never mutates reports, verdicts, receipts, or admission gates.
- **No third-party egress, no redirects, and no ambient cloud credential transmission (`tools/proof/local_ci_assist.py`)**: `--mode assist` fails closed (`exit 2`) without explicit `--authorize-local-assist` + `--authorized-by`, rejects non-HTTP schemes, URL userinfo, non-loopback hosts (including suffix tricks and `0.0.0.0`), and `:cloud` model tags before creating any socket, uses `http.client.HTTPConnection` directly (ignoring proxy environment variables and refusing HTTP `3xx` redirects fail-closed with `redirect_refused`), and never reads or sends ambient provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `HF_TOKEN`, etc.) or outbound `Authorization` headers.
- **Pre-truncation secret-canary redaction & false-acceptance guard (`tools/proof/local_ci_assist.py`, `tools/proof/test_local_ci_assist.py`)**: Recursively scrubs PEM private key blocks, URL userinfo, `Bearer`/`Basic`/`DPoP` tokens, GitHub (`ghp_`/`ghs_`/`github_pat_`), `sk-`, `hf_`, `sb_secret_`, `AKIA`, and `*_TOKEN`/`*_KEY`/`*_SECRET`/`*_PASSWORD` values across raw strings and sensitive fields before UTF-8 byte truncation and before loopback dispatch, recording `redactions_applied` without leaking secret bytes. Pass/approval/override claims emitted on a failing deterministic report trigger `false_acceptance_attempt = true` (`failure_class = "false_acceptance_attempt"`, `assist_status = "rejected_false_acceptance"`) while preserving `effective_verdict = "failed"` and exit code `1`.

## GitHub Actions SHA pinning, least-privilege tokens, and two-stage plugin CI isolation

- **Full-commit SHA pinning & minimal workflow permissions (`.github/workflows/{release,rust-contract,decapod-validate,pages}.yml`, `tools/release/test_release_workflows.py`)**: All 14 third-party `uses:` references across the repository's GitHub Actions workflows are pinned to immutable 40-character commit SHAs (with annotated tags dereferenced to commit objects). `release.yml` sets top-level `permissions: {}` with job-scoped minimal `contents: read` on `release-publish` (release automation and cascade dispatch use scoped GitHub App tokens), and `decapod-validate.yml` enforces `permissions: { contents: read }`.
- **Two-stage plugin CI isolation regression suite (`tools/release/test_plugin_ci_isolation_1093.py`)**: Verifies that untrusted Stage 1 build/conformance jobs stay confined to read-only permissions, SHA-pinned actions and dependency locks, isolated caches, and zero signing/deployment/customer/billing secrets; proves Stage 1 outputs cannot self-authorize Stage 2 signing or publication; checks fail-closed rejection on single-input mutations and missing/cancelled/stale/withdrawn runs across two platform targets; and audits live repository workflows for zero unpinned mutable action tags.

## Private Memoria Sidecar Custody & Zero-SQLite Repository Boundary (issue #215)

- **Private-only remote enforcement (`.decapod/config.toml`)**: `[state].private_only = true` binds repository control-plane sync strictly to the private sibling repository `DecapodLabs/dactyl.decapod` (verified `isPrivate: true`, `visibility: "PRIVATE"`), ensuring internal task queues, agent leases, operational telemetry, and governance exports never publish to the public `DecapodLabs/dactyl` repository.
- **Zero-SQLite-in-Git & Plane 4 host isolation (`.gitignore`)**: Active `.decapod/data/decapod.db` is retired, while `.decapod/data/decapod.db.pre-v1-backup` (SHA-256 `924be579251a2bd01ca954b9db9a73a581acedd369a1d94a4fc802354fb8ae07`), `.decapod/data/witnesses.db` (Plane 4 host-local witness store), and `.decapod/memoria/.local` remain strictly gitignored and excluded from commits in both `DecapodLabs/dactyl` and `DecapodLabs/dactyl.decapod`.
- **Unchanged crate security boundary**: `dactyl-db` Rust source, Cargo dependencies, `tests/trust_and_egress.rs` zero-egress invariants, and `tools/proof/Containerfile` (`v0.204.0-debian`) remain unchanged.

## Publication integrity and uncertainty

A duplicate or extra ref in a receipt makes the outcome uncertain. Each requested update needs its own matching target. An explicit predecessor generation requires its checked successor. A creation with no predecessor can return any positive generation because the name may have been deleted earlier. Malformed receipts require independent reconciliation with the original operation identity. A preflight rejection never authorizes a retry with broader access.

## Local SQLite monotonic custody-generation fencing against stale-worker appends (issue #208)

- **Fail-closed stale-generation refusal inside `BEGIN IMMEDIATE` (`src/adapter/sqlite/receipts.rs`)**: Local SQLite `append_action_receipt` queries `MAX(expected_custody_generation)` for the target `stream_id` inside the write lock (`max_observed_custody_generation`), rejecting both negative/corrupt stored generations (`AdapterErrorKind::Corrupt` / `"outcome_integrity_failed"`) and any fresh-nonce append with `expected_custody_generation < max_observed` or `None` on an already-fenced stream (`AdapterErrorKind::Conflict` / `"custody_conflict"`, rolled back cleanly with zero rows mutated).
- **Idempotency preservation without downgrade bypass (`tests/action_receipt_transport_163.rs`)**: Already-committed idempotency keys still return `DuplicateIdempotent` strictly when `request_digest` matches verbatim, while concurrent stale workers holding superseded custody generations are deterministically rejected with zero hash-chain pollution.

## Fail-closed cross-tenant readback, check-run integrity, and uncertainty boundaries

- **Cross-tenant & tampered-payload readback prevention (`src/observation.rs`, `tests/evidence_integrity_audit.rs`)**: Enforces `organization_id`, `project_id`, `tree_sha`, and SHA-256 `payload`-vs-`content_digest` parity on every observation publish receipt and readback path, plus denominator consistency on `Latest` readbacks so partial or cross-tenant responses cannot pass as valid.
- **Anti-spoofing & timeout preservation (`src/forge_observation.rs`, `src/runner_cleanup.rs`, `src/action_receipt.rs`, `src/cleanup_receipt.rs`, `src/adapter/neon/mod.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: Blocks null/missing `base.repo` anti-spoofing bypasses, mismatched `base_ref`/`head_ref`, truncated check-run denominators, silently swallowed `/check-runs` timeouts/5xx errors, tampered `effect_digest` on forge receipt envelopes, whitespace-only evidence references, container daemon/context `"not found"` coercion into verified absence, and post-send `500`/`503` or tampered-receipt-response misclassification as rolled back instead of `MutationOutcome::Uncertain`.

## First-party origin cutover, header/JSON denial agreement, MFA secret redaction, and zero-SQLite invariants (issue #165)

- **Origin pinning & zero legacy/SQLite fallback (`src/connector.rs`, `src/cloud.rs`, `tests/cloud_origin_enrollment_165.rs`)**: `DEFAULT_CLOUD_ORIGIN` binds directly to `https://api.decapodlabs.ai`. `CloudConnector::discover_with_metadata*` rejects legacy `goyxpcmxetztjlrrcwew.supabase.co` `project_origin` advertisements, refuses HTTP `3xx` redirects, and never creates or falls back to local SQLite files across discovery failures, unactivated repositories, stale/foreign/revoked sessions, or unsupported backends.
- **Fail-closed header-vs-JSON agreement (`src/http_pool.rs`)**: Any disagreement between `Decapod-Cloud-Error-Code` / `Decapod-Cloud-Reason-Code` headers, JSON `provenance.reason_code`, and non-2xx JSON error envelope codes — or between `Decapod-Cloud-Attempt-Id` / `Decapod-Cloud-Operation-Id` headers and JSON `operation_id` / `provenance.attempt_id` — fails closed with `AdapterErrorKind::Protocol` (`provenance_conflict`) rather than silently trusting one side, while preserving the caller's `operation_id` for read-only reconciliation.
- **MFA secret custody & anti-replay (`src/connector.rs`, `src/cloud.rs`)**: `MfaTotpEnrollment`, `MfaChallenge`, and `MfaFactorSummary` redact factor IDs, challenge IDs, TOTP setup keys (`secret`), `otpauth://` URIs, and QR payloads in `Debug`. `verify_mfa_challenge*` validates 6–12 ASCII digits locally without echoing invalid codes, rejects `dpc_at_` device tokens locally before dispatch (`RequestAuthPolicy::human_bearer()`), never auto-replays rejected/expired verifications, and marks post-send transport drops `MutationOutcome::Uncertain` (`OperationalAction::Reconcile`) so callers reconcile via `list_mfa_factors*` before retrying with a fresh explicit `challenge_mfa_factor*`.
- **Non-escalation of transient outages (`src/error.rs`)**: `OperationalDisposition::enrollment_diagnostic` strictly excludes `TransientUnavailable`, `StaleStateRequiresFreshRead`, `UncertainOutcome`, and `AdapterErrorKind::Authentication`, preventing temporary `429`/`503` service transitions or revoked/expired sessions from triggering redundant enrollment or re-authentication loops.

## First-party fail-closed DPoP enforcement and retry anti-downgrade (issue #167)

- **Fail-closed first-party API origin policy (`src/connector.rs`, `src/supabase_rpc.rs`, `src/adapter/supabase.rs`, `src/cloud.rs`)**: `is_first_party_cloud_origin` matches `FIRST_PARTY_CLOUD_ORIGIN` (`https://api.decapodlabs.ai`, case-insensitive host, optional default `:443`, rejecting spoofed suffixes, userinfo, non-HTTPS, and non-443 ports). `SupabaseRpcConfig::requires_request_proof()`, `CloudConnector::requires_request_proof()`, and `LogicalConnector::requires_request_proof()` return `true` automatically on `FIRST_PARTY_CLOUD_ORIGIN` and whenever `.with_strict_request_proof()` is explicitly opted in (and always `false` on local SQLite connectors). When active, every protected route — `DatastoreRoute::supabase_rpc` and raw `DatastoreRoute::supabase` data calls, `control_request*`, `reconcile_operation*`, `append_action_receipt*` / `reconcile_action_receipt*` / `stream_action_receipts*`, all 21 `AccountOperation`s, and `revoke_session*` — fails closed at local preflight (`AdapterErrorKind::Authentication`, code `"device_proof_required"`, `MutationOutcome::NotAttempted`, `OperationalAction::Stop`, zero TCP traffic) if no `RequestProofSigner` is configured or the signer returns `RequestProof::bearer()`. Unauthenticated bootstrap/discovery/OAuth token-exchange routes (`discover*`, `start_authentication*`, `authentication_status*`, `exchange_authentication_code*`, `exchange_session*`, `refresh_session*`) remain compatible without requiring a DPoP signer so login/onboarding availability is preserved.
- **No Bearer downgrade on retries & remote `device_proof_required` preservation (`src/http_pool.rs`, `tests/first_party_dpop_167.rs`)**: `re_sign_auth_for_retry` rejects any signer attempt to return `RequestProof::bearer()` (`next_dpop.is_none()`) during a bounded transient read retry of a DPoP-authenticated request (`AdapterErrorKind::Authentication`, `"device_proof_required"`, zero Bearer retry emitted). `allowlisted_cloud_code` and `cloud_error_kind_for_code` allowlist remote `"device_proof_required"` as `AdapterErrorKind::Authentication` alongside `"unsupported_request_proof"` (`Capability`) and `"invalid_request_binding"` (`Protocol`), preserving redaction of bearer tokens, proofs, and synthetic model-provider credential canaries. Live hosted Propodus enforcement and released Decapod CLI/RPC consumer acceptance remain outside offline loopback fixture proof.

## Preserved SQLite recovery MAC/ACL refusal and non-skippable negative custody gate (issue #189)

- **Unchanged fail-closed extended-metadata guard (`src/adapter/sqlite/recovery.rs`)**: `is_unsupported_extended_attribute` and `reject_extended_metadata` unconditionally refuse `security.*` (`security.selinux`, `security.capability`, `security.ima`, `security.apparmor`), `trusted.*`, file `system.posix_acl_access`, directory `system.posix_acl_default`, other `system.*` attributes, and `ERANGE` xattr lists with `AdapterErrorKind::Capability` / `"recovery_metadata_unsupported"`. Unrelated `user.*` attributes and unchanged parent directory `system.posix_acl_access` remain permitted.
- **No silent negative-gate skips (`src/adapter/sqlite/recovery/tests.rs`, `tests/sqlite_maintenance.rs`)**: `extended_acl_is_rejected_without_changing_original_or_directory` no longer skips on `Errno::OPNOTSUPP`; missing POSIX ACL support or pre-existing kernel security labels fail explicitly as `EXECUTOR_INCOMPATIBLE` after verifying that production `recover()` refuses labeled fixtures without mutating the source file or creating archive/staging entries. `extended_metadata_policy_refuses_security_trusted_and_acl_xattrs` directly asserts the attribute-refusal predicate across all MAC, trusted, ACL, and user xattr classes.

## Forge anti-spoofing, strict cleanup containment, and reclaim-truth invariants (issue #164)

- **Forge observation anti-spoofing & secret custody (`src/forge_observation.rs`, `docs/trust-and-egress-inventory.md`)**: `PullRequestObservation::from_unverified_hint` always produces `Unknown(UnverifiedInput)` and `validate()` rejects any unauthenticated non-`Unknown` state or `alternate_merge_paths_blocked_proven == true`. `ForgeObservationClient` reuses `SharedHttpClient` (`redirect::Policy::none()`, `retry::never()`), refuses `301`/`307`/`308` moves without following `Location` headers, pins repository identity (`full_name` and optional `repo_id`) and `expected_candidate_sha`, flags same-name check collisions (`same_name_collision`), validates `304 Not Modified` strictly against matching cached ETag/identity/digest (`StaleCache` otherwise), marks `Authorization` headers `set_sensitive(true)`, and redacts credentials and origins in `Debug` and JSON.
- **Fail-closed resource containment & zero destructive scope expansion (`src/runner_cleanup.rs`, `src/cleanup_receipt.rs`)**: `LocalScratchDriver` refuses relative paths, `..` traversal, symlinked path components or sidecars, Unix filesystem mount crossings (`dev()`), `.git` paths or subtrees, durable evidence (`RetentionClass::DurableEvidence`), non-exclusive `ResourceOwnerScope`, missing/mismatched `.dactyl-ownership.json` sidecars, and `.dactyl-active.lock` files. Container drivers verify every `org.dactyl.*` label, enforce exact Podman rootless-UID vs. rootful store matching, verify container stop before deletion, pass `--volumes=false`, never delete named/shared/external volumes, never invoke global prunes, and never reset VMs or unlink sparse VM disk images. `CleanupEffectReceipt::validate()` and `from_action_receipt_envelope()` reject guest-trim claims carrying `host_reclaimed_bytes`, unverified completions without independent post-readback, and `#163` status laundering.

## Closed billing error allowlist, redaction, and safe `ResourceLimits` uncertainty (`bugs_01m8yews0bqmxa23`)

- **Closed static allowlist with message/secret stripping (`src/http_pool.rs`, `src/cloud.rs`)**: Extending `allowlisted_cloud_code` with the 24 Propodus billing, merchant-firewall (`merchant_not_ready`, `merchant_identity_mismatch`, `statement_descriptor_invalid`, `product_isolation_violation`), and `obsolete_bootstrap_workspace` codes preserves Dactyl's closed `&'static str` allowlist boundary. Unknown wire codes continue to be stripped (`None`), raw remote error messages and bearer credentials remain scrubbed from `Display`/`Debug`/`CloudResponseMetadata`, and malformed upstream billing responses (`billing_response_invalid`) map to non-retryable `AdapterErrorKind::Protocol` (`FailureOrigin::MalformedResponse`).
- **Fail-closed mutation uncertainty on `ResourceLimits` (`src/connector.rs`, `src/cloud.rs`)**: Reclassifying `AccountOperation::ResourceLimits` as mutating prevents callers from blindly replaying ambiguous `/resource-limits` limit/overage mutations after socket loss or bare `5xx` responses (`MutationOutcome::Uncertain` + `outcome_unknown`), while keeping human-Bearer preflight isolation (`requires_human_bearer() == true`) intact.

## Action receipt integrity, anti-laundering, and zero-fallback invariants (issue #163)

- **Tamper-evident replay & status anti-laundering (`src/action_receipt.rs`, `src/adapter/sqlite/receipts.rs`, `src/adapter/supabase.rs`, `src/cloud.rs`)**: Every append binds all 14 request fields (including `source_custody`, `policy_decision_ref`, `input_digest`, `effect_digest`, `status`, `expected_custody_generation`, and canonicalized `payload`) into `request_digest`, preventing a mutated request or mixed-epoch/wrong-custody replay from reusing `(stream_id, action_nonce, attempt_id)` (`IdempotencyConflict`). Client-side response verification rejects any server attempt to alter `status` (e.g., upgrading `OutcomeUnknown` to `Completed`), break `prev_chain_hash` linkage, omit/reorder sequences, or return oversized/malformed payloads.
- **Zero-egress SQLite & zero-fallback Cloud isolation**: Pure-Rust SHA-256 in `src/action_receipt.rs` keeps `default` and `sqlite` features free of optional crypto/HTTP crates (`tests/trust_and_egress.rs`). Cloud receipt errors, dropped acks, and `409 custody_conflict` responses never touch or create local SQLite files, and Dactyl never infers authorization or executes arbitrary commands from receipt payloads.

## Request integrity and device key custody

The signer receives bounded digests and retains custody of the device key.
Dactyl preserves existing token and nonce redaction and keeps raw query and
body contents out of the integrity inputs and their debug output.
Only the fixed request proof refusal codes are exposed. The server's
diagnostic text stays outside connector errors and debug output.

## Least-privilege local database maintenance opt-in (Decapod #1568)

- **Narrow capability boundary (`.decapod/config.toml`)**: `[governance.db_maintenance]` sets `enabled = true` exclusively for the six non-destructive/bounded capabilities (`db.inspect`, `db.verify`, `db.lock.diagnose`, `db.lock.retry`, `db.lock.release_own`, `db.backup`) while omitting `db.recover`. Policy resolution remains anchored to the accepted canonical base branch so unmerged worktrees cannot self-elevate maintenance permissions, and no raw SQL, vacuum, or restore surfaces are enabled.

## Permanent trust & zero-egress gate and advisory remediation (issue #1944, RUSTSEC-2026-0538, RUSTSEC-2026-0592)

- **Trust & egress inventory (`docs/trust-and-egress-inventory.md`, `tests/trust_and_egress.rs`)**: Documents every optional remote backend (`neon`, `supabase`), local SQLite zero-egress guarantees (zero sockets, zero ambient `SUPABASE_*`/`DATABASE_URL`/home auth-file reads), allowed origins, fail-closed HTTPS/literal-loopback validation, redirect/origin checks, credential isolation, no identity fingerprinting, and exhaustive `src/` callsite coverage verified in CI.
- **Advisory remediation (`Cargo.toml`, `Cargo.lock`, `.github/workflows/rust-contract.yml`)**: Requires `quinn-udp >=0.5.16, <0.6` (`RUSTSEC-2026-0538`, inactive HTTP/3 under `[target.'cfg(any())'.dependencies]`) and `url >=2.5.9, <3` (`RUSTSEC-2026-0592`) while retaining `rustix = "1.1.6"` and `quinn-proto >=0.11.19`. `cargo audit` passes with 0 vulnerabilities and runs in CI (`Rust Contract`).

## Cross-layer fault barrier, post-effect retry guard, and cutover origin security (issues #143, #138)

- **No post-effect DPoP replay, `error.recovery` uncertainty guard, & consistent DPoP/revocation classification (`src/http_pool.rs`, `src/cloud.rs`, `src/adapter/supabase.rs`)**: `can_retry_dpop_nonce` prevents `401 use_dpop_nonce` retry whenever `MutationOutcome::Uncertain`, `EffectStatus::{Uncertain, CommittedObserved}` provenance, or `error.recovery` (`OutcomeUnknown` / `ExecutionPhase::AfterSend`) is present; `parse_error_recovery` validates `version == 1`, bounds string lengths/characters and `retry_after_seconds <= 3600`, ignores cross-origin `error.recovery`, and redacts `attempt_ref` in `Debug`; `error_kind_for_cloud_status_and_code` maps DPoP mismatch and device/session revocation codes (such as `dpop_htu_mismatch`, `device_revoked`, `session_revoked`) to `AdapterErrorKind::Authentication` even on `403` responses without leaking bearers or DPoP proofs.
- **Origin cutover fail-closed invariants (`#138`, `tests/transport_fault_reconciliation_143.rs`)**: Stale cross-origin `DeploymentProfile` responses (`supabase.co` <-> `api.decapodlabs.ai`), DPoP `htu` host/path mismatches, and `307`/`308` cutover redirects fail closed without following redirects, forwarding credentials, or falling back to local SQLite, while mid-flight policy-generation revocations (`grant_revoked`) produce zero unauthorized commits and correlate persisted `request_id`/`attempt_id`/`policy_generation` state via separate readback.

## Read-path mutation prevention, integer bounds, and release-skew fail-closed enforcement (issues #145, #146)

- **SQLite read-path write-escape guard (`#145`, `src/adapter/sqlite/mod.rs`)**: `visit_rows_budgeted` checks `sqlite3_stmt_readonly` before stepping any prepared statement, blocking mutating SQL (`INSERT`/`UPDATE`/`DELETE`/`WITH ... INSERT`/mutating `PRAGMA`) on `read`, `visit_rows`, and `OperationKind::Read` batches even when opened in `AccessMode::ReadWrite` (`AdapterErrorKind::ReadOnly`, `"read_only"`). `check_parameters` rejects non-finite `Parameter::Real` values before transaction start (`"unsupported_value"`).
- **Integer wrap-around and skew refusal (`#146`, `src/rows.rs`, `docs/wire-compatibility-matrix.md`)**: `Parameter::deserialize` rejects JSON `u64 > i64::MAX` via `i64::try_from` instead of wrapping to negative `i64`. `tests/wire_compatibility.rs` proves fail-closed refusal across downgraded (`version: 0`) or unsupported (`version: 2`) discovery, provenance, context, and resource-budget contracts, unknown enums, stale cross-origin discovery, and `https://api.decapodlabs.ai` DPoP `htu` pinning.

## Staged custom origin isolation and path-segment validation (issue #138)

- **No premature origin cutover & strict origin pinning (`#138`)**: `DEFAULT_CLOUD_ORIGIN` stays on `"https://goyxpcmxetztjlrrcwew.supabase.co"` until live custom-domain TLS/OAuth/discovery activation is independently proven. Opt-in `FIRST_PARTY_CLOUD_ORIGIN` (`"https://api.decapodlabs.ai"`) redacts in `LogicalTarget` `Debug` output, refuses cross-origin `project_origin` discovery responses and `308`/`307` redirects without leaking credentials, pins DPoP `htu` signing strictly to the selected origin, refuses undeployed `/auth` or cross-origin `browser_url` handoffs in `validate_start`, and validates `org`/`repo` segments in `canonical_repository_url` against path traversal, slashes, queries, fragments, and percent-encoding.

## Transport concurrency bounds, origin/auth-bound effect provenance, and human-Bearer boundary (issues #134, #140)

- **FD exhaustion & runtime starvation guard (`#134`)**: `SharedHttpClient` bounds both per-budget and global (`64`) in-flight requests, bounds live pools (`64`) and per-pool async runtime caches (`16`), runs `reqwest::Client` directly inside Tokio async callers, and uses plain worker offload exclusively when sync methods are invoked from an active Tokio runtime.
- **Strict origin/auth/scope binding & partial-response fail-closed (`#140`)**: `bind_response_provenance` rejects redirects (`300..400`), cross-origin endpoints (`origin_bound = false`), header/JSON envelope conflicts (`provenance_conflict`), unknown provenance contract versions (`unsupported_provenance_version`), swapped `attempt_id` / `operation_kind` / `scope_ref` / `auth_scheme` claims, and truncated/malformed `2xx` bodies (overriding forged header-only `committed_observed` receipts with `EffectProvenance::transport_fault` / `EffectStatus::Uncertain`). `OperationAttempt`, `EffectProvenance`, `ReconciliationObservation`, and `CloudResponseMetadata` redact credentials, proofs, origins, request/decision/scope IDs, and SHA-256 request digests from `Debug` and `Display`.
- **Human-Bearer preflight & gateway endpoint isolation**: `CloudConnector` rejects `dpc_at_` device session tokens and empty/invalid bearer inputs locally in `prepare_cloud_request` (`MutationOutcome::NotAttempted`, `EffectStatus::NotAttempted`, `LocalPreflight`, full redaction) for all operations where `AccountOperation::requires_human_bearer()` holds (including `RepositoryEnroll`, `ResourceLimits`, `OrgAdmins`, `OrgRecovery`, `PolicyTemplates`, and `OrgUpgrades`), while under `.with_device_gateway()` those endpoints transmit only `Authorization: Bearer <token>` and strip `DPoP` proofs.

## Wave 2 gateway auth isolation, bounded nonce retry, and injection hardening (issues #132, #133, #136, #138, #139)

- **Endpoint auth separation**: Under `.with_device_gateway()`, user-JWT management endpoints (`Register`, `Status`, `Quote`, `Checkout`, `Manage`, `Portal`, `BillingOveragePolicy`, `DeviceChallenge`, `DeviceKeys`, `DeviceSessions`, `DeviceStepUp`) strip `proof_signer` so they never transmit `Authorization: DPoP`; `DeviceEnroll` and `DeviceSession` require both `Authorization: Bearer <user-jwt>` and `DPoP: <proof>` (`managed_bearer_proof = true`); `DeviceRefresh`, `cloud-control`, `cloud-query`, and `cloud-batch` fail closed preflight (`device_proof_required`, `MutationOutcome::NotAttempted`) when no `DPoP` proof is supplied.
- **Bounded challenge retry and header hardening**: `validate_dpop_nonce` rejects `"` and `\` alongside whitespace/control bytes, and `extract_response_metadata` rejects multiple `DPoP-Nonce` headers. `with_dpop_nonce_retry` retries pre-execution HTTP `401` `use_dpop_nonce` challenges at most once per logical call, never retries if `RequestProofSigner` switches to `AuthScheme::Bearer`, never follows `3xx` redirects, and never retries post-dispatch `outcome_unknown` failures on mutating calls.
- **Tenant boundary and redaction**: Multiple organizations and repositories sharing a single origin keep opaque `StorageContext`, tokens, proofs, nonces, `Retry-After` (redacted in `CloudResponseMetadata` `Debug` via `has_retry_after`), and remote messages isolated and scrubbed across pooled requests and error surfaces; `404` `project_not_found` fails closed without legacy function fallback.

## RFC 9449 DPoP transport and redaction boundary (issues #127, #128)

`RequestProofSigner` keeps all private key generation, OS keystore custody, and signing operations outside Dactyl. Dactyl validates `RequestProof::dpop` tokens and `DPoP-Nonce` headers for ASCII-graphic safety and length bounds (`<= 16384` / `<= 1024` bytes) before dispatch (`MutationOutcome::NotAttempted`), sends proofs only over verified HTTPS or literal loopback HTTP origins with `redirect::Policy::none()` and `retry::never()`, and redacts tokens, proofs, nonces, origins, `Decapod-Cloud-*` values, and raw remote error messages from all `Debug` and `DactylError` outputs.

## Bounded resource envelopes and redacted remote transport (issue 101)

`src/budget.rs` enforces preflight bounds on SQL, `StorageContext`, bound parameters, batch length, and serialized JSON request bytes (`BoundedVecWriter`) before local statement preparation or network transmission, preventing oversized outbound buffers. Inbound Neon and Supabase HTTP bodies are read in fixed chunks (`read_bounded_body`) up to `max_wire_bytes + 1` without trusting peer `Content-Length` headers, checked against `MAX_JSON_DEPTH = 64`, and charged against `DecodedResultTracker` (including `32x` BLOB array amplification with checked `u64` arithmetic) before `Row` materialization. Both Neon and Supabase disable HTTP redirects and automatic retries, redact transport/server error text, reject `has_table` / `has_column` locally without issuing ad-hoc catalog SQL, and surface post-send mutating failures as `MutationOutcome::Uncertain` so callers do not treat ambiguous remote writes as rolled back.

## Patched inactive dependency graph

The manifest no longer constrains quinn-proto to the vulnerable pre-0.11.10
range. It requires >=0.11.19, covering the published RustSec Quinn remediation
without an advisory ignore or inactive-package exemption. HTTP/3 remains
disabled, so this is a resolution and consumer-audit correction rather than a
claim of observed runtime exposure. `tools/proof/check.py` verifies the floor in
both the repository and clean-consumer locks. These targeted guards do not
constitute a complete advisory audit. Rust/Cargo 1.85 replaces the old 1.75 floor
because the patched graph contains Edition 2024 manifests; no transport, token,
identity, authorization or secret-custody behavior changes.

## Diagnostic read boundary

Snapshot inspection accepts only SELECT/WITH and rechecks native statement
read-only status. It rejects preparation-time PRAGMA and enforces scoped native
and result budgets. Callers own authorization, redaction and bounded callback
work. No raw handle, credential, automatic maintenance or remote fallback is
exposed.

## Cloud connector and managed-auth credentials

`src/connector.rs` and `src/cloud.rs` keep credential-bearing types
(`AuthenticationSecrets`, `UserSession`, `ScmCredential`) private-custody-only
with redacted `Debug` implementations across every Cargo feature combination, and
never fall back to local SQLite when cloud profile discovery or `supabase`
feature compilation fails. `src/cloud.rs` discovers only public profile metadata
before sending credentials. The selected HTTPS origin is trusted configuration;
profile-origin mismatches, redirects, secret/service-role keys and invalid
schemas fail before native RPC construction. Literal loopback HTTP exists only
for disposable tests. Access bearers accompany data calls, account readiness
requests (`Register`, `Status`, `Quote`, `Checkout`, `Manage`, `Portal`), and
authenticated completion; refresh tokens and PKCE verifiers are sent only to
fixed managed Auth paths on that same origin. Dactyl stores no durable sessions
and does not open the browser. Untrusted HTTP JSON bodies enforce bounded 16 KiB
size and `MAX_JSON_DEPTH = 64` recursion limits, and post-send failures on
one-time exchange, rotation, revocation, or mutating account calls return
`outcome_unknown` so callers never replay ambiguous state transitions. Propodus-managed
Auth/RLS/grants enforce identity and permissions; caller context and local agent
labels cannot elevate cloud authority.

Normal account and data access depend on the Supabase user session, paid-seat
assignment and backend tenant/project isolation. Optional explicit SCM linking
adds X-SCM-Token, X-SCM-Provider and X-SCM-Host only to the account channel, with
fixed GitHub/GitLab hosts; it never supplies ordinary data authority. Dactyl does
not infer this channel from a sign-in provider token. Redirects and automatic
retries are disabled for auth, discovery and account requests. Only allowlisted
public Propodus, GoTrue (`error_code`), and OAuth2 (`error`) denial codes appear
in errors; remote messages and credentials do not.

## Secure shared-directory SQLite recovery

Private staging and creation-time modes protect rebuilt data under permissive umasks. Activation restores existing permission bits only after validation. Source access ACLs, inherited default ACLs and MAC/system access labels fail closed rather than being silently replaced; unrelated user attributes and unchanged parent POSIX access ACLs are permitted. Original/archive metadata remains untouched. Callers must quiesce filesystem name/content/metadata writers from connection open; inode checks are detection boundaries, not protection against arbitrary malicious concurrent directory writers.

## Threat Model
```mermaid
flowchart LR
   U[User/Client] --> A[Application Boundary]
   A --> D[(Data Stores)]
   A --> X[External Dependencies]
   I[Identity Provider] --> A
   A --> L[Audit Logs]
```

## STRIDE Table
| Threat | Surface | Mitigation | Verification |
|---|---|---|---|
| Spoofing | Auth boundary | strong auth + token validation | auth tests |
| Tampering | State mutation APIs | integrity checks + RBAC | integration tests |
| Repudiation | Critical actions | immutable audit logs | log review |
| Information disclosure | Data at rest/in transit | encryption + classification | security scans |
| Denial of service | Hot paths | rate limit + backpressure | load tests |
| Elevation of privilege | Admin interfaces | least privilege + policy checks | authz tests |
| Tampering / confusion | Local store path | open through SQLite's file validation; do not convert or reinterpret unknown files; fail closed on malformed databases | `existing_sqlite_fixture_opens_without_conversion` and typed invalid-database mapping |
| Destructive recovery / partial replacement | Explicit SQLite maintenance API | No automatic repair; require an unused same-directory archive, validate and sync a new file before activation, preserve main/WAL/SHM originals, and attempt rollback on rename/sync/reopen failure | `sqlite_maintenance` recovery, archive-conflict, and reopen contract tests |
| Concurrent store access | SQLite maintenance and mounted filesystems | Live backup uses SQLite's online backup API; recovery requires same-process quiescence and cooperating writers; arbitrary external writers and unreliable advisory-lock propagation remain unsupported | WAL backup, open-connection, and bounded lock tests plus documented limitations |

## Authentication
- Identity source:
- Token/session lifetime:
- Rotation and revocation:

## Authorization
- Role model:
- Resource-level policy:
- Privilege escalation controls:

## Data Classification
| Data Class | Examples | Storage Rules | Access Rules |
|---|---|---|---|
| Public | docs, non-sensitive metadata | standard | unrestricted |
| Internal | operational telemetry | controlled | team access |
| Sensitive | tokens, PII, secrets | encrypted | least privilege |

## Sensitive Data Handling
- Encryption at rest:
- Encryption in transit:
- Redaction in logs:
- Retention + deletion policy:

## Supply Chain Security
- Recommended scanners: `cargo audit`, `cargo deny`, `cargo vet`
- Dependency update cadence:
- Signed artifact/provenance strategy:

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

## Strongest Security Primitives
Describe the security primitives and security controls implemented in this repository.

## Security Practices
- **Least Privilege**: Ensure minimal access permissions for all subsystems and roles.
- **Input Validation**: Strictly validate all inputs at trust boundaries.
- **Secure Storage**: Encrypt sensitive data at rest and in transit.

<!-- decapod:capability-overlay:public-api:start -->

Generated capability obligations: `public-api` is declared for this project. These are decisions and proof requirements, not claims of implemented behavior. Resolve each against project source and tests; record unsupported or non-applicable mechanisms explicitly.

## Public API Security Overlay

### Authentication Requirements
- All public endpoints MUST validate authentication tokens
- Token validation MUST include expiry, revocation, and scope checks
- Anonymous access MUST be explicitly documented and justified

### Input Validation
- All request bodies MUST be validated against schemas
- Reject requests with unknown fields (strict schema validation)
- Size limits MUST be enforced on all request bodies

### Rate Limiting
- Limits and enforcement boundaries MUST be selected for this deployment
- Clustered enforcement behavior MUST be documented when applicable
- Client-visible throttling behavior MUST be part of the contract when applicable
<!-- decapod:capability-overlay:public-api:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Security/policy/auth surfaces (1): `tests/trust_and_egress.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `9616984a8b99f66464eff28ad4f786626912b559cc749f940d951d314620815e`
- Significant implementation surfaces: `.github/` (4 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `contracts/` (2 files), `examples/` (1 files), `src/` (27 files), `tests/` (46 files), `tools/` (9 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Native read-only batch boundary

A read-only connection cannot emit write operations. Its native batch endpoint must also enforce physical read-only execution at the trusted service boundary. Transport fixtures establish selection and envelope shape; real service and pooled-context enforcement require independent server proof.

## Numeric receipt admission and response checks

Validate the exact typed representation and conservative decoding budget before sending. Authenticate the selected Cloud profile in the existing request proof. Verify the same profile in a response and preserve current digest, authority, and replay checks.
