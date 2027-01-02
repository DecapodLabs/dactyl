# Dactyl CI Model-Boundary Inventory & Local Assistance Controls (`#230`)

This document inventories every CI workflow, proof harness, release qualification script, and Rust observation/receipt module in `DecapodLabs/dactyl` to establish that **zero mandatory model paths** exist anywhere in Dactyl's deterministic verification, artifact production, signed candidate evidence, invalidation, or admission surfaces. It also specifies the sole optional model-facing boundary (operator-authorized, read-only local failure triage over scrubbed, byte-bounded check reports) and the fail-closed controls enforced by `tools/proof/local_ci_assist.py` and verified by `tools/proof/test_local_ci_assist.py`.

All contracts, CLI interfaces, schemas, and tests documented here are strictly **provider-neutral and model-neutral**: no default model is configured or promoted, no third-party hosted inference is required or permitted, and any compliant local open-weight model serving an OpenAI-compatible or Ollama loopback HTTP interface works interchangeably when explicitly authorized by an operator.

---

## 1. Zero-Model-Dependency Inventory of CI, Proof, Release, and Evidence Surfaces

### 1.1 GitHub Actions Workflows (`.github/workflows/`)

| Workflow | Trigger & Scope | Model Calls | Verification / Admission Boundary |
| --- | --- | --- | --- |
| `.github/workflows/rust-contract.yml` | `push` / `pull_request` on `main`/`master`; `permissions: { contents: read }` | **0** | Deterministic `cargo fmt --all -- --check`, `cargo test --all-features`, missing-fixture fail-closed guard (`unavailable is not a pass`), full 7-combination `--no-default-features` feature matrix, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo audit`. Never reads or calls any model endpoint. |
| `.github/workflows/decapod-validate.yml` | `push` / `pull_request` on `main`/`master`; `permissions: { contents: read }` | **0** | Immutable `CHANGE_BASE..CHANGE_HEAD` release-only classifier (`release_pr`), governance/entrypoint boundary verification for verified release-only PRs, and containerized `dactyl-proof` execution of `decapod validate --refresh-specs` plus strict zero-drift enforcement for normal PRs. |
| `.github/workflows/release.yml` | `push` to `main` and `workflow_dispatch`; `permissions: {}` (job `contents: read` + scoped GitHub App token) | **0** | Runs `release-please-action`, gates `cargo publish` strictly on `steps.release.outputs.release_created`, and emits non-blocking `upstream-release-published` (`decapodlabs.release_cascade.v1`) exclusively to `DecapodLabs/memoria`. |
| `.github/workflows/pages.yml` | `push` to `main` (`docs/**`) and `workflow_dispatch` | **0** | Static `docs/` artifact build and GitHub Pages deployment. |

### 1.2 Proof & Release Tooling (`tools/proof/*`, `tools/release/*`)

| Tool / Test File | Role | Model Calls | Authority & Boundary |
| --- | --- | --- | --- |
| `tools/proof/check.py` | Reviewed offline local Rust contract runner executed by `decapod validate` (`CARGO_NET_OFFLINE=true`) | **0** | Runs 19 deterministic checks (`recovery-executor-semantics`, Quinn lock security floors, `fmt`, full feature matrix, `clippy`, missing-fixture guards, MSRV `1.85.0`, clean consumer, immutable `0.17.0` registry control consumer, `package`) and emits structured JSON with `scope: "local_rust_contract"`, `checks`, and `failure_summary`. Never invokes any model. |
| `tools/proof/prepare.py` | Container image dependency pre-fetch only | **0** | Fetches locked, clean-consumer, and `0.17.0` registry control crates before offline validation; never runs candidate tests or model calls. |
| `tools/proof/registry_consumer.py` | Immutable `dactyl-db =0.17.0` registry checksum & shipped test verifier | **0** | Verifies exact crate archive SHA-256 and shipped `tests/control_rpc.rs` digest. |
| `tools/proof/Containerfile` | Pinned multi-stage ARM64/Linux proof container definition | **0** | Pins `ghcr.io/decapodlabs/decapod` by immutable `@sha256:` digest alongside Rust `1.96.1` and `1.85.0`. |
| `tools/proof/local_ci_assist.py` | **Optional**, operator-authorized read-only failure triage helper | **Optional loopback only** | Never invoked by `tools/proof/check.py` or any required GitHub Actions workflow. Defaults to `--mode baseline` (0 network calls). In `--mode assist`, strictly advisory (`grants_verification_authority: false`), requires explicit operator authorization, loopback HTTP only, secret redaction before truncation, and never alters deterministic verdicts or exit codes on failure. |
| `tools/proof/test_local_ci_assist.py` | Offline loopback qualification suite for `tools/proof/local_ci_assist.py` | **Local mock only** | Exercises no-model baseline, OpenAI-compatible and Ollama loopback mocks, secret-canary redaction, no-egress/no-paid-inference refusals, unavailable/timeout/500/malformed controls, false-acceptance rejection, and candidate-evidence/invalidation independence. |
| `tools/release/qualify_release_candidate.py` & `tools/release/test_qualify_release_candidate.py` | Fail-closed Release Please metadata qualification helper & regression suite | **0** | Deterministic SHA-256 byte preservation, semver checks, spec-diff checks, and 1-file-per-commit `Decapod-Checkpoint` verification. |
| `tools/release/test_release_workflows.py` | Workflow YAML, release-only PR classifier, and cascade contract tests | **0** | Verifies `.github/workflows/{release,decapod-validate}.yml` invariants against disposable local Git repositories. |
| `tools/release/test_plugin_ci_isolation_1093.py` | Two-stage plugin CI isolation & provenance invalidation regression suite | **0** | Verifies Stage 1 untrusted least-privilege isolation, SHA-pinned actions/locks, Stage 2 independent authority non-delegation, and fail-closed invalidation on any single input mutation or cancelled/stale/withdrawn run. |

### 1.3 Rust Observation, Receipt, and Transport Integrity Modules (`src/`)

| Module(s) | Deterministic Verification / Evidence Role | Model Calls |
| --- | --- | --- |
| `src/observation.rs` | Revision-bound observation publication/readback envelopes, pure-Rust canonical SHA-256 payload digests, cross-tenant/project checks, and pagination denominator integrity (`tests/evidence_integrity_audit.rs`, `tests/observation_transport_193.rs`). | **0** |
| `src/forge_observation.rs` | Authenticated PR merge and check-run observation, anti-spoofing (`base.repo`, `base_ref`, `expected_candidate_sha`), same-name check collision detection, bounded pagination, and strict `304` cache invalidation (`tests/forge_observation_164.rs`, `tests/evidence_integrity_audit.rs`). | **0** |
| `src/action_receipt.rs`, `src/adapter/sqlite/receipts.rs`, `src/receipt_numeric_v2.rs` | Append-only hash-chained action receipts (`GENESIS_RECEIPT_CHAIN_HASH`), pure-Rust FIPS 180-4 SHA-256 digests, monotonic `expected_custody_generation` fencing, idempotency conflict detection, and exact-numeric v2 encoding (`tests/action_receipt_transport_163.rs`, `tests/crypto_reference_vectors.rs`). | **0** |
| `src/cleanup_receipt.rs`, `src/runner_cleanup.rs` | Ownership-verified runner/scratch retirement and truthful host-vs-guest byte accounting bridged onto `#163` receipts (`tests/cleanup_receipts_and_runners_164.rs`). | **0** |
| `src/memoria_transport.rs`, `src/http_pool.rs`, `src/cloud.rs`, `src/connector.rs`, `src/adapter/{sqlite,neon,supabase}` | Deterministic datastore, DPoP request-integrity (`decapod_req` v1), no-redirect (`Policy::none()`) HTTP transport, bounded resource budgets, and local SQLite zero-egress isolation (`tests/trust_and_egress.rs`). | **0** |

---

## 2. Single Admitted Optional Model-Facing Boundary

Across the entire repository, **exactly one** optional model-facing boundary is appropriate:

- **Read-only local failure triage of an already-completed deterministic check report** (`tools/proof/local_ci_assist.py`), invoked explicitly by a human or authorized local operator after a deterministic verifier (such as `tools/proof/check.py`) has produced its immutable report artifact.

### Explicitly Prohibited Uses

1. **No verification authority delegation**: A model MUST NEVER compute, mutate, override, or approve a check verdict, validation receipt, release qualification, or merge decision.
2. **No required-gate dependency**: `.github/workflows/{rust-contract,decapod-validate,release}.yml`, `tools/proof/check.py`, `src/`, and `Cargo.toml` MUST remain 100% model-free and pass identically when no model runtime is installed or reachable.
3. **No third-party log or secret disclosure**: Untrusted CI logs, check output, tokens, credentials, and private keys MUST NEVER be sent to third-party or non-loopback endpoints.
4. **No automatic paid inference or cloud failover**: Optional local assistance MUST fail closed without explicit `--authorize-local-assist` + `--authorized-by <actor>`, MUST reject non-loopback hosts, non-HTTP schemes, URL userinfo, `:cloud` model tags, and HTTP `3xx` redirects, and MUST NEVER read or transmit ambient cloud provider API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `HF_TOKEN`, etc.).

---

## 3. Fail-Closed Boundary Controls (`tools/proof/local_ci_assist.py`)

| Control | Mechanism | Negative-Control Behavior |
| --- | --- | --- |
| **No-model baseline default** | `--mode baseline` (default) hashes the exact report file (`report_sha256`), validates its deterministic check verdict, and emits structured JSON with **zero network I/O**. | Failing deterministic report exits `1` (`effective_verdict: "failed"`); passing exits `0` (`effective_verdict: "passed"`). |
| **Explicit operator authorization** | `--mode assist` requires both `--authorize-local-assist` and non-empty `--authorized-by <actor>`. | Refuses execution fail-closed (`failure_class: "authorization_required"`, exit `2`, zero network calls). |
| **Loopback-only HTTP & zero redirects** | Validates `--endpoint` as strict `http://` targeting only `127.0.0.1`, `localhost`, or `[::1]` without userinfo/query/fragment; connects directly via `http.client.HTTPConnection` (ignoring `HTTP_PROXY`/`HTTPS_PROXY` and never following HTTP `3xx`). | Non-loopback host, non-HTTP scheme, userinfo, `:cloud` tag, or any `3xx` redirect fails closed (`exit 2`, `assist_status: "refused"`). |
| **Zero ambient cloud credentials** | Never reads ambient API key environment variables and never emits an outbound `Authorization` header. | Even when `OPENAI_API_KEY`/`ANTHROPIC_API_KEY`/`GEMINI_API_KEY`/`HF_TOKEN` are set, zero credential bytes are transmitted (`ambient_cloud_credentials_used: false`). |
| **Pre-truncation secret redaction & byte cap** | Scrubs PEM private keys, URL userinfo, `Bearer`/`Basic`/`DPoP` tokens, `ghp_`/`ghs_`/`github_pat_`, `sk-...`, `hf_...`, `sb_secret_...`, `AKIA...`, and `*_TOKEN`/`*_KEY`/`*_SECRET`/`*_PASSWORD` assignments **before** UTF-8 byte truncation to `--max-context-bytes` (default `8192`) and **before** network dispatch. | Records `redactions_applied` count without leaking redacted values; zero secret canary bytes reach the loopback endpoint or evidence output. |
| **Explicit model identity capture** | Best-effort loopback metadata probe (`/v1/models` for `openai`, `/api/tags` + `/api/show` for `ollama`) within the total `--timeout-seconds` budget (default `15s`). | Records observed `model_id`, `model_version`, `model_digest`, `protocol`, and `endpoint_locality: "loopback"` truthfully (never fabricating missing digests). |
| **Non-delegation & false-acceptance guard** | Binds output to exact `report_sha256` and `deterministic_passed`; scans advisory output for pass/approval/override claims whenever `deterministic_passed == false`. | Pass/approval claim on a failing report sets `false_acceptance_attempt: true`, `failure_class: "false_acceptance_attempt"`, `assist_status: "rejected_false_acceptance"`, preserves `effective_verdict: "failed"`, `grants_verification_authority: false`, `candidate_evidence_unchanged: true`, and exits `1`. |
| **Safe degradation on model unavailability/faults** | Connection refused, timeout, HTTP `5xx`/`4xx`, oversized body, or malformed JSON are caught and typed (`endpoint_unavailable`, `timeout`, `http_error`, `response_too_large`, `malformed_response`). | Preserves `effective_verdict`, `verified_outcome_unchanged: true`, `candidate_evidence_unchanged: true`, and deterministic exit status (`0` for passing report, `1` for failing report). |

---

## 4. Usage & Qualification Commands

### No-Model Baseline (Zero Network Activity)

```bash
python3 tools/proof/local_ci_assist.py --mode baseline --report /path/to/check-report.json
```

### Operator-Authorized Bounded Local Failure Triage

```bash
python3 tools/proof/local_ci_assist.py \
  --mode assist \
  --authorize-local-assist \
  --authorized-by operator-id \
  --protocol ollama \
  --endpoint http://127.0.0.1:11434 \
  --model <local-open-weight-model-id> \
  --max-context-bytes 8192 \
  --timeout-seconds 15 \
  --report /path/to/check-report.json
```

### Offline Qualification & Evidence-Independence Verification

```bash
python3 -m unittest -v tools/proof/test_local_ci_assist.py
python3 -m unittest -v tools/release/test_plugin_ci_isolation_1093.py
cargo test --test evidence_integrity_audit
```

### Evidence Boundary

Offline unit tests (`tools/proof/test_local_ci_assist.py`) and bounded local loopback smoke runs qualify the isolation, redaction, non-egress, identity-binding, fault-handling, and non-delegation boundary controls. They do **not** establish universal triage accuracy across arbitrary open-weight models, and they never authorize delegating CI pass/fail, release signing, or PR admission decisions to any model.
