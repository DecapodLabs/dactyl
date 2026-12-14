# Governed Release Please Qualification (`#173`)

This runbook documents the reusable, fail-closed qualification protocol for
metadata-only Release Please pull requests (`release-please--branches--main--components--dactyl-db`)
in `DecapodLabs/dactyl`.

## Why Metadata-Only Release PRs Fail Ungoverned Validation

Release Please generates a single metadata commit (`chore(main): release X.Y.Z`)
that updates only `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md`. Under Decapod's
publication contract, that generated diff alone hits four distinct gates:

1. **`FINGERPRINT_ONLY_SPECS` (observed on PR `#172` / `v0.22.1`)**: No material
   authored living-spec prose explains the release transition outside generated
   `<!-- decapod:... -->` attestation blocks.
2. **Inherited governance identity (observed on PR `#181` / `v0.24.0`)**: The
   generated commit retains `main`'s prior `.decapod/governance.json` workstream
   `change_id` and lacks `Decapod-Checkpoint` trailers.
3. **`SPEC_REVIEW_DISPOSITION_MISMATCH` (observed on PR `#188` / `v0.26.0`)**:
   `main`'s carried `.decapod/governance.json` still records `updated` for specs
   touched by the previous feature PR (e.g., `INTERFACES.md`), which have no
   authored diff in the release PR.
4. **Stale `[proof.required_profile].reviewed_sources_digest` (observed after PR `#188`)**:
   `Cargo.toml` and `Cargo.lock` are part of the reviewed `repo.pr-readiness.v1`
   proof inventory (`discovered_sources`), so merging an unreconciled release PR
   leaves `origin/main` with a stale digest that every subsequent PR must repair.

## Reusable Qualification Tool

`tools/release/qualify_release_candidate.py` (covered by
`tools/release/test_qualify_release_candidate.py` and
`tests/release_configuration.rs`) composes a Release Please metadata candidate
with governed living-spec prose and verifies byte-for-byte preservation without
weakening any Decapod gate or altering `.github/workflows/release.yml` publish
authority:

1. **Inspect the generated Release Please candidate**:
   ```bash
   python3 tools/release/qualify_release_candidate.py inspect \
     --repo . \
     --base-ref origin/main \
     --candidate-ref origin/release-please--branches--main--components--dactyl-db \
     --output /tmp/release-manifest.json
   ```
   Fails closed on `NON_METADATA_DIFF`, `MISSING_GENERATED_FILE`,
   `INVALID_SEMVER`, or `VERSION_MISMATCH`, records exact SHA-256 provenance
   digests for `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md`, and flags any
   inherited `stale_spec_review_hazard` from `origin/main`.

2. **Generate the ordered non-bypassing Decapod qualification plan**:
   ```bash
   python3 tools/release/qualify_release_candidate.py plan-commands \
     --manifest /tmp/release-manifest.json \
     --agent-id <agent-id> \
     --task-id <task-id>
   ```
   Port `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md` byte-for-byte into a
   fresh Decapod worktree from `origin/main` using strict 1-file-per-commit
   checkpointed commits (`Decapod-Checkpoint` trailers).

3. **Author material release provenance in `.decapod/managed/specs/OPERATIONS.md`**:
   ```bash
   python3 tools/release/qualify_release_candidate.py render-spec-update \
     --manifest /tmp/release-manifest.json \
     --operations-spec .decapod/managed/specs/OPERATIONS.md \
     --apply
   ```
   Inserts a deterministic `### Release Qualification: dactyl-db vX.Y.Z` entry
   under `## Release Qualification Ledger` strictly before generated
   `<!-- decapod:... -->` blocks (failing closed on `GENERATED_MARKER_COLLISION`
   or `FINGERPRINT_ONLY_SPECS`).

4. **Refresh generated projections & record honest 4-spec reviews**:
   - Reconcile `[proof.required_profile].reviewed_sources_digest` in
     `.decapod/config.toml` from `decapod rpc --op agent.init` (preserving
     `reviewed_commands_digest` unchanged).
   - Run `decapod rpc --op specs.refresh --params '{}'` and commit refreshed
     files 1-by-1 with `Decapod-Checkpoint` trailers.
   - Record all four canonical `decapod govern plan review-spec` entries
     (`OPERATIONS.md` as `updated`; `ARCHITECTURE.md`, `INTERFACES.md`, and
     `SECURITY.md` as `unchanged` with explicit metadata-only release reasons).

5. **Verify preservation & run full `decapod validate`**:
   ```bash
   python3 tools/release/qualify_release_candidate.py verify-preservation \
     --repo . \
     --manifest /tmp/release-manifest.json \
     --qualified-ref HEAD
   decapod govern artifacts verify-checkpoints --base-branch origin/main
   decapod validate
   ```
   `verify-preservation` fails closed on `GENERATED_BYTES_MUTATED`,
   `DISALLOWED_QUALIFICATION_PATH`, `COMMANDS_CONTRACT_CHANGED`,
   `INHERITED_GOVERNANCE_IDENTITY`, `SPEC_REVIEW_DISPOSITION_MISMATCH`,
   `FINGERPRINT_ONLY_SPECS`, and `MULTI_FILE_COMMIT`.

## Governance, Session-Native Autonomy, & Publication Authority Boundary

- Because `Cargo.toml` and `Cargo.lock` are in the `repo.pr-readiness.v1`
  verification-source inventory, `decapod validate` on a real version bump
  emits `ACCEPTED_REPOSITORY_CONTRACT_CHANGED` with a deterministic
  `transition_id`. CI transport preserves kernel-adjudicated session-native
  work, including legitimate proof-contract transitions, without injecting a
  redundant Decapod-imposed human approval ceremony beyond the active policy
  and external provider/protected-resource controls (`DecapodLabs/decapod#2294`).
  Where the active repository policy requires an independently authenticated
  maintainer receipt, consume it explicitly via `decapod govern policy consume
  --receipt <path>` (or `--github-pr <pr-number>`), then re-run
  `decapod validate`.
- Qualification never bypasses `Decapod Validate`, never modifies Rust library
  source (`src/`), and never authorizes direct crate publication. Normal
  `.github/workflows/release.yml` automation retains release creation and
  `cargo publish` authority strictly after merge when `release_created=true`.
