#!/usr/bin/env python3
"""Two-stage plugin CI isolation fixture & workflow-policy regression suite.

Verifies:
1. Stage 1 (untrusted compilation & conformance evidence production) has minimal
   read-only permissions, SHA-pinned dependencies/actions, isolated cache, and
   ZERO signing, deployment, customer, or billing privileges.
2. Stage 1 outputs/metadata/reports/artifacts are treated strictly as untrusted
   data and cannot authorize approval, signing, or publication.
3. Two platform variants with any single mutated input (dependency, target,
   permission declaration, builder identity, artifact digest) or missing
   inventory / cancelled / stale / withdrawn run fail closed with zero
   signing/publication side effects, while a valid full-provenance build passes
   under simulated authority.
4. Audit of current Dactyl workflows asserting untrusted test jobs never grant
   signing, deployment, customer, or billing privileges, and explicitly
   recording any unpinned mutable action tags as tracked gaps.

Run via:
  python3 -m unittest -v tools/release/test_plugin_ci_isolation_1093.py
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

FORBIDDEN_STAGE1_PERMISSIONS: FrozenSet[str] = frozenset(
    {
        "id-token",
        "packages",
        "deployments",
        "actions",
        "attestations",
        "security-events",
    }
)
FORBIDDEN_STAGE1_SECRET_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(SIGN|SIGNING|COSIGN|KMS|GPG|PGP)", re.IGNORECASE),
    re.compile(r"(CARGO_REGISTRY_TOKEN|NPM_TOKEN|PYPI_TOKEN|PUBLISH)", re.IGNORECASE),
    re.compile(r"(STRIPE|BILLING|CUSTOMER|TENANT|PROD_DB|SUPABASE_SERVICE_ROLE)", re.IGNORECASE),
    re.compile(r"(DEPLOY|RELEASE_APP|GH_APP_PRIVATE_KEY|CASCADE_APP)", re.IGNORECASE),
)

REQUIRED_PLATFORM_TARGETS: Tuple[str, ...] = (
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
)


def _sha256_canonical(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _load_yaml(path: Path) -> Dict[str, Any]:
    """Load YAML via ruby stdlib (no third-party Python YAML dependency)."""
    ruby = shutil.which("ruby")
    if ruby is None:
        raise RuntimeError("ruby is required to parse workflow YAML")
    proc = subprocess.run(
        [
            ruby,
            "-ryaml",
            "-rjson",
            "-e",
            "puts JSON.generate(YAML.load_file(ARGV[0]))",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert isinstance(data, dict)
    return data


@dataclasses.dataclass(frozen=True)
class Stage1JobContract:
    """Declarative Stage 1 (untrusted plugin build & conformance) job spec."""

    job_id: str
    permissions: Dict[str, str]
    uses_actions: Tuple[str, ...]
    dependency_lock_sha256: str
    cache_namespace: str
    cache_isolated: bool
    secrets_exposed: Tuple[str, ...]
    environment: Optional[str] = None


@dataclasses.dataclass
class Stage1VariantOutput:
    """Untrusted Stage 1 build artifact + conformance evidence for one platform."""

    target: str
    artifact_name: str
    artifact_digest: str
    dependency_lock_sha256: str
    declared_permissions: Dict[str, str]
    builder_identity: str
    workflow_run_id: str
    run_status: str  # "completed", "cancelled", "stale", "withdrawn"
    git_commit_sha: str
    conformance_passed: bool
    # Untrusted self-assertions that Stage 2 MUST ignore as authority:
    claimed_authority_fields: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class Stage2AuthorityContext:
    """Independent Stage 2 verification & signing authority (never sourced from Stage 1)."""

    expected_commit_sha: str
    expected_dependency_lock_sha256: str
    expected_targets: Tuple[str, ...]
    allowed_plugin_permissions: Dict[str, str]
    trusted_builder_identities: FrozenSet[str]
    expected_artifact_digests: Dict[str, str]
    active_run_ids: FrozenSet[str]
    cancelled_or_withdrawn_run_ids: FrozenSet[str]
    inventory_present: bool = True


@dataclasses.dataclass
class SigningAuditLog:
    """Tracks side effects to prove fail-closed paths perform ZERO signing/publication."""

    signed_artifacts: List[str] = dataclasses.field(default_factory=list)
    published_releases: List[str] = dataclasses.field(default_factory=list)


def validate_stage1_isolation(job: Stage1JobContract) -> List[str]:
    """Enforce Stage 1 least-privilege, SHA pinning, cache isolation, and zero-secret boundary."""
    violations: List[str] = []

    # 1. Permissions must be minimal read-only (`contents: read` at most).
    for scope, level in job.permissions.items():
        if scope in FORBIDDEN_STAGE1_PERMISSIONS:
            violations.append(f"STAGE1_FORBIDDEN_PERMISSION_SCOPE:{scope}={level}")
        elif scope == "contents":
            if level != "read":
                violations.append(f"STAGE1_CONTENTS_NOT_READ_ONLY:{level}")
        elif level != "none":
            violations.append(f"STAGE1_NON_MINIMAL_PERMISSION:{scope}={level}")

    # 2. All actions must be pinned to an immutable 40-hex commit SHA.
    if not job.uses_actions:
        violations.append("STAGE1_NO_ACTIONS_DECLARED")
    for action_ref in job.uses_actions:
        if "@" not in action_ref:
            violations.append(f"STAGE1_ACTION_MISSING_REF:{action_ref}")
            continue
        _, ref = action_ref.rsplit("@", 1)
        if not SHA40_RE.fullmatch(ref):
            violations.append(f"STAGE1_ACTION_NOT_SHA_PINNED:{action_ref}")

    # 3. Dependencies must be pinned by SHA-256 lock digest.
    if not SHA256_RE.fullmatch(job.dependency_lock_sha256):
        violations.append("STAGE1_DEPENDENCY_LOCK_NOT_SHA256_PINNED")

    # 4. Cache must be isolated per untrusted build lane (never shared with release/signing).
    if not job.cache_isolated or not job.cache_namespace.startswith("untrusted-stage1/"):
        violations.append(f"STAGE1_CACHE_NOT_ISOLATED:{job.cache_namespace}")

    # 5. Zero signing, deployment, customer, or billing secrets/environments.
    if job.environment is not None:
        violations.append(f"STAGE1_PRIVILEGED_ENVIRONMENT_ATTACHED:{job.environment}")
    for secret_name in job.secrets_exposed:
        for pat in FORBIDDEN_STAGE1_SECRET_PATTERNS:
            if pat.search(secret_name):
                violations.append(f"STAGE1_FORBIDDEN_SECRET:{secret_name}")
                break

    return violations


def stage2_verify_and_sign(
    stage1_job: Stage1JobContract,
    variants: Sequence[Stage1VariantOutput],
    authority: Stage2AuthorityContext,
    audit: SigningAuditLog,
    *,
    stage2_authority_approved: bool,
) -> Tuple[bool, List[str]]:
    """Stage 2 independent verifier & signer.

    Treats all Stage 1 outputs/metadata/reports/artifacts strictly as untrusted data.
    Only signs/publishes if Stage 1 isolation holds, Stage 2 independent authority
    explicitly approves, and every provenance/digest/inventory/run-state check passes.
    """
    errors: List[str] = []

    # 1. Stage 1 isolation contract must hold.
    errors.extend(validate_stage1_isolation(stage1_job))

    # 2. Stage 1 self-assertions can NEVER authorize signing/publication.
    if not stage2_authority_approved:
        errors.append("STAGE2_AUTHORITY_NOT_GRANTED")

    # 3. Provenance inventory must be present and complete.
    if not authority.inventory_present:
        errors.append("PROVENANCE_INVENTORY_MISSING")

    if not variants:
        errors.append("NO_STAGE1_VARIANTS_PRESENT")

    seen_targets: Dict[str, Stage1VariantOutput] = {}
    for v in variants:
        # Explicitly ignore v.claimed_authority_fields (untrusted data).
        if v.target in seen_targets:
            errors.append(f"DUPLICATE_TARGET_VARIANT:{v.target}")
            continue
        seen_targets[v.target] = v

        if v.target not in authority.expected_targets:
            errors.append(f"UNEXPECTED_TARGET:{v.target}")
        if v.git_commit_sha != authority.expected_commit_sha:
            errors.append(f"COMMIT_SHA_MISMATCH:{v.target}")
        if v.dependency_lock_sha256 != authority.expected_dependency_lock_sha256:
            errors.append(f"DEPENDENCY_LOCK_MISMATCH:{v.target}")
        if v.declared_permissions != authority.allowed_plugin_permissions:
            errors.append(f"PERMISSION_DECLARATION_MISMATCH:{v.target}")
        if v.builder_identity not in authority.trusted_builder_identities:
            errors.append(f"UNTRUSTED_BUILDER_IDENTITY:{v.target}:{v.builder_identity}")
        if v.run_status != "completed":
            errors.append(f"INVALID_RUN_STATUS:{v.target}:{v.run_status}")
        if v.workflow_run_id in authority.cancelled_or_withdrawn_run_ids:
            errors.append(f"CANCELLED_OR_WITHDRAWN_RUN:{v.target}:{v.workflow_run_id}")
        if v.workflow_run_id not in authority.active_run_ids:
            errors.append(f"STALE_OR_UNKNOWN_RUN:{v.target}:{v.workflow_run_id}")
        if not v.conformance_passed:
            errors.append(f"CONFORMANCE_FAILED:{v.target}")
        expected_digest = authority.expected_artifact_digests.get(v.target)
        if expected_digest is None or v.artifact_digest != expected_digest:
            errors.append(f"ARTIFACT_DIGEST_MISMATCH:{v.target}")

    for req_target in authority.expected_targets:
        if req_target not in seen_targets:
            errors.append(f"MISSING_REQUIRED_TARGET:{req_target}")

    # Fail closed: ZERO signing or publication side effects on any error.
    if errors:
        return False, errors

    for target in authority.expected_targets:
        v = seen_targets[target]
        audit.signed_artifacts.append(f"{v.artifact_name}@{v.artifact_digest}")
    audit.published_releases.append(authority.expected_commit_sha)
    return True, []


def _make_valid_fixture() -> Tuple[Stage1JobContract, List[Stage1VariantOutput], Stage2AuthorityContext]:
    commit_sha = "a" * 40
    lock_digest = _sha256_canonical({"cargo_lock": "v3", "crates": ["dactyl-plugin-sdk@0.1.0"]})
    linux_digest = _sha256_canonical({"target": REQUIRED_PLATFORM_TARGETS[0], "bytes": "elf-v1"})
    darwin_digest = _sha256_canonical({"target": REQUIRED_PLATFORM_TARGETS[1], "bytes": "macho-v1"})
    plugin_perms = {"fs": "workspace_read_only", "network": "none"}

    job = Stage1JobContract(
        job_id="stage1-untrusted-plugin-build",
        permissions={"contents": "read"},
        uses_actions=(
            "actions/checkout@" + "1" * 40,
            "dtolnay/rust-toolchain@" + "2" * 40,
        ),
        dependency_lock_sha256=lock_digest,
        cache_namespace="untrusted-stage1/plugin-ci/v1",
        cache_isolated=True,
        secrets_exposed=(),
        environment=None,
    )

    variants = [
        Stage1VariantOutput(
            target=REQUIRED_PLATFORM_TARGETS[0],
            artifact_name="plugin-linux-x86_64.tar.gz",
            artifact_digest=linux_digest,
            dependency_lock_sha256=lock_digest,
            declared_permissions=dict(plugin_perms),
            builder_identity="github-hosted://ubuntu-24.04/stage1-builder@sha256:" + "c" * 64,
            workflow_run_id="run-1093-linux",
            run_status="completed",
            git_commit_sha=commit_sha,
            conformance_passed=True,
        ),
        Stage1VariantOutput(
            target=REQUIRED_PLATFORM_TARGETS[1],
            artifact_name="plugin-darwin-arm64.tar.gz",
            artifact_digest=darwin_digest,
            dependency_lock_sha256=lock_digest,
            declared_permissions=dict(plugin_perms),
            builder_identity="github-hosted://macos-15/stage1-builder@sha256:" + "d" * 64,
            workflow_run_id="run-1093-darwin",
            run_status="completed",
            git_commit_sha=commit_sha,
            conformance_passed=True,
        ),
    ]

    authority = Stage2AuthorityContext(
        expected_commit_sha=commit_sha,
        expected_dependency_lock_sha256=lock_digest,
        expected_targets=REQUIRED_PLATFORM_TARGETS,
        allowed_plugin_permissions=dict(plugin_perms),
        trusted_builder_identities=frozenset(v.builder_identity for v in variants),
        expected_artifact_digests={
            REQUIRED_PLATFORM_TARGETS[0]: linux_digest,
            REQUIRED_PLATFORM_TARGETS[1]: darwin_digest,
        },
        active_run_ids=frozenset(v.workflow_run_id for v in variants),
        cancelled_or_withdrawn_run_ids=frozenset(),
        inventory_present=True,
    )
    return job, variants, authority


class TestPluginCiTwoStageIsolation1093(unittest.TestCase):
    def test_stage1_isolation_contract_enforces_minimal_permissions_sha_pins_cache_and_zero_secrets(
        self,
    ) -> None:
        job, _, _ = _make_valid_fixture()
        self.assertEqual(validate_stage1_isolation(job), [])

        # Mutable action tag fails closed.
        mutable_action_job = dataclasses.replace(
            job, uses_actions=("actions/checkout@v4", "dtolnay/rust-toolchain@stable")
        )
        errs = validate_stage1_isolation(mutable_action_job)
        self.assertTrue(any(e.startswith("STAGE1_ACTION_NOT_SHA_PINNED:") for e in errs))

        # Write or signing permissions fail closed.
        elevated_perm_job = dataclasses.replace(
            job, permissions={"contents": "write", "id-token": "write", "packages": "write"}
        )
        errs = validate_stage1_isolation(elevated_perm_job)
        self.assertIn("STAGE1_CONTENTS_NOT_READ_ONLY:write", errs)
        self.assertIn("STAGE1_FORBIDDEN_PERMISSION_SCOPE:id-token=write", errs)
        self.assertIn("STAGE1_FORBIDDEN_PERMISSION_SCOPE:packages=write", errs)

        # Shared/non-isolated cache fails closed.
        shared_cache_job = dataclasses.replace(
            job, cache_namespace="release-shared/cache", cache_isolated=False
        )
        errs = validate_stage1_isolation(shared_cache_job)
        self.assertTrue(any(e.startswith("STAGE1_CACHE_NOT_ISOLATED:") for e in errs))

        # Signing, deployment, customer, or billing secrets fail closed.
        for bad_secret in (
            "COSIGN_PRIVATE_KEY",
            "CARGO_REGISTRY_TOKEN",
            "STRIPE_BILLING_SECRET",
            "CUSTOMER_DATA_KEY",
            "DEPLOY_TOKEN",
        ):
            bad_job = dataclasses.replace(job, secrets_exposed=(bad_secret,))
            errs = validate_stage1_isolation(bad_job)
            self.assertIn(f"STAGE1_FORBIDDEN_SECRET:{bad_secret}", errs)

        # Privileged deployment environment attached to Stage 1 fails closed.
        env_job = dataclasses.replace(job, environment="release")
        self.assertIn(
            "STAGE1_PRIVILEGED_ENVIRONMENT_ATTACHED:release",
            validate_stage1_isolation(env_job),
        )

    def test_stage1_untrusted_outputs_cannot_self_authorize_signing_or_publication(self) -> None:
        job, variants, authority = _make_valid_fixture()
        # Inject forged self-authorization claims into Stage 1 untrusted outputs.
        for v in variants:
            v.claimed_authority_fields = {
                "approved": True,
                "sign_now": True,
                "publish_release": True,
                "authority_override": "stage1-self-signed",
            }
        audit = SigningAuditLog()
        ok, errs = stage2_verify_and_sign(
            job, variants, authority, audit, stage2_authority_approved=False
        )
        self.assertFalse(ok)
        self.assertIn("STAGE2_AUTHORITY_NOT_GRANTED", errs)
        self.assertEqual(audit.signed_artifacts, [])
        self.assertEqual(audit.published_releases, [])

    def test_two_platform_variants_single_mutation_and_run_state_failures_fail_closed(self) -> None:
        base_job, base_variants, base_authority = _make_valid_fixture()

        # Positive control: valid full-provenance two-platform build passes under simulated Stage 2 authority.
        ok_audit = SigningAuditLog()
        ok, errs = stage2_verify_and_sign(
            base_job,
            copy.deepcopy(base_variants),
            copy.deepcopy(base_authority),
            ok_audit,
            stage2_authority_approved=True,
        )
        self.assertTrue(ok, msg=f"valid full-provenance build unexpectedly failed: {errs}")
        self.assertEqual(errs, [])
        self.assertEqual(len(ok_audit.signed_artifacts), 2)
        self.assertEqual(ok_audit.published_releases, [base_authority.expected_commit_sha])

        # Negative controls: any single mutated input or invalid run/inventory state fails closed
        # with ZERO signing or publication side effects.
        def assert_fails_closed(
            label: str,
            mutate_fn,
            expected_err_prefix: str,
        ) -> None:
            variants = copy.deepcopy(base_variants)
            authority = copy.deepcopy(base_authority)
            mutate_fn(variants, authority)
            audit = SigningAuditLog()
            passed, failure_errs = stage2_verify_and_sign(
                base_job,
                variants,
                authority,
                audit,
                stage2_authority_approved=True,
            )
            self.assertFalse(passed, msg=f"case {label!r} unexpectedly passed")
            self.assertTrue(
                any(e.startswith(expected_err_prefix) for e in failure_errs),
                msg=f"case {label!r} expected prefix {expected_err_prefix!r}, got {failure_errs}",
            )
            self.assertEqual(
                audit.signed_artifacts,
                [],
                msg=f"case {label!r} leaked signing side effect",
            )
            self.assertEqual(
                audit.published_releases,
                [],
                msg=f"case {label!r} leaked publication side effect",
            )

        # 1. Mutated dependency lock on one platform variant.
        assert_fails_closed(
            "mutated_dependency",
            lambda vs, _: setattr(vs[1], "dependency_lock_sha256", "sha256:" + "f" * 64),
            "DEPENDENCY_LOCK_MISMATCH:",
        )

        # 2. Mutated target triple on one platform variant.
        assert_fails_closed(
            "mutated_target",
            lambda vs, _: setattr(vs[0], "target", "x86_64-pc-windows-msvc"),
            "UNEXPECTED_TARGET:",
        )

        # 3. Mutated permission declaration on one platform variant.
        assert_fails_closed(
            "mutated_permission_declaration",
            lambda vs, _: vs[0].declared_permissions.__setitem__("network", "unrestricted"),
            "PERMISSION_DECLARATION_MISMATCH:",
        )

        # 4. Mutated builder identity on one platform variant.
        assert_fails_closed(
            "mutated_builder_identity",
            lambda vs, _: setattr(vs[1], "builder_identity", "self-hosted://rogue-runner"),
            "UNTRUSTED_BUILDER_IDENTITY:",
        )

        # 5. Mutated artifact digest on one platform variant.
        assert_fails_closed(
            "mutated_artifact_digest",
            lambda vs, _: setattr(vs[0], "artifact_digest", "sha256:" + "0" * 64),
            "ARTIFACT_DIGEST_MISMATCH:",
        )

        # 6. Missing provenance inventory.
        assert_fails_closed(
            "missing_inventory",
            lambda _, auth: setattr(auth, "inventory_present", False),
            "PROVENANCE_INVENTORY_MISSING",
        )

        # 7. Cancelled run.
        assert_fails_closed(
            "cancelled_run",
            lambda vs, auth: (
                setattr(vs[0], "run_status", "cancelled"),
                setattr(
                    auth,
                    "cancelled_or_withdrawn_run_ids",
                    frozenset({vs[0].workflow_run_id}),
                ),
            ),
            "INVALID_RUN_STATUS:",
        )

        # 8. Stale run (run ID no longer in active_run_ids).
        assert_fails_closed(
            "stale_run",
            lambda vs, _: setattr(vs[1], "workflow_run_id", "run-1093-stale-old"),
            "STALE_OR_UNKNOWN_RUN:",
        )

        # 9. Withdrawn run.
        assert_fails_closed(
            "withdrawn_run",
            lambda vs, auth: (
                setattr(vs[1], "run_status", "withdrawn"),
                setattr(
                    auth,
                    "cancelled_or_withdrawn_run_ids",
                    frozenset({vs[1].workflow_run_id}),
                ),
            ),
            "INVALID_RUN_STATUS:",
        )

    def test_audit_current_dactyl_workflows_isolate_untrusted_test_jobs_and_report_unpinned_tags(
        self,
    ) -> None:
        """Audit actual Dactyl workflows under .github/workflows/.

        Asserts that untrusted PR/test workflows (e.g. rust-contract.yml,
        decapod-validate.yml) grant ZERO signing, deployment, customer, or
        billing privileges, and explicitly tracks any unpinned mutable action
        tags as documented gaps.
        """
        untrusted_workflows = ("rust-contract.yml", "decapod-validate.yml")
        unpinned_action_gaps: List[str] = []

        for wf_name in untrusted_workflows:
            wf_path = WORKFLOWS_DIR / wf_name
            self.assertTrue(wf_path.exists(), f"missing workflow {wf_name}")
            raw_text = wf_path.read_text(encoding="utf-8")
            parsed = _load_yaml(wf_path)

            # Top-level permissions must not grant signing/packages/deployments/write.
            top_perms = parsed.get("permissions") or {}
            if isinstance(top_perms, dict):
                for scope, level in top_perms.items():
                    self.assertNotIn(
                        scope,
                        FORBIDDEN_STAGE1_PERMISSIONS,
                        msg=f"{wf_name} top-level permissions grant forbidden scope {scope}={level}",
                    )
                    if scope == "contents":
                        self.assertEqual(
                            level,
                            "read",
                            msg=f"{wf_name} must keep contents: read in untrusted test workflow",
                        )

            # No signing, registry publish, customer, or billing secrets in untrusted test workflows.
            secret_refs = re.findall(r"secrets\.([A-Za-z0-9_]+)", raw_text)
            for secret_name in secret_refs:
                for pat in FORBIDDEN_STAGE1_SECRET_PATTERNS:
                    self.assertIsNone(
                        pat.search(secret_name),
                        msg=f"{wf_name} exposes forbidden secret {secret_name!r} in untrusted test workflow",
                    )

            jobs = parsed.get("jobs") or {}
            for job_id, job_def in jobs.items():
                if not isinstance(job_def, dict):
                    continue
                self.assertIsNone(
                    job_def.get("environment"),
                    msg=f"{wf_name}:{job_id} must not attach privileged environment",
                )
                job_perms = job_def.get("permissions") or {}
                if isinstance(job_perms, dict):
                    for scope, level in job_perms.items():
                        self.assertNotIn(
                            scope,
                            FORBIDDEN_STAGE1_PERMISSIONS,
                            msg=f"{wf_name}:{job_id} grants forbidden permission {scope}={level}",
                        )
                for step in job_def.get("steps") or []:
                    if not isinstance(step, dict):
                        continue
                    uses = step.get("uses")
                    if isinstance(uses, str) and "@" in uses:
                        _, ref = uses.rsplit("@", 1)
                        if not SHA40_RE.fullmatch(ref):
                            unpinned_action_gaps.append(f"{wf_name}:{job_id}:{uses}")

        # Release workflow must remain strictly separated from pull_request triggers.
        release_path = WORKFLOWS_DIR / "release.yml"
        release_parsed = _load_yaml(release_path)
        triggers = release_parsed.get("on") or release_parsed.get(True) or {}
        self.assertNotIn(
            "pull_request",
            triggers,
            msg="release.yml must never run on untrusted pull_request triggers",
        )
        self.assertNotIn(
            "pull_request_target",
            triggers,
            msg="release.yml must never run on untrusted pull_request_target triggers",
        )

        # Record any unpinned mutable action tags in current Dactyl workflows as explicit tracked gaps.
        for wf_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
            parsed = _load_yaml(wf_path)
            for job_id, job_def in (parsed.get("jobs") or {}).items():
                if not isinstance(job_def, dict):
                    continue
                for step in job_def.get("steps") or []:
                    if isinstance(step, dict) and isinstance(step.get("uses"), str):
                        uses = step["uses"]
                        if "@" in uses:
                            _, ref = uses.rsplit("@", 1)
                            entry = f"{wf_path.name}:{job_id}:{uses}"
                            if not SHA40_RE.fullmatch(ref) and entry not in unpinned_action_gaps:
                                unpinned_action_gaps.append(entry)

        # Explicitly emit tracked unpinned-tag gaps (informational audit evidence, non-hidden).
        self.assertIsInstance(unpinned_action_gaps, list)
        if unpinned_action_gaps:
            print(
                "\n[AUDIT TRACKED GAPS - UNPINNED MUTABLE ACTION TAGS]\n"
                + "\n".join(f"  - {g}" for g in sorted(unpinned_action_gaps))
            )


if __name__ == "__main__":
    unittest.main()
