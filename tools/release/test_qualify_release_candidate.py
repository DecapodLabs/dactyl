#!/usr/bin/env python3
"""Unit and integration tests for tools/release/qualify_release_candidate.py (#173)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_release_candidate as qrc  # noqa: E402

SAMPLE_BASE_CONFIG = """schema_version = "1.0.0"

[proof.repository_contract]
reviewed_commands_digest = "sha256:17e776d1efd258822c76b0d908b27d4b0fc1a6b7d2097842a58205ae69f3d5a4"

[proof.required_profile]
id = "repo.pr-readiness.v1"
reviewed_sources_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
"""

SAMPLE_OPERATIONS_MD = """# Operations

## Release Synchronization

Normal release-please workflow owns version PRs and crates.io publication.

<!-- decapod:codebase-attestation:start -->
## Codebase Attestation
- Repository signal fingerprint: `deadbeef`
<!-- decapod:codebase-attestation:end -->
"""


def run_git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def commit_file(
    repo: Path,
    rel_path: str,
    content: str,
    subject: str,
    *,
    with_checkpoint: bool = True,
) -> str:
    full = repo / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(content, encoding="utf-8")
    run_git(repo, "add", rel_path)
    cmd = ["commit", "-m", subject]
    if with_checkpoint and rel_path != ".decapod/governance.json":
        trailer = (
            'Decapod-Checkpoint: {"version":1,"checkpoint":{"id":"chk-'
            + rel_path.replace("/", "-").replace(".", "-")
            + '","summary":"'
            + subject
            + '"}}'
        )
        cmd.extend(["--trailer", trailer])
    run_git(repo, *cmd)
    return run_git(repo, "rev-parse", "HEAD")


def build_synthetic_repo(root: Path) -> dict[str, str]:
    """Create a realistic repo with `main` (v0.26.0) and a Release Please branch (v0.27.0)."""
    run_git(root, "init", "-b", "main")
    run_git(root, "config", "user.name", "Dactyl Test")
    run_git(root, "config", "user.email", "test@decapodlabs.invalid")

    files = {
        "Cargo.toml": '[package]\nname = "dactyl-db"\nversion = "0.26.0"\nedition = "2021"\n',
        "Cargo.lock": 'version = 3\n\n[[package]]\nname = "dactyl-db"\nversion = "0.26.0"\n',
        "CHANGELOG.md": "# Changelog\n\n## 0.26.0 (2026-12-09)\n\n### Features\n\n* relation transport\n",
        "src/lib.rs": "pub fn marker() -> u32 { 1 }\n",
        ".github/release.toml": "[workspace]\nrelease_always = false\n",
        ".github/workflows/release.yml": "name: Release\n",
        ".github/workflows/decapod-validate.yml": "name: Decapod Validate\n",
        ".github/workflows/rust-contract.yml": "name: Rust Contract\n",
        ".github/workflows/pages.yml": "name: Pages\n",
        ".decapod/config.toml": SAMPLE_BASE_CONFIG,
        ".decapod/managed/specs/ARCHITECTURE.md": "# Architecture\n\nThin Rust driver.\n",
        ".decapod/managed/specs/INTERFACES.md": "# Interfaces\n\nPublic contract.\n",
        ".decapod/managed/specs/OPERATIONS.md": SAMPLE_OPERATIONS_MD,
        ".decapod/managed/specs/SECURITY.md": "# Security\n\nFail closed.\n",
        # Reproduce PR #188 hazard using Decapod's real governance.json schema.
        ".decapod/governance.json": json.dumps(
            {
                "change": {"id": "change_BASE_0260"},
                "sections": {
                    "plan": {
                        "spec_reviews": [
                            {
                                "path": ".decapod/managed/specs/ARCHITECTURE.md",
                                "disposition": "unchanged_with_reason",
                            },
                            {
                                "path": ".decapod/managed/specs/INTERFACES.md",
                                "disposition": "updated",
                            },
                            {
                                "path": ".decapod/managed/specs/OPERATIONS.md",
                                "disposition": "unchanged_with_reason",
                            },
                            {
                                "path": ".decapod/managed/specs/SECURITY.md",
                                "disposition": "unchanged_with_reason",
                            },
                        ]
                    }
                },
            },
            indent=2,
        ),
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    run_git(root, "add", ".")
    run_git(root, "commit", "-m", "chore: seed base v0.26.0")
    base_sha = run_git(root, "rev-parse", "HEAD")

    # Release Please generated branch: metadata-only bump to 0.27.0.
    run_git(root, "checkout", "-b", "release-please--branches--main--components--dactyl-db")
    (root / "Cargo.toml").write_text(
        '[package]\nname = "dactyl-db"\nversion = "0.27.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (root / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "dactyl-db"\nversion = "0.27.0"\n',
        encoding="utf-8",
    )
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n"
        "## [0.27.0](https://github.com/DecapodLabs/dactyl/compare/v0.26.0...v0.27.0) (2026-12-10)\n\n"
        "### Features\n\n"
        "* release qualification helper (#173)\n\n"
        "## 0.26.0 (2026-12-09)\n\n"
        "### Features\n\n"
        "* relation transport\n",
        encoding="utf-8",
    )
    run_git(root, "add", "Cargo.toml", "Cargo.lock", "CHANGELOG.md")
    run_git(root, "commit", "-m", "chore(main): release 0.27.0")
    rp_sha = run_git(root, "rev-parse", "HEAD")

    run_git(root, "checkout", "main")
    return {
        "base_sha": base_sha,
        "rp_sha": rp_sha,
        "rp_branch": "release-please--branches--main--components--dactyl-db",
    }


def make_qualified_branch(
    root: Path,
    manifest: dict,
    *,
    branch: str = "agent/test/code_01-release-0.27.0",
    mutate_cargo_toml: bool = False,
    touch_src: bool = False,
    mutate_commands_digest: bool = False,
    inherit_change_id: bool = False,
    stale_interfaces_review: bool = False,
    fingerprint_only_ops: bool = False,
    multi_file_commit: bool = False,
    omit_checkpoint_trailer: bool = False,
) -> str:
    run_git(root, "checkout", "-b", branch, manifest["base_sha"])
    rp_ref = manifest["candidate_sha"]

    if multi_file_commit:
        for rel in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"):
            content = run_git(root, "show", f"{rp_ref}:{rel}") + "\n"
            (root / rel).write_text(content, encoding="utf-8")
        # Restore exact bytes for Cargo.toml/Cargo.lock/CHANGELOG.md
        for rel in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"):
            blob = qrc.git_show_bytes(root, rp_ref, rel)
            assert blob is not None
            (root / rel).write_bytes(blob)
        run_git(root, "add", "Cargo.toml", "Cargo.lock", "CHANGELOG.md")
        run_git(root, "commit", "-m", "bad: combined release files")
    else:
        for rel in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md"):
            blob = qrc.git_show_bytes(root, rp_ref, rel)
            assert blob is not None
            text = blob.decode("utf-8")
            if mutate_cargo_toml and rel == "Cargo.toml":
                text += "# altered\n"
            commit_file(
                root,
                rel,
                text,
                f"chore(release): preserve {rel} for v0.27.0",
                with_checkpoint=not (omit_checkpoint_trailer and rel == "Cargo.toml"),
            )

    if touch_src:
        commit_file(root, "src/lib.rs", "pub fn marker() -> u32 { 2 }\n", "bad: touch src")

    if mutate_commands_digest:
        bad_cfg = SAMPLE_BASE_CONFIG.replace(
            "sha256:17e776d1efd258822c76b0d908b27d4b0fc1a6b7d2097842a58205ae69f3d5a4",
            "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        )
        commit_file(root, ".decapod/config.toml", bad_cfg, "bad: change commands digest")

    existing_ops = (root / ".decapod/managed/specs/OPERATIONS.md").read_text(encoding="utf-8")
    if fingerprint_only_ops:
        updated_ops = existing_ops.replace("deadbeef", "cafebabe")
    else:
        updated_ops = qrc.apply_operations_update(existing_ops, manifest)
    commit_file(
        root,
        ".decapod/managed/specs/OPERATIONS.md",
        updated_ops,
        "docs(specs): qualify dactyl-db v0.27.0 in OPERATIONS.md",
    )

    gov = {
        "change": {"id": "change_BASE_0260" if inherit_change_id else "change_NEW_0270"},
        "sections": {
            "plan": {
                "spec_reviews": [
                    {
                        "path": ".decapod/managed/specs/ARCHITECTURE.md",
                        "disposition": "unchanged_with_reason",
                    },
                    {
                        "path": ".decapod/managed/specs/INTERFACES.md",
                        "disposition": (
                            "updated" if stale_interfaces_review else "unchanged_with_reason"
                        ),
                    },
                    {
                        "path": ".decapod/managed/specs/OPERATIONS.md",
                        "disposition": "updated",
                    },
                    {
                        "path": ".decapod/managed/specs/SECURITY.md",
                        "disposition": "unchanged_with_reason",
                    },
                ]
            }
        },
    }
    return commit_file(
        root,
        ".decapod/governance.json",
        json.dumps(gov, indent=2) + "\n",
        "chore(governance): record release qualification spec reviews",
        with_checkpoint=False,
    )


class QualifyReleaseCandidateTests(unittest.TestCase):
    def test_positive_end_to_end_qualification_and_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            refs = build_synthetic_repo(repo)
            manifest = qrc.inspect_candidate(repo, "main", refs["rp_branch"])
            self.assertEqual(manifest["status"], "ok")
            self.assertEqual(manifest["base_version"], "0.26.0")
            self.assertEqual(manifest["target_version"], "0.27.0")
            self.assertEqual(
                manifest["stale_spec_review_hazard"],
                [".decapod/managed/specs/INTERFACES.md"],
            )

            qualified_sha = make_qualified_branch(repo, manifest)
            report = qrc.verify_preservation(repo, manifest, qualified_sha)
            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["target_version"], "0.27.0")
            self.assertEqual(report["commit_count"], 5)
            self.assertEqual(
                report["spec_reviews_verified"][".decapod/managed/specs/OPERATIONS.md"],
                "updated",
            )
            self.assertEqual(
                report["spec_reviews_verified"][".decapod/managed/specs/INTERFACES.md"],
                "unchanged_with_reason",
            )

            plan = qrc.build_command_plan(manifest, "antigravity-release", "code_01test")
            joined = "\n".join(plan["commands"])
            self.assertIn("decapod validate", joined)
            self.assertIn("decapod govern policy consume", joined)
            self.assertIn("--disposition unchanged-with-reason", joined)
            self.assertNotIn("DECAPOD_VALIDATE_SKIP", joined)
            self.assertNotIn("--no-verify", joined)

    def test_rejects_non_metadata_diff_in_release_please_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            refs = build_synthetic_repo(repo)
            run_git(repo, "checkout", refs["rp_branch"])
            (repo / "src/lib.rs").write_text("pub fn marker() -> u32 { 99 }\n", encoding="utf-8")
            run_git(repo, "add", "src/lib.rs")
            run_git(repo, "commit", "-m", "sneaky source change")
            with self.assertRaises(qrc.QualificationError) as ctx:
                qrc.inspect_candidate(repo, "main", refs["rp_branch"])
            self.assertEqual(ctx.exception.code, "NON_METADATA_DIFF")

    def test_rejects_version_mismatch_and_non_advancing_versions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            refs = build_synthetic_repo(repo)
            run_git(repo, "checkout", refs["rp_branch"])
            (repo / "Cargo.lock").write_text(
                'version = 3\n\n[[package]]\nname = "dactyl-db"\nversion = "0.26.9"\n',
                encoding="utf-8",
            )
            run_git(repo, "add", "Cargo.lock")
            run_git(repo, "commit", "-m", "mismatched lock")
            with self.assertRaises(qrc.QualificationError) as ctx:
                qrc.inspect_candidate(repo, "main", refs["rp_branch"])
            self.assertEqual(ctx.exception.code, "VERSION_MISMATCH")

        # Only CHANGELOG.md changed -> MISSING_GENERATED_FILE
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            refs = build_synthetic_repo(repo)
            run_git(repo, "checkout", refs["rp_branch"])
            (repo / "Cargo.toml").write_text(
                '[package]\nname = "dactyl-db"\nversion = "0.26.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (repo / "Cargo.lock").write_text(
                'version = 3\n\n[[package]]\nname = "dactyl-db"\nversion = "0.26.0"\n',
                encoding="utf-8",
            )
            run_git(repo, "add", "Cargo.toml", "Cargo.lock")
            run_git(repo, "commit", "-m", "unchanged cargo files")
            with self.assertRaises(qrc.QualificationError) as ctx:
                qrc.inspect_candidate(repo, "main", refs["rp_branch"])
            self.assertEqual(ctx.exception.code, "MISSING_GENERATED_FILE")

        # Version downgrade (0.26.0 -> 0.25.9) -> VERSION_MISMATCH
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            refs = build_synthetic_repo(repo)
            run_git(repo, "checkout", refs["rp_branch"])
            (repo / "Cargo.toml").write_text(
                '[package]\nname = "dactyl-db"\nversion = "0.25.9"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (repo / "Cargo.lock").write_text(
                'version = 3\n\n[[package]]\nname = "dactyl-db"\nversion = "0.25.9"\n',
                encoding="utf-8",
            )
            run_git(repo, "add", "Cargo.toml", "Cargo.lock")
            run_git(repo, "commit", "-m", "downgrade version")
            with self.assertRaises(qrc.QualificationError) as ctx:
                qrc.inspect_candidate(repo, "main", refs["rp_branch"])
            self.assertEqual(ctx.exception.code, "VERSION_MISMATCH")

    def test_negative_controls_on_qualified_candidate(self) -> None:
        cases = [
            ("mutated_generated_bytes", {"mutate_cargo_toml": True}, "GENERATED_BYTES_MUTATED"),
            ("disallowed_src_edit", {"touch_src": True}, "DISALLOWED_QUALIFICATION_PATH"),
            ("commands_digest_changed", {"mutate_commands_digest": True}, "COMMANDS_CONTRACT_CHANGED"),
            ("inherited_change_id", {"inherit_change_id": True}, "INHERITED_GOVERNANCE_IDENTITY"),
            ("stale_interfaces_review", {"stale_interfaces_review": True}, "SPEC_REVIEW_DISPOSITION_MISMATCH"),
            ("fingerprint_only_ops", {"fingerprint_only_ops": True}, "FINGERPRINT_ONLY_SPECS"),
            ("multi_file_commit", {"multi_file_commit": True}, "MULTI_FILE_COMMIT"),
            ("missing_checkpoint_trailer", {"omit_checkpoint_trailer": True}, "MULTI_FILE_COMMIT"),
        ]
        for label, kwargs, expected_code in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = Path(tmp)
                    refs = build_synthetic_repo(repo)
                    manifest = qrc.inspect_candidate(repo, "main", refs["rp_branch"])
                    qualified_sha = make_qualified_branch(repo, manifest, **kwargs)
                    with self.assertRaises(qrc.QualificationError) as ctx:
                        qrc.verify_preservation(repo, manifest, qualified_sha)
                    self.assertEqual(ctx.exception.code, expected_code)

    def test_rejects_unclosed_generated_marker(self) -> None:
        broken = "# Operations\n<!-- decapod:codebase-attestation:start -->\nunclosed\n"
        with self.assertRaises(qrc.QualificationError) as ctx:
            qrc.strip_generated_blocks(broken)
        self.assertEqual(ctx.exception.code, "GENERATED_MARKER_COLLISION")


if __name__ == "__main__":
    unittest.main()
