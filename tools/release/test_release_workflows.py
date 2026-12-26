#!/usr/bin/env python3
"""Workflow contract and release-only PR classifier tests for DecapodLabs/dactyl.

Run via:
  python3 -m unittest tools/release/test_release_workflows.py -v
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RELEASE_YML = REPO_ROOT / ".github" / "workflows" / "release.yml"
DECAPOD_VALIDATE_YML = REPO_ROOT / ".github" / "workflows" / "decapod-validate.yml"


def _run_git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _extract_classify_script(workflow_text: str) -> str:
    """Extract the shell script inside the 'Classify release-only PR diff' step."""
    lines = workflow_text.splitlines()
    in_step = False
    in_run = False
    run_indent = 0
    script_lines: List[str] = []

    for line in lines:
        if re.match(r"^\s*-\s+name:\s+Classify release-only PR diff\s*$", line):
            in_step = True
            continue
        if not in_step:
            continue
        if not in_run:
            m_run = re.match(r"^(\s*)run:\s*\|\s*$", line)
            if m_run:
                in_run = True
                run_indent = len(m_run.group(1)) + 2
            continue
        if line.strip() == "":
            script_lines.append("")
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent < run_indent:
            break
        script_lines.append(line[run_indent:])

    assert script_lines, "Could not locate Classify release-only PR diff run block"
    return "\n".join(script_lines) + "\n"


def _run_classify_step(
    repo: Path,
    script: str,
    *,
    event_name: str,
    head_ref: str,
    has_release_label: bool,
    change_base: str,
    change_head: str,
) -> Dict[str, str]:
    with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8", delete=False) as out_file:
        out_path = Path(out_file.name)
    try:
        env = dict(os.environ)
        env.update(
            {
                "EVENT_NAME": event_name,
                "HEAD_REF": head_ref,
                "HAS_RELEASE_LABEL": "true" if has_release_label else "false",
                "CHANGE_BASE": change_base,
                "CHANGE_HEAD": change_head,
                "GITHUB_OUTPUT": str(out_path),
            }
        )
        proc = subprocess.run(
            ["bash", "-c", script],
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        _ = proc.stdout
        outputs: Dict[str, str] = {}
        for line in out_path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                outputs[k] = v
        return outputs
    finally:
        out_path.unlink(missing_ok=True)


def _init_temp_repo() -> Tuple[tempfile.TemporaryDirectory[str], Path, str]:
    tmp = tempfile.TemporaryDirectory()
    repo = Path(tmp.name)
    _run_git(repo, "init", "-b", "main")
    _run_git(repo, "config", "user.name", "Test")
    _run_git(repo, "config", "user.email", "test@example.com")
    (repo / "Cargo.toml").write_text('[package]\nname = "dactyl-db"\nversion = "0.30.0"\n', encoding="utf-8")
    (repo / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "dactyl-db"\nversion = "0.30.0"\n', encoding="utf-8")
    (repo / "CHANGELOG.md").write_text("# Changelog\n\n## 0.30.0\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "lib.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
    _run_git(repo, "add", ".")
    _run_git(repo, "commit", "-m", "base")
    base_sha = _run_git(repo, "rev-parse", "HEAD")
    return tmp, repo, base_sha


class TestDactylWorkflows(unittest.TestCase):
    def test_workflows_parse_as_valid_yaml(self) -> None:
        ruby = shutil.which("ruby")
        self.assertIsNotNone(ruby, "ruby is required for YAML syntax verification")
        for path in (RELEASE_YML, DECAPOD_VALIDATE_YML):
            proc = subprocess.run(
                [ruby, "-ryaml", "-e", "YAML.load_file(ARGV[0])", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"YAML parse failed for {path.name}: {proc.stderr}",
            )

    def test_release_workflow_cascade_contract_and_safety(self) -> None:
        text = RELEASE_YML.read_text(encoding="utf-8")
        publish_idx = text.find("Publish to crates.io")
        cascade_idx = text.find("Emit upstream-release-published cascade")
        self.assertGreater(publish_idx, 0)
        self.assertGreater(cascade_idx, publish_idx, "Cascade step must run after Publish to crates.io")

        required_snippets = [
            "googleapis/release-please-action@v4",
            "steps.release.outputs.release_created",
            "workflow_dispatch:",
            "CASCADE_APP_ID",
            "CASCADE_APP_PRIVATE_KEY",
            "GH_APP_ID",
            "GH_APP_PRIVATE_KEY",
            "repositories: memoria,decapod",
            "continue-on-error: true",
            "upstream-release-published",
            "DecapodLabs/memoria",
            "DecapodLabs/decapod",
            "decapodlabs.release_cascade.v1",
            '"source_repo": "DecapodLabs/dactyl"',
            '"package": "dactyl-db"',
            '"commit_sha": commit_sha',
            "skipped_unconfigured",
            "::notice::",
        ]
        for needle in required_snippets:
            self.assertIn(needle, text, msg=f"release.yml missing contract token: {needle!r}")

        self.assertNotIn("pull_request:", text)
        self.assertNotIn("sys.exit(1)", text, "Cascade dispatch must be non-blocking")

        for line in text.splitlines():
            stripped = line.strip()
            if "${{ inputs." in stripped or "${{ github.event." in stripped:
                self.assertRegex(
                    stripped,
                    r"^[A-Z0-9_]+:\s*\$\{\{",
                    msg=f"Unsafe inline expression in release.yml: {line!r}",
                )

    def test_decapod_validate_workflow_invariants_and_classifier(self) -> None:
        text = DECAPOD_VALIDATE_YML.read_text(encoding="utf-8")
        for needle in [
            "Classify release-only PR diff",
            "CHANGE_BASE",
            "CHANGE_HEAD",
            "CHANGE_EVENT",
            "DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES",
            "DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1",
            "release-please--*|release-plz-*",
            "Cargo.toml|Cargo.lock|CHANGELOG.md|.release-please-manifest.json",
            "steps.classify.outputs.release_only != 'true'",
        ]:
            self.assertIn(needle, text, msg=f"decapod-validate.yml missing token: {needle!r}")

        for line in text.splitlines():
            stripped = line.strip()
            if "${{ inputs." in stripped or "${{ github.event." in stripped:
                self.assertRegex(
                    stripped,
                    r"^[A-Z0-9_]+:\s*\$\{\{",
                    msg=f"Unsafe inline expression in decapod-validate.yml: {line!r}",
                )

        script = _extract_classify_script(text)

        # 1. Positive: release-please-- branch touching only allowed release files.
        tmp, repo, base_sha = _init_temp_repo()
        with tmp:
            (repo / "Cargo.toml").write_text('[package]\nname = "dactyl-db"\nversion = "0.31.0"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text('version = 3\n[[package]]\nname = "dactyl-db"\nversion = "0.31.0"\n', encoding="utf-8")
            (repo / "CHANGELOG.md").write_text("# Changelog\n\n## 0.31.0\n\n## 0.30.0\n", encoding="utf-8")
            (repo / ".release-please-manifest.json").write_text('{".":"0.31.0"}\n', encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "chore(main): release 0.31.0")
            rel_head = _run_git(repo, "rev-parse", "HEAD")

            out_rp = _run_classify_step(
                repo,
                script,
                event_name="pull_request",
                head_ref="release-please--branches--main--components--dactyl-db",
                has_release_label=False,
                change_base=base_sha,
                change_head=rel_head,
            )
            self.assertEqual(out_rp["release_only"], "true")
            self.assertEqual(out_rp["change_event"], "push")
            self.assertEqual(out_rp["skip_fingerprint_gates"], "1")

            # release-plz-* prefix also admitted for metadata-only diff.
            out_plz = _run_classify_step(
                repo,
                script,
                event_name="pull_request",
                head_ref="release-plz-2026-12-25",
                has_release_label=False,
                change_base=base_sha,
                change_head=rel_head,
            )
            self.assertEqual(out_plz["release_only"], "true")

            # release label also admitted for metadata-only diff.
            out_lbl = _run_classify_step(
                repo,
                script,
                event_name="pull_request",
                head_ref="chore/release-bump",
                has_release_label=True,
                change_base=base_sha,
                change_head=rel_head,
            )
            self.assertEqual(out_lbl["release_only"], "true")

            # Negative: normal feature branch touching only Cargo.toml is NOT release-only.
            out_normal = _run_classify_step(
                repo,
                script,
                event_name="pull_request",
                head_ref="agent/foo/feat-bump",
                has_release_label=False,
                change_base=base_sha,
                change_head=rel_head,
            )
            self.assertEqual(out_normal["release_only"], "false")
            self.assertEqual(out_normal["change_event"], "pull_request")
            self.assertEqual(out_normal["skip_fingerprint_gates"], "")

            # Negative: release-please-- branch sneaking in src/lib.rs is rejected.
            (repo / "src" / "lib.rs").write_text("pub fn ok() -> bool { false }\n", encoding="utf-8")
            _run_git(repo, "add", "src/lib.rs")
            _run_git(repo, "commit", "-m", "sneak code change")
            mixed_head = _run_git(repo, "rev-parse", "HEAD")

            out_mixed = _run_classify_step(
                repo,
                script,
                event_name="pull_request",
                head_ref="release-please--branches--main--components--dactyl-db",
                has_release_label=True,
                change_base=base_sha,
                change_head=mixed_head,
            )
            self.assertEqual(out_mixed["release_only"], "false")
            self.assertEqual(out_mixed["change_event"], "pull_request")
            self.assertEqual(out_mixed["skip_fingerprint_gates"], "")

            # Negative: executable mode bit on Cargo.toml fails closed.
            _run_git(repo, "checkout", "--quiet", rel_head)
            os.chmod(repo / "Cargo.toml", 0o755)
            _run_git(repo, "add", "Cargo.toml")
            _run_git(repo, "commit", "-m", "chmod Cargo.toml")
            exec_head = _run_git(repo, "rev-parse", "HEAD")
            out_exec = _run_classify_step(
                repo,
                script,
                event_name="pull_request",
                head_ref="release-please--branches--main",
                has_release_label=True,
                change_base=base_sha,
                change_head=exec_head,
            )
            self.assertEqual(out_exec["release_only"], "false")

            # Push event retains push + skip_fingerprint_gates=1 with release_only=false.
            out_push = _run_classify_step(
                repo,
                script,
                event_name="push",
                head_ref="",
                has_release_label=False,
                change_base=base_sha,
                change_head=mixed_head,
            )
            self.assertEqual(out_push["release_only"], "false")
            self.assertEqual(out_push["change_event"], "push")
            self.assertEqual(out_push["skip_fingerprint_gates"], "1")


if __name__ == "__main__":
    unittest.main()
