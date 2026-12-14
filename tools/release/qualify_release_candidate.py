#!/usr/bin/env python3
"""Fail-closed qualification helper for Release Please metadata-only PRs (#173).

Composes an automated Release Please version bump (Cargo.toml, Cargo.lock,
CHANGELOG.md) with governed living-spec prose, byte-for-byte provenance checks,
and deterministic verification of Decapod checkpoint/spec-review invariants.

This tool never alters Rust library source, weakens validation gates, or
bypasses .github/workflows/release.yml publication authority.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python <3.11 fallback (e.g. macOS 3.9)
    tomllib = None  # type: ignore[assignment]

GENERATED_RELEASE_PATHS = ("CHANGELOG.md", "Cargo.lock", "Cargo.toml")
DISCOVERED_PROOF_SOURCES = (
    ".github/release.toml",
    ".github/workflows/decapod-validate.yml",
    ".github/workflows/pages.yml",
    ".github/workflows/release.yml",
    ".github/workflows/rust-contract.yml",
    "Cargo.lock",
    "Cargo.toml",
)
CANONICAL_REVIEW_SPECS = (
    ".decapod/managed/specs/ARCHITECTURE.md",
    ".decapod/managed/specs/INTERFACES.md",
    ".decapod/managed/specs/OPERATIONS.md",
    ".decapod/managed/specs/SECURITY.md",
)
OPERATIONS_SPEC_PATH = ".decapod/managed/specs/OPERATIONS.md"
ALLOWED_QUALIFICATION_EXACT_PATHS = frozenset(
    {
        "AGENTS.md",
        "CHANGELOG.md",
        "CLAUDE.md",
        "CODEX.md",
        "Cargo.lock",
        "Cargo.toml",
        "GEMINI.md",
        ".decapod/config.toml",
        ".decapod/governance.json",
        "tools/proof/Containerfile",
    }
)
ALLOWED_QUALIFICATION_PREFIXES = (".decapod/managed/",)
DECAPOD_MARKER_RE = re.compile(
    r"<!--\s*decapod:(?P<name>[a-z0-9:_-]+):(?P<edge>start|end)\s*-->"
)
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
CHANGELOG_HEADING_RE = re.compile(
    r"^##\s+\[?(?P<version>\d+\.\d+\.\d+)\]?(?:\s|\(|$)", re.MULTILINE
)
LEDGER_HEADING = "## Release Qualification Ledger"


@dataclass
class QualificationError(Exception):
    """Typed, fail-closed qualification refusal."""

    code: str
    message: str
    details: dict[str, Any] | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": "error",
            "code": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def run_git(repo: Path, args: list[str], *, text: bool = True) -> Any:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr if text else proc.stderr.decode("utf-8", "replace")
        raise QualificationError(
            "GIT_COMMAND_FAILED",
            f"git {' '.join(args)} failed: {err.strip()}",
            {"args": args, "returncode": proc.returncode},
        )
    return proc.stdout


def git_show_bytes(repo: Path, ref: str, rel_path: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:{rel_path}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def parse_semver(raw: str, label: str) -> tuple[int, int, int]:
    match = SEMVER_RE.match(raw.strip())
    if not match:
        raise QualificationError(
            "INVALID_SEMVER",
            f"{label} version {raw!r} is not a strict MAJOR.MINOR.PATCH semver",
            {"label": label, "version": raw},
        )
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _parse_toml_string_literal(raw_value: str) -> str | None:
    value = raw_value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1]
    return None


def _strip_toml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _fallback_parse_sections(text: str) -> tuple[dict[str, dict[str, str]], list[dict[str, str]]]:
    """Minimal strict section/[[package]] parser for Python <3.11 without tomllib."""
    sections: dict[str, dict[str, str]] = {}
    packages: list[dict[str, str]] = []
    current_section: str | None = None
    current_package: dict[str, str] | None = None

    for raw_line in text.splitlines():
        line = _strip_toml_comment(raw_line).strip()
        if not line:
            continue
        if line == "[[package]]":
            current_package = {}
            packages.append(current_package)
            current_section = None
            continue
        if line.startswith("[[") and line.endswith("]]"):
            current_package = None
            current_section = None
            continue
        if line.startswith("[") and line.endswith("]"):
            current_package = None
            current_section = line[1:-1].strip()
            sections.setdefault(current_section, {})
            continue
        if "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        val = _parse_toml_string_literal(raw_val)
        if val is None:
            continue
        if current_package is not None:
            current_package[key] = val
        elif current_section is not None:
            sections[current_section][key] = val
    return sections, packages


def parse_cargo_toml_version(raw: bytes) -> tuple[str, str]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise QualificationError(
            "INVALID_MANIFEST", f"failed to decode Cargo.toml: {exc}"
        ) from exc
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise QualificationError(
                "INVALID_MANIFEST", f"failed to parse Cargo.toml: {exc}"
            ) from exc
        package = parsed.get("package")
        if not isinstance(package, dict):
            raise QualificationError("INVALID_MANIFEST", "Cargo.toml missing [package]")
        name = package.get("name")
        version = package.get("version")
    else:
        sections, _ = _fallback_parse_sections(text)
        package = sections.get("package")
        if not package:
            raise QualificationError("INVALID_MANIFEST", "Cargo.toml missing [package]")
        name = package.get("name")
        version = package.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise QualificationError(
            "INVALID_MANIFEST", "Cargo.toml [package] missing name or version"
        )
    parse_semver(version, "Cargo.toml")
    return name, version


def parse_cargo_lock_version(raw: bytes, package_name: str) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise QualificationError(
            "INVALID_LOCKFILE", f"failed to decode Cargo.lock: {exc}"
        ) from exc
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise QualificationError(
                "INVALID_LOCKFILE", f"failed to parse Cargo.lock: {exc}"
            ) from exc
        packages = parsed.get("package", [])
    else:
        _, packages = _fallback_parse_sections(text)
    matches = [
        pkg.get("version")
        for pkg in packages
        if isinstance(pkg, dict) and pkg.get("name") == package_name
    ]
    if len(matches) != 1 or not isinstance(matches[0], str):
        raise QualificationError(
            "VERSION_MISMATCH",
            f"Cargo.lock must contain exactly one {package_name!r} package entry",
            {"package": package_name, "matches": matches},
        )
    parse_semver(matches[0], "Cargo.lock")
    return matches[0]


def extract_changelog_section(raw: bytes, version: str) -> str:
    text = raw.decode("utf-8", "strict")
    matches = list(CHANGELOG_HEADING_RE.finditer(text))
    for idx, match in enumerate(matches):
        if match.group("version") == version:
            start = match.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            body = text[start:end].strip()
            if not body:
                raise QualificationError(
                    "VERSION_MISMATCH",
                    f"CHANGELOG.md section for {version} is empty",
                    {"version": version},
                )
            lines = [line.rstrip() for line in body.splitlines() if line.strip()]
            return "\n".join(lines[:12])
    raise QualificationError(
        "VERSION_MISMATCH",
        f"CHANGELOG.md does not contain a release section for {version}",
        {"version": version},
    )


def strip_generated_blocks(markdown: str) -> str:
    """Remove paired <!-- decapod:*:start --> ... <!-- decapod:*:end --> blocks."""
    out: list[str] = []
    pos = 0
    active_block: str | None = None
    for match in DECAPOD_MARKER_RE.finditer(markdown):
        name = match.group("name")
        edge = match.group("edge")
        if edge == "start":
            if active_block is not None:
                raise QualificationError(
                    "GENERATED_MARKER_COLLISION",
                    f"nested decapod generated marker {name!r} inside {active_block!r}",
                )
            out.append(markdown[pos : match.start()])
            active_block = name
            pos = match.end()
        else:
            if active_block != name:
                raise QualificationError(
                    "GENERATED_MARKER_COLLISION",
                    f"unmatched decapod end marker {name!r} (active={active_block!r})",
                )
            active_block = None
            pos = match.end()
    if active_block is not None:
        raise QualificationError(
            "GENERATED_MARKER_COLLISION",
            f"unclosed decapod generated marker {active_block!r}",
        )
    out.append(markdown[pos:])
    return "\n".join(line.rstrip() for line in "".join(out).splitlines()).strip()


def first_generated_marker_index(markdown: str) -> int:
    # Validate marker pairing first so malformed files fail closed.
    strip_generated_blocks(markdown)
    match = DECAPOD_MARKER_RE.search(markdown)
    return match.start() if match else len(markdown)


def parse_config_digests(raw: bytes) -> tuple[str | None, str | None]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise QualificationError(
            "INVALID_CONFIG", f"failed to decode .decapod/config.toml: {exc}"
        ) from exc
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise QualificationError(
                "INVALID_CONFIG", f"failed to parse .decapod/config.toml: {exc}"
            ) from exc
        proof = parsed.get("proof", {})
        required_profile = proof.get("required_profile", {}) if isinstance(proof, dict) else {}
        repo_contract = proof.get("repository_contract", {}) if isinstance(proof, dict) else {}
        sources_digest = required_profile.get("reviewed_sources_digest")
        commands_digest = repo_contract.get("reviewed_commands_digest")
    else:
        sections, _ = _fallback_parse_sections(text)
        sources_digest = sections.get("proof.required_profile", {}).get("reviewed_sources_digest")
        commands_digest = sections.get("proof.repository_contract", {}).get("reviewed_commands_digest")
    return (
        sources_digest if isinstance(sources_digest, str) else None,
        commands_digest if isinstance(commands_digest, str) else None,
    )


def parse_governance(raw: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QualificationError(
            "INVALID_GOVERNANCE", f"failed to parse .decapod/governance.json: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise QualificationError("INVALID_GOVERNANCE", "governance.json root must be an object")
    return parsed


def extract_spec_reviews(gov: dict[str, Any]) -> dict[str, str]:
    """Extract {spec_path: status} from governance.json plan or validation sections."""
    reviews: dict[str, str] = {}
    sections = gov.get("sections", {}) if isinstance(gov.get("sections"), dict) else {}
    candidates = [
        gov.get("spec_reviews"),
        sections.get("spec_reviews"),
        sections.get("plan", {}).get("spec_reviews")
        if isinstance(sections.get("plan"), dict)
        else None,
        sections.get("validation", {}).get("spec_reviews")
        if isinstance(sections.get("validation"), dict)
        else None,
    ]
    for source in candidates:
        if isinstance(source, dict):
            for key, entry in source.items():
                if isinstance(entry, dict) and isinstance(entry.get("status"), str):
                    reviews[key] = entry["status"]
                elif isinstance(entry, str):
                    reviews[key] = entry
        elif isinstance(source, list):
            for entry in source:
                if isinstance(entry, dict):
                    path = entry.get("path") or entry.get("spec")
                    status = entry.get("status") or entry.get("disposition")
                    if isinstance(path, str) and isinstance(status, str):
                        reviews[path] = status
    return reviews


def extract_change_id(gov: dict[str, Any]) -> str | None:
    change = gov.get("change")
    if isinstance(change, dict):
        value = change.get("id") or change.get("change_id")
        if isinstance(value, str) and value.strip():
            return value.strip()
    for key in ("change_id", "id"):
        value = gov.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    workstream = gov.get("workstream")
    if isinstance(workstream, dict):
        value = workstream.get("change_id") or workstream.get("id")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def inspect_candidate(repo: Path, base_ref: str, candidate_ref: str) -> dict[str, Any]:
    base_sha = run_git(repo, ["rev-parse", "--verify", base_ref]).strip()
    candidate_sha = run_git(repo, ["rev-parse", "--verify", candidate_ref]).strip()

    changed_raw = run_git(
        repo, ["diff", "--name-only", f"{base_sha}..{candidate_sha}"]
    ).splitlines()
    changed_paths = sorted(p.strip() for p in changed_raw if p.strip())
    unexpected = [p for p in changed_paths if p not in GENERATED_RELEASE_PATHS]
    if unexpected:
        raise QualificationError(
            "NON_METADATA_DIFF",
            "Release Please candidate modified paths outside Cargo.toml, Cargo.lock, and CHANGELOG.md",
            {"unexpected_paths": unexpected, "changed_paths": changed_paths},
        )
    missing_diff = [p for p in GENERATED_RELEASE_PATHS if p not in changed_paths]
    if missing_diff:
        raise QualificationError(
            "MISSING_GENERATED_FILE",
            "Release Please candidate must update all three release metadata files",
            {"missing_paths": missing_diff, "changed_paths": changed_paths},
        )

    base_files: dict[str, bytes] = {}
    cand_files: dict[str, bytes] = {}
    for rel in GENERATED_RELEASE_PATHS:
        base_blob = git_show_bytes(repo, base_sha, rel)
        cand_blob = git_show_bytes(repo, candidate_sha, rel)
        if base_blob is None or cand_blob is None:
            raise QualificationError(
                "MISSING_GENERATED_FILE",
                f"required release file {rel!r} missing in base or candidate",
                {"path": rel},
            )
        base_files[rel] = base_blob
        cand_files[rel] = cand_blob

    package_name, base_version = parse_cargo_toml_version(base_files["Cargo.toml"])
    cand_pkg_name, target_version = parse_cargo_toml_version(cand_files["Cargo.toml"])
    if cand_pkg_name != package_name:
        raise QualificationError(
            "VERSION_MISMATCH",
            f"package name changed from {package_name!r} to {cand_pkg_name!r}",
        )
    lock_version = parse_cargo_lock_version(cand_files["Cargo.lock"], package_name)
    if lock_version != target_version:
        raise QualificationError(
            "VERSION_MISMATCH",
            f"Cargo.lock version {lock_version!r} does not match Cargo.toml {target_version!r}",
            {"cargo_toml": target_version, "cargo_lock": lock_version},
        )
    if parse_semver(target_version, "candidate") <= parse_semver(base_version, "base"):
        raise QualificationError(
            "VERSION_MISMATCH",
            f"target version {target_version} must strictly advance past base version {base_version}",
            {"base_version": base_version, "target_version": target_version},
        )
    changelog_excerpt = extract_changelog_section(cand_files["CHANGELOG.md"], target_version)

    discovered_sources: dict[str, str] = {}
    for rel in DISCOVERED_PROOF_SOURCES:
        blob = git_show_bytes(repo, candidate_sha, rel)
        if blob is not None:
            discovered_sources[rel] = sha256_bytes(blob)

    base_config = git_show_bytes(repo, base_sha, ".decapod/config.toml")
    base_sources_digest, base_commands_digest = (
        parse_config_digests(base_config) if base_config is not None else (None, None)
    )

    base_gov_bytes = git_show_bytes(repo, base_sha, ".decapod/governance.json")
    base_change_id: str | None = None
    stale_spec_review_hazard: list[str] = []
    if base_gov_bytes is not None:
        base_gov = parse_governance(base_gov_bytes)
        base_change_id = extract_change_id(base_gov)
        base_reviews = extract_spec_reviews(base_gov)
        stale_spec_review_hazard = sorted(
            spec for spec, status in base_reviews.items() if status == "updated"
        )

    return {
        "schema_version": "1.0.0",
        "status": "ok",
        "package_name": package_name,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "candidate_ref": candidate_ref,
        "candidate_sha": candidate_sha,
        "base_version": base_version,
        "target_version": target_version,
        "generated_files": {
            rel: {
                "sha256": sha256_bytes(cand_files[rel]),
                "bytes": len(cand_files[rel]),
            }
            for rel in GENERATED_RELEASE_PATHS
        },
        "discovered_sources": discovered_sources,
        "base_reviewed_sources_digest": base_sources_digest,
        "base_reviewed_commands_digest": base_commands_digest,
        "base_change_id": base_change_id,
        "stale_spec_review_hazard": stale_spec_review_hazard,
        "requires_spec_qualification": True,
        "requires_policy_transition_approval": True,
        "changelog_excerpt": changelog_excerpt,
    }


def render_operations_entry(manifest: dict[str, Any]) -> str:
    pkg = manifest["package_name"]
    target = manifest["target_version"]
    base_ver = manifest["base_version"]
    base_sha = manifest["base_sha"][:12]
    cand_sha = manifest["candidate_sha"][:12]
    files = manifest["generated_files"]
    excerpt_lines = [
        f"  > {line}" for line in manifest["changelog_excerpt"].splitlines()[:8]
    ]
    excerpt_block = "\n".join(excerpt_lines)
    return (
        f"### Release Qualification: {pkg} v{target}\n\n"
        f"- **Version transition**: `{base_ver}` (`{base_sha}`) -> `{target}` (generated candidate `{cand_sha}`).\n"
        f"- **Preserved Release Please provenance (byte-for-byte)**:\n"
        f"  - `Cargo.toml`: `{files['Cargo.toml']['sha256']}` ({files['Cargo.toml']['bytes']} bytes)\n"
        f"  - `Cargo.lock`: `{files['Cargo.lock']['sha256']}` ({files['Cargo.lock']['bytes']} bytes)\n"
        f"  - `CHANGELOG.md`: `{files['CHANGELOG.md']['sha256']}` ({files['CHANGELOG.md']['bytes']} bytes)\n"
        f"- **Release changelog scope**:\n"
        f"{excerpt_block}\n"
        f"- **Qualification & authority boundary**: Metadata-only release qualification preserves Rust library source, `reviewed_commands_digest`, and `.github/workflows/release.yml` publication authority. Passing `decapod validate` qualifies this candidate for review; actual GitHub Release creation and `crates.io` publication remain unattested until the post-merge release workflow reports `release_created=true` and `cargo publish` succeeds.\n"
    )


def apply_operations_update(existing_markdown: str, manifest: dict[str, Any]) -> str:
    marker_idx = first_generated_marker_index(existing_markdown)
    authored = existing_markdown[:marker_idx].rstrip()
    generated = existing_markdown[marker_idx:]
    entry = render_operations_entry(manifest).strip()
    entry_header = f"### Release Qualification: {manifest['package_name']} v{manifest['target_version']}"

    if entry_header in authored:
        pattern = re.compile(
            re.escape(entry_header) + r"[\s\S]*?(?=\n### |\n## |\Z)"
        )
        new_authored = pattern.sub(entry, authored, count=1).rstrip()
    elif LEDGER_HEADING in authored:
        idx = authored.index(LEDGER_HEADING) + len(LEDGER_HEADING)
        prefix = authored[:idx].rstrip()
        suffix = authored[idx:].lstrip("\n")
        new_authored = f"{prefix}\n\n{entry}\n\n{suffix}".rstrip()
    else:
        new_authored = f"{authored}\n\n{LEDGER_HEADING}\n\n{entry}".rstrip()

    if generated:
        updated = f"{new_authored}\n\n{generated.lstrip()}"
    else:
        updated = f"{new_authored}\n"

    # Fail closed if generated blocks changed or no material authored diff resulted.
    if existing_markdown[marker_idx:] != updated[first_generated_marker_index(updated) :]:
        raise QualificationError(
            "GENERATED_MARKER_COLLISION",
            "generated decapod blocks changed while rendering OPERATIONS.md update",
        )
    if strip_generated_blocks(updated) == strip_generated_blocks(existing_markdown):
        raise QualificationError(
            "FINGERPRINT_ONLY_SPECS",
            "OPERATIONS.md authored content is already identical; no material authored diff produced",
        )
    return updated


def is_allowed_qualification_path(path: str) -> bool:
    if path in ALLOWED_QUALIFICATION_EXACT_PATHS:
        return True
    return any(path.startswith(prefix) for prefix in ALLOWED_QUALIFICATION_PREFIXES)


def verify_preservation(
    repo: Path, manifest: dict[str, Any], qualified_ref: str
) -> dict[str, Any]:
    base_sha = manifest["base_sha"]
    qualified_sha = run_git(repo, ["rev-parse", "--verify", qualified_ref]).strip()

    # 1. Verify exact byte-for-byte preservation of generated Release Please files.
    for rel, expected in manifest["generated_files"].items():
        actual_blob = git_show_bytes(repo, qualified_sha, rel)
        if actual_blob is None:
            raise QualificationError(
                "GENERATED_BYTES_MUTATED",
                f"generated release file {rel!r} is missing in qualified ref",
                {"path": rel},
            )
        actual_sha = sha256_bytes(actual_blob)
        if actual_sha != expected["sha256"]:
            raise QualificationError(
                "GENERATED_BYTES_MUTATED",
                f"generated release file {rel!r} digest changed from {expected['sha256']} to {actual_sha}",
                {"path": rel, "expected": expected["sha256"], "actual": actual_sha},
            )

    # 2. Verify only allowed qualification paths changed relative to base.
    changed_paths = sorted(
        p.strip()
        for p in run_git(repo, ["diff", "--name-only", f"{base_sha}..{qualified_sha}"]).splitlines()
        if p.strip()
    )
    disallowed = [p for p in changed_paths if not is_allowed_qualification_path(p)]
    if disallowed:
        raise QualificationError(
            "DISALLOWED_QUALIFICATION_PATH",
            "qualified release candidate modified paths outside the governed metadata/spec envelope",
            {"disallowed_paths": disallowed},
        )

    # 3. Verify reviewed_commands_digest in .decapod/config.toml is preserved.
    qual_config = git_show_bytes(repo, qualified_sha, ".decapod/config.toml")
    if qual_config is None:
        raise QualificationError("INVALID_CONFIG", ".decapod/config.toml missing in qualified ref")
    qual_sources_digest, qual_commands_digest = parse_config_digests(qual_config)
    if (
        manifest.get("base_reviewed_commands_digest") is not None
        and qual_commands_digest != manifest["base_reviewed_commands_digest"]
    ):
        raise QualificationError(
            "COMMANDS_CONTRACT_CHANGED",
            "reviewed_commands_digest must remain unchanged during release qualification",
            {
                "expected": manifest["base_reviewed_commands_digest"],
                "actual": qual_commands_digest,
            },
        )

    # 4. Verify OPERATIONS.md has a material authored diff citing version and digests.
    base_ops_blob = git_show_bytes(repo, base_sha, OPERATIONS_SPEC_PATH) or b""
    qual_ops_blob = git_show_bytes(repo, qualified_sha, OPERATIONS_SPEC_PATH)
    if qual_ops_blob is None:
        raise QualificationError("FINGERPRINT_ONLY_SPECS", f"{OPERATIONS_SPEC_PATH} missing")
    base_ops_authored = strip_generated_blocks(base_ops_blob.decode("utf-8", "strict"))
    qual_ops_authored = strip_generated_blocks(qual_ops_blob.decode("utf-8", "strict"))
    if base_ops_authored == qual_ops_authored:
        raise QualificationError(
            "FINGERPRINT_ONLY_SPECS",
            f"{OPERATIONS_SPEC_PATH} has no material authored prose diff outside generated blocks",
        )
    target_version = manifest["target_version"]
    required_tokens = [
        target_version,
        manifest["generated_files"]["Cargo.toml"]["sha256"],
        manifest["generated_files"]["Cargo.lock"]["sha256"],
        manifest["generated_files"]["CHANGELOG.md"]["sha256"],
    ]
    missing_tokens = [tok for tok in required_tokens if tok not in qual_ops_authored]
    if missing_tokens:
        raise QualificationError(
            "FINGERPRINT_ONLY_SPECS",
            f"{OPERATIONS_SPEC_PATH} authored prose must cite exact target version and provenance digests",
            {"missing_tokens": missing_tokens},
        )

    # 5. Verify fresh governance identity and honest 4-spec reviews.
    qual_gov_blob = git_show_bytes(repo, qualified_sha, ".decapod/governance.json")
    if qual_gov_blob is None:
        raise QualificationError("INVALID_GOVERNANCE", ".decapod/governance.json missing")
    qual_gov = parse_governance(qual_gov_blob)
    qual_change_id = extract_change_id(qual_gov)
    base_change_id = manifest.get("base_change_id")
    if not qual_change_id or (base_change_id is not None and qual_change_id == base_change_id):
        raise QualificationError(
            "INHERITED_GOVERNANCE_IDENTITY",
            "qualified release candidate must use a fresh workstream change_id distinct from base",
            {"base_change_id": base_change_id, "qualified_change_id": qual_change_id},
        )

    reviews = extract_spec_reviews(qual_gov)
    unchanged_dispositions = {"unchanged", "unchanged_with_reason", "unchanged-with-reason"}
    for spec_path in CANONICAL_REVIEW_SPECS:
        base_spec = (git_show_bytes(repo, base_sha, spec_path) or b"").decode("utf-8", "strict")
        qual_spec = (git_show_bytes(repo, qualified_sha, spec_path) or b"").decode("utf-8", "strict")
        has_authored_diff = strip_generated_blocks(base_spec) != strip_generated_blocks(qual_spec)
        recorded = reviews.get(spec_path)
        if has_authored_diff:
            matches = recorded == "updated"
            expected_status = "updated"
        else:
            matches = recorded in unchanged_dispositions
            expected_status = "unchanged_with_reason"
        if not matches:
            raise QualificationError(
                "SPEC_REVIEW_DISPOSITION_MISMATCH",
                f"{spec_path} recorded review disposition {recorded!r} does not match actual authored diff ({expected_status!r})",
                {
                    "spec": spec_path,
                    "recorded": recorded,
                    "expected": expected_status,
                },
            )

    # 6. Verify strict 1-file-per-commit history and Decapod-Checkpoint trailers.
    commits = [
        line.strip()
        for line in run_git(repo, ["rev-list", "--reverse", f"{base_sha}..{qualified_sha}"]).splitlines()
        if line.strip()
    ]
    if not commits:
        raise QualificationError(
            "MULTI_FILE_COMMIT", "qualified ref has no commits ahead of base"
        )
    for commit in commits:
        files_in_commit = [
            p.strip()
            for p in run_git(
                repo, ["diff-tree", "--no-commit-id", "--name-only", "-r", commit]
            ).splitlines()
            if p.strip()
        ]
        if len(files_in_commit) != 1:
            raise QualificationError(
                "MULTI_FILE_COMMIT",
                f"commit {commit[:12]} touched {len(files_in_commit)} files; strict 1-file-per-commit required",
                {"commit": commit, "files": files_in_commit},
            )
        only_file = files_in_commit[0]
        if only_file != ".decapod/governance.json":
            body = run_git(repo, ["show", "-s", "--format=%B", commit])
            if "Decapod-Checkpoint:" not in body:
                raise QualificationError(
                    "MULTI_FILE_COMMIT",
                    f"material commit {commit[:12]} ({only_file}) is missing a Decapod-Checkpoint trailer",
                    {"commit": commit, "file": only_file},
                )

    return {
        "status": "ok",
        "base_sha": base_sha,
        "qualified_sha": qualified_sha,
        "target_version": target_version,
        "commit_count": len(commits),
        "qualified_change_id": qual_change_id,
        "reviewed_sources_digest": qual_sources_digest,
        "reviewed_commands_digest": qual_commands_digest,
        "spec_reviews_verified": {spec: reviews[spec] for spec in CANONICAL_REVIEW_SPECS},
        "generated_files_preserved": sorted(manifest["generated_files"].keys()),
    }


def build_command_plan(manifest: dict[str, Any], agent_id: str, task_id: str) -> dict[str, Any]:
    target = manifest["target_version"]
    cand_ref = manifest["candidate_ref"]
    branch = f"agent/{agent_id}/{task_id}-release-{target}"
    commands = [
        "decapod docs ingest && decapod session acquire",
        f"decapod todo claim --id {task_id}",
        f"decapod workspace ensure --branch {branch}",
        f"git checkout {cand_ref} -- Cargo.toml && trailer=$(decapod govern artifacts checkpoint --id chk-release-cargo-toml --summary 'chore(release): preserve Release Please Cargo.toml for v{target}' --trailer) && git add Cargo.toml && git commit -m 'chore(release): preserve Release Please Cargo.toml for v{target}' --trailer \"$trailer\"",
        f"git checkout {cand_ref} -- Cargo.lock && trailer=$(decapod govern artifacts checkpoint --id chk-release-cargo-lock --summary 'chore(release): preserve Release Please Cargo.lock for v{target}' --trailer) && git add Cargo.lock && git commit -m 'chore(release): preserve Release Please Cargo.lock for v{target}' --trailer \"$trailer\"",
        f"git checkout {cand_ref} -- CHANGELOG.md && trailer=$(decapod govern artifacts checkpoint --id chk-release-changelog --summary 'chore(release): preserve Release Please CHANGELOG.md for v{target}' --trailer) && git add CHANGELOG.md && git commit -m 'chore(release): preserve Release Please CHANGELOG.md for v{target}' --trailer \"$trailer\"",
        "decapod rpc --op agent.init  # inspect inventory_digest and update [proof.required_profile].reviewed_sources_digest in .decapod/config.toml (1-file checkpointed commit)",
        f"python3 tools/release/qualify_release_candidate.py render-spec-update --manifest <manifest.json> --operations-spec {OPERATIONS_SPEC_PATH} --apply  # then 1-file checkpointed commit",
        "decapod rpc --op specs.refresh --params '{}'  # commit each refreshed file 1-by-1 with Decapod-Checkpoint trailers",
        "decapod govern plan review-spec --path .decapod/managed/specs/OPERATIONS.md --disposition updated --reason 'Recorded v"
        + target
        + " release qualification provenance and proof boundary.'",
        "decapod govern plan review-spec --path .decapod/managed/specs/ARCHITECTURE.md --disposition unchanged-with-reason --reason 'Metadata-only release bump; crate architecture unchanged.'",
        "decapod govern plan review-spec --path .decapod/managed/specs/INTERFACES.md --disposition unchanged-with-reason --reason 'Metadata-only release bump; public Rust API and wire contracts unchanged.'",
        "decapod govern plan review-spec --path .decapod/managed/specs/SECURITY.md --disposition unchanged-with-reason --reason 'Metadata-only release bump; security boundaries unchanged.'",
        "decapod govern artifacts checkpoint --id chk-release-governance --summary 'chore(governance): record release qualification spec reviews' && git add .decapod/governance.json && git commit -m 'chore(governance): record release qualification spec reviews'",
        "python3 tools/release/qualify_release_candidate.py verify-preservation --repo . --manifest <manifest.json> --qualified-ref HEAD",
        "decapod govern artifacts verify-checkpoints --base-branch origin/main",
        "decapod validate  # if ACCEPTED_REPOSITORY_CONTRACT_CHANGED is reported for Cargo.toml/Cargo.lock, obtain independent maintainer receipt and run `decapod govern policy consume --receipt <path>` or `--github-pr <number>`, then rerun `decapod validate`",
    ]
    return {
        "status": "ok",
        "target_version": target,
        "branch": branch,
        "commands": commands,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed qualification helper for Release Please metadata-only PRs (#173)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect a Release Please metadata-only candidate.")
    p_inspect.add_argument("--repo", type=Path, default=Path("."))
    p_inspect.add_argument("--base-ref", default="origin/main")
    p_inspect.add_argument("--candidate-ref", required=True)
    p_inspect.add_argument("--output", type=Path)

    p_render = sub.add_parser(
        "render-spec-update",
        help="Render (and optionally apply) the authored OPERATIONS.md release qualification entry.",
    )
    p_render.add_argument("--manifest", type=Path, required=True)
    p_render.add_argument("--operations-spec", type=Path, default=Path(OPERATIONS_SPEC_PATH))
    p_render.add_argument("--apply", action="store_true")

    p_verify = sub.add_parser(
        "verify-preservation",
        help="Verify byte preservation, governance identity, honest spec reviews, and 1-file-per-commit history.",
    )
    p_verify.add_argument("--repo", type=Path, default=Path("."))
    p_verify.add_argument("--manifest", type=Path, required=True)
    p_verify.add_argument("--qualified-ref", default="HEAD")

    p_plan = sub.add_parser(
        "plan-commands",
        help="Emit the ordered non-bypassing Decapod qualification command sequence.",
    )
    p_plan.add_argument("--manifest", type=Path, required=True)
    p_plan.add_argument("--agent-id", default="release-qualifier")
    p_plan.add_argument("--task-id", default="<task-id>")

    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            payload = inspect_candidate(args.repo, args.base_ref, args.candidate_ref)
            rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            sys.stdout.write(rendered)
            return 0

        if args.command == "render-spec-update":
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            entry = render_operations_entry(manifest)
            if args.apply:
                existing = args.operations_spec.read_text(encoding="utf-8")
                updated = apply_operations_update(existing, manifest)
                args.operations_spec.write_text(updated, encoding="utf-8")
            payload = {
                "status": "ok",
                "applied": bool(args.apply),
                "operations_spec": str(args.operations_spec),
                "target_version": manifest["target_version"],
                "entry": entry,
            }
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            return 0

        if args.command == "verify-preservation":
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            payload = verify_preservation(args.repo, manifest, args.qualified_ref)
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            return 0

        if args.command == "plan-commands":
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            payload = build_command_plan(manifest, args.agent_id, args.task_id)
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            return 0

        raise QualificationError("UNKNOWN_COMMAND", f"unknown subcommand: {args.command}")
    except QualificationError as exc:
        sys.stderr.write(json.dumps(exc.to_payload(), indent=2, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
