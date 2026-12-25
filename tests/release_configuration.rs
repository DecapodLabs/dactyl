const RELEASE_CONFIG: &str = include_str!("../.github/release.toml");
const DATABASE_MANIFEST: &str = include_str!("../Cargo.toml");
const DATABASE_LOCK: &str = include_str!("../Cargo.lock");
const CHANGELOG: &str = include_str!("../CHANGELOG.md");
const RELEASE_WORKFLOW: &str = include_str!("../.github/workflows/release.yml");
const DECAPOD_VALIDATE_WORKFLOW: &str = include_str!("../.github/workflows/decapod-validate.yml");
const DECAPOD_CONFIG: &str = include_str!("../.decapod/config.toml");
const PROOF_CONTAINERFILE: &str = include_str!("../tools/proof/Containerfile");
const QUALIFY_RELEASE_TOOL: &str = include_str!("../tools/release/qualify_release_candidate.py");
const RELEASE_QUALIFICATION_DOC: &str = include_str!("../docs/release-qualification.md");

fn workspace_setting(name: &str) -> &str {
    let mut in_workspace = false;
    for line in RELEASE_CONFIG.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_workspace = line == "[workspace]";
            continue;
        }
        if in_workspace {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == name {
                    return value.trim();
                }
            }
        }
    }
    panic!("missing [workspace].{name}");
}

fn manifest_package_version(manifest: &str) -> &str {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "version" {
                    return value.trim().trim_matches('"');
                }
            }
        }
    }
    panic!("missing [package].version");
}

fn lockfile_package_version<'a>(lockfile: &'a str, package_name: &str) -> &'a str {
    let mut in_pkg = false;
    let mut current_name: Option<&'a str> = None;
    let mut current_version: Option<&'a str> = None;
    let mut found: Option<&'a str> = None;

    for raw_line in lockfile.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if current_name == Some(package_name) {
                assert!(
                    found.is_none(),
                    "duplicate {package_name} entry in Cargo.lock"
                );
                found = current_version;
            }
            in_pkg = true;
            current_name = None;
            current_version = None;
            continue;
        }
        if line.starts_with('[') {
            if current_name == Some(package_name) {
                assert!(
                    found.is_none(),
                    "duplicate {package_name} entry in Cargo.lock"
                );
                found = current_version;
            }
            in_pkg = false;
            current_name = None;
            current_version = None;
            continue;
        }
        if in_pkg {
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim().trim_matches('"');
                match key.trim() {
                    "name" => current_name = Some(value),
                    "version" => current_version = Some(value),
                    _ => {}
                }
            }
        }
    }
    if current_name == Some(package_name) {
        assert!(
            found.is_none(),
            "duplicate {package_name} entry in Cargo.lock"
        );
        found = current_version;
    }
    found.unwrap_or_else(|| panic!("missing {package_name} version in Cargo.lock"))
}

fn config_section_setting<'a>(config: &'a str, section: &str, key_name: &str) -> &'a str {
    let header = format!("[{section}]");
    let mut in_section = false;
    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == header;
            continue;
        }
        if in_section {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == key_name {
                    return value.trim().trim_matches('"');
                }
            }
        }
    }
    panic!("missing [{section}].{key_name}");
}

fn is_valid_sha256_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn ordinary_main_pushes_do_not_publish_packages() {
    assert_eq!(workspace_setting("release_always"), "false");
}

#[test]
fn release_commits_cannot_recursively_prepare_another_release() {
    let filter = workspace_setting("release_commits");
    assert_eq!(filter, r#"'^(feat|fix)(\([^)]*\))?!?:'"#);
}

#[test]
fn package_metadata_has_the_application_driver_tags() {
    assert_eq!(
        manifest_package_version(DATABASE_MANIFEST),
        env!("CARGO_PKG_VERSION")
    );
    assert!(DATABASE_MANIFEST
        .contains("keywords = [\"datastore\", \"supabase\", \"postgres\", \"sql\", \"sqlite\"]"));
    assert!(!DATABASE_MANIFEST.contains("#decapod"));
}

#[test]
fn cargo_lock_and_changelog_match_current_package_version() {
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        lockfile_package_version(DATABASE_LOCK, "dactyl-db"),
        version
    );

    let plain_heading = format!("## {version}");
    let linked_heading = format!("## [{version}]");
    assert!(
        CHANGELOG.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with(&plain_heading) || trimmed.starts_with(&linked_heading)
        }),
        "CHANGELOG.md must contain a release heading for {version}"
    );
}

#[test]
fn release_workflow_preserves_release_please_and_publish_gate() {
    assert!(
        RELEASE_WORKFLOW.contains("googleapis/release-please-action@v4"),
        "release workflow must preserve release-please-action"
    );
    assert!(
        RELEASE_WORKFLOW.contains("steps.release.outputs.release_created"),
        "cargo publish must remain gated on release_created"
    );
    assert!(
        !RELEASE_WORKFLOW.contains("pull_request:"),
        "release workflow must never publish from pull_request triggers"
    );
}

#[test]
fn proof_contract_keeps_release_workflow_ci_only_and_pins_well_formed() {
    let sources_digest = config_section_setting(
        DECAPOD_CONFIG,
        "proof.required_profile",
        "reviewed_sources_digest",
    );
    let commands_digest = config_section_setting(
        DECAPOD_CONFIG,
        "proof.repository_contract",
        "reviewed_commands_digest",
    );
    assert!(
        is_valid_sha256_digest(sources_digest),
        "reviewed_sources_digest must be sha256:<64-hex>: {sources_digest}"
    );
    assert!(
        is_valid_sha256_digest(commands_digest),
        "reviewed_commands_digest must be sha256:<64-hex>: {commands_digest}"
    );
    assert!(
        DECAPOD_CONFIG.contains("source = \".github/workflows/release.yml\""),
        "release.yml must remain declared in proof source_coverage"
    );
    assert!(
        PROOF_CONTAINERFILE.contains("ghcr.io/decapodlabs/decapod:v")
            && PROOF_CONTAINERFILE.contains("@sha256:"),
        "tools/proof/Containerfile must pin decapod by immutable @sha256 digest"
    );
}

#[test]
fn release_qualification_tool_and_doc_enforce_fail_closed_contract() {
    for subcommand in [
        "\"inspect\"",
        "\"render-spec-update\"",
        "\"verify-preservation\"",
        "\"plan-commands\"",
    ] {
        assert!(
            QUALIFY_RELEASE_TOOL.contains(subcommand),
            "qualify_release_candidate.py missing subcommand {subcommand}"
        );
    }
    for error_code in [
        "NON_METADATA_DIFF",
        "MISSING_GENERATED_FILE",
        "VERSION_MISMATCH",
        "GENERATED_BYTES_MUTATED",
        "DISALLOWED_QUALIFICATION_PATH",
        "COMMANDS_CONTRACT_CHANGED",
        "INHERITED_GOVERNANCE_IDENTITY",
        "SPEC_REVIEW_DISPOSITION_MISMATCH",
        "FINGERPRINT_ONLY_SPECS",
        "GENERATED_MARKER_COLLISION",
        "MULTI_FILE_COMMIT",
    ] {
        assert!(
            QUALIFY_RELEASE_TOOL.contains(error_code),
            "qualify_release_candidate.py missing fail-closed code {error_code}"
        );
    }
    for forbidden_bypass in [
        "DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES",
        "DECAPOD_VALIDATE_SKIP_GIT_GATES",
        "--no-verify",
        "--force-with-lease",
        "git push -f",
    ] {
        assert!(
            !QUALIFY_RELEASE_TOOL.contains(forbidden_bypass),
            "qualify_release_candidate.py must never emit gate-bypass token {forbidden_bypass}"
        );
    }
    assert!(RELEASE_QUALIFICATION_DOC.contains("tools/release/qualify_release_candidate.py"));
    assert!(RELEASE_QUALIFICATION_DOC.contains("decapod govern policy consume"));
    assert!(RELEASE_QUALIFICATION_DOC.contains(".github/workflows/release.yml"));
}

#[test]
fn release_workflow_emits_non_blocking_cross_repo_cascade() {
    let publish_pos = RELEASE_WORKFLOW
        .find("Publish to crates.io")
        .expect("Publish to crates.io step");
    let cascade_pos = RELEASE_WORKFLOW
        .find("Emit upstream-release-published cascade")
        .expect("Emit upstream-release-published cascade step");
    assert!(
        cascade_pos > publish_pos,
        "release cascade step must execute after Publish to crates.io"
    );
    for required in [
        "CASCADE_APP_ID",
        "CASCADE_APP_PRIVATE_KEY",
        "GH_APP_ID",
        "GH_APP_PRIVATE_KEY",
        "repositories: memoria,decapod",
        "upstream-release-published",
        "DecapodLabs/memoria",
        "DecapodLabs/decapod",
        "decapodlabs.release_cascade.v1",
        "continue-on-error: true",
    ] {
        assert!(
            RELEASE_WORKFLOW.contains(required),
            "release.yml missing cascade contract token: {required}"
        );
    }
}

#[test]
fn decapod_validate_workflow_classifies_release_only_prs_from_immutable_diff() {
    for required in [
        "Classify release-only PR diff",
        "CHANGE_BASE",
        "CHANGE_HEAD",
        "CHANGE_EVENT",
        "DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES",
        "DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT=1",
        "release-please--*|release-plz-*",
        "Cargo.toml|Cargo.lock|CHANGELOG.md|.release-please-manifest.json",
        "steps.classify.outputs.release_only != 'true'",
    ] {
        assert!(
            DECAPOD_VALIDATE_WORKFLOW.contains(required),
            "decapod-validate.yml missing release-only classification contract token: {required}"
        );
    }
}
