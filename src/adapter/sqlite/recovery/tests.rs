use super::*;
use std::os::unix::fs::symlink;
use std::process::Command;
use tempfile::TempDir;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoveryFixtureSemantics {
    plain_directory_metadata: bool,
    plain_file_metadata: bool,
    directory_unsupported_xattrs: Vec<String>,
    file_unsupported_xattrs: Vec<String>,
    directory_setgid: bool,
    regular_file_modes: bool,
    file_ownership: bool,
    rename_noreplace: bool,
    user_xattr: bool,
    posix_acl_access: bool,
    posix_acl_default: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryFailureClass {
    Compatible,
    ExecutorIncompatible,
    ProductFailure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoveryFixtureClassification {
    class: RecoveryFailureClass,
    reasons: Vec<&'static str>,
}

impl RecoveryFixtureSemantics {
    fn metadata_incompatibility_reasons(&self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        let has_security_label = self
            .directory_unsupported_xattrs
            .iter()
            .chain(self.file_unsupported_xattrs.iter())
            .any(|name| name.starts_with("security."));
        let has_other_unsupported = self
            .directory_unsupported_xattrs
            .iter()
            .chain(self.file_unsupported_xattrs.iter())
            .any(|name| !name.starts_with("security."));
        if has_security_label {
            reasons.push("executor_kernel_security_label");
        }
        if has_other_unsupported
            || ((!self.plain_directory_metadata || !self.plain_file_metadata)
                && !has_security_label)
        {
            reasons.push("executor_unsupported_extended_metadata");
        }
        reasons
    }

    fn classify(&self) -> RecoveryFixtureClassification {
        let mut reasons = self.metadata_incompatibility_reasons();
        if !self.directory_setgid {
            reasons.push("executor_setgid_unsupported");
        }
        if !self.regular_file_modes {
            reasons.push("executor_regular_file_modes_unsupported");
        }
        if !self.file_ownership {
            reasons.push("executor_ownership_unsupported");
        }
        if !self.rename_noreplace {
            reasons.push("executor_rename_noreplace_unsupported");
        }
        if !self.user_xattr {
            reasons.push("executor_user_xattr_unsupported");
        }
        if !self.posix_acl_access {
            reasons.push("executor_posix_acl_access_unsupported");
        }
        if !self.posix_acl_default {
            reasons.push("executor_posix_acl_default_unsupported");
        }
        let class = if reasons.is_empty() {
            RecoveryFailureClass::Compatible
        } else {
            RecoveryFailureClass::ExecutorIncompatible
        };
        RecoveryFixtureClassification { class, reasons }
    }

    fn to_json_string(&self) -> String {
        let classification = self.classify();
        serde_json::json!({
            "classification": match classification.class {
                RecoveryFailureClass::Compatible => "compatible",
                RecoveryFailureClass::ExecutorIncompatible => "executor_incompatible",
                RecoveryFailureClass::ProductFailure => "product_failure",
            },
            "incompatibility_reasons": classification.reasons,
            "directory_unsupported_xattrs": self.directory_unsupported_xattrs,
            "file_unsupported_xattrs": self.file_unsupported_xattrs,
            "exercised_semantics": {
                "plain_directory_metadata": self.plain_directory_metadata,
                "plain_file_metadata": self.plain_file_metadata,
                "directory_setgid": self.directory_setgid,
                "regular_file_modes": self.regular_file_modes,
                "file_ownership": self.file_ownership,
                "rename_noreplace": self.rename_noreplace,
                "user_xattr": self.user_xattr,
                "posix_acl_access": self.posix_acl_access,
                "posix_acl_default": self.posix_acl_default,
            }
        })
        .to_string()
    }
}

fn classify_recovery_outcome(
    semantics: &RecoveryFixtureSemantics,
    error: &DactylError,
) -> RecoveryFixtureClassification {
    match error.adapter_code() {
        Some("recovery_metadata_unsupported")
            if !semantics.plain_directory_metadata || !semantics.plain_file_metadata =>
        {
            RecoveryFixtureClassification {
                class: RecoveryFailureClass::ExecutorIncompatible,
                reasons: semantics.metadata_incompatibility_reasons(),
            }
        }
        Some("secure_recovery_unsupported") if !semantics.rename_noreplace => {
            RecoveryFixtureClassification {
                class: RecoveryFailureClass::ExecutorIncompatible,
                reasons: vec!["executor_rename_noreplace_unsupported"],
            }
        }
        Some("recovery_ownership_unavailable") if !semantics.file_ownership => {
            RecoveryFixtureClassification {
                class: RecoveryFailureClass::ExecutorIncompatible,
                reasons: vec!["executor_ownership_unsupported"],
            }
        }
        _ => RecoveryFixtureClassification {
            class: RecoveryFailureClass::ProductFailure,
            reasons: Vec::new(),
        },
    }
}

fn build_posix_acl_xattr(uid: u32) -> Vec<u8> {
    // Linux POSIX ACL xattr: version=2, owner rw, named fixture-owner uid r,
    // group r, mask r, other none. Avoid an external setfacl dependency.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, perms, id) in [
        (1_u16, 6_u16, u32::MAX),
        (2, 4, uid),
        (4, 4, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perms.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    acl
}

fn inspect_unsupported_xattrs(path: &Path, directory: bool) -> (bool, Vec<String>) {
    let mut value = [0_u8; 1024];
    match rustix::fs::listxattr(path, &mut value) {
        Ok(length) => {
            let mut unsupported = value[..length]
                .split(|byte| *byte == 0)
                .filter(|name| {
                    !name.is_empty() && is_unsupported_extended_attribute(name, directory)
                })
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .collect::<Vec<_>>();
            unsupported.sort();
            unsupported.dedup();
            (unsupported.is_empty(), unsupported)
        }
        Err(rustix::io::Errno::OPNOTSUPP) => (true, Vec::new()),
        Err(rustix::io::Errno::RANGE) => {
            (false, vec!["<xattr-list-exceeds-1024-bytes>".to_owned()])
        }
        Err(error) => (false, vec![format!("<listxattr-error:{error}>")]),
    }
}

fn probe_recovery_fixture_semantics(parent: &Path) -> RecoveryFixtureSemantics {
    let probe_root = TempDir::new_in(parent).expect("create disposable recovery probe directory");
    let probe_dir = probe_root.path().join("dir");
    fs::create_dir(&probe_dir).expect("create probe subdir");
    let probe_file = probe_dir.join("probe.db");
    let file = File::create(&probe_file).expect("create probe file");

    let (plain_directory_metadata, directory_unsupported_xattrs) =
        inspect_unsupported_xattrs(&probe_dir, true);
    let (plain_file_metadata, file_unsupported_xattrs) =
        inspect_unsupported_xattrs(&probe_file, false);

    let directory_setgid = fs::set_permissions(&probe_dir, Permissions::from_mode(0o2770)).is_ok()
        && fs::symlink_metadata(&probe_dir)
            .map(|m| m.mode() & 0o7777 == 0o2770)
            .unwrap_or(false);

    let regular_file_modes = [0o600_u32, 0o640, 0o660].into_iter().all(|target| {
        fs::set_permissions(&probe_file, Permissions::from_mode(target)).is_ok()
            && fs::symlink_metadata(&probe_file)
                .map(|m| m.mode() & 0o7777 == target)
                .unwrap_or(false)
    });

    let file_ownership = file
        .metadata()
        .ok()
        .map(|meta| {
            fchown(
                &file,
                Some(Uid::from_raw(meta.uid())),
                Some(Gid::from_raw(meta.gid())),
            )
            .is_ok()
        })
        .unwrap_or(false);

    let rename_src = probe_dir.join("rename-src");
    let rename_dst = probe_dir.join("rename-dst");
    let rename_clash = probe_dir.join("rename-clash");
    let rename_noreplace = fs::write(&rename_src, b"a").is_ok()
        && fs::write(&rename_clash, b"b").is_ok()
        && renameat_with(CWD, &rename_src, CWD, &rename_dst, RenameFlags::NOREPLACE).is_ok()
        && matches!(
            renameat_with(CWD, &rename_clash, CWD, &rename_dst, RenameFlags::NOREPLACE),
            Err(rustix::io::Errno::EXIST)
        );

    let user_xattr = rustix::fs::setxattr(
        &probe_file,
        "user.dactyl-probe",
        b"ok",
        rustix::fs::XattrFlags::empty(),
    )
    .is_ok()
        && {
            let mut buf = [0_u8; 16];
            matches!(
                rustix::fs::getxattr(&probe_file, "user.dactyl-probe", &mut buf),
                Ok(2) if &buf[..2] == b"ok"
            )
        };

    let owner_uid = fs::metadata(&probe_file)
        .map(|meta| meta.uid())
        .unwrap_or(0);
    let acl = build_posix_acl_xattr(owner_uid);
    let acl_file = probe_dir.join("acl.db");
    let posix_acl_access = File::create(&acl_file).is_ok()
        && rustix::fs::setxattr(
            &acl_file,
            "system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .is_ok();

    let acl_dir = probe_dir.join("acl-dir");
    let posix_acl_default = fs::create_dir(&acl_dir).is_ok()
        && rustix::fs::setxattr(
            &acl_dir,
            "system.posix_acl_default",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .is_ok();

    RecoveryFixtureSemantics {
        plain_directory_metadata,
        plain_file_metadata,
        directory_unsupported_xattrs,
        file_unsupported_xattrs,
        directory_setgid,
        regular_file_modes,
        file_ownership,
        rename_noreplace,
        user_xattr,
        posix_acl_access,
        posix_acl_default,
    }
}

fn assert_setgid_directory(directory: &Path) {
    fs::set_permissions(directory, Permissions::from_mode(0o2770)).unwrap();
    let actual = mode(directory);
    if actual != 0o2770 {
        let semantics = probe_recovery_fixture_semantics(directory);
        panic!(
            "EXECUTOR_INCOMPATIBLE[reasons=executor_setgid_unsupported]: disposable recovery directory stripped setgid bit (expected 0o2770, observed {actual:#o}); semantics={}",
            semantics.to_json_string()
        );
    }
}

fn assert_recovery_succeeded(
    directory: &Path,
    result: Result<RecoveryResult, DactylError>,
) -> RecoveryResult {
    match result {
        Ok(value) => value,
        Err(error) => {
            let semantics = probe_recovery_fixture_semantics(directory);
            let classification = classify_recovery_outcome(&semantics, &error);
            if classification.class == RecoveryFailureClass::ExecutorIncompatible {
                panic!(
                    "EXECUTOR_INCOMPATIBLE[reasons={}]: SQLite recovery positive fixture cannot execute on this executor (error_code={:?}, error={error}); production refusal for security-labeled/MAC/ACL custody remains preserved; semantics={}",
                    classification.reasons.join(","),
                    error.adapter_code(),
                    semantics.to_json_string()
                );
            }
            panic!(
                "PRODUCT_FAILURE[error_code={:?}]: SQLite recovery failed on a compatible disposable filesystem: {error}; semantics={}",
                error.adapter_code(),
                semantics.to_json_string()
            );
        }
    }
}

fn assert_expected_recovery_error(
    directory: &Path,
    result: Result<RecoveryResult, DactylError>,
    expected_code: &str,
) {
    let error = match result {
        Ok(value) => panic!(
            "PRODUCT_FAILURE[expected={expected_code}]: SQLite recovery unexpectedly succeeded: {value:?}"
        ),
        Err(error) => error,
    };
    if error.adapter_code() == Some(expected_code) {
        return;
    }
    let semantics = probe_recovery_fixture_semantics(directory);
    let classification = classify_recovery_outcome(&semantics, &error);
    if classification.class == RecoveryFailureClass::ExecutorIncompatible {
        panic!(
            "EXECUTOR_INCOMPATIBLE[reasons={}]: SQLite recovery fixture failed before reaching expected negative case {expected_code:?} (error_code={:?}, error={error}); production refusal for security-labeled/MAC/ACL custody remains preserved; semantics={}",
            classification.reasons.join(","),
            error.adapter_code(),
            semantics.to_json_string()
        );
    }
    panic!(
        "PRODUCT_FAILURE[expected={expected_code}, actual={:?}]: unexpected SQLite recovery error: {error}; semantics={}",
        error.adapter_code(),
        semantics.to_json_string()
    );
}

fn fixture(directory: &Path, mode: u32) -> (SqliteAdapter, PathBuf, PathBuf) {
    let source = directory.join("source.db");
    let archive = directory.join("archive.db");
    let db =
        SqliteAdapter::open_with_options(source.to_str().unwrap(), OpenOptions::default()).unwrap();
    {
        let connection = db.connection().unwrap();
        exec_sql(&connection, "CREATE TABLE records(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO records VALUES (1, 'private data'); PRAGMA user_version=9; PRAGMA application_id=99").unwrap();
    }
    fs::set_permissions(&source, Permissions::from_mode(mode)).unwrap();
    (db, source, archive)
}
fn run(db: &mut SqliteAdapter, archive: &Path) -> Result<RecoveryResult, DactylError> {
    recover(
        db,
        &RecoveryOptions::new(archive.to_str().unwrap(), RecoveryJournalMode::Delete),
    )
}
fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}
fn stages(directory: &Path) -> Vec<PathBuf> {
    fs::read_dir(directory)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".dactyl-recovery-")
        })
        .collect()
}
fn readable(db: &SqliteAdapter) {
    let connection = db.connection().unwrap();
    let rows = query_rows(&connection, "SELECT name FROM records", &[]).unwrap();
    assert_eq!(row_string(&rows.as_slice()[0], 0).unwrap(), "private data");
}
struct ResetHook;
impl Drop for ResetHook {
    fn drop(&mut self) {
        HOOK.with(|hook| *hook.borrow_mut() = None);
    }
}
fn hook(callback: impl FnMut(Phase, &mut Stage) -> Result<(), DactylError> + 'static) -> ResetHook {
    HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(callback)));
    ResetHook
}
fn injected() -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Storage,
        "injected_failure",
        "injected recovery failure",
    )
}

#[test]
fn recovery_preserves_shared_and_private_modes_ownership_and_archives() {
    for source_mode in [0o600, 0o640, 0o660] {
        let directory = TempDir::new().unwrap();
        assert_setgid_directory(directory.path());
        let (mut db, source, archive) = fixture(directory.path(), source_mode);
        let before = fs::metadata(&source).unwrap();
        let bytes = fs::read(&source).unwrap();
        assert_recovery_succeeded(directory.path(), run(&mut db, &archive));
        assert_eq!(mode(&source), source_mode);
        assert_eq!(mode(&archive), source_mode);
        assert_eq!(mode(directory.path()), 0o2770);
        let active = fs::metadata(&source).unwrap();
        let original = fs::metadata(&archive).unwrap();
        assert_eq!((active.uid(), active.gid()), (before.uid(), before.gid()));
        assert_eq!(
            (original.uid(), original.gid(), original.ino()),
            (before.uid(), before.gid(), before.ino())
        );
        assert_ne!(active.ino(), original.ino());
        assert_eq!(fs::read(&archive).unwrap(), bytes);
        readable(&db);
        exec_sql(
            &db.connection().unwrap(),
            "INSERT INTO records VALUES (2, 'shared write')",
        )
        .unwrap();
        drop(db);
        let reopened =
            SqliteAdapter::open_with_options(source.to_str().unwrap(), OpenOptions::default())
                .unwrap();
        assert_eq!(
            query_rows(
                &reopened.connection().unwrap(),
                "SELECT name FROM records",
                &[]
            )
            .unwrap()
            .len(),
            2
        );
        assert!(stages(directory.path()).is_empty());
    }
}

#[test]
fn permissive_umask_isolated_child() {
    if std::env::var_os("DACTYL_RECOVERY_UMASK_CHILD").is_none() {
        return;
    }
    let directory = TempDir::new().unwrap();
    assert_setgid_directory(directory.path());
    let (mut db, source, archive) = fixture(directory.path(), 0o660);
    let _hook = hook(|phase, stage| {
        if matches!(phase, Phase::Created | Phase::Rebuilding | Phase::Rebuilt) {
            assert_eq!(mode(&stage.path) & 0o777, 0o700);
            assert_eq!(mode(&stage.rebuilt()), 0o600);
            let journal = sidecar_path(&stage.rebuilt(), "-journal");
            if phase != Phase::Rebuilt {
                assert_eq!(mode(&journal), 0o600);
                stage
                    .journal_identity
                    .as_ref()
                    .unwrap()
                    .check(&journal)
                    .unwrap();
                if phase == Phase::Rebuilding {
                    assert!(fs::metadata(journal).unwrap().len() > 0);
                }
            }
            assert!(!sidecar_path(&stage.rebuilt(), "-wal").exists());
            assert!(!sidecar_path(&stage.rebuilt(), "-shm").exists());
        }
        Ok(())
    });
    assert_recovery_succeeded(directory.path(), run(&mut db, &archive));
    assert_eq!(mode(&source), 0o660);
    assert_eq!(mode(&archive), 0o660);
}

#[test]
fn restrictive_creation_survives_umask_zero() {
    let output = Command::new("sh")
        .arg("-c")
        .arg("umask 000; exec \"$1\" --exact adapter::sqlite::recovery::tests::permissive_umask_isolated_child --nocapture")
        .arg("dactyl-recovery-test")
        .arg(std::env::current_exe().unwrap())
        .env("DACTYL_RECOVERY_UMASK_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated umask child failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn failures_restore_original_and_keep_diagnostics_private() {
    for failed_phase in [
        Phase::Created,
        Phase::Rebuilding,
        Phase::Rebuilt,
        Phase::Synced,
        Phase::Archived,
        Phase::Activated,
        Phase::Reopen,
    ] {
        let directory = TempDir::new().unwrap();
        let (mut db, source, archive) = fixture(directory.path(), 0o660);
        let original = fs::metadata(&source).unwrap();
        let _hook = hook(move |phase, _| {
            if phase == failed_phase {
                Err(injected())
            } else {
                Ok(())
            }
        });
        assert_expected_recovery_error(
            directory.path(),
            run(&mut db, &archive),
            "injected_failure",
        );
        assert_eq!(fs::metadata(&source).unwrap().ino(), original.ino());
        assert_eq!(mode(&source), 0o660);
        assert!(!archive.exists());
        readable(&db);
        let retained = stages(directory.path());
        if matches!(failed_phase, Phase::Activated | Phase::Reopen) {
            assert_eq!(retained.len(), 1);
            assert_eq!(mode(&retained[0]) & 0o777, 0o700);
            assert_eq!(mode(&retained[0].join("failed.db")), 0o600);
        } else {
            assert!(retained.is_empty(), "{failed_phase:?}: {retained:?}");
        }
    }
}

#[test]
fn archive_and_sidecar_symlink_collisions_are_never_followed() {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let directory = TempDir::new().unwrap();
        let (mut db, source, archive) = fixture(directory.path(), 0o600);
        let victim = directory.path().join("absent-victim");
        let collision = sidecar_path(&archive, suffix);
        symlink(&victim, &collision).unwrap();
        let before = fs::read(&source).unwrap();
        assert_expected_recovery_error(directory.path(), run(&mut db, &archive), "path_exists");
        assert_eq!(fs::read(&source).unwrap(), before);
        assert!(!victim.exists());
        assert!(fs::symlink_metadata(collision)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

#[test]
fn source_sidecar_and_parent_symlinks_are_rejected() {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let directory = TempDir::new().unwrap();
        let (mut db, source, archive) = fixture(directory.path(), 0o600);
        let victim = directory.path().join("victim");
        let target = sidecar_path(&source, suffix);
        if suffix.is_empty() {
            fs::rename(&target, &victim).unwrap();
        } else {
            fs::write(&victim, b"unrelated").unwrap();
        }
        symlink(&victim, &target).unwrap();
        let before = fs::read(&victim).unwrap();
        assert_expected_recovery_error(
            directory.path(),
            run(&mut db, &archive),
            "unsafe_recovery_file",
        );
        assert_eq!(fs::read(&victim).unwrap(), before);
        assert!(!archive.exists());
    }
    let directory = TempDir::new().unwrap();
    let real = directory.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    symlink(&real, &link).unwrap();
    let (mut db, _, archive) = fixture(&link, 0o600);
    assert_expected_recovery_error(
        directory.path(),
        run(&mut db, &archive),
        "unsafe_recovery_directory",
    );
}

#[test]
fn collision_during_activation_preserves_competing_file_and_archive() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, archive) = fixture(directory.path(), 0o600);
    let original = fs::read(&source).unwrap();
    let collision = source.clone();
    let _hook = hook(move |phase, _| {
        if phase == Phase::Archived {
            fs::write(&collision, b"other writer").unwrap();
        }
        Ok(())
    });
    assert_expected_recovery_error(
        directory.path(),
        run(&mut db, &archive),
        "recovery_rollback_failed",
    );
    assert_eq!(fs::read(&source).unwrap(), b"other writer");
    assert_eq!(fs::read(&archive).unwrap(), original);
}

#[test]
fn archive_collision_after_rebuild_does_not_overwrite() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, archive) = fixture(directory.path(), 0o600);
    let original = fs::read(&source).unwrap();
    let collision = archive.clone();
    let _hook = hook(move |phase, _| {
        if phase == Phase::Synced {
            fs::write(&collision, b"other archive").unwrap();
        }
        Ok(())
    });
    assert_expected_recovery_error(directory.path(), run(&mut db, &archive), "path_exists");
    assert_eq!(fs::read(&archive).unwrap(), b"other archive");
    assert_eq!(fs::read(&source).unwrap(), original);
    readable(&db);
}

#[test]
fn staging_replacement_and_unknown_contents_are_not_cleaned_up() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, archive) = fixture(directory.path(), 0o600);
    let other = directory.path().join("unrelated");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("rebuilt.db"), b"unrelated database").unwrap();
    let target = other.clone();
    let _hook = hook(move |phase, stage| {
        if phase == Phase::Rebuilt {
            fs::rename(&stage.path, stage.path.with_extension("moved")).unwrap();
            symlink(&target, &stage.path).unwrap();
        }
        Ok(())
    });
    assert_expected_recovery_error(
        directory.path(),
        run(&mut db, &archive),
        "recovery_path_changed",
    );
    assert_eq!(
        fs::read(other.join("rebuilt.db")).unwrap(),
        b"unrelated database"
    );
    assert!(source.exists());
    assert!(!archive.exists());
}

#[test]
fn cleanup_leaves_replaced_journal_and_unowned_names_untouched() {
    let directory = TempDir::new().unwrap();
    let (mut db, _, archive) = fixture(directory.path(), 0o600);
    let _hook = hook(|phase, stage| {
        if phase == Phase::Created {
            let journal = sidecar_path(&stage.rebuilt(), "-journal");
            fs::rename(&journal, stage.path.join("original-journal")).unwrap();
            fs::write(&journal, b"unrelated journal").unwrap();
            fs::write(sidecar_path(&stage.rebuilt(), "-wal"), b"unrelated wal").unwrap();
            return Err(injected());
        }
        Ok(())
    });
    assert_expected_recovery_error(directory.path(), run(&mut db, &archive), "injected_failure");
    let retained = stages(directory.path());
    assert_eq!(retained.len(), 1);
    assert_eq!(
        fs::read(retained[0].join("rebuilt.db-journal")).unwrap(),
        b"unrelated journal"
    );
    assert_eq!(
        fs::read(retained[0].join("rebuilt.db-wal")).unwrap(),
        b"unrelated wal"
    );
}

#[test]
fn interruption_child() {
    let Ok(root) = std::env::var("DACTYL_RECOVERY_INTERRUPT_ROOT") else {
        return;
    };
    let phase = std::env::var("DACTYL_RECOVERY_INTERRUPT_PHASE").unwrap();
    let root_path = Path::new(&root);
    let (mut db, _, archive) = fixture(root_path, 0o660);
    let _hook = hook(move |current, _| {
        if format!("{current:?}") == phase {
            std::process::exit(73);
        }
        Ok(())
    });
    assert_recovery_succeeded(root_path, run(&mut db, &archive));
    panic!("interruption checkpoint was not reached");
}

#[test]
fn abrupt_exit_leaves_private_staging_and_recoverable_original() {
    for phase in [
        Phase::Created,
        Phase::Rebuilding,
        Phase::Rebuilt,
        Phase::Synced,
        Phase::Archived,
        Phase::Activated,
        Phase::Reopen,
    ] {
        let directory = TempDir::new().unwrap();
        let output = Command::new("sh")
            .arg("-c")
            .arg("umask 000; exec \"$1\" --exact adapter::sqlite::recovery::tests::interruption_child --nocapture")
            .arg("dactyl-recovery-test")
            .arg(std::env::current_exe().unwrap())
            .env("DACTYL_RECOVERY_INTERRUPT_ROOT", directory.path())
            .env("DACTYL_RECOVERY_INTERRUPT_PHASE", format!("{phase:?}"))
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(73),
            "interruption child did not reach exit 73 at {phase:?}:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let source = directory.path().join("source.db");
        let archive = directory.path().join("archive.db");
        let original = if archive.exists() { archive } else { source };
        let db =
            SqliteAdapter::open_with_options(original.to_str().unwrap(), OpenOptions::default())
                .unwrap();
        readable(&db);
        assert_eq!(mode(&original), 0o660);
        for stage in stages(directory.path()) {
            assert_eq!(mode(&stage) & 0o777, 0o700);
            for entry in fs::read_dir(&stage).unwrap() {
                let path = entry.unwrap().path();
                let allowed = if matches!(phase, Phase::Synced | Phase::Archived)
                    && path.file_name().unwrap() == "rebuilt.db"
                {
                    0o660
                } else {
                    0o600
                };
                assert_eq!(mode(&path), allowed, "{phase:?}: {}", path.display());
            }
        }
    }
}

#[test]
fn archive_must_not_alias_any_source_sidecar() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, _) = fixture(directory.path(), 0o600);
    for suffix in SIDECARS {
        assert_eq!(
            run(&mut db, &sidecar_path(&source, suffix))
                .unwrap_err()
                .adapter_code(),
            Some("recovery_paths_must_share_parent")
        );
        readable(&db);
    }
}

#[test]
fn staging_name_collisions_are_skipped_without_touching_entries() {
    let directory = TempDir::new().unwrap();
    let (_db, source, _) = fixture(directory.path(), 0o600);
    let name = |nonce| {
        directory
            .path()
            .join(format!(".dactyl-recovery-{}-{nonce}", std::process::id()))
    };
    fs::write(name(42), b"occupied").unwrap();
    symlink(directory.path().join("absent"), name(43)).unwrap();
    let stage =
        Stage::create_with_nonce(&source, &fs::metadata(source.clone()).unwrap(), 42).unwrap();
    assert_eq!(stage.path, name(44));
    drop(stage);
    assert_eq!(fs::read(name(42)).unwrap(), b"occupied");
    assert!(fs::symlink_metadata(name(43))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!name(44).exists());
}

#[test]
fn cross_filesystem_staging_is_rejected_before_directory_creation() {
    let directory = TempDir::new().unwrap();
    let (_db, source, _) = fixture(directory.path(), 0o600);
    let foreign = Path::new("/dev/shm");
    let metadata = fs::metadata(foreign).expect("Linux shared memory filesystem");
    if metadata.dev() == fs::metadata(directory.path()).unwrap().dev() {
        return;
    }
    let error = Stage::create_with_nonce(&source, &metadata, 10)
        .err()
        .unwrap();
    assert_eq!(error.adapter_code(), Some("recovery_cross_filesystem"));
    assert!(stages(directory.path()).is_empty());
}

#[test]
fn diagnostic_sync_failure_still_restores_original() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, archive) = fixture(directory.path(), 0o660);
    let original = fs::metadata(&source).unwrap().ino();
    let _hook = hook(|phase, _| {
        if matches!(phase, Phase::Activated | Phase::Quarantined) {
            Err(injected())
        } else {
            Ok(())
        }
    });
    assert_expected_recovery_error(
        directory.path(),
        run(&mut db, &archive),
        "recovery_rollback_failed",
    );
    assert_eq!(fs::metadata(&source).unwrap().ino(), original);
    readable(&db);
    assert!(!archive.exists());
    let retained = stages(directory.path());
    assert_eq!(mode(&retained[0].join("failed.db")), 0o600);
}

#[test]
fn extended_acl_is_rejected_without_changing_original_or_directory() {
    for default_acl in [false, true] {
        let directory = TempDir::new().unwrap();
        let (mut db, source, archive) = fixture(directory.path(), 0o600);
        let semantics = probe_recovery_fixture_semantics(directory.path());
        if !semantics.plain_directory_metadata || !semantics.plain_file_metadata {
            // Confirm production refusal remains enforced on kernel-labeled fixtures,
            // then report executor incompatibility because ACL isolation cannot be tested.
            let before = fs::read(&source).unwrap();
            let err = run(&mut db, &archive).unwrap_err();
            assert_eq!(err.adapter_code(), Some("recovery_metadata_unsupported"));
            assert_eq!(fs::read(&source).unwrap(), before);
            assert!(stages(directory.path()).is_empty());
            assert!(!archive.exists());
            panic!(
                "EXECUTOR_INCOMPATIBLE[reasons={}]: fresh recovery fixture already carries unsupported kernel metadata; cannot isolate POSIX ACL custody negative test; semantics={}",
                semantics.metadata_incompatibility_reasons().join(","),
                semantics.to_json_string()
            );
        }
        // Use the mapped owner UID even in a one-UID user namespace.
        let acl = build_posix_acl_xattr(fs::metadata(&source).unwrap().uid());
        let path = if default_acl {
            directory.path()
        } else {
            &source
        };
        let name = if default_acl {
            "system.posix_acl_default"
        } else {
            "system.posix_acl_access"
        };
        match rustix::fs::setxattr(path, name, &acl, rustix::fs::XattrFlags::empty()) {
            Ok(()) => {}
            Err(rustix::io::Errno::OPNOTSUPP) => {
                let reason = if default_acl {
                    "executor_posix_acl_default_unsupported"
                } else {
                    "executor_posix_acl_access_unsupported"
                };
                panic!(
                    "EXECUTOR_INCOMPATIBLE[reasons={reason}]: disposable recovery filesystem lacks {name} support; required negative ACL custody test cannot be silently skipped; semantics={}",
                    semantics.to_json_string()
                );
            }
            Err(error) => panic!("cannot create ACL fixture ({name}): {error}"),
        }
        let before = fs::read(&source).unwrap();
        let original_mode = mode(&source);
        let directory_mode = mode(directory.path());
        assert_eq!(
            run(&mut db, &archive).unwrap_err().adapter_code(),
            Some("recovery_metadata_unsupported")
        );
        assert_eq!(fs::read(&source).unwrap(), before);
        assert_eq!(mode(&source), original_mode);
        assert_eq!(mode(directory.path()), directory_mode);
        assert!(stages(directory.path()).is_empty());
        assert!(!archive.exists());
    }
}

#[test]
fn changed_source_inode_is_rejected_before_rebuild() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, archive) = fixture(directory.path(), 0o600);
    let old = directory.path().join("old.db");
    fs::rename(&source, &old).unwrap();
    fs::write(&source, b"replacement belonging to another writer").unwrap();
    assert_expected_recovery_error(
        directory.path(),
        run(&mut db, &archive),
        "recovery_path_changed",
    );
    assert_eq!(
        fs::read(&source).unwrap(),
        b"replacement belonging to another writer"
    );
    assert!(old.exists());
    assert!(!archive.exists());
    assert!(stages(directory.path()).is_empty());
}

#[test]
fn special_mode_bits_are_rejected_without_chmod() {
    let directory = TempDir::new().unwrap();
    let (mut db, source, archive) = fixture(directory.path(), 0o760);
    assert_eq!(
        run(&mut db, &archive).unwrap_err().adapter_code(),
        Some("unsafe_recovery_mode")
    );
    assert_eq!(mode(&source), 0o760);
    assert!(!archive.exists());
}

#[test]
fn unrelated_user_attributes_do_not_block_shared_recovery() {
    let directory = TempDir::new().unwrap();
    assert_setgid_directory(directory.path());
    let (mut db, source, archive) = fixture(directory.path(), 0o660);
    for path in [&source, directory.path()] {
        match rustix::fs::setxattr(
            path,
            "user.dactyl-test",
            b"non-policy annotation",
            rustix::fs::XattrFlags::empty(),
        ) {
            Ok(()) => {}
            Err(rustix::io::Errno::OPNOTSUPP) => {
                let semantics = probe_recovery_fixture_semantics(directory.path());
                panic!(
                    "EXECUTOR_INCOMPATIBLE[reasons=executor_user_xattr_unsupported]: disposable recovery filesystem lacks user.* xattr support; semantics={}",
                    semantics.to_json_string()
                );
            }
            Err(error) => panic!("cannot set user.dactyl-test xattr: {error}"),
        }
    }
    assert_recovery_succeeded(directory.path(), run(&mut db, &archive));
    assert_eq!(mode(&source), 0o660);
    assert_eq!(mode(directory.path()), 0o2770);
    let mut value = [0_u8; 64];
    let length = rustix::fs::getxattr(&archive, "user.dactyl-test", &mut value).unwrap();
    assert_eq!(&value[..length], b"non-policy annotation");
    readable(&db);
}

#[test]
fn multi_row_blob_recovery_streams_c_abi_values_without_result_budget_amplification() {
    let directory = TempDir::new().unwrap();
    let source = directory.path().join("blobs-source.db");
    let archive = directory.path().join("blobs-archive.db");
    let seed =
        SqliteAdapter::open_with_options(source.to_str().unwrap(), OpenOptions::default()).unwrap();
    {
        let conn = seed.connection().unwrap();
        exec_sql(
            &conn,
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, tag TEXT NOT NULL, score REAL, raw BLOB)",
        )
        .unwrap();
        for idx in 1..=8_i64 {
            let blob_hex = format!("{idx:02x}").repeat(16 * 1024);
            let score = idx as f64 * 1.5;
            exec_sql(
                &conn,
                &format!(
                    "INSERT INTO blobs(id, tag, score, raw) VALUES ({idx}, 'blob-{idx}', {score}, X'{blob_hex}')"
                ),
            )
            .unwrap();
        }
    }
    drop(seed);

    // 8 * 16 KiB = 128 KiB raw blobs (4 MiB if expanded 32x through serde_json::Value::Array).
    // Recovery binds raw C-ABI columns directly and reuses one prepared INSERT per table,
    // succeeding cleanly under a 32 KiB max_result_bytes budget.
    let mut db = SqliteAdapter::open_with_options_and_budget(
        source.to_str().unwrap(),
        OpenOptions::default(),
        ResourceBudget::v1()
            .with_max_cell_bytes(32 * 1024)
            .with_max_result_bytes(32 * 1024),
    )
    .unwrap();
    assert_recovery_succeeded(directory.path(), run(&mut db, &archive));
    drop(db);

    let reopened =
        SqliteAdapter::open_with_options(source.to_str().unwrap(), OpenOptions::default()).unwrap();
    let rows = query_rows(
        &reopened.connection().unwrap(),
        "SELECT id, tag, score, length(raw) FROM blobs ORDER BY id",
        &[],
    )
    .unwrap();
    assert_eq!(rows.len(), 8);
    assert_eq!(row_string(&rows.as_slice()[7], 1).unwrap(), "blob-8");
}

#[test]
fn extended_metadata_policy_refuses_security_trusted_and_acl_xattrs() {
    // MAC labels and trusted attributes are unconditionally refused on both files and directories.
    for attr in [
        &b"security.selinux"[..],
        &b"security.capability"[..],
        &b"security.ima"[..],
        &b"security.apparmor"[..],
        &b"trusted.overlay.opaque"[..],
        &b"system.posix_acl_default"[..],
        &b"system.nfs4_acl"[..],
    ] {
        assert!(
            is_unsupported_extended_attribute(attr, false),
            "file attribute {} must be refused",
            String::from_utf8_lossy(attr)
        );
        assert!(
            is_unsupported_extended_attribute(attr, true),
            "directory attribute {} must be refused",
            String::from_utf8_lossy(attr)
        );
    }

    // File POSIX access ACLs are refused; unchanged parent directory access ACLs are permitted.
    assert!(is_unsupported_extended_attribute(
        b"system.posix_acl_access",
        false
    ));
    assert!(!is_unsupported_extended_attribute(
        b"system.posix_acl_access",
        true
    ));

    // Unrelated user.* attributes remain permitted on both files and directories.
    assert!(!is_unsupported_extended_attribute(
        b"user.dactyl-test",
        false
    ));
    assert!(!is_unsupported_extended_attribute(
        b"user.dactyl-test",
        true
    ));
}

#[test]
fn executor_incompatibility_classifier_distinguishes_selinux_and_shared_mounts_from_product_failures(
) {
    let selinux_podman = RecoveryFixtureSemantics {
        plain_directory_metadata: false,
        plain_file_metadata: false,
        directory_unsupported_xattrs: vec!["security.selinux".to_owned()],
        file_unsupported_xattrs: vec!["security.selinux".to_owned()],
        directory_setgid: true,
        regular_file_modes: true,
        file_ownership: true,
        rename_noreplace: true,
        user_xattr: true,
        posix_acl_access: true,
        posix_acl_default: true,
    };
    let metadata_err = DactylError::adapter_with_code(
        AdapterErrorKind::Capability,
        "recovery_metadata_unsupported",
        "SQLite recovery cannot preserve source ACLs/MAC labels or inherited directory access policy",
    );
    let selinux_result = classify_recovery_outcome(&selinux_podman, &metadata_err);
    assert_eq!(
        selinux_result.class,
        RecoveryFailureClass::ExecutorIncompatible
    );
    assert_eq!(
        selinux_result.reasons,
        vec!["executor_kernel_security_label"]
    );

    // An unrelated product error on an SELinux executor must still classify as ProductFailure.
    let unrelated_err = DactylError::adapter_with_code(
        AdapterErrorKind::Storage,
        "recovery_rollback_failed",
        "rollback failed",
    );
    assert_eq!(
        classify_recovery_outcome(&selinux_podman, &unrelated_err).class,
        RecoveryFailureClass::ProductFailure
    );

    // An attached macOS/virtiofs shared mount reports plain metadata but strips setgid and lacks ACLs.
    let shared_mount = RecoveryFixtureSemantics {
        plain_directory_metadata: true,
        plain_file_metadata: true,
        directory_unsupported_xattrs: Vec::new(),
        file_unsupported_xattrs: Vec::new(),
        directory_setgid: false,
        regular_file_modes: true,
        file_ownership: true,
        rename_noreplace: true,
        user_xattr: true,
        posix_acl_access: false,
        posix_acl_default: false,
    };
    let shared_classification = shared_mount.classify();
    assert_eq!(
        shared_classification.class,
        RecoveryFailureClass::ExecutorIncompatible
    );
    assert_eq!(
        shared_classification.reasons,
        vec![
            "executor_setgid_unsupported",
            "executor_posix_acl_access_unsupported",
            "executor_posix_acl_default_unsupported",
        ]
    );

    // A fully compatible Linux filesystem classifies as Compatible and blames errors on the product.
    let compatible = RecoveryFixtureSemantics {
        plain_directory_metadata: true,
        plain_file_metadata: true,
        directory_unsupported_xattrs: Vec::new(),
        file_unsupported_xattrs: Vec::new(),
        directory_setgid: true,
        regular_file_modes: true,
        file_ownership: true,
        rename_noreplace: true,
        user_xattr: true,
        posix_acl_access: true,
        posix_acl_default: true,
    };
    assert_eq!(
        compatible.classify().class,
        RecoveryFailureClass::Compatible
    );
    assert_eq!(
        classify_recovery_outcome(&compatible, &metadata_err).class,
        RecoveryFailureClass::ProductFailure
    );
}

#[test]
fn recovery_executor_storage_semantics_contract() {
    let directory = TempDir::new().unwrap();
    let semantics = probe_recovery_fixture_semantics(directory.path());
    let serialized = semantics.to_json_string();
    eprintln!("RECOVERY_STORAGE_SEMANTICS={serialized}");

    let classification = semantics.classify();
    if classification.class == RecoveryFailureClass::ExecutorIncompatible {
        // On a security-labeled executor, also prove the production guard still refuses recovery
        // without mutating the source database or creating archive/staging entries.
        if !semantics.plain_directory_metadata || !semantics.plain_file_metadata {
            let (mut db, source, archive) = fixture(directory.path(), 0o600);
            let before = fs::read(&source).unwrap();
            let err = run(&mut db, &archive).unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Capability));
            assert_eq!(err.adapter_code(), Some("recovery_metadata_unsupported"));
            assert_eq!(fs::read(&source).unwrap(), before);
            assert!(!archive.exists());
            assert!(stages(directory.path()).is_empty());
        }
        panic!(
            "EXECUTOR_INCOMPATIBLE[reasons={}]: disposable recovery filesystem does not satisfy all required custody test semantics; semantics={serialized}",
            classification.reasons.join(",")
        );
    }

    assert!(semantics.plain_directory_metadata);
    assert!(semantics.plain_file_metadata);
    assert!(semantics.directory_setgid);
    assert!(semantics.regular_file_modes);
    assert!(semantics.file_ownership);
    assert!(semantics.rename_noreplace);
    assert!(semantics.user_xattr);
    assert!(semantics.posix_acl_access);
    assert!(semantics.posix_acl_default);
}
