//! Comprehensive unit, parallel stress, fault-injection, and end-to-end tests
//! for DecapodLabs/dactyl#164: versioned cleanup effect receipts (`#163` reuse)
//! and owned runner / scratch / native container retirement.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use dactyl_db::{
    ownership_labels, retire_owned_resource, verify_ownership_labels,
    write_scratch_ownership_sidecar, ActionReceiptEnvelope, ActionReceiptStatus,
    AppleContainerDriver, CleanupDriverFault, CleanupEffectOutcome, CleanupEffectReceipt,
    CleanupTarget, CleanupTargetKind, DockerDriver, LocalScratchDriver, ObservedResourceState,
    OwnershipTag, PodmanDriver, ReclaimMeasurementTruth, ReclaimedBytesReport, ResourceOwnerScope,
    RetentionClass, RunnerBackendDriver, RunnerBackendKind, RunnerCleanupRequest, RunnerStoreScope,
    CLEANUP_RECEIPT_KIND, CLEANUP_RECEIPT_SCHEMA_VERSION, GENESIS_RECEIPT_CHAIN_HASH,
    LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, SCRATCH_ACTIVE_LOCK_FILE, SCRATCH_OWNERSHIP_SIDECAR,
};
use serde_json::Value;
use tempfile::TempDir;

const RECONCILIATION_164_FIXTURES: &str =
    include_str!("fixtures/wire_compat/reconciliation_164_fixtures.json");

fn sample_tag(task_id: &str, agent_id: &str) -> OwnershipTag {
    OwnershipTag {
        repo_id: "org:acme/repo:widget".to_owned(),
        task_id: task_id.to_owned(),
        agent_id: agent_id.to_owned(),
        lease_id: format!("lease-{task_id}"),
        run_id: format!("run-{task_id}"),
        owner_scope: ResourceOwnerScope::TaskExclusive,
        retention_class: RetentionClass::EphemeralScratch,
    }
}

fn scratch_target(root: &Path, dir: &Path, tag: OwnershipTag) -> CleanupTarget {
    CleanupTarget {
        backend: RunnerBackendKind::LocalScratchFs,
        store_scope: RunnerStoreScope::HostFs,
        target_kind: CleanupTargetKind::ScratchDirectory,
        target_id: dir.to_string_lossy().into_owned(),
        ownership: tag,
        authorized_root: Some(root.to_string_lossy().into_owned()),
    }
}

fn cleanup_request(target: CleanupTarget, nonce: &str, attempt: &str) -> RunnerCleanupRequest {
    RunnerCleanupRequest::new(
        target,
        "org:acme/repo:widget/task:164",
        nonce,
        attempt,
        "custody:org-acme:repo-widget:gen-1:agent-a",
        "policy:dec-164",
        "2026-12-03T12:00:00Z",
        "dactyl/0.23.0",
    )
    .with_expected_custody_generation(1)
}

#[test]
fn cleanup_receipt_invariants_and_163_status_mapping_are_strictly_enforced() {
    let tag = sample_tag("t1", "agent-a");
    let container_target = CleanupTarget {
        backend: RunnerBackendKind::Docker,
        store_scope: RunnerStoreScope::DockerDefault,
        target_kind: CleanupTargetKind::Container,
        target_id: "ctr-owned-1".to_owned(),
        ownership: tag.clone(),
        authorized_root: None,
    };

    // 1. GuestTrimOnlyNotHostReclaimed MUST have host_reclaimed_bytes == None.
    let bad_guest_claim = CleanupEffectReceipt::build(
        container_target.clone(),
        CleanupEffectOutcome::CompletedVerified,
        Some("retired".into()),
        None,
        ObservedResourceState {
            exists: true,
            running: Some(true),
            ownership_verified: Some(true),
            ..ObservedResourceState::default()
        },
        ObservedResourceState {
            exists: false,
            running: Some(false),
            ..ObservedResourceState::default()
        },
        true,
        Some(true),
        ReclaimedBytesReport {
            measurement_truth: ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed,
            host_reclaimed_bytes: Some(4096),
            guest_reported_bytes: Some(4096),
            logical_bytes_removed: None,
            detail: None,
        },
        None,
        Some(5),
    );
    assert_eq!(
        bad_guest_claim.unwrap_err().adapter_code(),
        Some("cleanup_receipt_invalid")
    );

    // 2. CompletedVerified without independent readback fails closed.
    let no_readback = CleanupEffectReceipt::build(
        container_target.clone(),
        CleanupEffectOutcome::CompletedVerified,
        None,
        None,
        ObservedResourceState {
            exists: true,
            running: Some(false),
            ..ObservedResourceState::default()
        },
        ObservedResourceState {
            exists: false,
            running: Some(false),
            ..ObservedResourceState::default()
        },
        false,
        None,
        ReclaimedBytesReport::guest_trim_only(Some(1024), None),
        None,
        None,
    );
    assert_eq!(
        no_readback.unwrap_err().adapter_code(),
        Some("cleanup_receipt_unverified_completion")
    );

    // 3. Running container CompletedVerified without stop_before_delete_verified == Some(true) fails closed.
    let unstopped = CleanupEffectReceipt::build(
        container_target.clone(),
        CleanupEffectOutcome::CompletedVerified,
        None,
        None,
        ObservedResourceState {
            exists: true,
            running: Some(true),
            ..ObservedResourceState::default()
        },
        ObservedResourceState {
            exists: false,
            running: Some(false),
            ..ObservedResourceState::default()
        },
        true,
        Some(false),
        ReclaimedBytesReport::guest_trim_only(None, None),
        None,
        None,
    );
    assert_eq!(
        unstopped.unwrap_err().adapter_code(),
        Some("cleanup_receipt_stop_unverified")
    );

    // 4. Valid container receipt bridges cleanly into #163 and resists status laundering.
    let valid = CleanupEffectReceipt::build(
        container_target,
        CleanupEffectOutcome::CompletedVerified,
        Some("retired_verified".into()),
        Some("stopped and deleted".into()),
        ObservedResourceState {
            exists: true,
            running: Some(true),
            physical_bytes: Some(8192),
            ownership_verified: Some(true),
            store_scope_observed: Some(RunnerStoreScope::DockerDefault),
            ..ObservedResourceState::default()
        },
        ObservedResourceState {
            exists: false,
            running: Some(false),
            store_scope_observed: Some(RunnerStoreScope::DockerDefault),
            ..ObservedResourceState::default()
        },
        true,
        Some(true),
        ReclaimedBytesReport::guest_trim_only(Some(8192), None),
        None,
        Some(12),
    )
    .unwrap();
    assert_eq!(valid.schema_version, CLEANUP_RECEIPT_SCHEMA_VERSION);
    assert_eq!(valid.receipt_kind, CLEANUP_RECEIPT_KIND);

    let req = valid
        .to_action_receipt_request(
            "stream-1",
            "nonce-1",
            "att-1",
            "custody-1",
            "policy-1",
            Vec::new(),
            "2026-12-03T12:00:00Z",
            "dactyl/0.23.0",
            Some(1),
        )
        .unwrap();
    assert_eq!(req.status, ActionReceiptStatus::Completed);
    let mut env = ActionReceiptEnvelope::from_request(&req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    let roundtrip = CleanupEffectReceipt::from_action_receipt_envelope(&env).unwrap();
    assert_eq!(roundtrip, valid);

    // Status laundering detection.
    env.status = ActionReceiptStatus::Failed;
    assert_eq!(
        CleanupEffectReceipt::from_action_receipt_envelope(&env)
            .unwrap_err()
            .adapter_code(),
        Some("outcome_integrity_failed")
    );

    // 5. Verify exact #163 status mapping for every outcome family.
    assert_eq!(
        CleanupEffectOutcome::CompletedVerified.to_action_receipt_status(),
        ActionReceiptStatus::Completed
    );
    assert_eq!(
        CleanupEffectOutcome::AlreadyAbsentIdempotent.to_action_receipt_status(),
        ActionReceiptStatus::Completed
    );
    for refused in [
        CleanupEffectOutcome::RefusedOwnershipMismatch,
        CleanupEffectOutcome::RefusedSharedOrExternal,
        CleanupEffectOutcome::RefusedProtectedRetention,
        CleanupEffectOutcome::RefusedPathBoundaryViolation,
        CleanupEffectOutcome::RefusedStoreScopeMismatch,
        CleanupEffectOutcome::RefusedActiveLock,
    ] {
        assert!(refused.is_refused());
        assert_eq!(
            refused.to_action_receipt_status(),
            ActionReceiptStatus::Denied
        );
    }
    for failed in [
        CleanupEffectOutcome::Failed,
        CleanupEffectOutcome::UnsupportedBackend,
        CleanupEffectOutcome::BackendUnreachable,
    ] {
        assert_eq!(
            failed.to_action_receipt_status(),
            ActionReceiptStatus::Failed
        );
    }
    for uncertain in [
        CleanupEffectOutcome::PartialEffect,
        CleanupEffectOutcome::UnknownOutcome,
    ] {
        assert_eq!(
            uncertain.to_action_receipt_status(),
            ActionReceiptStatus::OutcomeUnknown
        );
    }

    // 6. Labels helper round-trip.
    let labels = ownership_labels(&tag);
    assert_eq!(
        labels.get(LABEL_MANAGED_BY).map(String::as_str),
        Some(LABEL_MANAGED_BY_VALUE)
    );
    verify_ownership_labels(&tag, &labels).unwrap();
}

#[test]
fn wire_compat_reconciliation_164_cleanup_fixtures_verify() {
    let fixture: Value =
        serde_json::from_str(RECONCILIATION_164_FIXTURES).expect("valid 164 fixture JSON");
    let cleanups = fixture["supported"]["cleanup_receipts"]
        .as_array()
        .expect("cleanup_receipts array");
    assert!(cleanups.len() >= 5);
    for entry in cleanups {
        let receipt: CleanupEffectReceipt =
            serde_json::from_value(entry["receipt"].clone()).unwrap();
        receipt.validate().unwrap();
        if let Some(env_val) = entry.get("action_receipt_envelope") {
            let env: ActionReceiptEnvelope = serde_json::from_value(env_val.clone()).unwrap();
            env.verify_integrity(GENESIS_RECEIPT_CHAIN_HASH).unwrap();
            let extracted = CleanupEffectReceipt::from_action_receipt_envelope(&env).unwrap();
            assert_eq!(extracted, receipt);
        }
    }

    let rejected = fixture["rejected"]["cleanup_receipts"]
        .as_array()
        .expect("rejected cleanup_receipts array");
    assert!(rejected.len() >= 3);
    for bad in rejected {
        let receipt: CleanupEffectReceipt = serde_json::from_value(bad["payload"].clone()).unwrap();
        let expected_code = bad["expected_error_code"].as_str().unwrap();
        let err = receipt.validate().unwrap_err();
        assert_eq!(err.adapter_code(), Some(expected_code));
    }
}

#[test]
fn local_scratch_40_agent_parallel_stress_and_headroom() {
    let tmp = TempDir::new().unwrap();
    let scratch_root = tmp.path().join("scratch-pool");
    fs::create_dir_all(&scratch_root).unwrap();
    let driver = Arc::new(LocalScratchDriver::new(vec![scratch_root.clone()]).unwrap());

    // Pre-create 40 distinct agent scratch workspaces with multi-file build outputs.
    let mut jobs = Vec::with_capacity(40);
    for idx in 0..40usize {
        let task_id = format!("task-stress-{idx:02}");
        let agent_id = format!("agent-{idx:02}");
        let tag = sample_tag(&task_id, &agent_id);
        let dir = scratch_root.join(format!("work-{idx:02}"));
        let target_dir = dir.join("target/debug/deps");
        fs::create_dir_all(&target_dir).unwrap();
        write_scratch_ownership_sidecar(&dir, &tag).unwrap();
        for f in 0..8usize {
            let payload = vec![(idx as u8).wrapping_add(f as u8); 16 * 1024];
            fs::write(target_dir.join(format!("artifact_{f}.rlib")), payload).unwrap();
        }
        jobs.push((dir, tag, idx));
    }

    let start = Instant::now();
    let mut handles = Vec::with_capacity(40);
    for (dir, tag, idx) in jobs {
        let drv = Arc::clone(&driver);
        let root = scratch_root.clone();
        handles.push(thread::spawn(move || {
            let target = scratch_target(&root, &dir, tag);
            let req = cleanup_request(
                target,
                &format!("nonce-stress-{idx:02}"),
                &format!("att-stress-{idx:02}"),
            );
            let receipt = retire_owned_resource(drv.as_ref(), &req).unwrap();
            (dir, receipt)
        }));
    }

    let mut total_host_reclaimed: u64 = 0;
    let mut total_logical_removed: u64 = 0;
    for handle in handles {
        let (dir, receipt) = handle.join().unwrap();
        assert_eq!(receipt.outcome, CleanupEffectOutcome::CompletedVerified);
        assert!(receipt.independent_readback_performed);
        assert!(!receipt.post_state.exists);
        assert!(!dir.exists());
        assert_eq!(
            receipt.reclaimed.measurement_truth,
            ReclaimMeasurementTruth::HostReadbackVerified
        );
        let reclaimed = receipt.reclaimed.host_reclaimed_bytes.unwrap();
        assert!(reclaimed > 0);
        total_host_reclaimed = total_host_reclaimed.saturating_add(reclaimed);
        total_logical_removed = total_logical_removed
            .saturating_add(receipt.reclaimed.logical_bytes_removed.unwrap_or(0));
    }
    let elapsed = start.elapsed();
    assert!(total_logical_removed >= 40 * 8 * 16 * 1024);
    assert!(total_host_reclaimed > 0);
    assert!(
        elapsed.as_secs() < 30,
        "40-agent parallel cleanup should finish well within 30s (took {:?})",
        elapsed
    );

    // Storage headroom check on authorized scratch root.
    let probe_target = scratch_target(
        &scratch_root,
        &scratch_root.join("probe"),
        sample_tag("probe", "agent-probe"),
    );
    let headroom = driver.check_storage_headroom(&probe_target).unwrap();
    assert_eq!(headroom.backend, RunnerBackendKind::LocalScratchFs);
    assert_eq!(headroom.store_scope, RunnerStoreScope::HostFs);
    if headroom.measurement_truth == ReclaimMeasurementTruth::HostReadbackVerified {
        assert!(headroom.total_bytes.unwrap() > 0);
        assert!(headroom.available_bytes.is_some());
    }
}

#[test]
fn local_scratch_safety_and_fault_matrix_protects_boundaries_git_locks_and_durable_proofs() {
    let tmp = TempDir::new().unwrap();
    let scratch_root = tmp.path().join("authorized");
    let outside_dir = tmp.path().join("outside-precious");
    fs::create_dir_all(&scratch_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("keep.txt"), b"precious").unwrap();

    let driver = LocalScratchDriver::new(vec![scratch_root.clone()]).unwrap();

    // 1. Already absent -> AlreadyAbsentIdempotent with independent readback.
    let missing_dir = scratch_root.join("never-existed");
    let absent_req = cleanup_request(
        scratch_target(&scratch_root, &missing_dir, sample_tag("abs", "a")),
        "n-abs",
        "a-abs",
    );
    let absent = retire_owned_resource(&driver, &absent_req).unwrap();
    assert_eq!(
        absent.outcome,
        CleanupEffectOutcome::AlreadyAbsentIdempotent
    );
    assert!(absent.independent_readback_performed);
    assert!(!absent.pre_state.exists);
    assert!(!absent.post_state.exists);
    assert_eq!(absent.reclaimed.host_reclaimed_bytes, Some(0));

    // 2. `..` path escape -> RefusedPathBoundaryViolation; outside_dir untouched!
    let escape_path = scratch_root.join("../outside-precious");
    let escape_req = cleanup_request(
        scratch_target(&scratch_root, &escape_path, sample_tag("esc", "a")),
        "n-esc",
        "a-esc",
    );
    let esc = retire_owned_resource(&driver, &escape_req).unwrap();
    assert_eq!(
        esc.outcome,
        CleanupEffectOutcome::RefusedPathBoundaryViolation
    );
    assert!(outside_dir.join("keep.txt").exists());

    // 3. Symlink escape -> RefusedPathBoundaryViolation; outside_dir untouched!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_target = scratch_root.join("sym-escape");
        symlink(&outside_dir, &sym_target).unwrap();
        let sym_req = cleanup_request(
            scratch_target(&scratch_root, &sym_target, sample_tag("sym", "a")),
            "n-sym",
            "a-sym",
        );
        let sym_res = retire_owned_resource(&driver, &sym_req).unwrap();
        assert_eq!(
            sym_res.outcome,
            CleanupEffectOutcome::RefusedPathBoundaryViolation
        );
        assert!(outside_dir.join("keep.txt").exists());
    }

    // 4. `.git` inside scratch subtree -> RefusedProtectedRetention; `.git` preserved!
    let git_work = scratch_root.join("has-git");
    fs::create_dir_all(git_work.join(".git/objects")).unwrap();
    fs::write(git_work.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    let git_tag = sample_tag("git", "a");
    write_scratch_ownership_sidecar(&git_work, &git_tag).unwrap();
    let git_res = retire_owned_resource(
        &driver,
        &cleanup_request(
            scratch_target(&scratch_root, &git_work, git_tag),
            "n-g",
            "a-g",
        ),
    )
    .unwrap();
    assert_eq!(
        git_res.outcome,
        CleanupEffectOutcome::RefusedProtectedRetention
    );
    assert!(git_work.join(".git/HEAD").exists());

    // 5. Durable evidence retention class -> RefusedProtectedRetention; preserved!
    let durable_dir = scratch_root.join("durable-proof");
    fs::create_dir_all(&durable_dir).unwrap();
    fs::write(durable_dir.join("proof.json"), b"{\"ok\":true}").unwrap();
    let mut durable_tag = sample_tag("dur", "a");
    durable_tag.retention_class = RetentionClass::DurableEvidence;
    write_scratch_ownership_sidecar(&durable_dir, &durable_tag).unwrap();
    let dur_res = retire_owned_resource(
        &driver,
        &cleanup_request(
            scratch_target(&scratch_root, &durable_dir, durable_tag),
            "n-d",
            "a-d",
        ),
    )
    .unwrap();
    assert_eq!(
        dur_res.outcome,
        CleanupEffectOutcome::RefusedProtectedRetention
    );
    assert!(durable_dir.join("proof.json").exists());

    // 6. Missing or mismatched sidecar -> RefusedOwnershipMismatch; preserved!
    let no_sidecar_dir = scratch_root.join("no-sidecar");
    fs::create_dir_all(&no_sidecar_dir).unwrap();
    fs::write(no_sidecar_dir.join("file.bin"), b"data").unwrap();
    let no_sc_res = retire_owned_resource(
        &driver,
        &cleanup_request(
            scratch_target(&scratch_root, &no_sidecar_dir, sample_tag("nsc", "a")),
            "n-nsc",
            "a-nsc",
        ),
    )
    .unwrap();
    assert_eq!(
        no_sc_res.outcome,
        CleanupEffectOutcome::RefusedOwnershipMismatch
    );
    assert!(no_sidecar_dir.join("file.bin").exists());

    write_scratch_ownership_sidecar(&no_sidecar_dir, &sample_tag("other-task", "agent-b")).unwrap();
    let mismatch_res = retire_owned_resource(
        &driver,
        &cleanup_request(
            scratch_target(&scratch_root, &no_sidecar_dir, sample_tag("nsc", "a")),
            "n-mm",
            "a-mm",
        ),
    )
    .unwrap();
    assert_eq!(
        mismatch_res.outcome,
        CleanupEffectOutcome::RefusedOwnershipMismatch
    );
    assert!(no_sidecar_dir.join("file.bin").exists());

    // 7. Active lock file -> RefusedActiveLock; preserved!
    let locked_dir = scratch_root.join("locked-work");
    fs::create_dir_all(&locked_dir).unwrap();
    let lock_tag = sample_tag("lock", "a");
    write_scratch_ownership_sidecar(&locked_dir, &lock_tag).unwrap();
    fs::write(locked_dir.join(SCRATCH_ACTIVE_LOCK_FILE), b"pid=1234").unwrap();
    let lock_res = retire_owned_resource(
        &driver,
        &cleanup_request(
            scratch_target(&scratch_root, &locked_dir, lock_tag),
            "n-l",
            "a-l",
        ),
    )
    .unwrap();
    assert_eq!(lock_res.outcome, CleanupEffectOutcome::RefusedActiveLock);
    assert!(locked_dir.join(SCRATCH_OWNERSHIP_SIDECAR).exists());
}

#[test]
fn worker_restart_mid_stop_and_stop_before_delete_invariant() {
    #[derive(Clone)]
    struct StatefulContainerState {
        exists: bool,
        running: bool,
        fail_delete_once: bool,
        stop_calls: usize,
        delete_calls: usize,
    }

    struct FaultContainerDriver {
        state: Arc<Mutex<StatefulContainerState>>,
    }

    impl RunnerBackendDriver for FaultContainerDriver {
        fn backend_kind(&self) -> RunnerBackendKind {
            RunnerBackendKind::Docker
        }

        fn inspect_target(
            &self,
            _target: &CleanupTarget,
        ) -> Result<ObservedResourceState, CleanupDriverFault> {
            let s = self.state.lock().unwrap();
            Ok(ObservedResourceState {
                exists: s.exists,
                running: Some(s.running),
                physical_bytes: if s.exists { Some(65536) } else { None },
                ownership_verified: if s.exists { Some(true) } else { None },
                store_scope_observed: Some(RunnerStoreScope::DockerDefault),
                ..ObservedResourceState::default()
            })
        }

        fn stop_target(
            &self,
            _target: &CleanupTarget,
            _timeout_secs: u64,
        ) -> Result<bool, CleanupDriverFault> {
            let mut s = self.state.lock().unwrap();
            s.stop_calls += 1;
            s.running = false;
            Ok(true)
        }

        fn delete_target(
            &self,
            _target: &CleanupTarget,
            pre_state: &ObservedResourceState,
        ) -> Result<ReclaimedBytesReport, CleanupDriverFault> {
            let mut s = self.state.lock().unwrap();
            assert!(
                !s.running,
                "delete_target MUST NEVER be called on a running container"
            );
            s.delete_calls += 1;
            if s.fail_delete_once {
                s.fail_delete_once = false;
                return Err(CleanupDriverFault::PartialOrUnknown {
                    outcome: CleanupEffectOutcome::PartialEffect,
                    reason_code: "worker_restarted_after_stop".to_owned(),
                    detail: "worker crashed after stop before delete completed".to_owned(),
                });
            }
            s.exists = false;
            Ok(ReclaimedBytesReport::guest_trim_only(
                pre_state.physical_bytes,
                Some("container deleted after verified stop".into()),
            ))
        }

        fn check_storage_headroom(
            &self,
            _target: &CleanupTarget,
        ) -> Result<dactyl_db::RunnerHeadroomStatus, dactyl_db::DactylError> {
            Ok(dactyl_db::RunnerHeadroomStatus {
                backend: RunnerBackendKind::Docker,
                store_scope: RunnerStoreScope::DockerDefault,
                measurement_truth: ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed,
                available_bytes: None,
                total_bytes: None,
                used_bytes: None,
                detail: None,
            })
        }
    }

    let state = Arc::new(Mutex::new(StatefulContainerState {
        exists: true,
        running: true,
        fail_delete_once: true,
        stop_calls: 0,
        delete_calls: 0,
    }));
    let driver = FaultContainerDriver {
        state: Arc::clone(&state),
    };
    let target = CleanupTarget {
        backend: RunnerBackendKind::Docker,
        store_scope: RunnerStoreScope::DockerDefault,
        target_kind: CleanupTargetKind::Container,
        target_id: "ctr-restart-1".to_owned(),
        ownership: sample_tag("restart", "agent-r"),
        authorized_root: None,
    };

    // Attempt 1: stops running container, verifies stopped, then simulates crash before delete.
    let r1 =
        retire_owned_resource(&driver, &cleanup_request(target.clone(), "n-r", "att-1")).unwrap();
    assert_eq!(r1.outcome, CleanupEffectOutcome::PartialEffect);
    assert_eq!(r1.stop_before_delete_verified, Some(true));
    assert!(r1.post_state.exists);
    assert_eq!(r1.post_state.running, Some(false));

    // Attempt 2 (after worker restart): sees stopped container, deletes cleanly, independent readback confirms absent.
    let r2 = retire_owned_resource(&driver, &cleanup_request(target, "n-r", "att-2")).unwrap();
    assert_eq!(r2.outcome, CleanupEffectOutcome::CompletedVerified);
    assert!(r2.independent_readback_performed);
    assert!(!r2.post_state.exists);
    assert_eq!(
        r2.reclaimed.measurement_truth,
        ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed
    );
    assert!(r2.reclaimed.host_reclaimed_bytes.is_none());

    let final_state = state.lock().unwrap();
    assert_eq!(final_state.stop_calls, 1);
    assert_eq!(final_state.delete_calls, 2);
}

#[cfg(unix)]
#[test]
fn native_docker_podman_and_apple_container_cli_drivers_enforce_labels_volumes_and_scopes() {
    use std::os::unix::fs::PermissionsExt as _;

    fn write_exec_shim(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    let tmp = TempDir::new().unwrap();
    let tag = sample_tag("ctr-task", "agent-ctr");
    let labels_json = serde_json::to_string(&ownership_labels(&tag)).unwrap();

    // 1. Mock Docker CLI verifying: inspect -> stop -> rm --volumes=false -> inspect (absent),
    //    NEVER deletes named volumes, NEVER runs prune, reports GuestTrimOnlyNotHostReclaimed.
    let docker_state = tmp.path().join("docker_state");
    let docker_log = tmp.path().join("docker_args.log");
    fs::write(&docker_state, "running").unwrap();
    let docker_shim = write_exec_shim(
        tmp.path(),
        "mock-docker",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
case "$1" in
  inspect)
    read st < "{state}"
    if [ "$st" = "removed" ]; then
      printf 'Error: No such container: %s\n' "$4" >&2
      exit 1
    fi
    if [ "$st" = "running" ]; then
      RUNNING="true"
    else
      RUNNING="false"
    fi
    printf '[{{"State":{{"Running":%s}},"Config":{{"Labels":{labels}}},"Mounts":[{{"Type":"volume","Name":"shared_user_vol","Destination":"/data","RW":true}}],"SizeRw":131072}}]\n' "$RUNNING"
    exit 0
    ;;
  stop)
    printf 'stopped\n' > "{state}"
    exit 0
    ;;
  rm)
    if [ "$2" != "--volumes=false" ]; then
      printf 'FORBIDDEN: must pass --volumes=false\n' >&2
      exit 99
    fi
    printf 'removed\n' > "{state}"
    exit 0
    ;;
  *)
    printf 'unexpected command %s\n' "$1" >&2
    exit 2
    ;;
esac
"#,
            log = docker_log.display(),
            state = docker_state.display(),
            labels = labels_json,
        ),
    );

    let docker = DockerDriver::with_binary(&docker_shim);
    let docker_target = CleanupTarget {
        backend: RunnerBackendKind::Docker,
        store_scope: RunnerStoreScope::DockerDefault,
        target_kind: CleanupTargetKind::Container,
        target_id: "dactyl-ctr-1".to_owned(),
        ownership: tag.clone(),
        authorized_root: None,
    };
    let d_receipt =
        retire_owned_resource(&docker, &cleanup_request(docker_target, "n-dk", "a-dk")).unwrap();
    assert_eq!(d_receipt.outcome, CleanupEffectOutcome::CompletedVerified);
    assert_eq!(d_receipt.stop_before_delete_verified, Some(true));
    assert!(d_receipt.independent_readback_performed);
    assert!(!d_receipt.post_state.exists);
    assert_eq!(
        d_receipt.reclaimed.measurement_truth,
        ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed
    );
    assert!(d_receipt.reclaimed.host_reclaimed_bytes.is_none());
    assert_eq!(d_receipt.reclaimed.guest_reported_bytes, Some(131072));
    let log_text = fs::read_to_string(&docker_log).unwrap();
    assert!(log_text.contains("rm --volumes=false dactyl-ctr-1"));
    assert!(!log_text.contains("prune"));

    // Named/anonymous volume deletion attempt on DockerDriver MUST be refused.
    let vol_target = CleanupTarget {
        backend: RunnerBackendKind::Docker,
        store_scope: RunnerStoreScope::DockerDefault,
        target_kind: CleanupTargetKind::AnonymousVolume,
        target_id: "shared_user_vol".to_owned(),
        ownership: tag.clone(),
        authorized_root: None,
    };
    let vol_res =
        retire_owned_resource(&docker, &cleanup_request(vol_target, "n-vol", "a-vol")).unwrap();
    assert_eq!(
        vol_res.outcome,
        CleanupEffectOutcome::RefusedSharedOrExternal
    );

    // 2. Mock Podman CLI: rootless-vs-rootful mismatch -> RefusedStoreScopeMismatch,
    //    rootless UID mismatch -> RefusedStoreScopeMismatch,
    //    rootless permission denied -> Failed("rootless_permission_denied"),
    //    matching rootless UID -> CompletedVerified!
    let podman_mode = tmp.path().join("podman_mode");
    let podman_state = tmp.path().join("podman_state");
    fs::write(&podman_mode, "rootful").unwrap();
    fs::write(&podman_state, "stopped").unwrap();
    let podman_shim = write_exec_shim(
        tmp.path(),
        "mock-podman",
        &format!(
            r#"#!/bin/sh
read mode < "{mode}"
if [ "$mode" = "perm_denied" ]; then
  printf 'Error: rootlessport: newuidmap permission denied (EACCES)\n' >&2
  exit 125
fi
case "$1" in
  info)
    if [ "$mode" = "rootful" ]; then
      printf '{{"host":{{"security":{{"rootless":false}}}}}}\n'
    else
      printf '{{"host":{{"security":{{"rootless":true}},"uid":1000}},"store":{{"runRoot":"/run/user/1000/containers"}}}}\n'
    fi
    exit 0
    ;;
  inspect)
    read st < "{state}"
    if [ "$st" = "removed" ]; then
      printf 'Error: no such container\n' >&2
      exit 125
    fi
    printf '[{{"State":{{"Running":false}},"Config":{{"Labels":{labels}}},"Mounts":[]}}]\n'
    exit 0
    ;;
  rm)
    printf 'removed\n' > "{state}"
    exit 0
    ;;
  *)
    exit 2
    ;;
esac
"#,
            mode = podman_mode.display(),
            state = podman_state.display(),
            labels = labels_json,
        ),
    );

    let podman = PodmanDriver::with_binary(&podman_shim);
    let rootless_target = CleanupTarget {
        backend: RunnerBackendKind::Podman,
        store_scope: RunnerStoreScope::PodmanRootless { uid: 1000 },
        target_kind: CleanupTargetKind::Container,
        target_id: "pod-ctr-1".to_owned(),
        ownership: tag.clone(),
        authorized_root: None,
    };

    // Mode is rootful, target expects PodmanRootless { uid: 1000 } -> RefusedStoreScopeMismatch.
    let mismatch = retire_owned_resource(
        &podman,
        &cleanup_request(rootless_target.clone(), "n-pm1", "a-pm1"),
    )
    .unwrap();
    assert_eq!(
        mismatch.outcome,
        CleanupEffectOutcome::RefusedStoreScopeMismatch
    );

    // Mode is rootless uid 1000, target expects uid 2000 -> RefusedStoreScopeMismatch.
    fs::write(&podman_mode, "rootless_1000").unwrap();
    let wrong_uid_target = CleanupTarget {
        store_scope: RunnerStoreScope::PodmanRootless { uid: 2000 },
        ..rootless_target.clone()
    };
    let wrong_uid = retire_owned_resource(
        &podman,
        &cleanup_request(wrong_uid_target, "n-pm2", "a-pm2"),
    )
    .unwrap();
    assert_eq!(
        wrong_uid.outcome,
        CleanupEffectOutcome::RefusedStoreScopeMismatch
    );

    // Permission denied in rootless mode -> Failed with typed "rootless_permission_denied".
    fs::write(&podman_mode, "perm_denied").unwrap();
    let perm_denied = retire_owned_resource(
        &podman,
        &cleanup_request(rootless_target.clone(), "n-pm3", "a-pm3"),
    )
    .unwrap();
    assert_eq!(perm_denied.outcome, CleanupEffectOutcome::Failed);
    assert_eq!(
        perm_denied.reason_code.as_deref(),
        Some("rootless_permission_denied")
    );

    // Matching rootless uid 1000 -> CompletedVerified with GuestTrimOnlyNotHostReclaimed.
    fs::write(&podman_mode, "rootless_1000").unwrap();
    let pod_ok =
        retire_owned_resource(&podman, &cleanup_request(rootless_target, "n-pm4", "a-pm4"))
            .unwrap();
    assert_eq!(pod_ok.outcome, CleanupEffectOutcome::CompletedVerified);
    assert_eq!(
        pod_ok.reclaimed.measurement_truth,
        ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed
    );
    assert!(pod_ok.reclaimed.host_reclaimed_bytes.is_none());

    // 3. AppleContainerDriver: UnsupportedBackend on non-macOS; native mock CLI on macOS.
    let apple_target = CleanupTarget {
        backend: RunnerBackendKind::AppleContainer,
        store_scope: RunnerStoreScope::AppleContainerUser,
        target_kind: CleanupTargetKind::Container,
        target_id: "apple-ctr-1".to_owned(),
        ownership: tag,
        authorized_root: None,
    };

    #[cfg(not(target_os = "macos"))]
    {
        let apple = AppleContainerDriver::new();
        let res =
            retire_owned_resource(&apple, &cleanup_request(apple_target, "n-ap", "a-ap")).unwrap();
        assert_eq!(res.outcome, CleanupEffectOutcome::UnsupportedBackend);
        assert_eq!(
            res.reason_code.as_deref(),
            Some("apple_container_requires_macos")
        );
    }

    #[cfg(target_os = "macos")]
    {
        let apple_state = tmp.path().join("apple_state");
        fs::write(&apple_state, "running").unwrap();
        let apple_shim = write_exec_shim(
            tmp.path(),
            "mock-apple-container",
            &format!(
                r#"#!/bin/sh
case "$1" in
  inspect)
    read st < "{state}"
    if [ "$st" = "removed" ]; then
      printf 'Error: container not found\n' >&2
      exit 1
    fi
    printf '[{{"status":"%s","configuration":{{"labels":{labels},"mounts":[{{"destination":"/work","readOnly":true}}]}}}}]\n' "$st"
    exit 0
    ;;
  stop)
    printf 'stopped\n' > "{state}"
    exit 0
    ;;
  rm)
    printf 'unknown command rm\n' >&2
    exit 1
    ;;
  delete)
    printf 'removed\n' > "{state}"
    exit 0
    ;;
  *)
    exit 2
    ;;
esac
"#,
                state = apple_state.display(),
                labels = labels_json,
            ),
        );
        let apple = AppleContainerDriver::with_binary(&apple_shim);
        let res =
            retire_owned_resource(&apple, &cleanup_request(apple_target, "n-ap", "a-ap")).unwrap();
        assert_eq!(res.outcome, CleanupEffectOutcome::CompletedVerified);
        assert_eq!(res.stop_before_delete_verified, Some(true));
        assert!(res.independent_readback_performed);
        assert!(!res.post_state.exists);
        assert_eq!(
            res.reclaimed.measurement_truth,
            ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed
        );
        assert!(res.reclaimed.host_reclaimed_bytes.is_none());
    }
}

#[cfg(feature = "sqlite")]
mod sqlite_e2e_and_reconcile_tests {
    use super::*;
    use dactyl_db::{
        normalize_github_pr_observation, retire_and_record, ActionReceiptReconciliation,
        AdapterErrorKind, CacheProvenance, Connection, DatastoreRoute, MergeObservationState,
        PullRequestObservation, PullRequestObservationQuery, ReceiptCursor, RepositoryIdentity,
    };
    use serde_json::json;

    #[test]
    fn e2e_forge_observation_to_cleanup_to_163_stream_reconcile_and_duplicate_retry() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("receipts.sqlite");
        let conn = Connection::open(DatastoreRoute::sqlite(db_path.to_string_lossy())).unwrap();

        let scratch_root = tmp.path().join("scratch");
        let work_dir = scratch_root.join("task-164-run-1");
        fs::create_dir_all(&work_dir).unwrap();
        let tag = sample_tag("task-164", "agent-e2e");
        write_scratch_ownership_sidecar(&work_dir, &tag).unwrap();
        fs::write(work_dir.join("build.out"), vec![0xAB; 32 * 1024]).unwrap();

        // Step 1: Authenticated forge PR merge observation -> persist to #163 stream (seq 1).
        let repo = RepositoryIdentity::github("acme", "widget")
            .unwrap()
            .with_repo_id(42);
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let pr_query = PullRequestObservationQuery::by_number(repo, 164).with_candidate_sha(sha);
        let pr_json = json!({
            "number": 164,
            "state": "closed",
            "draft": false,
            "merged": true,
            "merged_at": "2026-12-03T12:00:00Z",
            "merge_commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "merge_method": "squash",
            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111", "repo": { "id": 42, "full_name": "acme/widget" } },
            "head": { "ref": "agent/e2e/task-164", "sha": sha, "repo": null }
        });
        let obs = normalize_github_pr_observation(
            &pr_json,
            None,
            None,
            None,
            None,
            &pr_query,
            CacheProvenance {
                etag: Some("\"etag-e2e\"".into()),
                pages_fetched: 1,
                ..CacheProvenance::default()
            },
        )
        .unwrap();
        assert_eq!(obs.state, MergeObservationState::Merged);
        assert_eq!(obs.head_ref_deleted, Some(true));

        let stream_id = "org:acme/repo:widget/task:164";
        let obs_append = obs
            .to_action_receipt_request(
                stream_id,
                "nonce-obs-164",
                "att-obs-1",
                "custody:gen-1:agent-e2e",
                "policy:merge-reconcile",
                Vec::new(),
                "2026-12-03T12:00:01Z",
                "dactyl/0.23.0",
                Some(1),
            )
            .unwrap();
        let obs_outcome = conn.append_action_receipt(&obs_append).unwrap();
        assert!(!obs_outcome.is_duplicate());
        let obs_env = obs_outcome.envelope().clone();
        assert_eq!(obs_env.sequence, 1);

        // Step 2: Retire owned scratch resource causally linked to forge observation -> persist to #163 (seq 2).
        let driver = LocalScratchDriver::new(vec![scratch_root.clone()]).unwrap();
        let clean_req = cleanup_request(
            scratch_target(&scratch_root, &work_dir, tag.clone()),
            "nonce-clean-164",
            "att-clean-1",
        )
        .with_causal_parents(vec![obs_env.envelope_digest.clone()])
        .with_trigger_observation_digest(obs.observation_digest.clone());

        let (cleanup_receipt, clean_outcome) =
            retire_and_record(&conn, &driver, &clean_req).unwrap();
        assert_eq!(
            cleanup_receipt.outcome,
            CleanupEffectOutcome::CompletedVerified
        );
        assert!(!clean_outcome.is_duplicate());
        let clean_env = clean_outcome.envelope().clone();
        assert_eq!(clean_env.sequence, 2);
        assert_eq!(clean_env.prev_chain_hash, obs_env.envelope_digest);
        assert_eq!(
            clean_env.causal_parents,
            vec![obs_env.envelope_digest.clone()]
        );

        // Step 3: Simulate dropped ack -> independent #163 reconcile recovers exact persisted receipt.
        let clean_append_req = cleanup_receipt
            .to_action_receipt_request(
                stream_id,
                "nonce-clean-164",
                "att-clean-1",
                "custody:org-acme:repo-widget:gen-1:agent-a",
                "policy:dec-164",
                vec![obs_env.envelope_digest.clone()],
                "2026-12-03T12:00:00Z",
                "dactyl/0.23.0",
                Some(1),
            )
            .unwrap();
        let expected_digest = clean_append_req.request_digest().unwrap();
        let reconciled = conn
            .reconcile_action_receipt(
                stream_id,
                "nonce-clean-164",
                "att-clean-1",
                Some(&expected_digest),
            )
            .unwrap();
        match reconciled {
            ActionReceiptReconciliation::Found(env) => {
                assert_eq!(env, clean_env);
                let decoded = CleanupEffectReceipt::from_action_receipt_envelope(&env).unwrap();
                assert_eq!(decoded, cleanup_receipt);
            }
            other => panic!("expected Found on reconcile, got {other:?}"),
        }

        // Step 4: Exact duplicate retry returns DuplicateIdempotent; mutated payload fails closed with IdempotencyConflict!
        let dup = conn.append_action_receipt(&clean_append_req).unwrap();
        assert!(dup.is_duplicate());
        assert_eq!(dup.envelope(), &clean_env);

        let mut mutated = clean_append_req.clone();
        mutated.policy_decision_ref = "policy:tampered".to_owned();
        let conflict = conn.append_action_receipt(&mutated).unwrap_err();
        assert_eq!(
            conflict.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );

        // Step 5: Stream full #163 receipt chain and verify causal forge -> cleanup trace!
        let page = conn
            .stream_action_receipts(&ReceiptCursor::start(stream_id))
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.has_more);
        let traced_obs =
            PullRequestObservation::from_action_receipt_envelope(&page.items[0]).unwrap();
        let traced_cleanup =
            CleanupEffectReceipt::from_action_receipt_envelope(&page.items[1]).unwrap();
        assert_eq!(
            traced_cleanup.trigger_observation_digest.as_deref(),
            Some(traced_obs.observation_digest.as_str())
        );
        assert_eq!(
            page.items[1].causal_parents,
            vec![page.items[0].envelope_digest.clone()]
        );

        // Step 6: Second cleanup attempt on already-retired scratch dir -> AlreadyAbsentIdempotent (seq 3).
        let retry_req = cleanup_request(
            scratch_target(&scratch_root, &work_dir, tag),
            "nonce-clean-164-second",
            "att-clean-2",
        );
        let (r_absent, out_absent) = retire_and_record(&conn, &driver, &retry_req).unwrap();
        assert_eq!(
            r_absent.outcome,
            CleanupEffectOutcome::AlreadyAbsentIdempotent
        );
        assert_eq!(out_absent.envelope().sequence, 3);
    }
}

#[cfg(all(feature = "sqlite", feature = "supabase"))]
mod local_vs_cloud_parity_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    use dactyl_db::{
        retire_and_record, ActionReceiptAppendOutcome, ActionReceiptAppendRequest, Connection,
        DatastoreRoute, StorageContext, SupabaseRpcConfig,
    };
    use serde_json::json;

    #[test]
    fn cloud_receipt_persistence_fails_closed_with_zero_silent_sqlite_fallback() {
        let tmp = TempDir::new().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let work_dir = scratch_root.join("cloud-fail-closed");
        fs::create_dir_all(&work_dir).unwrap();
        let tag = sample_tag("cloud-fc", "agent-c");
        write_scratch_ownership_sidecar(&work_dir, &tag).unwrap();
        fs::write(work_dir.join("out.bin"), b"payload").unwrap();

        // Point Cloud route at a loopback server that returns 503 Unavailable.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf);
                let body = r#"{"code":"service_unavailable","message":"cloud unavailable"}"#;
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let origin = format!("http://127.0.0.1:{}", addr.port());
        let rpc = SupabaseRpcConfig::v1(&origin, "sb_publishable_test");
        let route = DatastoreRoute::supabase_rpc(rpc, Some("user-bearer-token".into()));
        let ctx = StorageContext::new(1, json!({"org_id": "acme", "repo_id": "widget"})).unwrap();
        let cloud_conn = Connection::open_with_context(route, Some(ctx)).unwrap();

        let driver = LocalScratchDriver::new(vec![scratch_root.clone()]).unwrap();
        let req = cleanup_request(
            scratch_target(&scratch_root, &work_dir, tag),
            "nonce-cloud-fc",
            "att-cloud-fc",
        );

        // Must fail closed with Cloud adapter error — zero silent SQLite fallback!
        let err = retire_and_record(&cloud_conn, &driver, &req).unwrap_err();
        assert!(err.adapter_kind().is_some());
    }

    #[test]
    fn local_sqlite_and_cloud_rpc_produce_identical_cleanup_receipt_envelopes() {
        let tmp = TempDir::new().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let work_local = scratch_root.join("parity-work");
        fs::create_dir_all(&work_local).unwrap();
        let tag = sample_tag("parity", "agent-p");
        write_scratch_ownership_sidecar(&work_local, &tag).unwrap();
        fs::write(work_local.join("a.bin"), b"deterministic-bytes").unwrap();

        let driver = LocalScratchDriver::new(vec![scratch_root.clone()]).unwrap();
        let req = cleanup_request(
            scratch_target(&scratch_root, &work_local, tag),
            "nonce-parity-1",
            "att-parity-1",
        );
        let receipt = retire_owned_resource(&driver, &req).unwrap();
        let append_req = receipt
            .to_action_receipt_request(
                &req.stream_id,
                &req.action_nonce,
                &req.attempt_id,
                &req.source_custody,
                &req.policy_decision_ref,
                req.causal_parents.clone(),
                &req.timestamp_basis,
                &req.producer_identity,
                req.expected_custody_generation,
            )
            .unwrap();

        // Persist to Local SQLite.
        let sqlite_conn = Connection::open(DatastoreRoute::sqlite(
            tmp.path().join("parity.sqlite").to_string_lossy(),
        ))
        .unwrap();
        let local_env = sqlite_conn
            .append_action_receipt(&append_req)
            .unwrap()
            .envelope()
            .clone();

        // Persist identical append_req to mock Cloud RPC endpoint returning canonical envelope.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                let mut expected_total: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&raw[..pos]);
                            for line in head_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        if let Ok(len) = v.trim().parse::<usize>() {
                                            expected_total = Some(pos + 4 + len);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(total) = expected_total {
                        if raw.len() >= total {
                            break;
                        }
                    }
                }
                let body_bytes = &raw[header_end.unwrap_or(raw.len())..];
                let rpc_payload: Value = serde_json::from_slice(body_bytes).unwrap();
                let req_container = rpc_payload
                    .get("payload")
                    .or_else(|| rpc_payload.get("request"))
                    .unwrap_or(&rpc_payload);
                let incoming_req: ActionReceiptAppendRequest =
                    serde_json::from_value(req_container["receipt"].clone()).unwrap();
                let env = ActionReceiptEnvelope::from_request(
                    &incoming_req,
                    1,
                    GENESIS_RECEIPT_CHAIN_HASH,
                )
                .unwrap();
                let outcome = ActionReceiptAppendOutcome::Appended(env);
                let resp_body = serde_json::to_vec(&outcome).unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&resp_body);
                let _ = stream.flush();
            }
        });

        let origin = format!("http://127.0.0.1:{}", addr.port());
        let rpc = SupabaseRpcConfig::v1(&origin, "sb_publishable_test");
        let route = DatastoreRoute::supabase_rpc(rpc, Some("user-bearer-token".into()));
        let ctx = StorageContext::new(1, json!({"org_id": "acme", "repo_id": "widget"})).unwrap();
        let cloud_conn = Connection::open_with_context(route, Some(ctx)).unwrap();
        let cloud_env = cloud_conn
            .append_action_receipt(&append_req)
            .unwrap()
            .envelope()
            .clone();

        // Exact bit-for-bit envelope, request_digest, and envelope_digest parity!
        assert_eq!(local_env, cloud_env);
        assert_eq!(
            CleanupEffectReceipt::from_action_receipt_envelope(&cloud_env).unwrap(),
            receipt
        );
    }
}
