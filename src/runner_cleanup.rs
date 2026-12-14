//! Owned runner, scratch filesystem, and native container retirement drivers
//! with fail-closed ownership verification and `#163` receipt persistence (`#164`).
//!
//! All drivers are daemonless, bounded, and strictly refuse shared, external,
//! durable, unlabelled, or out-of-boundary targets. No driver ever runs global
//! prunes (`docker system prune`, `podman system prune`), resets VMs, or unlinks
//! raw/sparse VM disk images.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::action_receipt::ActionReceiptAppendOutcome;
use crate::cleanup_receipt::{
    CleanupEffectOutcome, CleanupEffectReceipt, CleanupTarget, CleanupTargetKind,
    ObservedResourceState, OwnershipTag, ReclaimMeasurementTruth, ReclaimedBytesReport,
    ResourceOwnerScope, RetentionClass, RunnerBackendKind, RunnerStoreScope,
};
use crate::error::{AdapterErrorKind, DactylError};
use crate::Connection;

/// Mandatory container label marking Dactyl-managed runner resources.
pub const LABEL_MANAGED_BY: &str = "org.dactyl.managed_by";
/// Expected value for [`LABEL_MANAGED_BY`].
pub const LABEL_MANAGED_BY_VALUE: &str = "dactyl";
/// Mandatory container label binding the resource to a repository identity.
pub const LABEL_REPO_ID: &str = "org.dactyl.repo_id";
/// Mandatory container label binding the resource to a task identity.
pub const LABEL_TASK_ID: &str = "org.dactyl.task_id";
/// Mandatory container label binding the resource to an agent identity.
pub const LABEL_AGENT_ID: &str = "org.dactyl.agent_id";
/// Mandatory container label binding the resource to a lease identity.
pub const LABEL_LEASE_ID: &str = "org.dactyl.lease_id";
/// Mandatory container label binding the resource to a run identity.
pub const LABEL_RUN_ID: &str = "org.dactyl.run_id";
/// Mandatory container label recording [`ResourceOwnerScope`].
pub const LABEL_OWNER_SCOPE: &str = "org.dactyl.owner_scope";
/// Mandatory container label recording [`RetentionClass`].
pub const LABEL_RETENTION_CLASS: &str = "org.dactyl.retention_class";

/// Required ownership sidecar file inside every task-owned local scratch directory.
pub const SCRATCH_OWNERSHIP_SIDECAR: &str = ".dactyl-ownership.json";
/// Presence of this lock file inside (or beside) a scratch target refuses deletion.
pub const SCRATCH_ACTIVE_LOCK_FILE: &str = ".dactyl-active.lock";

const MAX_COMMAND_OUTPUT_BYTES: usize = 512 * 1024;
const MAX_STOP_TIMEOUT_SECS: u64 = 120;
const MAX_COMMAND_TIMEOUT_SECS: u64 = 300;
const DEFAULT_STOP_TIMEOUT_SECS: u64 = 10;
const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 30;

/// Build the canonical `org.dactyl.*` container label map from an [`OwnershipTag`].
pub fn ownership_labels(tag: &OwnershipTag) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert(
        LABEL_MANAGED_BY.to_owned(),
        LABEL_MANAGED_BY_VALUE.to_owned(),
    );
    labels.insert(LABEL_REPO_ID.to_owned(), tag.repo_id.clone());
    labels.insert(LABEL_TASK_ID.to_owned(), tag.task_id.clone());
    labels.insert(LABEL_AGENT_ID.to_owned(), tag.agent_id.clone());
    labels.insert(LABEL_LEASE_ID.to_owned(), tag.lease_id.clone());
    labels.insert(LABEL_RUN_ID.to_owned(), tag.run_id.clone());
    labels.insert(
        LABEL_OWNER_SCOPE.to_owned(),
        tag.owner_scope.as_str().to_owned(),
    );
    labels.insert(
        LABEL_RETENTION_CLASS.to_owned(),
        tag.retention_class.as_str().to_owned(),
    );
    labels
}

/// Strictly verify observed container labels against the expected [`OwnershipTag`].
pub fn verify_ownership_labels(
    expected: &OwnershipTag,
    observed: &BTreeMap<String, String>,
) -> Result<(), CleanupEffectOutcome> {
    if observed.get(LABEL_MANAGED_BY).map(String::as_str) != Some(LABEL_MANAGED_BY_VALUE) {
        return Err(CleanupEffectOutcome::RefusedOwnershipMismatch);
    }
    if observed.get(LABEL_OWNER_SCOPE).map(String::as_str)
        != Some(ResourceOwnerScope::TaskExclusive.as_str())
    {
        return Err(CleanupEffectOutcome::RefusedSharedOrExternal);
    }
    if observed.get(LABEL_RETENTION_CLASS).map(String::as_str)
        == Some(RetentionClass::DurableEvidence.as_str())
    {
        return Err(CleanupEffectOutcome::RefusedProtectedRetention);
    }
    let expected_labels = ownership_labels(expected);
    for (key, value) in expected_labels {
        if observed.get(&key) != Some(&value) {
            return Err(CleanupEffectOutcome::RefusedOwnershipMismatch);
        }
    }
    Ok(())
}

/// Write a validated `.dactyl-ownership.json` sidecar inside a scratch directory.
pub fn write_scratch_ownership_sidecar(dir: &Path, tag: &OwnershipTag) -> Result<(), DactylError> {
    tag.validate()?;
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Storage,
            "scratch_sidecar_write_failed",
            format!("failed to stat scratch directory for sidecar: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_cleanup_target",
            "local preflight: scratch sidecar target must be a real directory",
        ));
    }
    let sidecar_path = dir.join(SCRATCH_OWNERSHIP_SIDECAR);
    if let Ok(existing) = fs::symlink_metadata(&sidecar_path) {
        if existing.file_type().is_symlink() {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::InvalidOperation,
                "symlink_escape",
                "local preflight: refusing to write through symlinked ownership sidecar",
            ));
        }
    }
    let bytes = serde_json::to_vec_pretty(tag).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "invalid_ownership_tag",
            "failed to serialize ownership sidecar JSON",
        )
    })?;
    fs::write(&sidecar_path, bytes).map_err(|e| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Storage,
            "scratch_sidecar_write_failed",
            format!("failed to write scratch ownership sidecar: {e}"),
        )
    })
}

/// Request envelope passed into [`retire_owned_resource`] and [`retire_and_record`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerCleanupRequest {
    pub target: CleanupTarget,
    pub stream_id: String,
    pub action_nonce: String,
    pub attempt_id: String,
    pub source_custody: String,
    pub policy_decision_ref: String,
    #[serde(default)]
    pub causal_parents: Vec<String>,
    pub timestamp_basis: String,
    pub producer_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_custody_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_observation_digest: Option<String>,
    pub stop_timeout_secs: u64,
    pub command_timeout_secs: u64,
}

impl RunnerCleanupRequest {
    /// Construct a cleanup request with bounded default stop/command timeouts.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target: CleanupTarget,
        stream_id: impl Into<String>,
        action_nonce: impl Into<String>,
        attempt_id: impl Into<String>,
        source_custody: impl Into<String>,
        policy_decision_ref: impl Into<String>,
        timestamp_basis: impl Into<String>,
        producer_identity: impl Into<String>,
    ) -> Self {
        Self {
            target,
            stream_id: stream_id.into(),
            action_nonce: action_nonce.into(),
            attempt_id: attempt_id.into(),
            source_custody: source_custody.into(),
            policy_decision_ref: policy_decision_ref.into(),
            causal_parents: Vec::new(),
            timestamp_basis: timestamp_basis.into(),
            producer_identity: producer_identity.into(),
            expected_custody_generation: None,
            trigger_observation_digest: None,
            stop_timeout_secs: DEFAULT_STOP_TIMEOUT_SECS,
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Attach causal parent receipt digests (e.g., from a `#163` forge observation envelope).
    pub fn with_causal_parents(mut self, parents: Vec<String>) -> Self {
        self.causal_parents = parents;
        self
    }

    /// Attach the forge observation digest that authorized this retirement.
    pub fn with_trigger_observation_digest(mut self, digest: impl Into<String>) -> Self {
        self.trigger_observation_digest = Some(digest.into());
        self
    }

    /// Attach an expected custody generation for `#163` append fencing.
    pub fn with_expected_custody_generation(mut self, generation: u64) -> Self {
        self.expected_custody_generation = Some(generation);
        self
    }

    /// Override stop and command timeouts (bounded).
    pub fn with_timeouts(mut self, stop_timeout_secs: u64, command_timeout_secs: u64) -> Self {
        self.stop_timeout_secs = stop_timeout_secs.clamp(1, MAX_STOP_TIMEOUT_SECS);
        self.command_timeout_secs = command_timeout_secs.clamp(1, MAX_COMMAND_TIMEOUT_SECS);
        self
    }
}

/// Truth-bounded storage headroom snapshot returned by [`RunnerBackendDriver::check_storage_headroom`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerHeadroomStatus {
    pub backend: RunnerBackendKind,
    pub store_scope: RunnerStoreScope,
    pub measurement_truth: ReclaimMeasurementTruth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Typed fault reported by a [`RunnerBackendDriver`] during inspect, stop, or delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupDriverFault {
    Refused {
        outcome: CleanupEffectOutcome,
        reason_code: String,
        detail: String,
    },
    UnsupportedBackend {
        reason_code: String,
        detail: String,
    },
    BackendUnreachable {
        reason_code: String,
        detail: String,
    },
    Failed {
        reason_code: String,
        detail: String,
    },
    PartialOrUnknown {
        outcome: CleanupEffectOutcome,
        reason_code: String,
        detail: String,
    },
}

/// Backend-neutral trait implemented by native scratch and container cleanup drivers.
pub trait RunnerBackendDriver: Send + Sync {
    /// Backend kind serviced by this driver.
    fn backend_kind(&self) -> RunnerBackendKind;

    /// Inspect current target existence, running status, ownership labels/sidecar,
    /// store scope, mounts, and byte usage without mutating state.
    fn inspect_target(
        &self,
        target: &CleanupTarget,
    ) -> Result<ObservedResourceState, CleanupDriverFault>;

    /// Gracefully stop a running container before deletion. Returns `Ok(true)` when
    /// the stop command succeeded cleanly.
    fn stop_target(
        &self,
        target: &CleanupTarget,
        timeout_secs: u64,
    ) -> Result<bool, CleanupDriverFault>;

    /// Delete the verified owned resource and return a truthful [`ReclaimedBytesReport`].
    fn delete_target(
        &self,
        target: &CleanupTarget,
        pre_state: &ObservedResourceState,
    ) -> Result<ReclaimedBytesReport, CleanupDriverFault>;

    /// Inspect storage headroom for the target's backend/store without mutating state.
    fn check_storage_headroom(
        &self,
        target: &CleanupTarget,
    ) -> Result<RunnerHeadroomStatus, DactylError>;
}

/// Execute the shared fail-closed retirement state machine against `driver` and
/// produce a validated, digest-bound [`CleanupEffectReceipt`].
pub fn retire_owned_resource(
    driver: &dyn RunnerBackendDriver,
    req: &RunnerCleanupRequest,
) -> Result<CleanupEffectReceipt, DactylError> {
    let started = Instant::now();
    req.target.validate()?;
    let target = &req.target;

    if driver.backend_kind() != target.backend {
        return CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::UnsupportedBackend,
            Some("backend_driver_mismatch".to_owned()),
            Some(format!(
                "driver backend {:?} does not match target backend {:?}",
                driver.backend_kind(),
                target.backend
            )),
            ObservedResourceState::default(),
            ObservedResourceState::default(),
            false,
            None,
            ReclaimedBytesReport::unmeasurable(Some("backend driver mismatch".to_owned())),
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        );
    }

    // Fail-closed policy & retention gates before any driver I/O.
    if target.ownership.owner_scope != ResourceOwnerScope::TaskExclusive {
        return CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::RefusedSharedOrExternal,
            Some("non_exclusive_owner_scope".to_owned()),
            Some(format!(
                "refused cleanup for non-exclusive owner_scope '{}'",
                target.ownership.owner_scope.as_str()
            )),
            ObservedResourceState::default(),
            ObservedResourceState::default(),
            false,
            None,
            ReclaimedBytesReport::zero_no_change(Some("refused shared/external scope".to_owned())),
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        );
    }
    if target.ownership.retention_class == RetentionClass::DurableEvidence {
        return CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::RefusedProtectedRetention,
            Some("durable_evidence_protected".to_owned()),
            Some("refused cleanup for durable_evidence retention class".to_owned()),
            ObservedResourceState::default(),
            ObservedResourceState::default(),
            false,
            None,
            ReclaimedBytesReport::zero_no_change(Some("refused durable_evidence".to_owned())),
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        );
    }

    let pre_state = match driver.inspect_target(target) {
        Ok(state) => state,
        Err(fault) => {
            return build_fault_receipt(
                target,
                ObservedResourceState::default(),
                ObservedResourceState::default(),
                false,
                None,
                fault,
                req.trigger_observation_digest.clone(),
                started,
            );
        }
    };

    // Already absent: confirm via independent readback before reporting idempotent completion.
    if !pre_state.exists {
        return match driver.inspect_target(target) {
            Ok(post_state) if !post_state.exists => CleanupEffectReceipt::build(
                target.clone(),
                CleanupEffectOutcome::AlreadyAbsentIdempotent,
                Some("already_absent".to_owned()),
                Some("target absent on pre-inspect and independent readback".to_owned()),
                pre_state,
                post_state,
                true,
                None,
                ReclaimedBytesReport::zero_no_change(Some("target already absent".to_owned())),
                req.trigger_observation_digest.clone(),
                Some(started.elapsed().as_millis() as u64),
            ),
            Ok(post_state) => CleanupEffectReceipt::build(
                target.clone(),
                CleanupEffectOutcome::UnknownOutcome,
                Some("concurrent_target_reappeared".to_owned()),
                Some("target appeared during absence confirmation readback".to_owned()),
                pre_state,
                post_state,
                true,
                None,
                ReclaimedBytesReport::unmeasurable(Some(
                    "concurrent state change during readback".to_owned(),
                )),
                req.trigger_observation_digest.clone(),
                Some(started.elapsed().as_millis() as u64),
            ),
            Err(fault) => build_fault_receipt(
                target,
                pre_state,
                ObservedResourceState::default(),
                false,
                None,
                fault,
                req.trigger_observation_digest.clone(),
                started,
            ),
        };
    }

    if pre_state.ownership_verified != Some(true) {
        return CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::RefusedOwnershipMismatch,
            Some("ownership_unverified".to_owned()),
            Some("driver inspect did not prove exact ownership match".to_owned()),
            pre_state.clone(),
            pre_state,
            false,
            None,
            ReclaimedBytesReport::zero_no_change(Some("ownership mismatch".to_owned())),
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        );
    }

    // Running containers MUST be stopped and verified stopped before deletion.
    let mut stop_before_delete_verified: Option<bool> = None;
    if target.target_kind == CleanupTargetKind::Container && pre_state.running == Some(true) {
        let stop_timeout = req.stop_timeout_secs.clamp(1, MAX_STOP_TIMEOUT_SECS);
        match driver.stop_target(target, stop_timeout) {
            Ok(true) => match driver.inspect_target(target) {
                Ok(after_stop) if !after_stop.exists => {
                    return CleanupEffectReceipt::build(
                        target.clone(),
                        CleanupEffectOutcome::CompletedVerified,
                        Some("removed_on_stop".to_owned()),
                        Some("container exited and was absent on post-stop readback".to_owned()),
                        pre_state,
                        after_stop,
                        true,
                        Some(true),
                        ReclaimedBytesReport::guest_trim_only(
                            None,
                            Some("auto-removed after stop; host reclaim unverified".to_owned()),
                        ),
                        req.trigger_observation_digest.clone(),
                        Some(started.elapsed().as_millis() as u64),
                    );
                }
                Ok(after_stop) if after_stop.running == Some(false) => {
                    stop_before_delete_verified = Some(true);
                }
                Ok(after_stop) => {
                    return CleanupEffectReceipt::build(
                        target.clone(),
                        CleanupEffectOutcome::PartialEffect,
                        Some("stop_verification_failed".to_owned()),
                        Some("container remained running after stop; deletion refused".to_owned()),
                        pre_state,
                        after_stop,
                        true,
                        Some(false),
                        ReclaimedBytesReport::unmeasurable(Some(
                            "container still running after stop".to_owned(),
                        )),
                        req.trigger_observation_digest.clone(),
                        Some(started.elapsed().as_millis() as u64),
                    );
                }
                Err(fault) => {
                    return build_fault_receipt(
                        target,
                        pre_state,
                        ObservedResourceState::default(),
                        false,
                        Some(false),
                        fault,
                        req.trigger_observation_digest.clone(),
                        started,
                    );
                }
            },
            Ok(false) => {
                return CleanupEffectReceipt::build(
                    target.clone(),
                    CleanupEffectOutcome::PartialEffect,
                    Some("stop_not_confirmed".to_owned()),
                    Some("driver did not confirm container stop; deletion refused".to_owned()),
                    pre_state.clone(),
                    pre_state,
                    false,
                    Some(false),
                    ReclaimedBytesReport::unmeasurable(Some("stop not confirmed".to_owned())),
                    req.trigger_observation_digest.clone(),
                    Some(started.elapsed().as_millis() as u64),
                );
            }
            Err(fault) => {
                return build_fault_receipt(
                    target,
                    pre_state,
                    ObservedResourceState::default(),
                    false,
                    Some(false),
                    fault,
                    req.trigger_observation_digest.clone(),
                    started,
                );
            }
        }
    }

    let delete_report = match driver.delete_target(target, &pre_state) {
        Ok(report) => report,
        Err(fault) => {
            // Perform independent readback if possible so post_state stays truthful.
            let (post_state, readback_done) = match driver.inspect_target(target) {
                Ok(s) => (s, true),
                Err(_) => (ObservedResourceState::default(), false),
            };
            return build_fault_receipt(
                target,
                pre_state,
                post_state,
                readback_done,
                stop_before_delete_verified,
                fault,
                req.trigger_observation_digest.clone(),
                started,
            );
        }
    };

    // Mandatory independent post-delete readback: NEVER claim CompletedVerified without it.
    match driver.inspect_target(target) {
        Ok(post_state) if !post_state.exists => CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::CompletedVerified,
            Some("retired_verified".to_owned()),
            Some("owned resource deleted and absence verified via independent readback".to_owned()),
            pre_state,
            post_state,
            true,
            stop_before_delete_verified,
            delete_report,
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        ),
        Ok(post_state) => CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::PartialEffect,
            Some("post_delete_target_still_present".to_owned()),
            Some("independent readback observed target still present after delete".to_owned()),
            pre_state,
            post_state,
            true,
            stop_before_delete_verified,
            ReclaimedBytesReport::unmeasurable(Some(
                "target still present on post-delete readback".to_owned(),
            )),
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        ),
        Err(fault) => CleanupEffectReceipt::build(
            target.clone(),
            CleanupEffectOutcome::UnknownOutcome,
            Some("post_delete_readback_failed".to_owned()),
            Some(format!(
                "delete completed but independent readback failed: {:?}",
                fault
            )),
            pre_state,
            ObservedResourceState::default(),
            false,
            stop_before_delete_verified,
            ReclaimedBytesReport::unmeasurable(Some(
                "independent post-delete readback unavailable".to_owned(),
            )),
            req.trigger_observation_digest.clone(),
            Some(started.elapsed().as_millis() as u64),
        ),
    }
}

/// Execute [`retire_owned_resource`] and durably persist the resulting
/// [`CleanupEffectReceipt`] onto `conn`'s `#163` action receipt stream
/// (Local SQLite or Cloud HTTP/RPC, with zero silent local fallback).
pub fn retire_and_record(
    conn: &Connection,
    driver: &dyn RunnerBackendDriver,
    req: &RunnerCleanupRequest,
) -> Result<(CleanupEffectReceipt, ActionReceiptAppendOutcome), DactylError> {
    let receipt = retire_owned_resource(driver, req)?;
    let append_req = receipt.to_action_receipt_request(
        &req.stream_id,
        &req.action_nonce,
        &req.attempt_id,
        &req.source_custody,
        &req.policy_decision_ref,
        req.causal_parents.clone(),
        &req.timestamp_basis,
        &req.producer_identity,
        req.expected_custody_generation,
    )?;
    let outcome = conn.append_action_receipt(&append_req)?;
    Ok((receipt, outcome))
}

/// Asynchronous counterpart to [`retire_and_record`].
pub async fn retire_and_record_async(
    conn: &Connection,
    driver: &dyn RunnerBackendDriver,
    req: &RunnerCleanupRequest,
) -> Result<(CleanupEffectReceipt, ActionReceiptAppendOutcome), DactylError> {
    let receipt = retire_owned_resource(driver, req)?;
    let append_req = receipt.to_action_receipt_request(
        &req.stream_id,
        &req.action_nonce,
        &req.attempt_id,
        &req.source_custody,
        &req.policy_decision_ref,
        req.causal_parents.clone(),
        &req.timestamp_basis,
        &req.producer_identity,
        req.expected_custody_generation,
    )?;
    let outcome = conn.append_action_receipt_async(&append_req).await?;
    Ok((receipt, outcome))
}

#[allow(clippy::too_many_arguments)]
fn build_fault_receipt(
    target: &CleanupTarget,
    pre_state: ObservedResourceState,
    post_state: ObservedResourceState,
    independent_readback_performed: bool,
    stop_before_delete_verified: Option<bool>,
    fault: CleanupDriverFault,
    trigger_observation_digest: Option<String>,
    started: Instant,
) -> Result<CleanupEffectReceipt, DactylError> {
    let (outcome, reason_code, detail, reclaimed) = match fault {
        CleanupDriverFault::Refused {
            outcome,
            reason_code,
            detail,
        } => (
            outcome,
            reason_code,
            detail,
            ReclaimedBytesReport::zero_no_change(Some(
                "cleanup refused before mutation".to_owned(),
            )),
        ),
        CleanupDriverFault::UnsupportedBackend {
            reason_code,
            detail,
        } => (
            CleanupEffectOutcome::UnsupportedBackend,
            reason_code,
            detail,
            ReclaimedBytesReport::unmeasurable(Some("unsupported backend".to_owned())),
        ),
        CleanupDriverFault::BackendUnreachable {
            reason_code,
            detail,
        } => (
            CleanupEffectOutcome::BackendUnreachable,
            reason_code,
            detail,
            ReclaimedBytesReport::unmeasurable(Some("backend unreachable".to_owned())),
        ),
        CleanupDriverFault::Failed {
            reason_code,
            detail,
        } => (
            CleanupEffectOutcome::Failed,
            reason_code,
            detail,
            ReclaimedBytesReport::unmeasurable(Some("cleanup failed".to_owned())),
        ),
        CleanupDriverFault::PartialOrUnknown {
            outcome,
            reason_code,
            detail,
        } => (
            outcome,
            reason_code,
            detail,
            ReclaimedBytesReport::unmeasurable(Some(
                "partial or unknown cleanup effect".to_owned(),
            )),
        ),
    };
    CleanupEffectReceipt::build(
        target.clone(),
        outcome,
        Some(reason_code),
        Some(detail),
        pre_state,
        post_state,
        independent_readback_performed,
        stop_before_delete_verified,
        reclaimed,
        trigger_observation_digest,
        Some(started.elapsed().as_millis() as u64),
    )
}

// ============================================================================
// Driver 1: LocalScratchDriver
// ============================================================================

/// Native host scratch filesystem driver with strict containment, symlink &
/// mount-crossing rejection, `.git`/durable-evidence preservation, sidecar
/// ownership verification, physical `st_blocks * 512` accounting, and
/// independent post-delete readback.
#[derive(Debug, Clone)]
pub struct LocalScratchDriver {
    authorized_scratch_roots: Vec<PathBuf>,
    command_timeout_secs: u64,
}

impl LocalScratchDriver {
    /// Construct a [`LocalScratchDriver`] restricted strictly to `authorized_scratch_roots`.
    ///
    /// Every root must already exist as a real directory and is canonicalized once.
    pub fn new(authorized_scratch_roots: Vec<PathBuf>) -> Result<Self, DactylError> {
        if authorized_scratch_roots.is_empty() {
            return Err(DactylError::Config(
                "LocalScratchDriver requires at least one authorized scratch root".into(),
            ));
        }
        let mut canonical_roots = Vec::with_capacity(authorized_scratch_roots.len());
        for root in authorized_scratch_roots {
            if !root.is_absolute() {
                return Err(DactylError::Config(
                    "authorized scratch root must be an absolute path".into(),
                ));
            }
            let canon = fs::canonicalize(&root).map_err(|e| {
                DactylError::Config(format!("failed to canonicalize scratch root: {e}"))
            })?;
            if !canon.is_dir() {
                return Err(DactylError::Config(
                    "authorized scratch root must be a directory".into(),
                ));
            }
            canonical_roots.push(canon);
        }
        Ok(Self {
            authorized_scratch_roots: canonical_roots,
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        })
    }

    /// Return the canonical authorized scratch roots owned by this driver.
    pub fn authorized_scratch_roots(&self) -> &[PathBuf] {
        &self.authorized_scratch_roots
    }

    fn resolve_and_guard_target(
        &self,
        target: &CleanupTarget,
    ) -> Result<(PathBuf, PathBuf), CleanupDriverFault> {
        let Some(ref raw_root) = target.authorized_root else {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "missing_authorized_root".to_owned(),
                detail: "LocalScratchFs target missing authorized_root".to_owned(),
            });
        };
        let raw_root_path = Path::new(raw_root);
        let raw_target_path = Path::new(&target.target_id);
        if !raw_root_path.is_absolute() || !raw_target_path.is_absolute() {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "relative_path_refused".to_owned(),
                detail: "target_id and authorized_root must be absolute paths".to_owned(),
            });
        }
        // Reject any `..` component before touching the filesystem.
        for comp in raw_target_path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(CleanupDriverFault::Refused {
                    outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                    reason_code: "parent_dir_traversal".to_owned(),
                    detail: "target path contains forbidden '..' traversal component".to_owned(),
                });
            }
            if let Component::Normal(os_name) = comp {
                if os_name == ".git" {
                    return Err(CleanupDriverFault::Refused {
                        outcome: CleanupEffectOutcome::RefusedProtectedRetention,
                        reason_code: "git_metadata_protected".to_owned(),
                        detail: "refusing cleanup of .git metadata path".to_owned(),
                    });
                }
            }
        }
        for comp in raw_root_path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(CleanupDriverFault::Refused {
                    outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                    reason_code: "parent_dir_traversal".to_owned(),
                    detail: "authorized_root contains forbidden '..' component".to_owned(),
                });
            }
        }

        let canon_root =
            fs::canonicalize(raw_root_path).map_err(|_| CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "unauthorized_scratch_root".to_owned(),
                detail: "authorized_root does not exist or cannot be canonicalized".to_owned(),
            })?;
        if !self
            .authorized_scratch_roots
            .iter()
            .any(|r| r == &canon_root)
        {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "unauthorized_scratch_root".to_owned(),
                detail: "target authorized_root is not in LocalScratchDriver allowlist".to_owned(),
            });
        }

        // Map target path relative to either raw_root or canon_root so symlinked OS tmp dirs
        // (e.g. macOS `/var` -> `/private/var`) work cleanly while refusing symlinks INSIDE root.
        let rel = raw_target_path
            .strip_prefix(&canon_root)
            .or_else(|_| raw_target_path.strip_prefix(raw_root_path))
            .map_err(|_| CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "path_outside_authorized_root".to_owned(),
                detail: "target path is outside authorized_root".to_owned(),
            })?;

        if rel.as_os_str().is_empty() {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "cannot_delete_scratch_root_itself".to_owned(),
                detail: "refusing to delete authorized_root directory itself".to_owned(),
            });
        }

        let root_dev = path_device_id(&canon_root);
        let mut cursor = canon_root.clone();
        let rel_components: Vec<Component<'_>> = rel.components().collect();
        for (idx, comp) in rel_components.iter().enumerate() {
            match comp {
                Component::Normal(seg) => {
                    if *seg == ".git" {
                        return Err(CleanupDriverFault::Refused {
                            outcome: CleanupEffectOutcome::RefusedProtectedRetention,
                            reason_code: "git_metadata_protected".to_owned(),
                            detail: "refusing cleanup inside or targeting .git".to_owned(),
                        });
                    }
                    cursor.push(seg);
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(CleanupDriverFault::Refused {
                                    outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                                    reason_code: "symlink_escape".to_owned(),
                                    detail: "symlink encountered along scratch target path"
                                        .to_owned(),
                                });
                            }
                            if let (Some(rdev), Some(cdev)) = (root_dev, metadata_device_id(&meta))
                            {
                                if rdev != cdev {
                                    return Err(CleanupDriverFault::Refused {
                                        outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                                        reason_code: "mount_crossing".to_owned(),
                                        detail: "target crosses filesystem mount boundary"
                                            .to_owned(),
                                    });
                                }
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            // If this is the final component (or missing subtree), target is absent.
                            if idx + 1 == rel_components.len() {
                                return Ok((canon_root, cursor));
                            }
                            // Missing intermediate directory also means target is absent.
                            let joined = canon_root.join(rel);
                            return Ok((canon_root, joined));
                        }
                        Err(err) => {
                            return Err(CleanupDriverFault::Failed {
                                reason_code: "scratch_stat_failed".to_owned(),
                                detail: format!("failed to inspect scratch path: {err}"),
                            });
                        }
                    }
                }
                Component::CurDir => {}
                _ => {
                    return Err(CleanupDriverFault::Refused {
                        outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                        reason_code: "invalid_path_component".to_owned(),
                        detail: "unexpected path component inside scratch root".to_owned(),
                    });
                }
            }
        }
        Ok((canon_root, cursor))
    }

    fn verify_sidecar_and_locks(
        target_path: &Path,
        target: &CleanupTarget,
    ) -> Result<(), CleanupDriverFault> {
        let meta = fs::symlink_metadata(target_path).map_err(|e| CleanupDriverFault::Failed {
            reason_code: "scratch_stat_failed".to_owned(),
            detail: format!("failed to stat scratch target: {e}"),
        })?;
        let (lock_path, sidecar_path) = if meta.is_dir() {
            (
                target_path.join(SCRATCH_ACTIVE_LOCK_FILE),
                target_path.join(SCRATCH_OWNERSHIP_SIDECAR),
            )
        } else {
            let parent = target_path.parent().unwrap_or(target_path);
            let file_name = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("target");
            (
                parent.join(format!("{file_name}{SCRATCH_ACTIVE_LOCK_FILE}")),
                parent.join(SCRATCH_OWNERSHIP_SIDECAR),
            )
        };

        if fs::symlink_metadata(&lock_path).is_ok() {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedActiveLock,
                reason_code: "active_lock_present".to_owned(),
                detail: "active scratch lock file present; refusing deletion".to_owned(),
            });
        }

        let sidecar_meta =
            fs::symlink_metadata(&sidecar_path).map_err(|_| CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedOwnershipMismatch,
                reason_code: "ownership_sidecar_missing".to_owned(),
                detail: "required .dactyl-ownership.json sidecar is missing".to_owned(),
            })?;
        if sidecar_meta.file_type().is_symlink() || !sidecar_meta.is_file() {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "symlink_escape".to_owned(),
                detail: "ownership sidecar must be a regular non-symlink file".to_owned(),
            });
        }
        let raw = fs::read(&sidecar_path).map_err(|_| CleanupDriverFault::Refused {
            outcome: CleanupEffectOutcome::RefusedOwnershipMismatch,
            reason_code: "ownership_sidecar_unreadable".to_owned(),
            detail: "failed to read ownership sidecar".to_owned(),
        })?;
        let observed_tag: OwnershipTag =
            serde_json::from_slice(&raw).map_err(|_| CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedOwnershipMismatch,
                reason_code: "ownership_sidecar_malformed".to_owned(),
                detail: "ownership sidecar JSON was malformed".to_owned(),
            })?;
        if observed_tag.owner_scope != ResourceOwnerScope::TaskExclusive {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "sidecar_non_exclusive_scope".to_owned(),
                detail: "sidecar owner_scope is not task_exclusive".to_owned(),
            });
        }
        if observed_tag.retention_class == RetentionClass::DurableEvidence {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedProtectedRetention,
                reason_code: "durable_evidence_protected".to_owned(),
                detail: "sidecar marks durable_evidence retention class".to_owned(),
            });
        }
        if observed_tag != target.ownership {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedOwnershipMismatch,
                reason_code: "ownership_sidecar_mismatch".to_owned(),
                detail: "ownership sidecar did not match expected target ownership tag".to_owned(),
            });
        }
        Ok(())
    }

    fn scan_subtree_and_guard(
        root_dev: Option<u64>,
        target_path: &Path,
    ) -> Result<(u64, u64, u64), CleanupDriverFault> {
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut physical_bytes: u64 = 0;
        let mut logical_bytes: u64 = 0;
        let mut entry_count: u64 = 0;
        let mut stack: Vec<PathBuf> = vec![target_path.to_path_buf()];

        while let Some(current) = stack.pop() {
            let meta = fs::symlink_metadata(&current).map_err(|e| CleanupDriverFault::Failed {
                reason_code: "scratch_scan_failed".to_owned(),
                detail: format!("failed to stat scratch entry: {e}"),
            })?;
            if let (Some(rdev), Some(cdev)) = (root_dev, metadata_device_id(&meta)) {
                if rdev != cdev {
                    return Err(CleanupDriverFault::Refused {
                        outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                        reason_code: "mount_crossing".to_owned(),
                        detail: "scratch subtree crosses filesystem mount boundary".to_owned(),
                    });
                }
            }
            if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
                if name == ".git" {
                    return Err(CleanupDriverFault::Refused {
                        outcome: CleanupEffectOutcome::RefusedProtectedRetention,
                        reason_code: "git_metadata_protected".to_owned(),
                        detail: "scratch subtree contains protected .git metadata".to_owned(),
                    });
                }
                if name == SCRATCH_ACTIVE_LOCK_FILE {
                    return Err(CleanupDriverFault::Refused {
                        outcome: CleanupEffectOutcome::RefusedActiveLock,
                        reason_code: "active_lock_present".to_owned(),
                        detail: "active scratch lock found inside target subtree".to_owned(),
                    });
                }
            }

            entry_count = entry_count.saturating_add(1);
            let is_symlink = meta.file_type().is_symlink();
            let count_bytes = match metadata_dev_ino(&meta) {
                Some(key) => seen_inodes.insert(key),
                None => true,
            };
            if count_bytes {
                physical_bytes = physical_bytes.saturating_add(metadata_physical_bytes(&meta));
                if meta.is_file() {
                    logical_bytes = logical_bytes.saturating_add(meta.len());
                }
            }

            if !is_symlink && meta.is_dir() {
                let entries = fs::read_dir(&current).map_err(|e| CleanupDriverFault::Failed {
                    reason_code: "scratch_scan_failed".to_owned(),
                    detail: format!("failed to read scratch directory: {e}"),
                })?;
                for entry in entries {
                    let entry = entry.map_err(|e| CleanupDriverFault::Failed {
                        reason_code: "scratch_scan_failed".to_owned(),
                        detail: format!("failed to read directory entry: {e}"),
                    })?;
                    stack.push(entry.path());
                }
            }
        }
        Ok((physical_bytes, logical_bytes, entry_count))
    }

    fn safe_remove_tree(
        root_dev: Option<u64>,
        target_path: &Path,
    ) -> Result<(), CleanupDriverFault> {
        let meta = match fs::symlink_metadata(target_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(CleanupDriverFault::Failed {
                    reason_code: "scratch_delete_failed".to_owned(),
                    detail: format!("failed to stat target before delete: {e}"),
                });
            }
        };
        if meta.file_type().is_symlink() {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                reason_code: "symlink_escape".to_owned(),
                detail: "refusing to delete symlink target".to_owned(),
            });
        }
        if let (Some(rdev), Some(cdev)) = (root_dev, metadata_device_id(&meta)) {
            if rdev != cdev {
                return Err(CleanupDriverFault::Refused {
                    outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                    reason_code: "mount_crossing".to_owned(),
                    detail: "refusing delete across filesystem mount boundary".to_owned(),
                });
            }
        }
        if !meta.is_dir() {
            fs::remove_file(target_path).map_err(|e| CleanupDriverFault::Failed {
                reason_code: "scratch_delete_failed".to_owned(),
                detail: format!("failed to remove scratch file: {e}"),
            })?;
            return Ok(());
        }

        // Depth-first post-order traversal without ever following symlinks.
        let mut dirs_to_visit: Vec<PathBuf> = vec![target_path.to_path_buf()];
        let mut dirs_to_remove: Vec<PathBuf> = Vec::new();
        while let Some(dir) = dirs_to_visit.pop() {
            dirs_to_remove.push(dir.clone());
            let entries = fs::read_dir(&dir).map_err(|e| CleanupDriverFault::Failed {
                reason_code: "scratch_delete_failed".to_owned(),
                detail: format!("failed to enumerate scratch directory: {e}"),
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| CleanupDriverFault::Failed {
                    reason_code: "scratch_delete_failed".to_owned(),
                    detail: format!("failed to read scratch entry: {e}"),
                })?;
                let path = entry.path();
                let child_meta =
                    fs::symlink_metadata(&path).map_err(|e| CleanupDriverFault::Failed {
                        reason_code: "scratch_delete_failed".to_owned(),
                        detail: format!("failed to stat child entry: {e}"),
                    })?;
                if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
                    fs::remove_file(&path).map_err(|e| CleanupDriverFault::Failed {
                        reason_code: "scratch_delete_failed".to_owned(),
                        detail: format!("failed to remove child file: {e}"),
                    })?;
                } else {
                    if let (Some(rdev), Some(cdev)) = (root_dev, metadata_device_id(&child_meta)) {
                        if rdev != cdev {
                            return Err(CleanupDriverFault::Refused {
                                outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                                reason_code: "mount_crossing".to_owned(),
                                detail: "mount crossing detected during scratch deletion"
                                    .to_owned(),
                            });
                        }
                    }
                    dirs_to_visit.push(path);
                }
            }
        }
        while let Some(dir) = dirs_to_remove.pop() {
            fs::remove_dir(&dir).map_err(|e| CleanupDriverFault::Failed {
                reason_code: "scratch_delete_failed".to_owned(),
                detail: format!("failed to remove scratch directory: {e}"),
            })?;
        }
        Ok(())
    }
}

impl RunnerBackendDriver for LocalScratchDriver {
    fn backend_kind(&self) -> RunnerBackendKind {
        RunnerBackendKind::LocalScratchFs
    }

    fn inspect_target(
        &self,
        target: &CleanupTarget,
    ) -> Result<ObservedResourceState, CleanupDriverFault> {
        let (canon_root, resolved) = self.resolve_and_guard_target(target)?;
        match fs::symlink_metadata(&resolved) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ObservedResourceState {
                    exists: false,
                    running: None,
                    physical_bytes: Some(0),
                    logical_bytes: Some(0),
                    entry_count: Some(0),
                    ownership_verified: None,
                    store_scope_observed: Some(RunnerStoreScope::HostFs),
                    mount_summary: None,
                });
            }
            Err(err) => {
                return Err(CleanupDriverFault::Failed {
                    reason_code: "scratch_stat_failed".to_owned(),
                    detail: format!("failed to inspect scratch target: {err}"),
                });
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CleanupDriverFault::Refused {
                        outcome: CleanupEffectOutcome::RefusedPathBoundaryViolation,
                        reason_code: "symlink_escape".to_owned(),
                        detail: "scratch target is a symlink".to_owned(),
                    });
                }
            }
        }

        Self::verify_sidecar_and_locks(&resolved, target)?;
        let root_dev = path_device_id(&canon_root);
        let (physical_bytes, logical_bytes, entry_count) =
            Self::scan_subtree_and_guard(root_dev, &resolved)?;

        Ok(ObservedResourceState {
            exists: true,
            running: None,
            physical_bytes: Some(physical_bytes),
            logical_bytes: Some(logical_bytes),
            entry_count: Some(entry_count),
            ownership_verified: Some(true),
            store_scope_observed: Some(RunnerStoreScope::HostFs),
            mount_summary: None,
        })
    }

    fn stop_target(
        &self,
        _target: &CleanupTarget,
        _timeout_secs: u64,
    ) -> Result<bool, CleanupDriverFault> {
        Ok(true)
    }

    fn delete_target(
        &self,
        target: &CleanupTarget,
        pre_state: &ObservedResourceState,
    ) -> Result<ReclaimedBytesReport, CleanupDriverFault> {
        let (canon_root, resolved) = self.resolve_and_guard_target(target)?;
        if fs::symlink_metadata(&resolved).is_err() {
            return Ok(ReclaimedBytesReport::zero_no_change(Some(
                "scratch target absent before delete".to_owned(),
            )));
        }
        Self::verify_sidecar_and_locks(&resolved, target)?;
        let root_dev = path_device_id(&canon_root);
        let (physical_bytes, logical_bytes, _) = Self::scan_subtree_and_guard(root_dev, &resolved)?;
        Self::safe_remove_tree(root_dev, &resolved)?;
        let verified_physical = pre_state
            .physical_bytes
            .unwrap_or(physical_bytes)
            .max(physical_bytes);
        let verified_logical = pre_state
            .logical_bytes
            .unwrap_or(logical_bytes)
            .max(logical_bytes);
        Ok(ReclaimedBytesReport::host_verified(
            verified_physical,
            Some(verified_logical),
            Some("host scratch tree deleted; st_blocks*512 accounted".to_owned()),
        ))
    }

    fn check_storage_headroom(
        &self,
        target: &CleanupTarget,
    ) -> Result<RunnerHeadroomStatus, DactylError> {
        target.validate()?;
        let root = target
            .authorized_root
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| self.authorized_scratch_roots[0].clone());
        let df_bin = resolve_df_binary();
        let Some(df_path) = df_bin else {
            return Ok(RunnerHeadroomStatus {
                backend: RunnerBackendKind::LocalScratchFs,
                store_scope: RunnerStoreScope::HostFs,
                measurement_truth: ReclaimMeasurementTruth::UnmeasurableOrUnsupported,
                available_bytes: None,
                total_bytes: None,
                used_bytes: None,
                detail: Some("POSIX df binary not available for host headroom check".to_owned()),
            });
        };
        let root_str = root.to_string_lossy().into_owned();
        let output = run_bounded_command(
            &df_path,
            &["-k", "-P", &root_str],
            self.command_timeout_secs,
        );
        match output {
            Ok(out) if out.exit_code == 0 => {
                if let Some((total, used, avail)) = parse_posix_df_k(&out.stdout) {
                    Ok(RunnerHeadroomStatus {
                        backend: RunnerBackendKind::LocalScratchFs,
                        store_scope: RunnerStoreScope::HostFs,
                        measurement_truth: ReclaimMeasurementTruth::HostReadbackVerified,
                        available_bytes: Some(avail),
                        total_bytes: Some(total),
                        used_bytes: Some(used),
                        detail: Some("verified via POSIX df -k -P".to_owned()),
                    })
                } else {
                    Ok(RunnerHeadroomStatus {
                        backend: RunnerBackendKind::LocalScratchFs,
                        store_scope: RunnerStoreScope::HostFs,
                        measurement_truth: ReclaimMeasurementTruth::UnmeasurableOrUnsupported,
                        available_bytes: None,
                        total_bytes: None,
                        used_bytes: None,
                        detail: Some("failed to parse POSIX df -k -P output".to_owned()),
                    })
                }
            }
            _ => Ok(RunnerHeadroomStatus {
                backend: RunnerBackendKind::LocalScratchFs,
                store_scope: RunnerStoreScope::HostFs,
                measurement_truth: ReclaimMeasurementTruth::UnmeasurableOrUnsupported,
                available_bytes: None,
                total_bytes: None,
                used_bytes: None,
                detail: Some("df command failed or timed out".to_owned()),
            }),
        }
    }
}

// ============================================================================
// Driver 2: DockerDriver
// ============================================================================

/// Native Docker CLI driver using bounded `docker inspect` / `stop` / `rm --volumes=false`.
///
/// Never runs `docker system prune`, never removes named/shared/external volumes,
/// and truthfully reports `GuestTrimOnlyNotHostReclaimed` (`host_reclaimed_bytes: None`).
#[derive(Debug, Clone)]
pub struct DockerDriver {
    binary: PathBuf,
    command_timeout_secs: u64,
}

impl Default for DockerDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl DockerDriver {
    /// Construct a [`DockerDriver`] using `docker` on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("docker"),
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Construct a [`DockerDriver`] pointing at an explicit binary path (useful for deterministic testing).
    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Override per-subprocess timeout (bounded to `1..=300` seconds).
    pub fn with_command_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.command_timeout_secs = timeout_secs.clamp(1, MAX_COMMAND_TIMEOUT_SECS);
        self
    }
}

impl RunnerBackendDriver for DockerDriver {
    fn backend_kind(&self) -> RunnerBackendKind {
        RunnerBackendKind::Docker
    }

    fn inspect_target(
        &self,
        target: &CleanupTarget,
    ) -> Result<ObservedResourceState, CleanupDriverFault> {
        if target.target_kind != CleanupTargetKind::Container {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "docker_non_container_target_refused".to_owned(),
                detail:
                    "DockerDriver only retires task-exclusive containers; volumes are never deleted"
                        .to_owned(),
            });
        }
        let out = run_bounded_command(
            &self.binary,
            &["inspect", "--type", "container", &target.target_id],
            self.command_timeout_secs,
        )?;
        if out.exit_code != 0 {
            return classify_container_inspect_error(
                "docker",
                &out.stderr,
                RunnerStoreScope::DockerDefault,
            );
        }
        parse_oci_container_inspect(&out.stdout, target, RunnerStoreScope::DockerDefault)
    }

    fn stop_target(
        &self,
        target: &CleanupTarget,
        timeout_secs: u64,
    ) -> Result<bool, CleanupDriverFault> {
        let secs = timeout_secs.clamp(1, MAX_STOP_TIMEOUT_SECS).to_string();
        let out = run_bounded_command(
            &self.binary,
            &["stop", "--time", &secs, &target.target_id],
            self.command_timeout_secs
                .max(timeout_secs.saturating_add(10)),
        )?;
        if out.exit_code == 0 || is_not_found_stderr(&out.stderr) {
            Ok(true)
        } else {
            Err(classify_container_exec_error("docker_stop", &out.stderr))
        }
    }

    fn delete_target(
        &self,
        target: &CleanupTarget,
        pre_state: &ObservedResourceState,
    ) -> Result<ReclaimedBytesReport, CleanupDriverFault> {
        if target.target_kind != CleanupTargetKind::Container {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "docker_non_container_target_refused".to_owned(),
                detail: "DockerDriver never deletes named, shared, or external volumes".to_owned(),
            });
        }
        // Always pass --volumes=false so named/external/shared volumes are preserved.
        let out = run_bounded_command(
            &self.binary,
            &["rm", "--volumes=false", &target.target_id],
            self.command_timeout_secs,
        )?;
        if out.exit_code == 0 || is_not_found_stderr(&out.stderr) {
            Ok(ReclaimedBytesReport::guest_trim_only(
                pre_state.physical_bytes,
                Some(
                    "docker rm --volumes=false removed container layer; host block reclaim not verified"
                        .to_owned(),
                ),
            ))
        } else {
            Err(classify_container_exec_error("docker_rm", &out.stderr))
        }
    }

    fn check_storage_headroom(
        &self,
        target: &CleanupTarget,
    ) -> Result<RunnerHeadroomStatus, DactylError> {
        target.validate()?;
        let res = run_bounded_command(
            &self.binary,
            &["system", "df", "--format", "{{json .}}"],
            self.command_timeout_secs,
        );
        let detail = match res {
            Ok(out) if out.exit_code == 0 => {
                "docker system df observed; host filesystem reclaim requires host-level check"
                    .to_owned()
            }
            _ => "docker daemon unreachable or system df unavailable".to_owned(),
        };
        Ok(RunnerHeadroomStatus {
            backend: RunnerBackendKind::Docker,
            store_scope: RunnerStoreScope::DockerDefault,
            measurement_truth: ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed,
            available_bytes: None,
            total_bytes: None,
            used_bytes: None,
            detail: Some(detail),
        })
    }
}

// ============================================================================
// Driver 3: PodmanDriver
// ============================================================================

/// Native Podman CLI driver enforcing exact `PodmanRootless { uid }` vs
/// `PodmanRootful` store scope matching via `podman info --format json`.
#[derive(Debug, Clone)]
pub struct PodmanDriver {
    binary: PathBuf,
    command_timeout_secs: u64,
}

impl Default for PodmanDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl PodmanDriver {
    /// Construct a [`PodmanDriver`] using `podman` on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("podman"),
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Construct a [`PodmanDriver`] pointing at an explicit binary path.
    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Override per-subprocess timeout (bounded).
    pub fn with_command_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.command_timeout_secs = timeout_secs.clamp(1, MAX_COMMAND_TIMEOUT_SECS);
        self
    }

    fn verify_store_scope(
        &self,
        expected: RunnerStoreScope,
    ) -> Result<RunnerStoreScope, CleanupDriverFault> {
        let out = run_bounded_command(
            &self.binary,
            &["info", "--format", "json"],
            self.command_timeout_secs,
        )?;
        if out.exit_code != 0 {
            if is_rootless_permission_denied(&out.stderr) {
                return Err(CleanupDriverFault::Failed {
                    reason_code: "rootless_permission_denied".to_owned(),
                    detail: "podman rootless storage/userns permission denied".to_owned(),
                });
            }
            return Err(classify_container_exec_error("podman_info", &out.stderr));
        }
        let observed = parse_podman_info_store_scope(&out.stdout)?;
        if observed != expected {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedStoreScopeMismatch,
                reason_code: "podman_store_scope_mismatch".to_owned(),
                detail: format!(
                    "observed podman store scope {:?} did not match expected {:?}",
                    observed, expected
                ),
            });
        }
        Ok(observed)
    }
}

impl RunnerBackendDriver for PodmanDriver {
    fn backend_kind(&self) -> RunnerBackendKind {
        RunnerBackendKind::Podman
    }

    fn inspect_target(
        &self,
        target: &CleanupTarget,
    ) -> Result<ObservedResourceState, CleanupDriverFault> {
        if target.target_kind != CleanupTargetKind::Container {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "podman_non_container_target_refused".to_owned(),
                detail: "PodmanDriver only retires task-exclusive containers; named/shared volumes are preserved".to_owned(),
            });
        }
        let observed_scope = self.verify_store_scope(target.store_scope)?;
        let out = run_bounded_command(
            &self.binary,
            &["inspect", "--type", "container", &target.target_id],
            self.command_timeout_secs,
        )?;
        if out.exit_code != 0 {
            if is_rootless_permission_denied(&out.stderr) {
                return Err(CleanupDriverFault::Failed {
                    reason_code: "rootless_permission_denied".to_owned(),
                    detail: "podman inspect denied by rootless userns/storage permissions"
                        .to_owned(),
                });
            }
            return classify_container_inspect_error("podman", &out.stderr, observed_scope);
        }
        parse_oci_container_inspect(&out.stdout, target, observed_scope)
    }

    fn stop_target(
        &self,
        target: &CleanupTarget,
        timeout_secs: u64,
    ) -> Result<bool, CleanupDriverFault> {
        self.verify_store_scope(target.store_scope)?;
        let secs = timeout_secs.clamp(1, MAX_STOP_TIMEOUT_SECS).to_string();
        let out = run_bounded_command(
            &self.binary,
            &["stop", "--time", &secs, &target.target_id],
            self.command_timeout_secs
                .max(timeout_secs.saturating_add(10)),
        )?;
        if out.exit_code == 0 || is_not_found_stderr(&out.stderr) {
            Ok(true)
        } else if is_rootless_permission_denied(&out.stderr) {
            Err(CleanupDriverFault::Failed {
                reason_code: "rootless_permission_denied".to_owned(),
                detail: "podman stop denied by rootless permissions".to_owned(),
            })
        } else {
            Err(classify_container_exec_error("podman_stop", &out.stderr))
        }
    }

    fn delete_target(
        &self,
        target: &CleanupTarget,
        pre_state: &ObservedResourceState,
    ) -> Result<ReclaimedBytesReport, CleanupDriverFault> {
        if target.target_kind != CleanupTargetKind::Container {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "podman_non_container_target_refused".to_owned(),
                detail: "PodmanDriver never deletes named, shared, or external volumes".to_owned(),
            });
        }
        self.verify_store_scope(target.store_scope)?;
        let out = run_bounded_command(
            &self.binary,
            &["rm", "--volumes=false", &target.target_id],
            self.command_timeout_secs,
        )?;
        if out.exit_code == 0 || is_not_found_stderr(&out.stderr) {
            Ok(ReclaimedBytesReport::guest_trim_only(
                pre_state.physical_bytes,
                Some(
                    "podman rm --volumes=false removed container; host block reclaim not verified"
                        .to_owned(),
                ),
            ))
        } else if is_rootless_permission_denied(&out.stderr) {
            Err(CleanupDriverFault::Failed {
                reason_code: "rootless_permission_denied".to_owned(),
                detail: "podman rm denied by rootless permissions".to_owned(),
            })
        } else {
            Err(classify_container_exec_error("podman_rm", &out.stderr))
        }
    }

    fn check_storage_headroom(
        &self,
        target: &CleanupTarget,
    ) -> Result<RunnerHeadroomStatus, DactylError> {
        target.validate()?;
        let detail = match self.verify_store_scope(target.store_scope) {
            Ok(_) => "podman store scope verified; container reclaim is guest-side".to_owned(),
            Err(fault) => format!("podman headroom/store check unavailable: {:?}", fault),
        };
        Ok(RunnerHeadroomStatus {
            backend: RunnerBackendKind::Podman,
            store_scope: target.store_scope,
            measurement_truth: ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed,
            available_bytes: None,
            total_bytes: None,
            used_bytes: None,
            detail: Some(detail),
        })
    }
}

// ============================================================================
// Driver 4: AppleContainerDriver
// ============================================================================

/// Native macOS Apple `container` CLI driver (`UnsupportedBackend` on non-macOS).
///
/// Uses `container inspect` / `stop` / `rm` (or `delete`), verifies labels and
/// mounts, performs independent post-readback, never resets VMs, and never
/// unlinks raw or sparse VM disk images.
#[derive(Debug, Clone)]
pub struct AppleContainerDriver {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    binary: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    command_timeout_secs: u64,
}

impl Default for AppleContainerDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleContainerDriver {
    /// Construct an [`AppleContainerDriver`] using Apple's `container` CLI on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("container"),
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Construct an [`AppleContainerDriver`] pointing at an explicit binary path.
    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Override per-subprocess timeout (bounded).
    pub fn with_command_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.command_timeout_secs = timeout_secs.clamp(1, MAX_COMMAND_TIMEOUT_SECS);
        self
    }
}

impl RunnerBackendDriver for AppleContainerDriver {
    fn backend_kind(&self) -> RunnerBackendKind {
        RunnerBackendKind::AppleContainer
    }

    #[cfg(not(target_os = "macos"))]
    fn inspect_target(
        &self,
        _target: &CleanupTarget,
    ) -> Result<ObservedResourceState, CleanupDriverFault> {
        Err(CleanupDriverFault::UnsupportedBackend {
            reason_code: "apple_container_requires_macos".to_owned(),
            detail: "AppleContainerDriver is only supported on macOS hosts".to_owned(),
        })
    }

    #[cfg(target_os = "macos")]
    fn inspect_target(
        &self,
        target: &CleanupTarget,
    ) -> Result<ObservedResourceState, CleanupDriverFault> {
        if target.target_kind != CleanupTargetKind::Container {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "apple_container_non_container_refused".to_owned(),
                detail: "AppleContainerDriver only retires task-exclusive containers; VM disks and shared mounts are never unlinked".to_owned(),
            });
        }
        let out = run_bounded_command(
            &self.binary,
            &["inspect", &target.target_id],
            self.command_timeout_secs,
        )?;
        if out.exit_code != 0 {
            return classify_container_inspect_error(
                "apple_container",
                &out.stderr,
                RunnerStoreScope::AppleContainerUser,
            );
        }
        parse_apple_container_inspect(&out.stdout, target)
    }

    #[cfg(not(target_os = "macos"))]
    fn stop_target(
        &self,
        _target: &CleanupTarget,
        _timeout_secs: u64,
    ) -> Result<bool, CleanupDriverFault> {
        Err(CleanupDriverFault::UnsupportedBackend {
            reason_code: "apple_container_requires_macos".to_owned(),
            detail: "AppleContainerDriver is only supported on macOS hosts".to_owned(),
        })
    }

    #[cfg(target_os = "macos")]
    fn stop_target(
        &self,
        target: &CleanupTarget,
        timeout_secs: u64,
    ) -> Result<bool, CleanupDriverFault> {
        let out = run_bounded_command(
            &self.binary,
            &["stop", &target.target_id],
            self.command_timeout_secs
                .max(timeout_secs.saturating_add(10)),
        )?;
        if out.exit_code == 0 || is_not_found_stderr(&out.stderr) {
            Ok(true)
        } else {
            Err(classify_container_exec_error(
                "apple_container_stop",
                &out.stderr,
            ))
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn delete_target(
        &self,
        _target: &CleanupTarget,
        _pre_state: &ObservedResourceState,
    ) -> Result<ReclaimedBytesReport, CleanupDriverFault> {
        Err(CleanupDriverFault::UnsupportedBackend {
            reason_code: "apple_container_requires_macos".to_owned(),
            detail: "AppleContainerDriver is only supported on macOS hosts".to_owned(),
        })
    }

    #[cfg(target_os = "macos")]
    fn delete_target(
        &self,
        target: &CleanupTarget,
        pre_state: &ObservedResourceState,
    ) -> Result<ReclaimedBytesReport, CleanupDriverFault> {
        if target.target_kind != CleanupTargetKind::Container {
            return Err(CleanupDriverFault::Refused {
                outcome: CleanupEffectOutcome::RefusedSharedOrExternal,
                reason_code: "apple_container_non_container_refused".to_owned(),
                detail: "AppleContainerDriver never deletes shared mounts or raw VM disk images"
                    .to_owned(),
            });
        }
        let rm_out = run_bounded_command(
            &self.binary,
            &["rm", &target.target_id],
            self.command_timeout_secs,
        )?;
        if rm_out.exit_code == 0 || is_not_found_stderr(&rm_out.stderr) {
            return Ok(ReclaimedBytesReport::guest_trim_only(
                pre_state.physical_bytes,
                Some(
                    "apple container rm removed container; VM sparse disk host reclaim not verified"
                        .to_owned(),
                ),
            ));
        }
        // Apple `container` CLI uses `delete` in some releases; retry `delete` only if `rm` is an unknown subcommand.
        let lower_err = rm_out.stderr.to_ascii_lowercase();
        if lower_err.contains("unknown command") || lower_err.contains("unrecognized") {
            let del_out = run_bounded_command(
                &self.binary,
                &["delete", &target.target_id],
                self.command_timeout_secs,
            )?;
            if del_out.exit_code == 0 || is_not_found_stderr(&del_out.stderr) {
                return Ok(ReclaimedBytesReport::guest_trim_only(
                    pre_state.physical_bytes,
                    Some(
                        "apple container delete removed container; VM sparse disk host reclaim not verified"
                            .to_owned(),
                    ),
                ));
            }
            return Err(classify_container_exec_error(
                "apple_container_delete",
                &del_out.stderr,
            ));
        }
        Err(classify_container_exec_error(
            "apple_container_rm",
            &rm_out.stderr,
        ))
    }

    fn check_storage_headroom(
        &self,
        target: &CleanupTarget,
    ) -> Result<RunnerHeadroomStatus, DactylError> {
        target.validate()?;
        #[cfg(not(target_os = "macos"))]
        {
            Ok(RunnerHeadroomStatus {
                backend: RunnerBackendKind::AppleContainer,
                store_scope: RunnerStoreScope::AppleContainerUser,
                measurement_truth: ReclaimMeasurementTruth::UnmeasurableOrUnsupported,
                available_bytes: None,
                total_bytes: None,
                used_bytes: None,
                detail: Some("AppleContainerDriver is unsupported on non-macOS hosts".to_owned()),
            })
        }
        #[cfg(target_os = "macos")]
        {
            Ok(RunnerHeadroomStatus {
                backend: RunnerBackendKind::AppleContainer,
                store_scope: RunnerStoreScope::AppleContainerUser,
                measurement_truth: ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed,
                available_bytes: None,
                total_bytes: None,
                used_bytes: None,
                detail: Some(
                    "Apple container sparse VM images do not report verified host block reclaim"
                        .to_owned(),
                ),
            })
        }
    }
}

// ============================================================================
// Pure Inspection Parsers & Bounded Subprocess Helpers
// ============================================================================

struct BoundedCommandOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

fn run_bounded_command(
    binary: &Path,
    args: &[&str],
    timeout_secs: u64,
) -> Result<BoundedCommandOutput, CleanupDriverFault> {
    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                CleanupDriverFault::BackendUnreachable {
                    reason_code: "backend_binary_missing".to_owned(),
                    detail: format!("runner binary '{}' not found", binary.display()),
                }
            } else if err.kind() == std::io::ErrorKind::PermissionDenied {
                CleanupDriverFault::Failed {
                    reason_code: "rootless_permission_denied".to_owned(),
                    detail: format!("permission denied spawning '{}'", binary.display()),
                }
            } else {
                CleanupDriverFault::BackendUnreachable {
                    reason_code: "backend_spawn_failed".to_owned(),
                    detail: format!("failed to spawn '{}': {err}", binary.display()),
                }
            }
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || read_pipe_bounded(stdout_pipe));
    let stderr_handle = std::thread::spawn(move || read_pipe_bounded(stderr_pipe));

    let deadline =
        Instant::now() + Duration::from_secs(timeout_secs.clamp(1, MAX_COMMAND_TIMEOUT_SECS));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CleanupDriverFault::PartialOrUnknown {
                        outcome: CleanupEffectOutcome::UnknownOutcome,
                        reason_code: "runner_command_timed_out".to_owned(),
                        detail: format!(
                            "runner command '{}' timed out after {}s",
                            binary.display(),
                            timeout_secs
                        ),
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(CleanupDriverFault::Failed {
                    reason_code: "runner_wait_failed".to_owned(),
                    detail: format!("failed waiting on runner process: {err}"),
                });
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(BoundedCommandOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

fn read_pipe_bounded<R: std::io::Read>(pipe: Option<R>) -> String {
    let Some(pipe) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = pipe
        .take(MAX_COMMAND_OUTPUT_BYTES as u64)
        .read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn parse_oci_container_inspect(
    stdout: &str,
    target: &CleanupTarget,
    observed_scope: RunnerStoreScope,
) -> Result<ObservedResourceState, CleanupDriverFault> {
    let parsed: serde_json::Value =
        serde_json::from_str(stdout).map_err(|_| CleanupDriverFault::Failed {
            reason_code: "inspect_json_malformed".to_owned(),
            detail: "container inspect returned invalid JSON".to_owned(),
        })?;
    let entry = match parsed.as_array() {
        Some(arr) if arr.len() == 1 => &arr[0],
        Some(arr) if arr.is_empty() => {
            return Ok(ObservedResourceState {
                exists: false,
                running: Some(false),
                physical_bytes: None,
                logical_bytes: None,
                entry_count: None,
                ownership_verified: None,
                store_scope_observed: Some(observed_scope),
                mount_summary: None,
            });
        }
        Some(_) => {
            return Err(CleanupDriverFault::Failed {
                reason_code: "inspect_json_ambiguous".to_owned(),
                detail: "container inspect returned multiple container records for a single target"
                    .to_owned(),
            });
        }
        None if parsed.is_object() => &parsed,
        None => {
            return Err(CleanupDriverFault::Failed {
                reason_code: "inspect_json_malformed".to_owned(),
                detail: "container inspect JSON was neither an array nor an object".to_owned(),
            });
        }
    };

    let running = entry
        .get("State")
        .and_then(|s| s.get("Running"))
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| CleanupDriverFault::Failed {
            reason_code: "inspect_json_malformed".to_owned(),
            detail: "container inspect response missing boolean State.Running".to_owned(),
        })?;

    let mut labels = BTreeMap::new();
    if let Some(label_obj) = entry
        .get("Config")
        .and_then(|c| c.get("Labels"))
        .and_then(serde_json::Value::as_object)
    {
        for (k, v) in label_obj {
            if let Some(s) = v.as_str() {
                labels.insert(k.clone(), s.to_owned());
            }
        }
    }

    if let Err(refusal) = verify_ownership_labels(&target.ownership, &labels) {
        return Err(CleanupDriverFault::Refused {
            outcome: refusal,
            reason_code: "container_label_ownership_mismatch".to_owned(),
            detail: "container org.dactyl.* labels did not match expected task ownership"
                .to_owned(),
        });
    }

    let mut mount_summary = Vec::new();
    if let Some(mounts) = entry.get("Mounts").and_then(serde_json::Value::as_array) {
        for mount in mounts {
            let mtype = mount
                .get("Type")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let name = mount
                .get("Name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let dest = mount
                .get("Destination")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let rw = mount
                .get("RW")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let desc = if !name.is_empty() {
                format!("{mtype}:{name}->{dest}(rw={rw})")
            } else {
                format!("{mtype}->{dest}(rw={rw})")
            };
            mount_summary.push(desc);
        }
    }

    let size_rw = entry.get("SizeRw").and_then(serde_json::Value::as_u64);

    Ok(ObservedResourceState {
        exists: true,
        running: Some(running),
        physical_bytes: size_rw,
        logical_bytes: None,
        entry_count: None,
        ownership_verified: Some(true),
        store_scope_observed: Some(observed_scope),
        mount_summary: if mount_summary.is_empty() {
            None
        } else {
            Some(mount_summary)
        },
    })
}

/// Pure parser for Apple `container inspect <id>` JSON payloads.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_apple_container_inspect(
    stdout: &str,
    target: &CleanupTarget,
) -> Result<ObservedResourceState, CleanupDriverFault> {
    let parsed: serde_json::Value =
        serde_json::from_str(stdout).map_err(|_| CleanupDriverFault::Failed {
            reason_code: "inspect_json_malformed".to_owned(),
            detail: "apple container inspect returned invalid JSON".to_owned(),
        })?;
    let entry = match parsed.as_array() {
        Some(arr) if !arr.is_empty() => &arr[0],
        Some(_) => {
            return Ok(ObservedResourceState {
                exists: false,
                running: Some(false),
                physical_bytes: None,
                logical_bytes: None,
                entry_count: None,
                ownership_verified: None,
                store_scope_observed: Some(RunnerStoreScope::AppleContainerUser),
                mount_summary: None,
            });
        }
        None if parsed.is_object() => &parsed,
        None => {
            return Err(CleanupDriverFault::Failed {
                reason_code: "inspect_json_malformed".to_owned(),
                detail: "apple container inspect JSON was malformed".to_owned(),
            });
        }
    };

    let status_str = entry
        .get("status")
        .or_else(|| entry.get("state"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let running = status_str.eq_ignore_ascii_case("running")
        || entry
            .get("State")
            .and_then(|s| s.get("Running"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

    let mut labels = BTreeMap::new();
    let label_source = entry
        .get("configuration")
        .and_then(|c| c.get("labels"))
        .or_else(|| entry.get("labels"))
        .or_else(|| entry.get("Config").and_then(|c| c.get("Labels")));
    if let Some(label_obj) = label_source.and_then(serde_json::Value::as_object) {
        for (k, v) in label_obj {
            if let Some(s) = v.as_str() {
                labels.insert(k.clone(), s.to_owned());
            }
        }
    }

    if let Err(refusal) = verify_ownership_labels(&target.ownership, &labels) {
        return Err(CleanupDriverFault::Refused {
            outcome: refusal,
            reason_code: "container_label_ownership_mismatch".to_owned(),
            detail: "apple container org.dactyl.* labels did not match expected ownership"
                .to_owned(),
        });
    }

    let mut mount_summary = Vec::new();
    let mount_source = entry
        .get("configuration")
        .and_then(|c| c.get("mounts"))
        .or_else(|| entry.get("mounts"));
    if let Some(mounts) = mount_source.and_then(serde_json::Value::as_array) {
        for mount in mounts {
            let dest = mount
                .get("destination")
                .or_else(|| mount.get("Destination"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let ro = mount
                .get("readOnly")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            mount_summary.push(format!("mount->{dest}(ro={ro})"));
        }
    }

    Ok(ObservedResourceState {
        exists: true,
        running: Some(running),
        physical_bytes: None,
        logical_bytes: None,
        entry_count: None,
        ownership_verified: Some(true),
        store_scope_observed: Some(RunnerStoreScope::AppleContainerUser),
        mount_summary: if mount_summary.is_empty() {
            None
        } else {
            Some(mount_summary)
        },
    })
}

fn parse_podman_info_store_scope(stdout: &str) -> Result<RunnerStoreScope, CleanupDriverFault> {
    let parsed: serde_json::Value =
        serde_json::from_str(stdout).map_err(|_| CleanupDriverFault::Failed {
            reason_code: "podman_info_malformed".to_owned(),
            detail: "podman info --format json returned invalid JSON".to_owned(),
        })?;
    let host = parsed.get("host").and_then(serde_json::Value::as_object);
    let rootless = host
        .and_then(|h| h.get("security"))
        .and_then(|s| s.get("rootless"))
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| CleanupDriverFault::Failed {
            reason_code: "podman_info_malformed".to_owned(),
            detail: "podman info missing host.security.rootless boolean".to_owned(),
        })?;

    if !rootless {
        return Ok(RunnerStoreScope::PodmanRootful);
    }

    // Resolve rootless UID from explicit field, idMappings, or runRoot (`/run/user/<uid>`).
    let uid = host
        .and_then(|h| h.get("uid"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .or_else(|| {
            host.and_then(|h| h.get("idMappings"))
                .and_then(|m| m.get("uidmap"))
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| {
                    arr.iter().find_map(|entry| {
                        let container_id = entry.get("container_id")?.as_u64()?;
                        if container_id == 0 {
                            entry
                                .get("host_id")?
                                .as_u64()
                                .and_then(|v| u32::try_from(v).ok())
                        } else {
                            None
                        }
                    })
                })
        })
        .or_else(|| {
            parsed
                .get("store")
                .and_then(|s| s.get("runRoot"))
                .and_then(serde_json::Value::as_str)
                .and_then(extract_uid_from_run_root)
        })
        .ok_or_else(|| CleanupDriverFault::Failed {
            reason_code: "podman_rootless_uid_unknown".to_owned(),
            detail: "podman info reported rootless=true without verifiable host UID".to_owned(),
        })?;

    Ok(RunnerStoreScope::PodmanRootless { uid })
}

fn extract_uid_from_run_root(run_root: &str) -> Option<u32> {
    let parts: Vec<&str> = run_root.split('/').collect();
    for window in parts.windows(2) {
        if window[0] == "user" {
            if let Ok(uid) = window[1].parse::<u32>() {
                return Some(uid);
            }
        }
    }
    None
}

fn classify_container_inspect_error(
    backend: &str,
    stderr: &str,
    observed_scope: RunnerStoreScope,
) -> Result<ObservedResourceState, CleanupDriverFault> {
    if is_not_found_stderr(stderr) {
        return Ok(ObservedResourceState {
            exists: false,
            running: Some(false),
            physical_bytes: None,
            logical_bytes: None,
            entry_count: None,
            ownership_verified: None,
            store_scope_observed: Some(observed_scope),
            mount_summary: None,
        });
    }
    Err(classify_container_exec_error(backend, stderr))
}

fn classify_container_exec_error(op: &str, stderr: &str) -> CleanupDriverFault {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("cannot connect")
        || lower.contains("connection refused")
        || lower.contains("is the docker daemon running")
        || lower.contains("unable to connect")
        || lower.contains("no such file or directory")
        || lower.contains("service is not running")
    {
        return CleanupDriverFault::BackendUnreachable {
            reason_code: format!("{op}_unreachable"),
            detail: format!("{op} could not reach container runtime"),
        };
    }
    CleanupDriverFault::Failed {
        reason_code: format!("{op}_failed"),
        detail: format!("{op} exited with non-zero status"),
    }
}

fn is_not_found_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    // Never misclassify runtime/daemon/context/socket errors as "container absent".
    if lower.contains("cannot connect")
        || lower.contains("connection refused")
        || lower.contains("is the docker daemon running")
        || lower.contains("unable to connect")
        || lower.contains("context")
        || lower.contains("socket")
        || lower.contains("machine")
        || lower.contains("command not found")
        || lower.contains("service is not running")
    {
        return false;
    }
    lower.contains("no such container")
        || lower.contains("no such object")
        || lower.contains("no container with name or id")
        || lower.contains("container not found")
}

fn is_rootless_permission_denied(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("eacces")
        || lower.contains("newuidmap")
        || lower.contains("subuid")
        || lower.contains("rootlessport")
        || lower.contains("cannot set up namespace")
}

fn resolve_df_binary() -> Option<PathBuf> {
    for candidate in ["/bin/df", "/usr/bin/df"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    Some(PathBuf::from("df"))
}

fn parse_posix_df_k(stdout: &str) -> Option<(u64, u64, u64)> {
    // POSIX `df -k -P` output:
    // Filesystem 1024-blocks Used Available Capacity Mounted on
    // /dev/disk...  1000000  400000  600000  40% /
    let line = stdout.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return None;
    }
    // Find the first sequence of 3 consecutive integer columns (handles filesystems with spaces in name).
    for window in cols.windows(3) {
        if let (Ok(total_k), Ok(used_k), Ok(avail_k)) = (
            window[0].parse::<u64>(),
            window[1].parse::<u64>(),
            window[2].parse::<u64>(),
        ) {
            return Some((
                total_k.saturating_mul(1024),
                used_k.saturating_mul(1024),
                avail_k.saturating_mul(1024),
            ));
        }
    }
    None
}

#[cfg(unix)]
fn path_device_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    fs::symlink_metadata(path).ok().map(|m| m.dev())
}

#[cfg(not(unix))]
fn path_device_id(_path: &Path) -> Option<u64> {
    None
}

#[cfg(unix)]
fn metadata_device_id(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn metadata_device_id(_meta: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn metadata_dev_ino(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn metadata_dev_ino(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn metadata_physical_bytes(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn metadata_physical_bytes(meta: &fs::Metadata) -> u64 {
    meta.len()
}
