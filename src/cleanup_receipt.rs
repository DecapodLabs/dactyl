//! Versioned cleanup effect receipt schema, truth-preserving reclaim invariants,
//! and `#163` action receipt bridge (`#164`).
//!
//! Cleanup receipts reuse Dactyl's `#163` append-only action receipt stream
//! (`ActionReceiptAppendRequest` / `ActionReceiptEnvelope`) without creating a
//! duplicate receipt transport or new `AccountOperation` variants. Every receipt
//! carries deterministic SHA-256 digests and enforces strict invariants against
//! unverified completion claims and guest-vs-host byte-reclaim conflation.

use serde::{Deserialize, Serialize};

use crate::action_receipt::{
    sha256_prefixed, validate_sha256_digest, write_canonical_json, ActionReceiptAppendRequest,
    ActionReceiptEnvelope, ActionReceiptStatus, ACTION_RECEIPT_ENVELOPE_VERSION,
};
use crate::error::{AdapterErrorKind, DactylError};

/// Current version of the cleanup effect receipt schema.
pub const CLEANUP_RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Canonical `#163` payload kind tag for cleanup effect receipts.
pub const CLEANUP_RECEIPT_KIND: &str = "dactyl.cleanup_effect.v1";

const MAX_TAG_FIELD_BYTES: usize = 256;
const MAX_TARGET_ID_BYTES: usize = 1024;
const MAX_DETAIL_BYTES: usize = 512;

/// Native runner / scratch execution backend targeted by a cleanup operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerBackendKind {
    LocalScratchFs,
    Docker,
    Podman,
    AppleContainer,
}

impl RunnerBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalScratchFs => "local_scratch_fs",
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::AppleContainer => "apple_container",
        }
    }
}

/// Explicit storage / privilege scope of the runner backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunnerStoreScope {
    HostFs,
    DockerDefault,
    PodmanRootless { uid: u32 },
    PodmanRootful,
    AppleContainerUser,
}

impl RunnerStoreScope {
    /// Returns `true` when this store scope is valid for `backend`.
    pub const fn matches_backend(self, backend: RunnerBackendKind) -> bool {
        matches!(
            (backend, self),
            (RunnerBackendKind::LocalScratchFs, Self::HostFs)
                | (RunnerBackendKind::Docker, Self::DockerDefault)
                | (
                    RunnerBackendKind::Podman,
                    Self::PodmanRootless { .. } | Self::PodmanRootful
                )
                | (RunnerBackendKind::AppleContainer, Self::AppleContainerUser)
        )
    }
}

/// Ownership isolation classification for a target resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceOwnerScope {
    TaskExclusive,
    SharedReadOnly,
    ExternalUserOwned,
}

impl ResourceOwnerScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TaskExclusive => "task_exclusive",
            Self::SharedReadOnly => "shared_read_only",
            Self::ExternalUserOwned => "external_user_owned",
        }
    }
}

/// Data retention policy class attached to a target resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionClass {
    EphemeralScratch,
    BuildCache,
    DurableEvidence,
}

impl RetentionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EphemeralScratch => "ephemeral_scratch",
            Self::BuildCache => "build_cache",
            Self::DurableEvidence => "durable_evidence",
        }
    }
}

/// Mandatory ownership metadata stamped onto owned scratch roots and containers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OwnershipTag {
    pub repo_id: String,
    pub task_id: String,
    pub agent_id: String,
    pub lease_id: String,
    pub run_id: String,
    pub owner_scope: ResourceOwnerScope,
    pub retention_class: RetentionClass,
}

impl OwnershipTag {
    /// Validate all ownership tag fields for non-emptiness, length bounds, and safe characters.
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_tag_field("repo_id", &self.repo_id)?;
        validate_tag_field("task_id", &self.task_id)?;
        validate_tag_field("agent_id", &self.agent_id)?;
        validate_tag_field("lease_id", &self.lease_id)?;
        validate_tag_field("run_id", &self.run_id)?;
        Ok(())
    }
}

/// Physical kind of resource being retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupTargetKind {
    ScratchDirectory,
    ScratchFile,
    Container,
    AnonymousVolume,
    EphemeralMount,
}

/// Explicit identity and ownership contract for a single cleanup target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupTarget {
    pub backend: RunnerBackendKind,
    pub store_scope: RunnerStoreScope,
    pub target_kind: CleanupTargetKind,
    pub target_id: String,
    pub ownership: OwnershipTag,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_root: Option<String>,
}

impl CleanupTarget {
    /// Validate target structure, ownership tag, and backend/store-scope pairing.
    pub fn validate(&self) -> Result<(), DactylError> {
        self.ownership.validate()?;
        if !self.store_scope.matches_backend(self.backend) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::InvalidOperation,
                "cleanup_target_scope_mismatch",
                format!(
                    "local preflight: store_scope {:?} is incompatible with backend {:?}",
                    self.store_scope, self.backend
                ),
            ));
        }
        if self.target_id.trim().is_empty()
            || self.target_id.len() > MAX_TARGET_ID_BYTES
            || self.target_id.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::InvalidOperation,
                "invalid_cleanup_target",
                "local preflight: invalid cleanup target_id",
            ));
        }
        if self.backend == RunnerBackendKind::LocalScratchFs {
            let Some(ref root) = self.authorized_root else {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::InvalidOperation,
                    "invalid_cleanup_target",
                    "local preflight: LocalScratchFs target requires authorized_root",
                ));
            };
            if root.trim().is_empty()
                || root.len() > MAX_TARGET_ID_BYTES
                || root.bytes().any(|b| b < 0x20 || b == 0x7F)
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::InvalidOperation,
                    "invalid_cleanup_target",
                    "local preflight: invalid authorized_root",
                ));
            }
        }
        Ok(())
    }
}

/// Observed pre- or post-operation state of a cleanup target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedResourceState {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_scope_observed: Option<RunnerStoreScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_summary: Option<Vec<String>>,
}

/// Epistemic truth classification for reported storage reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReclaimMeasurementTruth {
    /// Physical host block reclamation verified via independent host filesystem readback.
    HostReadbackVerified,
    /// Guest/overlay trim or container removal occurred, but host backing-file blocks were NOT verified reclaimed.
    GuestTrimOnlyNotHostReclaimed,
    /// Storage backend or error state prevented measuring reclaimed bytes.
    UnmeasurableOrUnsupported,
    /// No bytes were removed (refused, already absent, or zero-byte target).
    ZeroNoChange,
}

/// Truth-bounded byte reclamation report attached to a [`CleanupEffectReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimedBytesReport {
    pub measurement_truth: ReclaimMeasurementTruth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_reclaimed_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_reported_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_bytes_removed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ReclaimedBytesReport {
    /// Zero-change report for refusals and idempotent already-absent targets.
    pub fn zero_no_change(detail: Option<String>) -> Self {
        Self {
            measurement_truth: ReclaimMeasurementTruth::ZeroNoChange,
            host_reclaimed_bytes: Some(0),
            guest_reported_bytes: None,
            logical_bytes_removed: Some(0),
            detail: detail.map(|s| sanitize_detail(&s)),
        }
    }

    /// Host-readback-verified physical block reclamation report.
    pub fn host_verified(
        host_reclaimed_bytes: u64,
        logical_bytes_removed: Option<u64>,
        detail: Option<String>,
    ) -> Self {
        Self {
            measurement_truth: ReclaimMeasurementTruth::HostReadbackVerified,
            host_reclaimed_bytes: Some(host_reclaimed_bytes),
            guest_reported_bytes: None,
            logical_bytes_removed,
            detail: detail.map(|s| sanitize_detail(&s)),
        }
    }

    /// Guest-only / overlay / VM removal report (`host_reclaimed_bytes` is strictly `None`).
    pub fn guest_trim_only(guest_reported_bytes: Option<u64>, detail: Option<String>) -> Self {
        Self {
            measurement_truth: ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed,
            host_reclaimed_bytes: None,
            guest_reported_bytes,
            logical_bytes_removed: None,
            detail: detail.map(|s| sanitize_detail(&s)),
        }
    }

    /// Unmeasurable or unsupported byte accounting report (`host_reclaimed_bytes` is strictly `None`).
    pub fn unmeasurable(detail: Option<String>) -> Self {
        Self {
            measurement_truth: ReclaimMeasurementTruth::UnmeasurableOrUnsupported,
            host_reclaimed_bytes: None,
            guest_reported_bytes: None,
            logical_bytes_removed: None,
            detail: detail.map(|s| sanitize_detail(&s)),
        }
    }
}

/// Truthful terminal or uncertain outcome of an owned resource cleanup attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupEffectOutcome {
    CompletedVerified,
    AlreadyAbsentIdempotent,
    RefusedOwnershipMismatch,
    RefusedSharedOrExternal,
    RefusedProtectedRetention,
    RefusedPathBoundaryViolation,
    RefusedStoreScopeMismatch,
    RefusedActiveLock,
    PartialEffect,
    UnknownOutcome,
    Failed,
    UnsupportedBackend,
    BackendUnreachable,
}

impl CleanupEffectOutcome {
    /// Returns `true` when the cleanup was refused by ownership, scope, retention,
    /// path-boundary, or active-lock safety guards.
    pub const fn is_refused(self) -> bool {
        matches!(
            self,
            Self::RefusedOwnershipMismatch
                | Self::RefusedSharedOrExternal
                | Self::RefusedProtectedRetention
                | Self::RefusedPathBoundaryViolation
                | Self::RefusedStoreScopeMismatch
                | Self::RefusedActiveLock
        )
    }

    /// Canonical mapping into `#163` [`ActionReceiptStatus`].
    pub const fn to_action_receipt_status(self) -> ActionReceiptStatus {
        match self {
            Self::CompletedVerified | Self::AlreadyAbsentIdempotent => {
                ActionReceiptStatus::Completed
            }
            Self::RefusedOwnershipMismatch
            | Self::RefusedSharedOrExternal
            | Self::RefusedProtectedRetention
            | Self::RefusedPathBoundaryViolation
            | Self::RefusedStoreScopeMismatch
            | Self::RefusedActiveLock => ActionReceiptStatus::Denied,
            Self::Failed | Self::UnsupportedBackend | Self::BackendUnreachable => {
                ActionReceiptStatus::Failed
            }
            Self::PartialEffect | Self::UnknownOutcome => ActionReceiptStatus::OutcomeUnknown,
        }
    }
}

/// Versioned, digest-bound cleanup effect receipt bridged into `#163`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupEffectReceipt {
    pub schema_version: u32,
    pub receipt_kind: String,
    pub target: CleanupTarget,
    pub outcome: CleanupEffectOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub pre_state: ObservedResourceState,
    pub post_state: ObservedResourceState,
    pub independent_readback_performed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_before_delete_verified: Option<bool>,
    pub reclaimed: ReclaimedBytesReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_observation_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub effect_digest: String,
}

impl CleanupEffectReceipt {
    /// Construct, seal (`effect_digest`), and strictly validate a new cleanup effect receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        target: CleanupTarget,
        outcome: CleanupEffectOutcome,
        reason_code: Option<String>,
        detail: Option<String>,
        pre_state: ObservedResourceState,
        post_state: ObservedResourceState,
        independent_readback_performed: bool,
        stop_before_delete_verified: Option<bool>,
        reclaimed: ReclaimedBytesReport,
        trigger_observation_digest: Option<String>,
        duration_ms: Option<u64>,
    ) -> Result<Self, DactylError> {
        let mut receipt = Self {
            schema_version: CLEANUP_RECEIPT_SCHEMA_VERSION,
            receipt_kind: CLEANUP_RECEIPT_KIND.to_owned(),
            target,
            outcome,
            reason_code,
            detail: detail.map(|s| sanitize_detail(&s)),
            pre_state,
            post_state,
            independent_readback_performed,
            stop_before_delete_verified,
            reclaimed,
            trigger_observation_digest,
            duration_ms,
            effect_digest: String::new(),
        };
        receipt.effect_digest = receipt.compute_effect_digest()?;
        receipt.validate()?;
        Ok(receipt)
    }

    /// Compute the deterministic canonical SHA-256 digest of all fields except `effect_digest`.
    pub fn compute_effect_digest(&self) -> Result<String, DactylError> {
        let canonical_value = serde_json::json!({
            "schema_version": self.schema_version,
            "receipt_kind": self.receipt_kind,
            "target": self.target,
            "outcome": self.outcome,
            "reason_code": self.reason_code,
            "detail": self.detail,
            "pre_state": self.pre_state,
            "post_state": self.post_state,
            "independent_readback_performed": self.independent_readback_performed,
            "stop_before_delete_verified": self.stop_before_delete_verified,
            "reclaimed": self.reclaimed,
            "trigger_observation_digest": self.trigger_observation_digest,
            "duration_ms": self.duration_ms,
        });
        let mut out = String::new();
        write_canonical_json(&canonical_value, &mut out)?;
        Ok(sha256_prefixed(out.as_bytes()))
    }

    /// Strictly enforce schema, readback, stop-before-delete, reclaim-truth, and digest invariants.
    pub fn validate(&self) -> Result<(), DactylError> {
        if self.schema_version != CLEANUP_RECEIPT_SCHEMA_VERSION {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "cleanup_receipt_schema_mismatch",
                format!(
                    "unsupported cleanup receipt schema_version {}",
                    self.schema_version
                ),
            ));
        }
        if self.receipt_kind != CLEANUP_RECEIPT_KIND {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "cleanup_receipt_kind_mismatch",
                format!("unexpected cleanup receipt_kind '{}'", self.receipt_kind),
            ));
        }
        self.target.validate()?;

        if let Some(ref digest) = self.trigger_observation_digest {
            validate_sha256_digest("trigger_observation_digest", digest)?;
        }

        // Truthful byte-reclaim invariants.
        match self.reclaimed.measurement_truth {
            ReclaimMeasurementTruth::GuestTrimOnlyNotHostReclaimed => {
                if self.reclaimed.host_reclaimed_bytes.is_some() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_invalid",
                        "GuestTrimOnlyNotHostReclaimed MUST have host_reclaimed_bytes == None",
                    ));
                }
            }
            ReclaimMeasurementTruth::HostReadbackVerified => {
                if self.reclaimed.host_reclaimed_bytes.is_none() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_invalid",
                        "HostReadbackVerified requires host_reclaimed_bytes to be Some",
                    ));
                }
                if !self.independent_readback_performed {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_invalid",
                        "HostReadbackVerified requires independent_readback_performed == true",
                    ));
                }
            }
            ReclaimMeasurementTruth::UnmeasurableOrUnsupported => {
                if self.reclaimed.host_reclaimed_bytes.is_some() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_invalid",
                        "UnmeasurableOrUnsupported MUST have host_reclaimed_bytes == None",
                    ));
                }
            }
            ReclaimMeasurementTruth::ZeroNoChange => {
                if self.reclaimed.host_reclaimed_bytes.unwrap_or(0) != 0 {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_invalid",
                        "ZeroNoChange cannot report non-zero host_reclaimed_bytes",
                    ));
                }
            }
        }

        // Strict independent post-readback & stop-before-delete invariants for completed outcomes.
        match self.outcome {
            CleanupEffectOutcome::CompletedVerified
            | CleanupEffectOutcome::AlreadyAbsentIdempotent => {
                if !self.independent_readback_performed || self.post_state.exists {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_unverified_completion",
                        "CompletedVerified/AlreadyAbsentIdempotent requires independent_readback_performed == true and post_state.exists == false",
                    ));
                }
                if self.outcome == CleanupEffectOutcome::AlreadyAbsentIdempotent
                    && self.pre_state.exists
                {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_invalid",
                        "AlreadyAbsentIdempotent requires pre_state.exists == false",
                    ));
                }
                if self.outcome == CleanupEffectOutcome::CompletedVerified
                    && self.target.target_kind == CleanupTargetKind::Container
                    && self.pre_state.running == Some(true)
                    && self.stop_before_delete_verified != Some(true)
                {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "cleanup_receipt_stop_unverified",
                        "retiring a running container requires stop_before_delete_verified == Some(true)",
                    ));
                }
            }
            _ => {}
        }

        validate_sha256_digest("effect_digest", &self.effect_digest)?;
        let expected = self.compute_effect_digest()?;
        if self.effect_digest != expected {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "cleanup receipt effect_digest mismatch",
            ));
        }
        Ok(())
    }

    /// Bridge this validated cleanup receipt into a `#163` [`ActionReceiptAppendRequest`].
    #[allow(clippy::too_many_arguments)]
    pub fn to_action_receipt_request(
        &self,
        stream_id: impl Into<String>,
        action_nonce: impl Into<String>,
        attempt_id: impl Into<String>,
        source_custody: impl Into<String>,
        policy_decision_ref: impl Into<String>,
        causal_parents: Vec<String>,
        timestamp_basis: impl Into<String>,
        producer_identity: impl Into<String>,
        expected_custody_generation: Option<u64>,
    ) -> Result<ActionReceiptAppendRequest, DactylError> {
        self.validate()?;
        let input_canonical = serde_json::json!({
            "schema_version": CLEANUP_RECEIPT_SCHEMA_VERSION,
            "receipt_kind": CLEANUP_RECEIPT_KIND,
            "target": self.target,
            "trigger_observation_digest": self.trigger_observation_digest,
        });
        let mut input_str = String::new();
        write_canonical_json(&input_canonical, &mut input_str)?;
        let input_digest = sha256_prefixed(input_str.as_bytes());

        let status = self.outcome.to_action_receipt_status();
        let effect_digest = if status.is_uncertain() {
            None
        } else {
            Some(self.effect_digest.clone())
        };
        let payload = serde_json::json!({
            "kind": CLEANUP_RECEIPT_KIND,
            "receipt": self,
        });

        let req = ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: stream_id.into(),
            action_nonce: action_nonce.into(),
            attempt_id: attempt_id.into(),
            source_custody: source_custody.into(),
            policy_decision_ref: policy_decision_ref.into(),
            input_digest,
            effect_digest,
            status,
            causal_parents,
            timestamp_basis: timestamp_basis.into(),
            producer_identity: producer_identity.into(),
            payload,
            expected_custody_generation,
        };
        req.validate()?;
        Ok(req)
    }

    /// Extract and strictly validate a [`CleanupEffectReceipt`] from a persisted `#163`
    /// [`ActionReceiptEnvelope`], failing closed on status mismatch or tampered digest.
    pub fn from_action_receipt_envelope(
        envelope: &ActionReceiptEnvelope,
    ) -> Result<Self, DactylError> {
        let kind = envelope
            .payload
            .get("kind")
            .and_then(serde_json::Value::as_str);
        if kind != Some(CLEANUP_RECEIPT_KIND) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "cleanup_receipt_kind_mismatch",
                "action receipt payload kind does not match dactyl.cleanup_effect.v1",
            ));
        }
        let raw_receipt = envelope.payload.get("receipt").ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "cleanup_receipt_invalid",
                "action receipt payload missing receipt field",
            )
        })?;
        let receipt: Self = serde_json::from_value(raw_receipt.clone()).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "cleanup_receipt_invalid",
                "failed to deserialize CleanupEffectReceipt from action receipt payload",
            )
        })?;
        receipt.validate()?;
        let expected_status = receipt.outcome.to_action_receipt_status();
        if envelope.status != expected_status {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "action receipt envelope status disagrees with cleanup receipt outcome",
            ));
        }
        if !expected_status.is_uncertain()
            && envelope.effect_digest.as_deref() != Some(receipt.effect_digest.as_str())
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "action receipt envelope effect_digest disagrees with cleanup receipt effect_digest",
            ));
        }
        Ok(receipt)
    }
}

fn validate_tag_field(field: &str, value: &str) -> Result<(), DactylError> {
    if value.trim().is_empty()
        || value.len() > MAX_TAG_FIELD_BYTES
        || value.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_ownership_tag",
            format!("local preflight: invalid ownership tag field '{field}'"),
        ));
    }
    Ok(())
}

fn sanitize_detail(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_DETAIL_BYTES)
        .collect()
}
