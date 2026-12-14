//! Generic, versioned, bounded revision-bound observation publication and
//! independent readback transport contract (`DecapodLabs/dactyl#193`).
//!
//! This module defines opaque, schema-versioned observation unit requests,
//! verified publication receipts, typed effect dispositions, and bounded
//! readback queries. Dactyl enforces wire bounds, stable repository scope,
//! canonical digest/subject integrity, and strict mutation-outcome separation
//! (`Published`, `AcceptedReplay`, `Conflict`, `Denied`, `Retryable`,
//! `Unavailable`, `Unknown`) without owning domain policy, producer extraction,
//! routing authority, or silent local SQLite fallback.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action_receipt::{sha256_prefixed, write_canonical_json};
use crate::budget::{FailureOrigin, MutationOutcome};
use crate::connector::{CloudResponseMetadata, EffectProvenance, OperationAttempt};
use crate::contract::OperationKind;
use crate::error::{AdapterErrorKind, DactylError, OperationalAction, ServiceOutcomeClass};

/// Current contract version for revision-bound observation transport.
pub const OBSERVATION_TRANSPORT_CONTRACT_VERSION: u16 = 1;

/// Maximum serialized UTF-8 byte length for a single observation unit payload (256 KiB).
pub const MAX_OBSERVATION_PAYLOAD_BYTES: usize = 262_144;

/// Maximum serialized UTF-8 byte length for optional completeness metadata (4 KiB).
pub const MAX_OBSERVATION_COMPLETENESS_BYTES: usize = 4_096;

/// Maximum UTF-8 byte length for a unit key within a revision.
pub const MAX_OBSERVATION_UNIT_KEY_BYTES: usize = 256;

/// Maximum UTF-8 byte length for a unit kind token.
pub const MAX_OBSERVATION_UNIT_KIND_BYTES: usize = 64;

/// Maximum UTF-8 byte length for schema, producer, or layout version strings.
pub const MAX_OBSERVATION_VERSION_BYTES: usize = 128;

/// Maximum UTF-8 byte length for repository/organization scope identifiers.
pub const MAX_OBSERVATION_SCOPE_BYTES: usize = 512;

/// Maximum bounded revision page size accepted by readback queries.
pub const MAX_OBSERVATION_REVISIONS_PAGE: u32 = 200;

/// Compute the canonical compact JSON SHA-256 digest (`sha256:<64-hex>`) for an
/// opaque JSON observation payload.
pub fn compute_observation_payload_digest(payload: &Value) -> Result<String, DactylError> {
    if !payload.is_object() {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_request",
            "observation payload must be a JSON object",
        ));
    }
    let mut canonical = String::new();
    write_canonical_json(payload, &mut canonical)?;
    Ok(sha256_prefixed(canonical.as_bytes()))
}

/// Versioned request to publish one bounded, immutable, revision-bound
/// observation unit through an authorized control RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationUnitRequest {
    pub version: u16,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    pub schema_version: String,
    pub unit_kind: String,
    pub commit_sha: String,
    pub tree_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_sha: Option<String>,
    pub unit_key: String,
    pub producer_version: String,
    pub layout_revision: String,
    pub content_digest: String,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<Value>,
    pub attempt_id: String,
}

impl ObservationUnitRequest {
    /// Validate all structural, scope, subject-identity, digest, and byte-limit
    /// invariants locally before any network dispatch.
    pub fn validate(&self) -> Result<(), DactylError> {
        if self.version != OBSERVATION_TRANSPORT_CONTRACT_VERSION {
            return Err(preflight_invalid(
                "unsupported observation transport contract version",
            ));
        }
        validate_scope_id(&self.project_id, "project_id")?;
        if let Some(org_id) = self.organization_id.as_deref() {
            validate_scope_id(org_id, "organization_id")?;
        }
        validate_bounded_token(
            &self.schema_version,
            1,
            MAX_OBSERVATION_VERSION_BYTES,
            "schema_version",
        )?;
        validate_bounded_token(
            &self.unit_kind,
            1,
            MAX_OBSERVATION_UNIT_KIND_BYTES,
            "unit_kind",
        )?;
        validate_git_sha40(&self.commit_sha, "commit_sha")?;
        validate_git_sha40(&self.tree_sha, "tree_sha")?;
        if let Some(pred) = self.predecessor_sha.as_deref() {
            validate_git_sha40(pred, "predecessor_sha")?;
            if pred.eq_ignore_ascii_case(&self.commit_sha) {
                return Err(preflight_invalid(
                    "predecessor_sha must not equal commit_sha",
                ));
            }
        }
        validate_bounded_token(
            &self.unit_key,
            1,
            MAX_OBSERVATION_UNIT_KEY_BYTES,
            "unit_key",
        )?;
        validate_bounded_non_empty(
            &self.producer_version,
            MAX_OBSERVATION_VERSION_BYTES,
            "producer_version",
        )?;
        validate_bounded_non_empty(
            &self.layout_revision,
            MAX_OBSERVATION_VERSION_BYTES,
            "layout_revision",
        )?;
        validate_sha256_digest(&self.content_digest, "content_digest")?;
        OperationAttempt::new(&self.attempt_id)?;

        if !self.payload.is_object() {
            return Err(preflight_invalid(
                "observation payload must be a JSON object",
            ));
        }
        let payload_bytes = serde_json::to_vec(&self.payload)
            .map_err(|_| preflight_invalid("failed to serialize observation payload"))?;
        if payload_bytes.len() < 2 {
            return Err(preflight_invalid("observation payload must be non-empty"));
        }
        if payload_bytes.len() > MAX_OBSERVATION_PAYLOAD_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "payload_too_large",
                format!(
                    "observation unit payload exceeds {} bytes (got {} bytes)",
                    MAX_OBSERVATION_PAYLOAD_BYTES,
                    payload_bytes.len()
                ),
            ));
        }

        // Verify any full 40-hex embedded commit/tree fields match the envelope.
        if let Some(obj) = self.payload.as_object() {
            for field in ["commit_sha", "head_sha", "selected_rev"] {
                if let Some(raw) = obj.get(field).and_then(Value::as_str) {
                    let trimmed = raw.trim();
                    if is_hex_sha40(trimmed) && !trimmed.eq_ignore_ascii_case(&self.commit_sha) {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::InvalidOperation,
                            "commit_sha_mismatch",
                            format!("embedded payload {field} does not match envelope commit_sha"),
                        ));
                    }
                }
            }
            if let Some(raw_tree) = obj.get("tree_sha").and_then(Value::as_str) {
                let trimmed = raw_tree.trim();
                if is_hex_sha40(trimmed) && !trimmed.eq_ignore_ascii_case(&self.tree_sha) {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::InvalidOperation,
                        "tree_sha_mismatch",
                        "embedded payload tree_sha does not match envelope tree_sha",
                    ));
                }
            }
        }

        if let Some(completeness) = &self.completeness {
            if !completeness.is_object() {
                return Err(preflight_invalid(
                    "observation completeness metadata must be a JSON object",
                ));
            }
            let comp_bytes = serde_json::to_vec(completeness).map_err(|_| {
                preflight_invalid("failed to serialize observation completeness metadata")
            })?;
            if comp_bytes.len() > MAX_OBSERVATION_COMPLETENESS_BYTES {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Quota,
                    "payload_too_large",
                    format!(
                        "observation completeness exceeds {} bytes",
                        MAX_OBSERVATION_COMPLETENESS_BYTES
                    ),
                ));
            }
        }

        Ok(())
    }

    /// Compute the deterministic `sha256:<64-hex>` request digest binding the
    /// logical observation unit identity and payload for attempt provenance.
    pub fn request_digest(&self) -> Result<String, DactylError> {
        self.validate()?;
        let body = self.to_control_body();
        let mut canonical = String::new();
        write_canonical_json(&body, &mut canonical)?;
        Ok(sha256_prefixed(canonical.as_bytes()))
    }

    /// Build the canonical control-RPC JSON body for publication.
    pub fn to_control_body(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("version".to_owned(), Value::from(self.version));
        map.insert("action".to_owned(), Value::from("publish"));
        if let Some(org_id) = &self.organization_id {
            map.insert("organization_id".to_owned(), Value::from(org_id.trim()));
        }
        map.insert("project_id".to_owned(), Value::from(self.project_id.trim()));
        map.insert(
            "schema_version".to_owned(),
            Value::from(self.schema_version.trim()),
        );
        map.insert("unit_kind".to_owned(), Value::from(self.unit_kind.trim()));
        map.insert(
            "commit_sha".to_owned(),
            Value::from(self.commit_sha.trim().to_ascii_lowercase()),
        );
        map.insert(
            "tree_sha".to_owned(),
            Value::from(self.tree_sha.trim().to_ascii_lowercase()),
        );
        if let Some(pred) = &self.predecessor_sha {
            map.insert(
                "predecessor_sha".to_owned(),
                Value::from(pred.trim().to_ascii_lowercase()),
            );
        } else {
            map.insert("predecessor_sha".to_owned(), Value::Null);
        }
        map.insert("unit_key".to_owned(), Value::from(self.unit_key.trim()));
        map.insert(
            "producer_version".to_owned(),
            Value::from(self.producer_version.trim()),
        );
        map.insert(
            "layout_revision".to_owned(),
            Value::from(self.layout_revision.trim()),
        );
        map.insert(
            "content_digest".to_owned(),
            Value::from(self.content_digest.trim().to_ascii_lowercase()),
        );
        map.insert("payload".to_owned(), self.payload.clone());
        if let Some(completeness) = &self.completeness {
            map.insert("completeness".to_owned(), completeness.clone());
        }
        Value::Object(map)
    }
}

/// Wire status returned by an observation publication RPC on success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationPublishStatus {
    /// Unit was newly persisted by this request.
    Published,
    /// Identical unit was already persisted and accepted as an idempotent replay.
    AcceptedReplay,
}

/// Verified publication receipt returned by an observation publication RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationPublishReceipt {
    pub publish_status: ObservationPublishStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_class: Option<String>,
    pub organization_id: String,
    pub project_id: String,
    pub schema_version: String,
    pub unit_kind: String,
    pub commit_sha: String,
    pub tree_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_sha: Option<String>,
    pub unit_key: String,
    pub content_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_digest: Option<String>,
    pub payload_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

impl ObservationPublishReceipt {
    /// Parse a wire JSON response from an observation publication control RPC.
    pub fn from_control_response(raw: &Value) -> Result<Self, DactylError> {
        let obj = raw.as_object().ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "invalid_observation_receipt",
                "observation publish response must be a JSON object",
            )
        })?;
        let status_str = obj
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_receipt("observation publish response missing status"))?;
        if status_str != "ok" {
            return Err(invalid_receipt(
                "observation publish response status is not 'ok'",
            ));
        }
        let outcome_str = obj
            .get("outcome")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_receipt("observation publish response missing outcome"))?;
        let publish_status = match outcome_str {
            "published" => ObservationPublishStatus::Published,
            "duplicate_idempotent" | "accepted_replay" | "replayed" => {
                ObservationPublishStatus::AcceptedReplay
            }
            _ => {
                return Err(invalid_receipt(
                    "observation publish response returned unrecognized outcome",
                ));
            }
        };

        let receipt = Self {
            publish_status,
            trust_class: obj
                .get("trust_class")
                .and_then(Value::as_str)
                .map(str::to_owned),
            organization_id: required_string_field(obj, "organization_id")?,
            project_id: required_string_field(obj, "project_id")?,
            schema_version: required_string_field(obj, "schema_version")?,
            unit_kind: required_string_field(obj, "unit_kind")?,
            commit_sha: required_string_field(obj, "commit_sha")?.to_ascii_lowercase(),
            tree_sha: required_string_field(obj, "tree_sha")?.to_ascii_lowercase(),
            predecessor_sha: optional_nullable_string_field(obj, "predecessor_sha")?
                .map(|s| s.to_ascii_lowercase()),
            unit_key: required_string_field(obj, "unit_key")?,
            content_digest: required_string_field(obj, "content_digest")?.to_ascii_lowercase(),
            canonical_digest: optional_nullable_string_field(obj, "canonical_digest")?
                .map(|s| s.to_ascii_lowercase()),
            payload_bytes: obj
                .get("payload_bytes")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_receipt("observation receipt missing payload_bytes"))?,
            published_at: optional_nullable_string_field(obj, "published_at")?,
        };
        Ok(receipt)
    }

    /// Strictly verify that the returned receipt matches the requested subject,
    /// revision identity, unit key, schema version, and content digest.
    pub fn validate_against_request(
        &self,
        req: &ObservationUnitRequest,
    ) -> Result<(), DactylError> {
        let req_commit = req.commit_sha.trim().to_ascii_lowercase();
        let req_tree = req.tree_sha.trim().to_ascii_lowercase();
        let req_pred = req
            .predecessor_sha
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase());
        let req_digest = req.content_digest.trim().to_ascii_lowercase();

        if let Some(req_org) = req.organization_id.as_deref() {
            if self.organization_id != req_org.trim() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "observation publish receipt organization_id does not match request",
                ));
            }
        }
        if self.project_id != req.project_id.trim()
            || self.schema_version != req.schema_version.trim()
            || self.unit_kind != req.unit_kind.trim()
            || self.commit_sha != req_commit
            || self.tree_sha != req_tree
            || self.predecessor_sha != req_pred
            || self.unit_key != req.unit_key.trim()
            || self.content_digest != req_digest
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "observation publish receipt subject or digest does not match request",
            ));
        }
        if let Some(canon) = self.canonical_digest.as_deref() {
            validate_sha256_digest(canon, "canonical_digest").map_err(|_| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "observation publish receipt returned malformed canonical_digest",
                )
            })?;
        }
        if self.payload_bytes == 0 || self.payload_bytes as usize > MAX_OBSERVATION_PAYLOAD_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "observation publish receipt reported out-of-bounds payload_bytes",
            ));
        }
        Ok(())
    }
}

/// Complete typed disposition for a revision-bound observation publication
/// attempt (`DecapodLabs/dactyl#193`).
///
/// Explicitly separates newly persisted writes, accepted idempotent replays,
/// revision/generation conflicts, authorization/contract denials, provably
/// safe-to-retry pre-dispatch failures, service unavailability, and uncertain
/// (`Unknown`) post-send effects. Unknown outcomes are never converted into
/// success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationPublishDisposition {
    Published(ObservationPublishReceipt),
    AcceptedReplay(ObservationPublishReceipt),
    Conflict {
        code: String,
        detail: String,
        provenance: Option<EffectProvenance>,
    },
    Denied {
        code: String,
        detail: String,
        provenance: Option<EffectProvenance>,
    },
    Retryable {
        code: String,
        retry_after_seconds: Option<u64>,
        detail: String,
        provenance: Option<EffectProvenance>,
    },
    Unavailable {
        code: String,
        retry_after_seconds: Option<u64>,
        detail: String,
        provenance: Option<EffectProvenance>,
    },
    Unknown {
        code: String,
        attempt_id: String,
        request_digest: String,
        detail: String,
        provenance: Option<EffectProvenance>,
    },
}

impl ObservationPublishDisposition {
    /// Returns the verified receipt when the server confirmed either a fresh
    /// publication or an accepted idempotent replay.
    pub fn receipt(&self) -> Option<&ObservationPublishReceipt> {
        match self {
            Self::Published(r) | Self::AcceptedReplay(r) => Some(r),
            _ => None,
        }
    }

    /// True only when the server confirmed persisted state matching the request.
    pub fn is_confirmed(&self) -> bool {
        matches!(self, Self::Published(_) | Self::AcceptedReplay(_))
    }

    /// True when the transport outcome is uncertain and requires independent
    /// server readback before deciding whether the unit persisted.
    pub fn requires_readback_reconciliation(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    /// Machine-readable disposition tag for audit/receipt persistence.
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Published(_) => "published",
            Self::AcceptedReplay(_) => "accepted_replay",
            Self::Conflict { .. } => "conflict",
            Self::Denied { .. } => "denied",
            Self::Retryable { .. } => "retryable",
            Self::Unavailable { .. } => "unavailable",
            Self::Unknown { .. } => "unknown",
        }
    }
}

/// Classify a failed observation publication transport error into an exact
/// [`ObservationPublishDisposition`] using Dactyl's `#183` operational
/// disposition and physical mutation-outcome rules.
pub fn classify_observation_publish_error(
    error: &DactylError,
    attempt: &OperationAttempt,
    metadata: Option<&CloudResponseMetadata>,
) -> ObservationPublishDisposition {
    let disposition =
        error.operational_disposition_with_context(OperationKind::Write, Some(attempt), metadata);
    let provenance = metadata.and_then(|m| m.provenance().cloned());
    let code = disposition
        .code()
        .or_else(|| error.adapter_code())
        .unwrap_or("observation_publish_error")
        .to_owned();
    let detail = error.to_string();
    let retry_after_seconds = disposition.retry_after_seconds();

    // Any uncertain post-send outcome or protocol/integrity failure stays
    // fail-closed Unknown before falling into generic DeniedOrCapacityLimited
    // so callers always reconcile via independent readback.
    if code == "outcome_unknown"
        || code == "outcome_integrity_failed"
        || code == "invalid_observation_receipt"
        || disposition.outcome_class() == ServiceOutcomeClass::UncertainOutcome
        || disposition.mutation_outcome() == Some(MutationOutcome::Uncertain)
    {
        return ObservationPublishDisposition::Unknown {
            code,
            attempt_id: attempt.attempt_id().to_owned(),
            request_digest: attempt.request_digest().unwrap_or_default().to_owned(),
            detail,
            provenance,
        };
    }

    // Conflict codes take precedence when the server explicitly refused due to
    // immutability/generation/base ordering.
    let is_conflict_code = matches!(
        code.as_str(),
        "projection_conflict"
            | "projection_base_missing"
            | "projection_generation_mismatch"
            | "revision_conflict"
            | "version_conflict"
            | "prestate_conflict"
            | "row_conflict"
    );
    if is_conflict_code
        || disposition.outcome_class() == ServiceOutcomeClass::StaleStateRequiresFreshRead
        || matches!(
            disposition.error_kind(),
            Some(AdapterErrorKind::Conflict | AdapterErrorKind::VersionConflict)
        )
    {
        return ObservationPublishDisposition::Conflict {
            code,
            detail,
            provenance,
        };
    }

    // Permanent denials, auth/scope revocations, quota/payload refusals, and
    // unsupported capability/invalid input never become Retryable or Unknown.
    let is_denied_code = matches!(
        code.as_str(),
        "authorization_denied"
            | "authentication_required"
            | "invalid_token"
            | "invalid_dpop_proof"
            | "contributor_seat_required"
            | "unauthorized_structural_payload"
            | "invalid_request"
            | "commit_sha_mismatch"
            | "tree_sha_mismatch"
            | "payload_too_large"
            | "quota_exceeded"
            | "unsupported_rpc"
            | "unsupported_schema"
            | "capability_unsupported"
    );
    if is_denied_code
        || disposition.outcome_class() == ServiceOutcomeClass::DeniedOrCapacityLimited
        || matches!(
            disposition.error_kind(),
            Some(
                AdapterErrorKind::Authentication
                    | AdapterErrorKind::Authorization
                    | AdapterErrorKind::Quota
                    | AdapterErrorKind::Capability
                    | AdapterErrorKind::InvalidOperation
                    | AdapterErrorKind::Value
                    | AdapterErrorKind::ReadOnly
            )
        )
    {
        return ObservationPublishDisposition::Denied {
            code,
            detail,
            provenance,
        };
    }

    // Transient failures that are provably NotAttempted / RolledBack before
    // remote commit are split into Retryable vs Unavailable.
    if disposition.outcome_class() == ServiceOutcomeClass::TransientUnavailable {
        if disposition.action() == OperationalAction::Retry
            && matches!(
                disposition.mutation_outcome(),
                Some(MutationOutcome::NotAttempted | MutationOutcome::RolledBack)
            )
        {
            if matches!(
                disposition.error_kind(),
                Some(AdapterErrorKind::Unavailable)
            ) || code == "service_unavailable"
            {
                return ObservationPublishDisposition::Unavailable {
                    code,
                    retry_after_seconds,
                    detail,
                    provenance,
                };
            }
            return ObservationPublishDisposition::Retryable {
                code,
                retry_after_seconds,
                detail,
                provenance,
            };
        }
        if disposition.failure_origin() == FailureOrigin::LocalBudget
            || matches!(
                disposition.mutation_outcome(),
                Some(MutationOutcome::NotAttempted)
            )
        {
            return ObservationPublishDisposition::Unavailable {
                code,
                retry_after_seconds,
                detail,
                provenance,
            };
        }
    }

    // Fail-closed default for writes with unverified commit status.
    ObservationPublishDisposition::Unknown {
        code,
        attempt_id: attempt.attempt_id().to_owned(),
        request_digest: attempt.request_digest().unwrap_or_default().to_owned(),
        detail,
        provenance,
    }
}

/// Strictly read-only query for independent persisted observation readback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ObservationReadQuery {
    /// Read the latest persisted overview, pinned unit inventory, and bounded
    /// revision history page (with optional keyset cursor continuation).
    Latest {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        organization_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revisions_cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revisions_limit: Option<u32>,
    },
    /// Read a single immutable observation unit pinned to exact commit and
    /// optional expected tree identity.
    Unit {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        organization_id: Option<String>,
        unit_kind: String,
        commit_sha: String,
        unit_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_tree_sha: Option<String>,
    },
}

impl ObservationReadQuery {
    /// Validate query scope, bounds, and exact revision identifiers locally.
    pub fn validate(&self) -> Result<(), DactylError> {
        match self {
            Self::Latest {
                project_id,
                organization_id,
                revisions_cursor,
                revisions_limit,
            } => {
                validate_scope_id(project_id, "project_id")?;
                if let Some(org_id) = organization_id.as_deref() {
                    validate_scope_id(org_id, "organization_id")?;
                }
                if let Some(cursor) = revisions_cursor.as_deref() {
                    validate_bounded_token(cursor, 1, 256, "revisions_cursor")?;
                }
                if let Some(limit) = revisions_limit {
                    if *limit == 0 || *limit > MAX_OBSERVATION_REVISIONS_PAGE {
                        return Err(preflight_invalid(
                            "revisions_limit must be between 1 and MAX_OBSERVATION_REVISIONS_PAGE",
                        ));
                    }
                }
                Ok(())
            }
            Self::Unit {
                project_id,
                organization_id,
                unit_kind,
                commit_sha,
                unit_key,
                expected_tree_sha,
            } => {
                validate_scope_id(project_id, "project_id")?;
                if let Some(org_id) = organization_id.as_deref() {
                    validate_scope_id(org_id, "organization_id")?;
                }
                validate_bounded_token(unit_kind, 1, MAX_OBSERVATION_UNIT_KIND_BYTES, "unit_kind")?;
                validate_git_sha40(commit_sha, "commit_sha")?;
                validate_bounded_token(unit_key, 1, MAX_OBSERVATION_UNIT_KEY_BYTES, "unit_key")?;
                if let Some(tree) = expected_tree_sha.as_deref() {
                    validate_git_sha40(tree, "expected_tree_sha")?;
                }
                Ok(())
            }
        }
    }

    /// Build the canonical control-RPC JSON body for readback.
    pub fn to_control_body(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "version".to_owned(),
            Value::from(OBSERVATION_TRANSPORT_CONTRACT_VERSION),
        );
        match self {
            Self::Latest {
                project_id,
                organization_id,
                revisions_cursor,
                revisions_limit,
            } => {
                map.insert("action".to_owned(), Value::from("latest"));
                map.insert("project_id".to_owned(), Value::from(project_id.trim()));
                if let Some(org_id) = organization_id {
                    map.insert("organization_id".to_owned(), Value::from(org_id.trim()));
                }
                if let Some(cursor) = revisions_cursor {
                    map.insert("revisions_cursor".to_owned(), Value::from(cursor.trim()));
                }
                if let Some(limit) = revisions_limit {
                    map.insert("revisions_limit".to_owned(), Value::from(*limit));
                }
            }
            Self::Unit {
                project_id,
                organization_id,
                unit_kind,
                commit_sha,
                unit_key,
                expected_tree_sha,
            } => {
                map.insert("action".to_owned(), Value::from("unit"));
                map.insert("project_id".to_owned(), Value::from(project_id.trim()));
                if let Some(org_id) = organization_id {
                    map.insert("organization_id".to_owned(), Value::from(org_id.trim()));
                }
                map.insert("unit_kind".to_owned(), Value::from(unit_kind.trim()));
                map.insert(
                    "commit_sha".to_owned(),
                    Value::from(commit_sha.trim().to_ascii_lowercase()),
                );
                map.insert("unit_key".to_owned(), Value::from(unit_key.trim()));
                if let Some(tree) = expected_tree_sha {
                    map.insert(
                        "expected_tree_sha".to_owned(),
                        Value::from(tree.trim().to_ascii_lowercase()),
                    );
                }
            }
        }
        Value::Object(map)
    }
}

/// Summary entry for a persisted unit pinned to the latest revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationUnitSummary {
    pub unit_kind: String,
    pub commit_sha: String,
    pub tree_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_sha: Option<String>,
    pub unit_key: String,
    pub content_digest: String,
    pub payload_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

/// Summary entry for an available persisted revision overview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationRevisionSummary {
    pub commit_sha: String,
    pub tree_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_sha: Option<String>,
    pub content_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

/// Persisted `latest` observation readback response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationLatestReadback {
    pub status: String,
    pub schema_version: String,
    pub organization_id: String,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overview: Option<Value>,
    #[serde(default)]
    pub available_units: Vec<ObservationUnitSummary>,
    #[serde(default)]
    pub available_revisions: Vec<ObservationRevisionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revisions_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_revisions_cursor: Option<String>,
    #[serde(default)]
    pub revisions_truncated: bool,
}

/// Persisted single-unit observation readback response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationUnitReadback {
    pub status: String,
    pub schema_version: String,
    pub organization_id: String,
    pub project_id: String,
    pub unit_kind: String,
    pub commit_sha: String,
    pub tree_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_sha: Option<String>,
    pub unit_key: String,
    pub content_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<Value>,
    pub payload: Value,
}

impl ObservationUnitReadback {
    /// Independently verify that the persisted unit readback matches the
    /// exact subject identity, revision, tree, unit key, and content digest
    /// of a publication request or receipt.
    pub fn verify_matches_request(&self, req: &ObservationUnitRequest) -> Result<(), DactylError> {
        let req_commit = req.commit_sha.trim().to_ascii_lowercase();
        let req_tree = req.tree_sha.trim().to_ascii_lowercase();
        let req_pred = req
            .predecessor_sha
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase());
        let req_digest = req.content_digest.trim().to_ascii_lowercase();

        if let Some(req_org) = req.organization_id.as_deref() {
            if self.organization_id != req_org.trim() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "persisted observation unit readback organization_id does not match request",
                ));
            }
        }
        if self.status != "ok"
            || self.project_id != req.project_id.trim()
            || self.schema_version != req.schema_version.trim()
            || self.unit_kind != req.unit_kind.trim()
            || self.commit_sha.to_ascii_lowercase() != req_commit
            || self.tree_sha.to_ascii_lowercase() != req_tree
            || self.predecessor_sha.as_deref().map(str::to_ascii_lowercase) != req_pred
            || self.unit_key != req.unit_key.trim()
            || self.content_digest.to_ascii_lowercase() != req_digest
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "persisted observation unit readback does not match requested subject or digest",
            ));
        }
        let actual_payload_digest =
            compute_observation_payload_digest(&self.payload).map_err(|_| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "persisted observation unit readback payload is not a valid JSON object",
                )
            })?;
        if !actual_payload_digest.eq_ignore_ascii_case(&self.content_digest) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "persisted observation unit readback payload disagrees with content_digest",
            ));
        }
        Ok(())
    }

    /// Independently verify that the persisted unit readback matches a
    /// previously returned publication receipt.
    pub fn verify_matches_receipt(
        &self,
        receipt: &ObservationPublishReceipt,
    ) -> Result<(), DactylError> {
        if self.status != "ok"
            || self.organization_id != receipt.organization_id
            || self.project_id != receipt.project_id
            || self.schema_version != receipt.schema_version
            || self.unit_kind != receipt.unit_kind
            || !self.commit_sha.eq_ignore_ascii_case(&receipt.commit_sha)
            || !self.tree_sha.eq_ignore_ascii_case(&receipt.tree_sha)
            || self.predecessor_sha.as_deref().map(str::to_ascii_lowercase)
                != receipt
                    .predecessor_sha
                    .as_deref()
                    .map(str::to_ascii_lowercase)
            || self.unit_key != receipt.unit_key
            || !self
                .content_digest
                .eq_ignore_ascii_case(&receipt.content_digest)
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "persisted observation unit readback does not match publication receipt",
            ));
        }
        let actual_payload_digest =
            compute_observation_payload_digest(&self.payload).map_err(|_| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "persisted observation unit readback payload is not a valid JSON object",
                )
            })?;
        if !actual_payload_digest.eq_ignore_ascii_case(&self.content_digest) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "persisted observation unit readback payload disagrees with content_digest",
            ));
        }
        Ok(())
    }
}

/// Union result returned by [`crate::CloudConnector::read_observation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationReadback {
    Latest(ObservationLatestReadback),
    Unit(ObservationUnitReadback),
}

impl ObservationReadback {
    /// Parse and validate a control-RPC response against the originating read query.
    pub fn from_control_response(
        query: &ObservationReadQuery,
        raw: Value,
    ) -> Result<Self, DactylError> {
        match query {
            ObservationReadQuery::Latest {
                project_id,
                organization_id,
                revisions_cursor,
                ..
            } => {
                let parsed: ObservationLatestReadback = serde_json::from_value(raw)
                    .map_err(|_| invalid_receipt("invalid latest observation readback response"))?;
                if parsed.status != "ok" && parsed.status != "not_published" {
                    return Err(invalid_receipt(
                        "unexpected status in latest observation readback",
                    ));
                }
                if parsed.project_id.trim() != project_id.trim() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "latest observation readback project_id does not match query",
                    ));
                }
                if let Some(expected_org) = organization_id.as_deref() {
                    if parsed.organization_id.trim() != expected_org.trim() {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::Corrupt,
                            "outcome_integrity_failed",
                            "latest observation readback organization_id does not match query",
                        ));
                    }
                }
                if let Some(total) = parsed.revisions_total {
                    let returned = parsed.available_revisions.len() as u64;
                    if returned > total
                        || (revisions_cursor.is_none()
                            && returned < total
                            && !parsed.revisions_truncated)
                    {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::Corrupt,
                            "outcome_integrity_failed",
                            "latest observation readback revisions_total denominator disagrees with available_revisions/revisions_truncated",
                        ));
                    }
                }
                if parsed.next_revisions_cursor.is_some() && !parsed.revisions_truncated {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "latest observation readback supplied next_revisions_cursor while revisions_truncated=false",
                    ));
                }
                if parsed.status == "ok" {
                    if parsed.schema_version.trim().is_empty() {
                        return Err(invalid_receipt(
                            "ok latest observation readback missing schema_version",
                        ));
                    }
                    if let Some(commit) = parsed.commit_sha.as_deref() {
                        validate_git_sha40(commit, "commit_sha")
                            .map_err(|_| invalid_receipt("invalid commit_sha in readback"))?;
                    } else {
                        return Err(invalid_receipt(
                            "ok latest observation readback missing commit_sha",
                        ));
                    }
                    if let Some(tree) = parsed.tree_sha.as_deref() {
                        validate_git_sha40(tree, "tree_sha")
                            .map_err(|_| invalid_receipt("invalid tree_sha in readback"))?;
                    } else {
                        return Err(invalid_receipt(
                            "ok latest observation readback missing tree_sha",
                        ));
                    }
                    if let Some(digest) = parsed.content_digest.as_deref() {
                        validate_sha256_digest(digest, "content_digest")
                            .map_err(|_| invalid_receipt("invalid content_digest in readback"))?;
                    }
                    for rev in &parsed.available_revisions {
                        validate_git_sha40(&rev.commit_sha, "available_revisions.commit_sha")
                            .map_err(|_| {
                                invalid_receipt("invalid commit_sha in available_revisions")
                            })?;
                        validate_git_sha40(&rev.tree_sha, "available_revisions.tree_sha").map_err(
                            |_| invalid_receipt("invalid tree_sha in available_revisions"),
                        )?;
                        validate_sha256_digest(
                            &rev.content_digest,
                            "available_revisions.content_digest",
                        )
                        .map_err(|_| {
                            invalid_receipt("invalid content_digest in available_revisions")
                        })?;
                    }
                    for unit in &parsed.available_units {
                        if unit.unit_key.trim().is_empty() || unit.unit_kind.trim().is_empty() {
                            return Err(invalid_receipt(
                                "empty unit_key or unit_kind in available_units",
                            ));
                        }
                        validate_sha256_digest(
                            &unit.content_digest,
                            "available_units.content_digest",
                        )
                        .map_err(|_| {
                            invalid_receipt("invalid content_digest in available_units")
                        })?;
                    }
                }
                Ok(Self::Latest(parsed))
            }
            ObservationReadQuery::Unit {
                project_id,
                organization_id,
                unit_kind,
                commit_sha,
                unit_key,
                expected_tree_sha,
            } => {
                let parsed: ObservationUnitReadback = serde_json::from_value(raw)
                    .map_err(|_| invalid_receipt("invalid unit observation readback response"))?;
                if parsed.status != "ok"
                    || parsed.project_id.trim() != project_id.trim()
                    || parsed.schema_version.trim().is_empty()
                    || parsed.unit_kind != unit_kind.trim()
                    || !parsed.commit_sha.eq_ignore_ascii_case(commit_sha.trim())
                    || parsed.unit_key != unit_key.trim()
                {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "unit observation readback subject does not match query",
                    ));
                }
                if let Some(expected_org) = organization_id.as_deref() {
                    if parsed.organization_id.trim() != expected_org.trim() {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::Corrupt,
                            "outcome_integrity_failed",
                            "unit observation readback organization_id does not match query",
                        ));
                    }
                }
                validate_git_sha40(&parsed.tree_sha, "tree_sha").map_err(|_| {
                    DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "unit observation readback returned malformed tree_sha",
                    )
                })?;
                if let Some(expected_tree) = expected_tree_sha.as_deref() {
                    if !parsed.tree_sha.eq_ignore_ascii_case(expected_tree.trim()) {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::Corrupt,
                            "outcome_integrity_failed",
                            "unit observation readback tree_sha does not match expected_tree_sha",
                        ));
                    }
                }
                validate_sha256_digest(&parsed.content_digest, "content_digest").map_err(|_| {
                    DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "unit observation readback returned malformed content_digest",
                    )
                })?;
                let actual_payload_digest = compute_observation_payload_digest(&parsed.payload)
                    .map_err(|_| {
                        DactylError::adapter_with_code(
                            AdapterErrorKind::Corrupt,
                            "outcome_integrity_failed",
                            "unit observation readback payload is not a valid JSON object",
                        )
                    })?;
                if !actual_payload_digest.eq_ignore_ascii_case(&parsed.content_digest) {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "unit observation readback payload disagrees with content_digest",
                    ));
                }
                Ok(Self::Unit(parsed))
            }
        }
    }
}

fn preflight_invalid(message: impl Into<String>) -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::InvalidOperation,
        "invalid_request",
        message,
    )
}

fn invalid_receipt(message: &'static str) -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Protocol,
        "invalid_observation_receipt",
        message,
    )
}

fn validate_scope_id(value: &str, field: &str) -> Result<(), DactylError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_OBSERVATION_SCOPE_BYTES
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(preflight_invalid(format!(
            "observation field '{field}' must be 1..={MAX_OBSERVATION_SCOPE_BYTES} printable bytes"
        )));
    }
    Ok(())
}

fn validate_bounded_token(
    value: &str,
    min: usize,
    max: usize,
    field: &str,
) -> Result<(), DactylError> {
    let trimmed = value.trim();
    if trimmed.len() < min
        || trimmed.len() > max
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(preflight_invalid(format!(
            "observation field '{field}' must be {min}..={max} non-whitespace ASCII bytes"
        )));
    }
    Ok(())
}

fn validate_bounded_non_empty(value: &str, max: usize, field: &str) -> Result<(), DactylError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(preflight_invalid(format!(
            "observation field '{field}' must be 1..={max} printable bytes"
        )));
    }
    Ok(())
}

fn is_hex_sha40(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_git_sha40(value: &str, field: &str) -> Result<(), DactylError> {
    let trimmed = value.trim();
    if !is_hex_sha40(trimmed) {
        return Err(preflight_invalid(format!(
            "observation field '{field}' must be a 40-character hexadecimal Git SHA"
        )));
    }
    Ok(())
}

fn validate_sha256_digest(value: &str, field: &str) -> Result<(), DactylError> {
    let trimmed = value.trim();
    let hex = trimmed.strip_prefix("sha256:").ok_or_else(|| {
        preflight_invalid(format!(
            "observation field '{field}' must have 'sha256:<64-hex>' format"
        ))
    })?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(preflight_invalid(format!(
            "observation field '{field}' must have 'sha256:<64-hex>' format"
        )));
    }
    Ok(())
}

fn required_string_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<String, DactylError> {
    let value = obj
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "invalid_observation_receipt",
                format!("observation receipt missing string field '{field}'"),
            )
        })?;
    Ok(value.to_owned())
}

fn optional_nullable_string_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Option<String>, DactylError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Some(_) => Err(DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "invalid_observation_receipt",
            format!("observation receipt field '{field}' must be string or null"),
        )),
    }
}
