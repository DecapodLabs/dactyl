//! Versioned, append-only action receipt envelopes, deterministic digests,
//! hash-chain verification, and bounded cursor streaming types (`#163`).
//!
//! Dactyl transports and persists domain-agnostic action receipt envelopes
//! across Local SQLite and Cloud HTTP/RPC without acting as a policy engine,
//! execution scheduler, or attestation authority. Callers own admission policy,
//! proof verification, and retry decisions; Dactyl preserves exact identity,
//! request digests, terminal vs. uncertain status distinctions, monotonic
//! per-stream ordering, and hash-chain integrity.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::budget::ensure_json_depth;
use crate::error::{AdapterErrorKind, DactylError};
use crate::receipt_numeric_v2::{
    encode_receipt_numeric_payload_v2, validate_receipt_numeric_profile_v2,
    MAX_EXACT_NUMERIC_RECEIPT_WIRE_BYTES,
};

/// Current version of the action receipt envelope contract.
pub const ACTION_RECEIPT_ENVELOPE_VERSION: u32 = 1;

/// Receipt schema for an explicitly selected exact numeric payload.
pub const EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION: u32 = 2;

/// Genesis predecessor hash for sequence `1` of any action receipt stream.
pub const GENESIS_RECEIPT_CHAIN_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum serialized UTF-8 JSON byte size for a single receipt `payload`.
pub const MAX_ACTION_RECEIPT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum number of causal parent references permitted on a single receipt.
pub const MAX_ACTION_RECEIPT_CAUSAL_PARENTS: usize = 32;

/// Maximum number of receipt envelopes returned in a single stream page.
pub const MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS: usize = 256;

/// Maximum total serialized byte budget for a single stream page.
pub const MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES: usize = 256 * 1024;

const MAX_RECEIPT_IDENTIFIER_BYTES: usize = 256;
const MAX_ATTEMPT_ID_BYTES: usize = 128;

/// Truthful lifecycle/terminal status carried by an action receipt envelope.
///
/// Dactyl transports and persists this status verbatim without inferring
/// admission or converting uncertain/non-terminal outcomes into [`Self::Completed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionReceiptStatus {
    Admitted,
    Started,
    Completed,
    Failed,
    Denied,
    TimedOut,
    Interrupted,
    OutcomeUnknown,
}

impl ActionReceiptStatus {
    /// Canonical snake_case wire and storage representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Started => "started",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::TimedOut => "timed_out",
            Self::Interrupted => "interrupted",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }

    /// Parse a canonical snake_case status string.
    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "admitted" => Some(Self::Admitted),
            "started" => Some(Self::Started),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "denied" => Some(Self::Denied),
            "timed_out" => Some(Self::TimedOut),
            "interrupted" => Some(Self::Interrupted),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            _ => None,
        }
    }

    /// Returns `true` when the attempt reached a terminal execution boundary.
    ///
    /// Note that [`Self::TimedOut`] and [`Self::Interrupted`] terminate an
    /// attempt while leaving the external effect uncertain
    /// ([`Self::is_uncertain`] is also `true`). [`Self::Admitted`],
    /// [`Self::Started`], and [`Self::OutcomeUnknown`] are never terminal.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Denied | Self::TimedOut | Self::Interrupted
        )
    }

    /// Returns `true` when the underlying external effect is uncertain and MUST
    /// NEVER be treated as [`Self::Completed`] without independent reconciliation.
    pub const fn is_uncertain(self) -> bool {
        matches!(
            self,
            Self::TimedOut | Self::Interrupted | Self::OutcomeUnknown
        )
    }

    /// Returns `true` only when the receipt explicitly records [`Self::Completed`].
    pub const fn is_confirmed_completed(self) -> bool {
        matches!(self, Self::Completed)
    }
}

/// Caller-supplied request to durably append one versioned action receipt to a stream.
///
/// The `(stream_id, action_nonce, attempt_id)` triple acts as the deterministic
/// idempotency key. Replaying the exact same request (identical [`Self::request_digest`])
/// returns [`ActionReceiptAppendOutcome::DuplicateIdempotent`]; replaying the
/// same key with any mutated field fails closed with
/// `AdapterErrorKind::IdempotencyConflict` (`idempotency_conflict`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionReceiptAppendRequest {
    pub schema_version: u32,
    pub stream_id: String,
    pub action_nonce: String,
    pub attempt_id: String,
    pub source_custody: String,
    pub policy_decision_ref: String,
    pub input_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_digest: Option<String>,
    pub status: ActionReceiptStatus,
    #[serde(default)]
    pub causal_parents: Vec<String>,
    pub timestamp_basis: String,
    pub producer_identity: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_custody_generation: Option<u64>,
}

impl ActionReceiptAppendRequest {
    /// Convert a legacy request's payload to the explicitly typed receipt profile.
    pub fn into_exact_numeric_profile(mut self) -> Result<Self, DactylError> {
        if self.schema_version != ACTION_RECEIPT_ENVELOPE_VERSION {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "receipt_schema_mismatch",
                "exact numeric profile selection requires a legacy source request",
            ));
        }
        self.payload =
            encode_receipt_numeric_payload_v2(&self.payload).map_err(mark_receipt_preflight)?;
        self.schema_version = EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION;
        self.validate()?;
        Ok(self)
    }

    /// Validate envelope version, required identity fields, causal parent bounds,
    /// JSON nesting depth, and payload size before storage or wire dispatch.
    pub fn validate(&self) -> Result<(), DactylError> {
        if !receipt_payload_matches_profile(self.schema_version, &self.payload) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "receipt_schema_mismatch",
                format!(
                    "local preflight: unsupported action receipt schema_version {}",
                    self.schema_version
                ),
            ));
        }

        validate_receipt_field("stream_id", &self.stream_id, MAX_RECEIPT_IDENTIFIER_BYTES)?;
        validate_receipt_field(
            "action_nonce",
            &self.action_nonce,
            MAX_RECEIPT_IDENTIFIER_BYTES,
        )?;
        validate_attempt_token("attempt_id", &self.attempt_id)?;
        validate_receipt_field(
            "source_custody",
            &self.source_custody,
            MAX_RECEIPT_IDENTIFIER_BYTES,
        )?;
        validate_receipt_field(
            "policy_decision_ref",
            &self.policy_decision_ref,
            MAX_RECEIPT_IDENTIFIER_BYTES,
        )?;
        validate_receipt_field(
            "input_digest",
            &self.input_digest,
            MAX_RECEIPT_IDENTIFIER_BYTES,
        )?;
        if let Some(effect_digest) = self.effect_digest.as_deref() {
            validate_receipt_field("effect_digest", effect_digest, MAX_RECEIPT_IDENTIFIER_BYTES)?;
        }
        if self.causal_parents.len() > MAX_ACTION_RECEIPT_CAUSAL_PARENTS {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "receipt_payload_too_large",
                format!(
                    "local preflight: action receipt causal_parents count {} exceeds limit {}",
                    self.causal_parents.len(),
                    MAX_ACTION_RECEIPT_CAUSAL_PARENTS
                ),
            ));
        }
        for parent in &self.causal_parents {
            validate_receipt_field("causal_parents[]", parent, MAX_RECEIPT_IDENTIFIER_BYTES)?;
        }
        validate_receipt_field(
            "timestamp_basis",
            &self.timestamp_basis,
            MAX_RECEIPT_IDENTIFIER_BYTES,
        )?;
        validate_receipt_field(
            "producer_identity",
            &self.producer_identity,
            MAX_RECEIPT_IDENTIFIER_BYTES,
        )?;

        ensure_json_depth(&self.payload).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "receipt_payload_too_large",
                "local preflight: action receipt payload exceeds JSON nesting limit",
            )
        })?;
        let payload_bytes = serde_json::to_vec(&self.payload).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "invalid_request",
                "local preflight: failed to serialize action receipt payload",
            )
        })?;
        let payload_limit = if self.schema_version == EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION {
            MAX_EXACT_NUMERIC_RECEIPT_WIRE_BYTES
        } else {
            MAX_ACTION_RECEIPT_PAYLOAD_BYTES
        };
        if payload_bytes.len() > payload_limit {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "receipt_payload_too_large",
                format!(
                    "local preflight: action receipt payload {} bytes exceeds limit {} bytes",
                    payload_bytes.len(),
                    payload_limit
                ),
            ));
        }
        if self.schema_version == EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION {
            validate_receipt_numeric_profile_v2(&self.payload).map_err(mark_receipt_preflight)?;
        }
        Ok(())
    }

    /// Compute the deterministic canonical SHA-256 digest (`sha256:<64-hex>`)
    /// committing to every field of this append request.
    ///
    /// JSON object keys inside `payload` are canonicalized in lexicographical
    /// order so equivalent JSON objects yield identical digests regardless of
    /// insertion order.
    pub fn request_digest(&self) -> Result<String, DactylError> {
        self.validate()?;
        let canonical_value = serde_json::json!({
            "schema_version": self.schema_version,
            "stream_id": self.stream_id,
            "action_nonce": self.action_nonce,
            "attempt_id": self.attempt_id,
            "source_custody": self.source_custody,
            "policy_decision_ref": self.policy_decision_ref,
            "input_digest": self.input_digest,
            "effect_digest": self.effect_digest,
            "status": self.status,
            "causal_parents": self.causal_parents,
            "timestamp_basis": self.timestamp_basis,
            "producer_identity": self.producer_identity,
            "payload": self.payload,
            "expected_custody_generation": self.expected_custody_generation,
        });
        let mut canonical = String::new();
        write_canonical_json(&canonical_value, &mut canonical)?;
        Ok(sha256_prefixed(canonical.as_bytes()))
    }
}

fn supported_receipt_version(version: u32) -> bool {
    matches!(
        version,
        ACTION_RECEIPT_ENVELOPE_VERSION | EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
    )
}

fn receipt_payload_matches_profile(schema: u32, payload: &serde_json::Value) -> bool {
    supported_receipt_version(schema)
        && (schema != EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
            || payload.get("version").and_then(serde_json::Value::as_u64) == Some(2))
}

#[cfg(any(feature = "sqlite", feature = "supabase"))]
pub(crate) fn require_receipt_profile(version: u32, supported: u32) -> Result<(), DactylError> {
    if !supported_receipt_version(version) || version > supported {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "receipt_schema_mismatch",
            format!(
                "action receipt schema_version {version} is incompatible with profile {supported}"
            ),
        ));
    }
    Ok(())
}

pub(crate) fn mark_receipt_preflight(error: DactylError) -> DactylError {
    match error {
        DactylError::Adapter {
            kind,
            code,
            message,
        } => DactylError::Adapter {
            kind,
            code,
            message: format!("local preflight: {message}"),
        },
        other => other,
    }
}

/// A persisted, sequence-assigned, hash-chained action receipt envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionReceiptEnvelope {
    pub schema_version: u32,
    pub stream_id: String,
    pub sequence: u64,
    pub action_nonce: String,
    pub attempt_id: String,
    pub source_custody: String,
    pub policy_decision_ref: String,
    pub input_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_digest: Option<String>,
    pub status: ActionReceiptStatus,
    #[serde(default)]
    pub causal_parents: Vec<String>,
    pub timestamp_basis: String,
    pub producer_identity: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_custody_generation: Option<u64>,
    pub request_digest: String,
    pub prev_chain_hash: String,
    pub envelope_digest: String,
}

impl ActionReceiptEnvelope {
    /// Extract the underlying request fields for deterministic digest verification.
    pub fn to_request(&self) -> ActionReceiptAppendRequest {
        ActionReceiptAppendRequest {
            schema_version: self.schema_version,
            stream_id: self.stream_id.clone(),
            action_nonce: self.action_nonce.clone(),
            attempt_id: self.attempt_id.clone(),
            source_custody: self.source_custody.clone(),
            policy_decision_ref: self.policy_decision_ref.clone(),
            input_digest: self.input_digest.clone(),
            effect_digest: self.effect_digest.clone(),
            status: self.status,
            causal_parents: self.causal_parents.clone(),
            timestamp_basis: self.timestamp_basis.clone(),
            producer_identity: self.producer_identity.clone(),
            payload: self.payload.clone(),
            expected_custody_generation: self.expected_custody_generation,
        }
    }

    /// Deterministically compute the chain-bound `envelope_digest` (`sha256:<64-hex>`).
    pub fn compute_envelope_digest(
        request_digest: &str,
        stream_id: &str,
        sequence: u64,
        prev_chain_hash: &str,
    ) -> String {
        Self::compute_profile_envelope_digest(
            ACTION_RECEIPT_ENVELOPE_VERSION,
            request_digest,
            stream_id,
            sequence,
            prev_chain_hash,
        )
    }

    fn compute_profile_envelope_digest(
        profile: u32,
        request_digest: &str,
        stream_id: &str,
        sequence: u64,
        prev_chain_hash: &str,
    ) -> String {
        let canonical_value = serde_json::json!({
            "envelope_version": profile,
            "prev_chain_hash": prev_chain_hash,
            "request_digest": request_digest,
            "sequence": sequence,
            "stream_id": stream_id,
        });
        let mut canonical = String::new();
        write_canonical_json(&canonical_value, &mut canonical)
            .expect("canonical envelope metadata serialization is infallible");
        sha256_prefixed(canonical.as_bytes())
    }

    /// Construct a verified envelope from a validated append request, assigned
    /// 1-based `sequence`, and `prev_chain_hash`.
    pub fn from_request(
        req: &ActionReceiptAppendRequest,
        sequence: u64,
        prev_chain_hash: &str,
    ) -> Result<Self, DactylError> {
        if sequence == 0 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                "action receipt sequence must be >= 1",
            ));
        }
        if sequence == 1 && prev_chain_hash != GENESIS_RECEIPT_CHAIN_HASH {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "sequence 1 action receipt must reference genesis prev_chain_hash",
            ));
        }
        validate_sha256_digest("prev_chain_hash", prev_chain_hash)?;
        let request_digest = req.request_digest()?;
        let envelope_digest = Self::compute_profile_envelope_digest(
            req.schema_version,
            &request_digest,
            &req.stream_id,
            sequence,
            prev_chain_hash,
        );
        Ok(Self {
            schema_version: req.schema_version,
            stream_id: req.stream_id.clone(),
            sequence,
            action_nonce: req.action_nonce.clone(),
            attempt_id: req.attempt_id.clone(),
            source_custody: req.source_custody.clone(),
            policy_decision_ref: req.policy_decision_ref.clone(),
            input_digest: req.input_digest.clone(),
            effect_digest: req.effect_digest.clone(),
            status: req.status,
            causal_parents: req.causal_parents.clone(),
            timestamp_basis: req.timestamp_basis.clone(),
            producer_identity: req.producer_identity.clone(),
            payload: req.payload.clone(),
            expected_custody_generation: req.expected_custody_generation,
            request_digest,
            prev_chain_hash: prev_chain_hash.to_owned(),
            envelope_digest,
        })
    }

    /// Verify envelope schema version, field invariants, `request_digest`,
    /// `prev_chain_hash` linkage against `expected_prev_chain_hash`, and
    /// `envelope_digest` integrity.
    pub fn verify_integrity(&self, expected_prev_chain_hash: &str) -> Result<(), DactylError> {
        if !receipt_payload_matches_profile(self.schema_version, &self.payload) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "receipt_schema_mismatch",
                format!(
                    "unsupported or inconsistent action receipt schema_version {}",
                    self.schema_version
                ),
            ));
        }
        if self.sequence == 0 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                "action receipt sequence must be >= 1",
            ));
        }
        validate_sha256_digest("prev_chain_hash", &self.prev_chain_hash)?;
        validate_sha256_digest("expected_prev_chain_hash", expected_prev_chain_hash)?;
        if self.sequence == 1
            && (expected_prev_chain_hash != GENESIS_RECEIPT_CHAIN_HASH
                || self.prev_chain_hash != GENESIS_RECEIPT_CHAIN_HASH)
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "sequence 1 action receipt does not link to genesis hash",
            ));
        }
        if self.prev_chain_hash != expected_prev_chain_hash {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                format!(
                    "action receipt chain break at sequence {} on stream {}",
                    self.sequence, self.stream_id
                ),
            ));
        }

        let recomputed_request_digest = self.to_request().request_digest()?;
        if self.request_digest != recomputed_request_digest {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                format!(
                    "action receipt request_digest mismatch at sequence {} on stream {}",
                    self.sequence, self.stream_id
                ),
            ));
        }
        let recomputed_envelope_digest = Self::compute_profile_envelope_digest(
            self.schema_version,
            &self.request_digest,
            &self.stream_id,
            self.sequence,
            &self.prev_chain_hash,
        );
        if self.envelope_digest != recomputed_envelope_digest {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                format!(
                    "action receipt envelope_digest mismatch at sequence {} on stream {}",
                    self.sequence, self.stream_id
                ),
            ));
        }
        Ok(())
    }

    /// Serialized JSON byte length used for bounded stream page backpressure.
    pub fn serialized_byte_len(&self) -> Result<usize, DactylError> {
        serde_json::to_vec(self)
            .map(|bytes| bytes.len())
            .map_err(|_| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Protocol,
                    "invalid_request",
                    "failed to measure serialized action receipt envelope size",
                )
            })
    }
}

/// Deterministic outcome of an idempotent [`crate::Connection::append_action_receipt`] call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", content = "envelope", rename_all = "snake_case")]
pub enum ActionReceiptAppendOutcome {
    Appended(ActionReceiptEnvelope),
    DuplicateIdempotent(ActionReceiptEnvelope),
}

impl ActionReceiptAppendOutcome {
    /// Borrow the persisted receipt envelope.
    pub fn envelope(&self) -> &ActionReceiptEnvelope {
        match self {
            Self::Appended(env) | Self::DuplicateIdempotent(env) => env,
        }
    }

    /// Returns `true` when this call matched an already-committed identical request.
    pub const fn is_duplicate(&self) -> bool {
        matches!(self, Self::DuplicateIdempotent(_))
    }

    /// Verify a backend/server append outcome strictly matches the submitted
    /// request and satisfies hash-chain & digest integrity.
    pub fn validate_against_request(
        &self,
        req: &ActionReceiptAppendRequest,
    ) -> Result<(), DactylError> {
        let expected_digest = req.request_digest()?;
        let env = self.envelope();
        if env.schema_version != req.schema_version {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "receipt_schema_mismatch",
                format!(
                    "server returned action receipt schema_version {}, expected {}",
                    env.schema_version, req.schema_version
                ),
            ));
        }
        if env.stream_id != req.stream_id
            || env.action_nonce != req.action_nonce
            || env.attempt_id != req.attempt_id
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Conflict,
                "receipt_cursor_mismatch",
                "server returned action receipt for a different stream or attempt identity",
            ));
        }
        if env.request_digest != expected_digest {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::IdempotencyConflict,
                "idempotency_conflict",
                "server returned action receipt with a conflicting request_digest",
            ));
        }
        if env.status != req.status {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "server altered action receipt status across transport",
            ));
        }
        let expected_prev = if env.sequence == 1 {
            GENESIS_RECEIPT_CHAIN_HASH
        } else {
            env.prev_chain_hash.as_str()
        };
        env.verify_integrity(expected_prev)
    }
}

/// Bounded sequence cursor for incremental replay-verified action receipt streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptCursor {
    pub stream_id: String,
    pub after_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_envelope_digest: Option<String>,
    pub max_items: usize,
    pub max_bytes: usize,
}

impl ReceiptCursor {
    /// Create a cursor positioned before sequence `1` using the default page bounds.
    pub fn start(stream_id: impl Into<String>) -> Self {
        Self {
            stream_id: stream_id.into(),
            after_sequence: 0,
            last_envelope_digest: None,
            max_items: MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS,
            max_bytes: MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES,
        }
    }

    /// Override per-page item and byte backpressure limits.
    pub fn with_bounds(mut self, max_items: usize, max_bytes: usize) -> Self {
        self.max_items = max_items;
        self.max_bytes = max_bytes;
        self
    }

    /// Validate cursor stream identity, digest binding, and backpressure bounds.
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_receipt_field("stream_id", &self.stream_id, MAX_RECEIPT_IDENTIFIER_BYTES)?;
        if self.max_items == 0 || self.max_items > MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "receipt_payload_too_large",
                format!(
                    "local preflight: receipt cursor max_items {} must be within 1..={}",
                    self.max_items, MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS
                ),
            ));
        }
        if self.max_bytes == 0 || self.max_bytes > MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "receipt_payload_too_large",
                format!(
                    "local preflight: receipt cursor max_bytes {} must be within 1..={}",
                    self.max_bytes, MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES
                ),
            ));
        }
        if self.after_sequence == 0 && self.last_envelope_digest.is_some() {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Conflict,
                "receipt_cursor_mismatch",
                "local preflight: receipt cursor at after_sequence=0 cannot carry last_envelope_digest",
            ));
        }
        if let Some(digest) = self.last_envelope_digest.as_deref() {
            validate_sha256_digest("last_envelope_digest", digest)?;
        }
        Ok(())
    }
}

/// One bounded, integrity-verified page of contiguous action receipt envelopes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionReceiptPage {
    pub stream_id: String,
    pub items: Vec<ActionReceiptEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<ReceiptCursor>,
    pub has_more: bool,
    pub high_water_sequence: u64,
}

impl ActionReceiptPage {
    #[cfg(feature = "supabase")]
    pub(crate) fn require_profile(&self, supported: u32) -> Result<(), DactylError> {
        for envelope in &self.items {
            require_receipt_profile(envelope.schema_version, supported)?;
        }
        Ok(())
    }

    /// Build a cursor positioned after the last item returned in this page (or
    /// preserving `prior` if this page was empty), suitable for resuming polling
    /// once new receipts are appended.
    pub fn resume_cursor(&self, prior: &ReceiptCursor) -> ReceiptCursor {
        if let Some(last) = self.items.last() {
            ReceiptCursor {
                stream_id: self.stream_id.clone(),
                after_sequence: last.sequence,
                last_envelope_digest: Some(last.envelope_digest.clone()),
                max_items: prior.max_items,
                max_bytes: prior.max_bytes,
            }
        } else {
            prior.clone()
        }
    }

    /// Enforce strict stream identity, sequence contiguity, hash-chain linkage,
    /// cursor consistency, truncation detection, and byte/item backpressure limits
    /// against the requesting [`ReceiptCursor`].
    pub fn validate_against_cursor(&self, cursor: &ReceiptCursor) -> Result<(), DactylError> {
        cursor.validate()?;
        if self.stream_id != cursor.stream_id {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Conflict,
                "receipt_cursor_mismatch",
                "stream page stream_id did not match cursor",
            ));
        }
        if self.high_water_sequence < cursor.after_sequence {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_stream_truncated",
                format!(
                    "stream {} high_water_sequence {} regressed behind cursor after_sequence {}",
                    self.stream_id, self.high_water_sequence, cursor.after_sequence
                ),
            ));
        }
        if self.items.len() > cursor.max_items {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "receipt_payload_too_large",
                format!(
                    "stream page returned {} items exceeding cursor max_items {}",
                    self.items.len(),
                    cursor.max_items
                ),
            ));
        }

        let mut expected_seq = cursor.after_sequence.checked_add(1).ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                "action receipt sequence overflow",
            )
        })?;
        let mut expected_prev: Option<String> = if cursor.after_sequence == 0 {
            Some(GENESIS_RECEIPT_CHAIN_HASH.to_owned())
        } else {
            cursor.last_envelope_digest.clone()
        };
        let mut total_bytes: usize = 0;

        for (idx, item) in self.items.iter().enumerate() {
            if item.stream_id != cursor.stream_id {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Conflict,
                    "receipt_cursor_mismatch",
                    "stream page contained receipt from a different stream_id",
                ));
            }
            if item.sequence < expected_seq {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "receipt_sequence_regression",
                    format!(
                        "stream {} sequence {} regressed below expected {}",
                        self.stream_id, item.sequence, expected_seq
                    ),
                ));
            }
            if item.sequence > expected_seq {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "receipt_cursor_gap",
                    format!(
                        "stream {} missing sequence {} before returned sequence {}",
                        self.stream_id, expected_seq, item.sequence
                    ),
                ));
            }

            if idx == 0 && cursor.after_sequence > 0 {
                if let Some(ref expected_anchor) = expected_prev {
                    if item.prev_chain_hash != *expected_anchor {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::Conflict,
                            "receipt_cursor_mismatch",
                            "stream page first item prev_chain_hash did not match cursor last_envelope_digest",
                        ));
                    }
                }
            }

            let prev_to_verify = expected_prev
                .as_deref()
                .unwrap_or(item.prev_chain_hash.as_str());
            item.verify_integrity(prev_to_verify)?;

            let item_bytes = item.serialized_byte_len()?;
            total_bytes = total_bytes.saturating_add(item_bytes);
            if total_bytes > cursor.max_bytes {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Quota,
                    "receipt_payload_too_large",
                    format!(
                        "stream page size {} bytes exceeded cursor max_bytes {}",
                        total_bytes, cursor.max_bytes
                    ),
                ));
            }

            expected_prev = Some(item.envelope_digest.clone());
            expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "receipt_sequence_regression",
                    "action receipt sequence overflow",
                )
            })?;
        }

        let last_seq = self
            .items
            .last()
            .map(|item| item.sequence)
            .unwrap_or(cursor.after_sequence);

        if self.high_water_sequence < last_seq {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                format!(
                    "stream {} high_water_sequence {} is below returned sequence {}",
                    self.stream_id, self.high_water_sequence, last_seq
                ),
            ));
        }

        if self.has_more {
            let Some(last) = self.items.last() else {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "receipt_cursor_gap",
                    "stream page reported has_more=true with zero items",
                ));
            };
            let Some(ref next) = self.next_cursor else {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "receipt_cursor_gap",
                    "stream page reported has_more=true without next_cursor",
                ));
            };
            if next.stream_id != cursor.stream_id
                || next.after_sequence != last.sequence
                || next.last_envelope_digest.as_deref() != Some(last.envelope_digest.as_str())
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Conflict,
                    "receipt_cursor_mismatch",
                    "stream page next_cursor did not match the final returned receipt envelope",
                ));
            }
        } else if self.high_water_sequence > last_seq {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_stream_truncated",
                format!(
                    "stream {} reported has_more=false at sequence {} while high_water_sequence is {}",
                    self.stream_id, last_seq, self.high_water_sequence
                ),
            ));
        }

        Ok(())
    }
}

/// Truthful result of independent readback reconciliation for an action receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum ActionReceiptReconciliation {
    Found(ActionReceiptEnvelope),
    NotFound,
    Conflict {
        existing_request_digest: String,
        existing_envelope: ActionReceiptEnvelope,
    },
    Uncertain {
        reason: String,
    },
}

impl ActionReceiptReconciliation {
    #[cfg(feature = "supabase")]
    pub(crate) fn require_profile(&self, supported: u32) -> Result<(), DactylError> {
        match self {
            Self::Found(envelope)
            | Self::Conflict {
                existing_envelope: envelope,
                ..
            } => require_receipt_profile(envelope.schema_version, supported),
            Self::NotFound | Self::Uncertain { .. } => Ok(()),
        }
    }

    /// Validate a reconciliation response returned by a backend/server against
    /// the queried lookup key and optional expected request digest.
    pub fn validate_for_lookup(
        self,
        stream_id: &str,
        action_nonce: &str,
        attempt_id: &str,
        expected_request_digest: Option<&str>,
    ) -> Result<Self, DactylError> {
        match self {
            Self::NotFound => Ok(Self::NotFound),
            Self::Uncertain { reason } => {
                if reason.trim().is_empty() || reason.len() > 512 {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "invalid_provenance",
                        "reconciliation uncertain disposition requires a bounded non-empty reason",
                    ));
                }
                Ok(Self::Uncertain { reason })
            }
            Self::Found(env) => {
                validate_reconciled_envelope(&env, stream_id, action_nonce, attempt_id)?;
                if let Some(expected) = expected_request_digest {
                    if env.request_digest != expected {
                        return Ok(Self::Conflict {
                            existing_request_digest: env.request_digest.clone(),
                            existing_envelope: env,
                        });
                    }
                }
                Ok(Self::Found(env))
            }
            Self::Conflict {
                existing_request_digest,
                existing_envelope,
            } => {
                validate_reconciled_envelope(
                    &existing_envelope,
                    stream_id,
                    action_nonce,
                    attempt_id,
                )?;
                if existing_envelope.request_digest != existing_request_digest {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "reconciliation conflict digest did not match existing envelope",
                    ));
                }
                Ok(Self::Conflict {
                    existing_request_digest,
                    existing_envelope,
                })
            }
        }
    }
}

fn validate_reconciled_envelope(
    env: &ActionReceiptEnvelope,
    stream_id: &str,
    action_nonce: &str,
    attempt_id: &str,
) -> Result<(), DactylError> {
    if env.stream_id != stream_id
        || env.action_nonce != action_nonce
        || env.attempt_id != attempt_id
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Conflict,
            "receipt_cursor_mismatch",
            "reconciled receipt envelope did not match requested lookup identity",
        ));
    }
    let expected_prev = if env.sequence == 1 {
        GENESIS_RECEIPT_CHAIN_HASH
    } else {
        env.prev_chain_hash.as_str()
    };
    env.verify_integrity(expected_prev)
}

#[cfg_attr(not(any(feature = "sqlite", feature = "supabase")), allow(dead_code))]
pub(crate) fn validate_reconcile_lookup(
    stream_id: &str,
    action_nonce: &str,
    attempt_id: &str,
    expected_request_digest: Option<&str>,
) -> Result<(), DactylError> {
    validate_receipt_field("stream_id", stream_id, MAX_RECEIPT_IDENTIFIER_BYTES)?;
    validate_receipt_field("action_nonce", action_nonce, MAX_RECEIPT_IDENTIFIER_BYTES)?;
    validate_attempt_token("attempt_id", attempt_id)?;
    if let Some(digest) = expected_request_digest {
        validate_sha256_digest("expected_request_digest", digest)?;
    }
    Ok(())
}

fn validate_receipt_field(field: &str, value: &str, max_len: usize) -> Result<(), DactylError> {
    if value.trim().is_empty()
        || value.len() > max_len
        || value.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_request",
            format!("local preflight: invalid action receipt field '{field}'"),
        ));
    }
    Ok(())
}

fn validate_attempt_token(field: &str, value: &str) -> Result<(), DactylError> {
    if value.is_empty()
        || value.len() > MAX_ATTEMPT_ID_BYTES
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_request",
            format!("local preflight: invalid action receipt field '{field}'"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_sha256_digest(field: &str, value: &str) -> Result<(), DactylError> {
    let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !valid {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "outcome_integrity_failed",
            format!("invalid sha256 digest in action receipt field '{field}'"),
        ));
    }
    Ok(())
}

pub(crate) fn write_canonical_json(
    value: &serde_json::Value,
    out: &mut String,
) -> Result<(), DactylError> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => {
            let encoded = serde_json::to_string(s).map_err(|_| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Protocol,
                    "invalid_request",
                    "failed to encode canonical JSON string",
                )
            })?;
            out.push_str(&encoded);
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key).map_err(|_| {
                    DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "invalid_request",
                        "failed to encode canonical JSON key",
                    )
                })?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical_json(&map[key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Compute a lowercase `sha256:<64-hex>` digest using pure-Rust FIPS 180-4 SHA-256
/// so action receipt integrity works identically across all Cargo feature sets
/// (including `--no-default-features` with zero optional crypto crates).
pub(crate) fn sha256_prefixed(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (idx, word) in chunk.chunks_exact(4).enumerate() {
            w[idx] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::receipt_numeric_v2::decode_receipt_numeric_payload_v2;

    fn sample_request() -> ActionReceiptAppendRequest {
        ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: "repo:acme/dactyl:task:163".into(),
            action_nonce: "nonce-001".into(),
            attempt_id: "att-001".into(),
            source_custody: "custody:gen-1:agent-a".into(),
            policy_decision_ref: "policy:dec-42".into(),
            input_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            effect_digest: Some(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
            ),
            status: ActionReceiptStatus::Completed,
            causal_parents: vec!["parent-0".into()],
            timestamp_basis: "2026-12-03T00:00:00Z".into(),
            producer_identity: "decapod-kernel/0.166.2".into(),
            payload: json!({"b": 2, "a": 1}),
            expected_custody_generation: Some(1),
        }
    }

    #[test]
    fn typed_numeric_profile_domains_match_independent_wire_commitments() {
        let legacy = sample_request();
        let first =
            ActionReceiptEnvelope::from_request(&legacy, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
        assert_eq!(
            first.envelope_digest,
            "sha256:9ff26a5de47f2aa03a0f34694fc34e8e823a9116be4eecd0b399c63ee8e1693b"
        );
        let mut source = legacy;
        source.action_nonce = "nonce-002".to_owned();
        source.payload = json!({
            "types": [u64::MAX, 1.0, -0.0f64],
            "Ω": [i64::MIN, f64::from_bits(1)],
        });
        let typed = source.into_exact_numeric_profile().unwrap();
        assert_eq!(typed.schema_version, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION);
        assert_eq!(
            typed.request_digest().unwrap(),
            "sha256:756154d7074b408cfdbfa5aba7dac2f401bd1f01bcddbe263645eaaacda6b540"
        );
        let second =
            ActionReceiptEnvelope::from_request(&typed, 2, &first.envelope_digest).unwrap();
        assert_eq!(
            second.envelope_digest,
            "sha256:7cb6ca7d2d60a18e8d456d6e5fa68f28cd0e01b57928113aa9864edd9e16924e"
        );
        let page = ActionReceiptPage {
            stream_id: typed.stream_id.clone(),
            items: vec![first, second.clone()],
            next_cursor: None,
            has_more: false,
            high_water_sequence: 2,
        };
        let received: ActionReceiptPage =
            serde_json::from_slice(&serde_json::to_vec(&page).unwrap()).unwrap();
        received
            .validate_against_cursor(&ReceiptCursor::start(&typed.stream_id))
            .unwrap();
        let decoded = decode_receipt_numeric_payload_v2(&received.items[1].payload).unwrap();
        assert_eq!(decoded["types"][0].as_u64(), Some(u64::MAX));
        assert_eq!(
            decoded["types"][2].as_f64().unwrap().to_bits(),
            (-0.0f64).to_bits()
        );
        assert_eq!(decoded["Ω"][0].as_i64(), Some(i64::MIN));

        let mut altered = second;
        altered.payload["numbers"][0] = json!("u1");
        assert_eq!(
            altered
                .verify_integrity(&altered.prev_chain_hash)
                .unwrap_err()
                .adapter_code(),
            Some("outcome_integrity_failed")
        );
        let mut invalid = typed;
        invalid.payload["numbers"][0] = json!("f7ff0000000000000");
        assert_eq!(
            invalid.request_digest().unwrap_err().adapter_code(),
            Some("receipt_numeric_word_invalid")
        );
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_prefixed(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_prefixed(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_prefixed(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn legacy_numeric_wire_vectors_keep_the_released_digest() {
        #[derive(Deserialize)]
        struct NumericVectors {
            base_request: ActionReceiptAppendRequest,
            numeric_vectors: Vec<NumericVector>,
        }

        #[derive(Deserialize)]
        struct NumericVector {
            action_nonce: String,
            payload_json: String,
            request_digest: String,
        }

        let fixture: NumericVectors = serde_json::from_str(include_str!(
            "../tests/fixtures/action_receipt_v1_numeric.json"
        ))
        .unwrap();
        assert_eq!(fixture.numeric_vectors.len(), 8);

        for vector in fixture.numeric_vectors {
            let mut request = fixture.base_request.clone();
            request.action_nonce = vector.action_nonce;
            request.payload = serde_json::from_str(&vector.payload_json).unwrap();

            assert_eq!(
                request.request_digest().unwrap(),
                vector.request_digest,
                "{}",
                request.action_nonce,
            );

            let encoded = serde_json::to_vec(&request).unwrap();
            let replay: ActionReceiptAppendRequest = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(replay.request_digest().unwrap(), vector.request_digest);
        }
    }

    #[test]
    fn request_digest_is_canonical_across_json_key_order_and_sensitive_to_mutations() {
        let req_a = sample_request();
        let mut req_b = sample_request();
        req_b.payload = json!({"a": 1, "b": 2});
        assert_eq!(
            req_a.request_digest().unwrap(),
            req_b.request_digest().unwrap()
        );

        let mut mutated = sample_request();
        mutated.expected_custody_generation = Some(2);
        assert_ne!(
            req_a.request_digest().unwrap(),
            mutated.request_digest().unwrap()
        );
    }

    #[test]
    fn status_terminal_and_uncertain_predicates_never_conflate_uncertainty_with_completed() {
        assert!(!ActionReceiptStatus::Admitted.is_terminal());
        assert!(!ActionReceiptStatus::Admitted.is_uncertain());
        assert!(!ActionReceiptStatus::Started.is_terminal());
        assert!(!ActionReceiptStatus::Started.is_uncertain());
        assert!(ActionReceiptStatus::Completed.is_terminal());
        assert!(!ActionReceiptStatus::Completed.is_uncertain());
        assert!(ActionReceiptStatus::Completed.is_confirmed_completed());
        assert!(ActionReceiptStatus::Failed.is_terminal());
        assert!(!ActionReceiptStatus::Failed.is_uncertain());
        assert!(ActionReceiptStatus::Denied.is_terminal());
        assert!(!ActionReceiptStatus::Denied.is_uncertain());
        assert!(ActionReceiptStatus::TimedOut.is_terminal());
        assert!(ActionReceiptStatus::TimedOut.is_uncertain());
        assert!(!ActionReceiptStatus::TimedOut.is_confirmed_completed());
        assert!(ActionReceiptStatus::Interrupted.is_terminal());
        assert!(ActionReceiptStatus::Interrupted.is_uncertain());
        assert!(!ActionReceiptStatus::Interrupted.is_confirmed_completed());
        assert!(!ActionReceiptStatus::OutcomeUnknown.is_terminal());
        assert!(ActionReceiptStatus::OutcomeUnknown.is_uncertain());
        assert!(!ActionReceiptStatus::OutcomeUnknown.is_confirmed_completed());
    }

    #[test]
    fn envelope_integrity_detects_tampering_and_schema_mismatch() {
        let req = sample_request();
        let env = ActionReceiptEnvelope::from_request(&req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
        assert!(env.verify_integrity(GENESIS_RECEIPT_CHAIN_HASH).is_ok());

        let mut tampered_payload = env.clone();
        tampered_payload.payload = json!({"a": 999});
        let err = tampered_payload
            .verify_integrity(GENESIS_RECEIPT_CHAIN_HASH)
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
        assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));

        let mut bad_schema = sample_request();
        bad_schema.schema_version = 3;
        let err = bad_schema.validate().unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Protocol));
        assert_eq!(err.adapter_code(), Some("receipt_schema_mismatch"));
    }
}
