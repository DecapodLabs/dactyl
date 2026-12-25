//! Logical local/cloud connector boundary and portable session/account types.
//!
//! Applications select local SQLite ([`LogicalTarget::local`]) or Decapod Cloud
//! ([`LogicalTarget::cloud`]) per workspace without mutating process-global
//! environment variables. Dactyl resolves local targets to SQLite and Decapod
//! Cloud targets to the versioned public deployment profile, never falling back
//! to SQLite when cloud resolution or authentication fails.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::memoria_transport::{
    MemoriaCommitDisposition, MemoriaCommitReconciliation, MemoriaCommitRequest,
    MemoriaReadRequest, MemoriaReadResponse,
};
use crate::{
    AdapterErrorKind, Backend, Connection, DactylError, DatastoreRoute, OpenOptions, OperationKind,
    ResourceBudget, StorageContext, SupabaseRpcConfig,
};

#[cfg(feature = "supabase")]
use crate::CloudConnector;

/// Current version of the transport decision and effect provenance contract.
pub const PROVENANCE_CONTRACT_VERSION: u16 = 1;

/// Maximum bounded delay-seconds honored from a server `Retry-After` header or
/// `error.recovery.retry_after_seconds` hint (`#183`).
///
/// Valid numeric or HTTP-date hints exceeding this ceiling are clamped to
/// `MAX_RETRY_AFTER_SECONDS` rather than stalling callers indefinitely;
/// malformed hints are rejected as `None`.
pub const MAX_RETRY_AFTER_SECONDS: u64 = 3600;

/// Canonical first-party Decapod Cloud custom HTTPS origin (`#138`, `#165`).
pub const FIRST_PARTY_CLOUD_ORIGIN: &str = "https://api.decapodlabs.ai";

/// Public Decapod Cloud deployment origin (`#165`).
///
/// Bound to [`FIRST_PARTY_CLOUD_ORIGIN`] (`https://api.decapodlabs.ai`); fresh
/// Cloud repositories never fall back to legacy hostnames.
pub const DEFAULT_CLOUD_ORIGIN: &str = FIRST_PARTY_CLOUD_ORIGIN;

/// Canonical first-party Decapod Cloud web application origin (`#165`).
pub const FIRST_PARTY_WEBAPP_ORIGIN: &str = "https://decapodlabs.ai";

/// Canonical first-party Decapod Cloud signup and repository activation URL (`#165`).
pub const CLOUD_SIGNUP_URL: &str = "https://decapodlabs.ai/signup/";

/// Returns `true` when `origin` targets [`FIRST_PARTY_CLOUD_ORIGIN`]
/// (`https://api.decapodlabs.ai`, case-insensitive host, optional default `:443`).
pub(crate) fn is_first_party_cloud_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.trim().split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((host, "443")) => host,
        Some(_) => return false,
        None => authority,
    };
    host.eq_ignore_ascii_case("api.decapodlabs.ai")
}

/// Canonical first-party application authentication route path on the custom
/// origin (`#138`). Existing onboarding calls remain on
/// `/functions/v1/decapod-onboarding/*` until backend routing is deployed and
/// verified.
pub const FIRST_PARTY_AUTH_PATH: &str = "/auth";

/// Canonical first-party repository route prefix (`/decapod/<org>/<repo>`) on
/// the custom origin (`#138`).
pub const FIRST_PARTY_REPO_PATH_PREFIX: &str = "/decapod";

/// Build the canonical first-party Decapod Cloud signup/activation URL (`#165`).
///
/// When `repository` is a valid `<org>/<repo>` slug whose segments satisfy
/// canonical identifier validation (no traversal, slashes, query, fragment,
/// whitespace, or percent-encoding), appends `?repo=<org>%2F<repo>`. Otherwise
/// returns [`CLOUD_SIGNUP_URL`] (`https://decapodlabs.ai/signup/`).
pub fn canonical_signup_url(repository: Option<&str>) -> String {
    let Some(slug) = repository.map(str::trim).filter(|s| !s.is_empty()) else {
        return CLOUD_SIGNUP_URL.to_owned();
    };
    let mut parts = slug.split('/');
    let (Some(org), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return CLOUD_SIGNUP_URL.to_owned();
    };
    if validate_canonical_path_segment(org, "invalid repository organization segment").is_ok()
        && validate_canonical_path_segment(repo, "invalid repository name segment").is_ok()
    {
        format!("{CLOUD_SIGNUP_URL}?repo={org}%2F{repo}")
    } else {
        CLOUD_SIGNUP_URL.to_owned()
    }
}

pub(crate) fn validate_canonical_path_segment(
    segment: &str,
    message: &'static str,
) -> Result<(), DactylError> {
    if segment.is_empty()
        || segment.len() > 128
        || matches!(segment, "." | "..")
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DactylError::adapter(AdapterErrorKind::Protocol, message));
    }
    Ok(())
}

/// Whether a stable Cloud denial code represents an unactivated or unenrolled
/// repository/account state that points to [`CLOUD_SIGNUP_URL`] rather than
/// forcing redundant re-authentication or treating transient outages as signup.
pub(crate) fn is_unactivated_repository_code(code: &str) -> bool {
    matches!(
        code,
        "signup_required"
            | "account_setup_required"
            | "repository_not_activated"
            | "repository_not_authorized"
            | "repository_not_approved"
            | "repository_verification_required"
            | "unverified_repository"
            | "organization_verification_required"
            | "code_host_link_required"
            | "identity_link_required"
            | "entitlement_required"
            | "entitlement_denied"
            | "payment_required"
            | "unpaid_subscription"
            | "paid_seat_required"
            | "seat_required"
            | "seat_unassigned"
            | "organization_seat_required"
            | "admin_approval_required"
            | "pending_fulfillment"
            | "billing_binding_required"
            | "repository_not_found"
            | "project_not_found"
    )
}

/// Structured enrollment/activation diagnostic produced when a caller holds a
/// valid origin-scoped human session for Decapod Cloud (`https://api.decapodlabs.ai`)
/// but the target repository is not yet activated (`#165`).
///
/// Always points to the canonical first-party signup route
/// (`https://decapodlabs.ai/signup/`) and sets `requires_reauthentication` to
/// `false` so callers preserve their active human session rather than forcing
/// redundant login. Correlation identifiers are redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct CloudEnrollmentDiagnostic {
    code: String,
    signup_url: String,
    requires_reauthentication: bool,
    operation_id: Option<String>,
    request_id: Option<String>,
}

impl std::fmt::Debug for CloudEnrollmentDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudEnrollmentDiagnostic")
            .field("code", &self.code)
            .field("signup_url", &self.signup_url)
            .field("requires_reauthentication", &self.requires_reauthentication)
            .field("has_operation_id", &self.operation_id.is_some())
            .field("has_request_id", &self.request_id.is_some())
            .finish()
    }
}

impl CloudEnrollmentDiagnostic {
    pub(crate) fn new(
        code: String,
        signup_url: String,
        operation_id: Option<String>,
        request_id: Option<String>,
    ) -> Self {
        Self {
            code,
            signup_url,
            requires_reauthentication: false,
            operation_id,
            request_id,
        }
    }

    /// Stable allowlisted Cloud activation/enrollment denial code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Canonical first-party signup/activation URL (`https://decapodlabs.ai/signup/`
    /// or `https://decapodlabs.ai/signup/?repo=<org>%2F<repo>`).
    pub fn signup_url(&self) -> &str {
        &self.signup_url
    }

    /// Always `false`: the caller already holds a valid origin-scoped session
    /// and must not be forced into redundant re-authentication.
    pub fn requires_reauthentication(&self) -> bool {
        self.requires_reauthentication
    }

    /// Retained operation/attempt identifier for read-only reconciliation, when available.
    pub fn operation_id(&self) -> Option<&str> {
        self.operation_id.as_deref()
    }

    /// Bounded server request identifier, when available.
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
}

/// Summary of an enrolled MFA factor returned by the managed Auth service
/// (`DecapodLabs/decapod#2042`, `#165`). Factor identifiers are redacted in
/// [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct MfaFactorSummary {
    id: String,
    factor_type: String,
    status: String,
    friendly_name: Option<String>,
}

impl std::fmt::Debug for MfaFactorSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaFactorSummary")
            .field("id", &"[redacted]")
            .field("factor_type", &self.factor_type)
            .field("status", &self.status)
            .field("has_friendly_name", &self.friendly_name.is_some())
            .finish()
    }
}

impl MfaFactorSummary {
    #[cfg(feature = "supabase")]
    pub(crate) fn new(
        id: String,
        factor_type: String,
        status: String,
        friendly_name: Option<String>,
    ) -> Self {
        Self {
            id,
            factor_type,
            status,
            friendly_name,
        }
    }

    pub fn factor_id(&self) -> &str {
        &self.id
    }

    pub fn factor_type(&self) -> &str {
        &self.factor_type
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn friendly_name(&self) -> Option<&str> {
        self.friendly_name.as_deref()
    }
}

/// Newly enrolled TOTP MFA factor material returned by the managed Auth service
/// (`DecapodLabs/decapod#2042`, `#165`).
///
/// The TOTP setup key (`secret`), `otpauth://` URI (`uri`), QR payload, and
/// factor identifier are strictly redacted in [`std::fmt::Debug`] so MFA
/// secrets never enter terminal transcripts, logs, or connector diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct MfaTotpEnrollment {
    id: String,
    factor_type: String,
    friendly_name: Option<String>,
    secret: String,
    uri: String,
    qr_code: Option<String>,
}

impl std::fmt::Debug for MfaTotpEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaTotpEnrollment")
            .field("id", &"[redacted]")
            .field("factor_type", &self.factor_type)
            .field("has_friendly_name", &self.friendly_name.is_some())
            .field("secret", &"[redacted]")
            .field("uri", &"[redacted]")
            .field("has_qr_code", &self.qr_code.is_some())
            .finish()
    }
}

impl MfaTotpEnrollment {
    #[cfg(feature = "supabase")]
    pub(crate) fn new(
        id: String,
        factor_type: String,
        friendly_name: Option<String>,
        secret: String,
        uri: String,
        qr_code: Option<String>,
    ) -> Self {
        Self {
            id,
            factor_type,
            friendly_name,
            secret,
            uri,
            qr_code,
        }
    }

    pub fn factor_id(&self) -> &str {
        &self.id
    }

    pub fn factor_type(&self) -> &str {
        &self.factor_type
    }

    pub fn friendly_name(&self) -> Option<&str> {
        self.friendly_name.as_deref()
    }

    /// TOTP setup key for private first-party enrollment UI only. Never log or print.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// `otpauth://` provisioning URI for private first-party enrollment UI only. Never log or print.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Optional QR payload for private first-party enrollment UI only. Never log or print.
    pub fn qr_code(&self) -> Option<&str> {
        self.qr_code.as_deref()
    }
}

/// One-time MFA challenge issued for an enrolled factor (`DecapodLabs/decapod#2042`, `#165`).
///
/// Challenge and factor identifiers are redacted in [`std::fmt::Debug`]. On a
/// rejected or expired verification code, callers must explicitly request a
/// fresh challenge rather than reusing or blindly replaying a consumed one.
#[derive(Clone, PartialEq, Eq)]
pub struct MfaChallenge {
    id: String,
    factor_id: String,
    factor_type: Option<String>,
    expires_at: Option<u64>,
}

impl std::fmt::Debug for MfaChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaChallenge")
            .field("id", &"[redacted]")
            .field("factor_id", &"[redacted]")
            .field("factor_type", &self.factor_type)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl MfaChallenge {
    #[cfg(feature = "supabase")]
    pub(crate) fn new(
        id: String,
        factor_id: String,
        factor_type: Option<String>,
        expires_at: Option<u64>,
    ) -> Self {
        Self {
            id,
            factor_id,
            factor_type,
            expires_at,
        }
    }

    pub fn challenge_id(&self) -> &str {
        &self.id
    }

    pub fn factor_id(&self) -> &str {
        &self.factor_id
    }

    pub fn factor_type(&self) -> Option<&str> {
        self.factor_type.as_deref()
    }

    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }
}

pub(crate) fn validate_provenance_token(
    value: &str,
    message: &'static str,
) -> Result<(), DactylError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "invalid_provenance",
            message,
        ));
    }
    Ok(())
}

pub(crate) fn validate_opaque_credential(
    value: &str,
    message: &'static str,
) -> Result<(), DactylError> {
    if value.is_empty() || value.len() > 16384 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(DactylError::adapter(AdapterErrorKind::Protocol, message));
    }
    Ok(())
}

pub(crate) fn validate_dpop_nonce(value: &str) -> Result<(), DactylError> {
    if value.is_empty()
        || value.len() > 1024
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Authentication,
            "invalid_dpop_nonce",
            "local preflight: invalid DPoP nonce",
        ));
    }
    Ok(())
}

#[cfg(feature = "supabase")]
pub(crate) fn validate_bearer_token(value: &str) -> Result<(), DactylError> {
    if value.is_empty() || value.len() > 16384 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Authentication,
            "invalid_token",
            "invalid managed session bearer",
        ));
    }
    Ok(())
}

/// Authorization scheme selected for a managed Decapod Cloud or Supabase RPC request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthScheme {
    /// Explicit `Authorization: Bearer <token>` compatibility mode.
    #[default]
    Bearer,
    /// Sender-constrained `Authorization: DPoP <token>` + `DPoP: <proof>` mode.
    DPoP,
}

/// Canonical HTTP request metadata passed to a synchronous [`RequestProofSigner`].
///
/// `canonical_url` excludes query strings and fragments per RFC 9449 `htu`
/// binding. `access_token_sha256` is the base64url-unpadded SHA-256 digest of
/// the current access token (`ath`) when an access token is attached.
#[derive(Clone)]
pub struct RequestProofInput<'a> {
    method: &'a str,
    canonical_url: &'a str,
    access_token_sha256: Option<&'a str>,
    nonce: Option<&'a str>,
    request_integrity: Option<&'a RequestProofIntegrity>,
}

impl std::fmt::Debug for RequestProofInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestProofInput")
            .field("method", &self.method)
            .field("canonical_url", &"[redacted]")
            .field(
                "has_access_token_sha256",
                &self.access_token_sha256.is_some(),
            )
            .field("has_nonce", &self.nonce.is_some())
            .field("has_request_integrity", &self.request_integrity.is_some())
            .finish()
    }
}

impl<'a> RequestProofInput<'a> {
    pub fn new(
        method: &'a str,
        canonical_url: &'a str,
        access_token_sha256: Option<&'a str>,
        nonce: Option<&'a str>,
    ) -> Self {
        Self {
            method,
            canonical_url,
            access_token_sha256,
            nonce,
            request_integrity: None,
        }
    }

    pub fn method(&self) -> &str {
        self.method
    }

    pub fn canonical_url(&self) -> &str {
        self.canonical_url
    }

    pub fn access_token_sha256(&self) -> Option<&str> {
        self.access_token_sha256
    }

    pub fn nonce(&self) -> Option<&str> {
        self.nonce
    }

    /// Digests for the `decapod_req` claim when the transport owns the final request.
    pub fn request_integrity(&self) -> Option<&RequestProofIntegrity> {
        self.request_integrity
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn with_request_integrity(mut self, integrity: &'a RequestProofIntegrity) -> Self {
        self.request_integrity = Some(integrity);
        self
    }
}

/// Bounded values for the versioned request integrity claim. Neither the query
/// string nor the request body is passed to the signer.
#[derive(Clone)]
pub struct RequestProofIntegrity {
    target_sha256: String,
    body_sha256: String,
}

impl RequestProofIntegrity {
    #[cfg(feature = "supabase")]
    pub(crate) fn version_1(target_sha256: String, body_sha256: String) -> Self {
        Self {
            target_sha256,
            body_sha256,
        }
    }

    pub fn version(&self) -> u8 {
        1
    }

    /// Base64url SHA-256 digest of the canonical target and its serialized query.
    pub fn target_sha256(&self) -> &str {
        &self.target_sha256
    }

    /// Base64url SHA-256 digest of the exact outbound body, including an empty body.
    pub fn body_sha256(&self) -> &str {
        &self.body_sha256
    }
}

/// Authorization mode and optional RFC 9449 `DPoP` proof produced by a
/// caller-supplied [`RequestProofSigner`].
#[derive(Clone)]
pub struct RequestProof {
    scheme: AuthScheme,
    #[cfg_attr(not(feature = "supabase"), allow(dead_code))]
    proof: Option<String>,
}

impl std::fmt::Debug for RequestProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestProof")
            .field("scheme", &self.scheme)
            .field("has_proof", &self.proof.is_some())
            .finish()
    }
}

impl RequestProof {
    /// Select explicit `Authorization: Bearer <token>` compatibility mode.
    pub fn bearer() -> Self {
        Self {
            scheme: AuthScheme::Bearer,
            proof: None,
        }
    }

    /// Attach a fresh RFC 9449 `DPoP` proof (`Authorization: DPoP <token>` + `DPoP: <proof>`).
    pub fn dpop(proof: impl Into<String>) -> Result<Self, DactylError> {
        let proof = proof.into();
        if proof.is_empty() || proof.len() > 16384 || !proof.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Authentication,
                "invalid_dpop_proof",
                "local preflight: invalid DPoP proof",
            ));
        }
        Ok(Self {
            scheme: AuthScheme::DPoP,
            proof: Some(proof),
        })
    }

    pub fn scheme(&self) -> AuthScheme {
        self.scheme
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn proof(&self) -> Option<&str> {
        self.proof.as_deref()
    }
}

/// Synchronous caller-supplied proof-signer hook for RFC 9449 `DPoP` proofs
/// or explicit `Bearer` compatibility mode.
///
/// Dactyl never generates keys, accesses OS keystores, runs browser flows, or
/// caches private key material. Callers retain key custody and supply fresh
/// proofs per request.
pub trait RequestProofSigner: Send + Sync {
    fn sign_request(&self, input: &RequestProofInput<'_>) -> Result<RequestProof, DactylError>;

    /// Observe a bounded, validated `DPoP-Nonce` response header returned for
    /// `canonical_url` (on either a success response or a `401` replay/nonce challenge).
    fn observe_nonce(&self, canonical_url: &str, nonce: &str) {
        let _ = (canonical_url, nonce);
    }
}

/// Server-attested or transport-observed execution/effect state for a request.
///
/// Dactyl never upgrades an unadvertised HTTP 200 into [`Self::CommittedObserved`],
/// never fabricates a receipt when provenance is omitted ([`Self::UnsupportedProvenance`]),
/// and never rewrites an earlier [`Self::Uncertain`] client result when a later
/// readback observes server state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    /// Local preflight stopped the request before dispatch, or authoritative
    /// server readback confirmed no attempt was recorded.
    NotAttempted,
    /// Server explicitly refused the request before committing any effect.
    Refused,
    /// Server explicitly established and attested a committed/observed effect
    /// bound to the authenticated origin, auth scheme, and request correlation.
    CommittedObserved,
    /// Authoritative server confirmed the mutation rolled back without effect.
    RolledBack,
    /// Post-send transport loss, timeout, truncated body, redirect, or server
    /// accepted-not-committed state left effect outcome indeterminate.
    Uncertain,
    /// Server returned a response without advertising the versioned provenance
    /// contract; established connector behavior applies with no fabricated receipt.
    UnsupportedProvenance,
}

/// Authoritative server admission decision carried in versioned provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Allowed,
    Refused,
}

/// Origin of an [`EffectProvenance`] observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationSource {
    /// Observed directly in the HTTP response to the operation request itself.
    DirectResponse,
    /// Observed in a separate, subsequent idempotent server readback call.
    ServerReadback,
    /// Observed locally during preflight checks before any network dispatch.
    LocalPreflight,
    /// Observed after post-send socket loss, timeout, truncation, or redirect.
    TransportFault,
}

/// Caller-supplied stable attempt/idempotency identity and optional request digest
/// and opaque scope binding.
///
/// Preserving the same `attempt_id` and payload across explicit readback or
/// caller-owned idempotent retry avoids duplicate commits on servers enforcing
/// `(attempt_id, request_digest)` idempotency; changing the payload under the
/// same `attempt_id` surfaces a typed conflict when enforced server-side.
#[derive(Clone, PartialEq, Eq)]
pub struct OperationAttempt {
    attempt_id: String,
    request_digest: Option<String>,
    scope_ref: Option<String>,
}

impl std::fmt::Debug for OperationAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationAttempt")
            .field("attempt_id", &"[redacted]")
            .field("has_request_digest", &self.request_digest.is_some())
            .field("has_scope_ref", &self.scope_ref.is_some())
            .finish()
    }
}

impl OperationAttempt {
    pub fn new(attempt_id: impl Into<String>) -> Result<Self, DactylError> {
        let attempt_id = attempt_id.into();
        validate_provenance_token(&attempt_id, "local preflight: invalid attempt identifier")?;
        Ok(Self {
            attempt_id,
            request_digest: None,
            scope_ref: None,
        })
    }

    pub fn with_request_digest(mut self, digest: impl Into<String>) -> Result<Self, DactylError> {
        let digest = digest.into();
        validate_provenance_token(&digest, "local preflight: invalid request digest")?;
        self.request_digest = Some(digest);
        Ok(self)
    }

    pub fn with_scope_ref(mut self, scope_ref: impl Into<String>) -> Result<Self, DactylError> {
        let scope_ref = scope_ref.into();
        validate_provenance_token(&scope_ref, "local preflight: invalid scope reference")?;
        self.scope_ref = Some(scope_ref);
        Ok(self)
    }

    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub fn request_digest(&self) -> Option<&str> {
        self.request_digest.as_deref()
    }

    pub fn scope_ref(&self) -> Option<&str> {
        self.scope_ref.as_deref()
    }
}

/// Bounded, origin- and auth-bound server decision/effect provenance.
///
/// Sensitive correlation references, tokens, origins, and scopes are redacted
/// in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct EffectProvenance {
    contract_version: Option<u16>,
    status: EffectStatus,
    decision: Option<DecisionOutcome>,
    observation_source: ObservationSource,
    operation_kind: Option<OperationKind>,
    request_id: Option<String>,
    attempt_id: Option<String>,
    request_digest: Option<String>,
    decision_ref: Option<String>,
    reason_code: Option<String>,
    scope_ref: Option<String>,
    auth_scheme: Option<AuthScheme>,
    origin_bound: bool,
    tls_authenticated: bool,
}

impl std::fmt::Debug for EffectProvenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectProvenance")
            .field("contract_version", &self.contract_version)
            .field("status", &self.status)
            .field("decision", &self.decision)
            .field("observation_source", &self.observation_source)
            .field("operation_kind", &self.operation_kind)
            .field("reason_code", &self.reason_code)
            .field("auth_scheme", &self.auth_scheme)
            .field("origin_bound", &self.origin_bound)
            .field("tls_authenticated", &self.tls_authenticated)
            .field("has_request_id", &self.request_id.is_some())
            .field("has_attempt_id", &self.attempt_id.is_some())
            .field("has_request_digest", &self.request_digest.is_some())
            .field("has_decision_ref", &self.decision_ref.is_some())
            .field("has_scope_ref", &self.scope_ref.is_some())
            .finish()
    }
}

impl EffectProvenance {
    pub fn contract_version(&self) -> Option<u16> {
        self.contract_version
    }

    pub fn status(&self) -> EffectStatus {
        self.status
    }

    pub fn decision(&self) -> Option<DecisionOutcome> {
        self.decision
    }

    pub fn observation_source(&self) -> ObservationSource {
        self.observation_source
    }

    pub fn operation_kind(&self) -> Option<OperationKind> {
        self.operation_kind
    }

    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    pub fn attempt_id(&self) -> Option<&str> {
        self.attempt_id.as_deref()
    }

    pub fn request_digest(&self) -> Option<&str> {
        self.request_digest.as_deref()
    }

    pub fn decision_ref(&self) -> Option<&str> {
        self.decision_ref.as_deref()
    }

    pub fn reason_code(&self) -> Option<&str> {
        self.reason_code.as_deref()
    }

    pub fn scope_ref(&self) -> Option<&str> {
        self.scope_ref.as_deref()
    }

    pub fn auth_scheme(&self) -> Option<AuthScheme> {
        self.auth_scheme
    }

    pub fn origin_bound(&self) -> bool {
        self.origin_bound
    }

    pub fn tls_authenticated(&self) -> bool {
        self.tls_authenticated
    }

    #[cfg(feature = "supabase")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validated(
        status: EffectStatus,
        decision: Option<DecisionOutcome>,
        observation_source: ObservationSource,
        operation_kind: Option<OperationKind>,
        request_id: Option<String>,
        attempt_id: Option<String>,
        request_digest: Option<String>,
        decision_ref: Option<String>,
        reason_code: Option<String>,
        scope_ref: Option<String>,
        auth_scheme: Option<AuthScheme>,
        origin_bound: bool,
        tls_authenticated: bool,
    ) -> Self {
        Self {
            contract_version: Some(PROVENANCE_CONTRACT_VERSION),
            status,
            decision,
            observation_source,
            operation_kind,
            request_id,
            attempt_id,
            request_digest,
            decision_ref,
            reason_code,
            scope_ref,
            auth_scheme,
            origin_bound,
            tls_authenticated,
        }
    }

    pub(crate) fn local_preflight(
        operation_kind: Option<OperationKind>,
        attempt: Option<&OperationAttempt>,
        reason_code: Option<&str>,
        auth_scheme: Option<AuthScheme>,
    ) -> Self {
        Self {
            contract_version: None,
            status: EffectStatus::NotAttempted,
            decision: None,
            observation_source: ObservationSource::LocalPreflight,
            operation_kind,
            request_id: None,
            attempt_id: attempt.map(|a| a.attempt_id.clone()),
            request_digest: attempt.and_then(|a| a.request_digest.clone()),
            decision_ref: None,
            reason_code: reason_code.map(str::to_owned),
            scope_ref: attempt.and_then(|a| a.scope_ref.clone()),
            auth_scheme,
            origin_bound: false,
            tls_authenticated: false,
        }
    }

    #[cfg(feature = "supabase")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn transport_fault(
        operation_kind: Option<OperationKind>,
        attempt: Option<&OperationAttempt>,
        resolved_digest: Option<&str>,
        request_id: Option<String>,
        reason_code: Option<&str>,
        auth_scheme: Option<AuthScheme>,
        origin_bound: bool,
        tls_authenticated: bool,
    ) -> Self {
        Self {
            contract_version: None,
            status: EffectStatus::Uncertain,
            decision: None,
            observation_source: ObservationSource::TransportFault,
            operation_kind,
            request_id,
            attempt_id: attempt.map(|a| a.attempt_id.clone()),
            request_digest: resolved_digest
                .map(str::to_owned)
                .or_else(|| attempt.and_then(|a| a.request_digest.clone())),
            decision_ref: None,
            reason_code: reason_code.map(str::to_owned),
            scope_ref: attempt.and_then(|a| a.scope_ref.clone()),
            auth_scheme,
            origin_bound,
            tls_authenticated,
        }
    }

    #[cfg(feature = "supabase")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn unsupported(
        observation_source: ObservationSource,
        operation_kind: Option<OperationKind>,
        attempt: Option<&OperationAttempt>,
        resolved_digest: Option<&str>,
        request_id: Option<String>,
        reason_code: Option<String>,
        auth_scheme: Option<AuthScheme>,
        origin_bound: bool,
        tls_authenticated: bool,
    ) -> Self {
        Self {
            contract_version: None,
            status: EffectStatus::UnsupportedProvenance,
            decision: None,
            observation_source,
            operation_kind,
            request_id,
            attempt_id: attempt.map(|a| a.attempt_id.clone()),
            request_digest: resolved_digest
                .map(str::to_owned)
                .or_else(|| attempt.and_then(|a| a.request_digest.clone())),
            decision_ref: None,
            reason_code,
            scope_ref: attempt.and_then(|a| a.scope_ref.clone()),
            auth_scheme,
            origin_bound,
            tls_authenticated,
        }
    }
}

/// Source-attributed server reconciliation result from a separate idempotent readback.
///
/// The earlier client observation (`prior_client_status`, e.g. [`EffectStatus::Uncertain`])
/// is retained unchanged alongside the new [`ObservationSource::ServerReadback`] provenance.
#[derive(Clone, PartialEq)]
pub struct ReconciliationObservation {
    attempt_id: String,
    request_digest: Option<String>,
    provenance: EffectProvenance,
    prior_client_status: Option<EffectStatus>,
    payload: serde_json::Value,
    metadata: CloudResponseMetadata,
}

impl std::fmt::Debug for ReconciliationObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconciliationObservation")
            .field("attempt_id", &"[redacted]")
            .field("has_request_digest", &self.request_digest.is_some())
            .field("prior_client_status", &self.prior_client_status)
            .field("provenance", &self.provenance)
            .field("payload", &"[redacted]")
            .finish()
    }
}

impl ReconciliationObservation {
    #[cfg(feature = "supabase")]
    pub(crate) fn new(
        attempt_id: String,
        request_digest: Option<String>,
        provenance: EffectProvenance,
        prior_client_status: Option<EffectStatus>,
        payload: serde_json::Value,
        metadata: CloudResponseMetadata,
    ) -> Self {
        Self {
            attempt_id,
            request_digest,
            provenance,
            prior_client_status,
            payload,
            metadata,
        }
    }

    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub fn request_digest(&self) -> Option<&str> {
        self.request_digest.as_deref()
    }

    pub fn provenance(&self) -> &EffectProvenance {
        &self.provenance
    }

    pub fn prior_client_status(&self) -> Option<EffectStatus> {
        self.prior_client_status
    }

    pub fn payload(&self) -> &serde_json::Value {
        &self.payload
    }

    pub fn metadata(&self) -> &CloudResponseMetadata {
        &self.metadata
    }
}

/// Server-classified recovery category from Decapod Cloud `error.recovery`
/// (`#268` / `048` recovery-facts contract).
///
/// This metadata never grants authority, triggers payment, or permits blind
/// replay of uncertain mutations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryActionCategory {
    RecoverableWithinAuthority,
    RefreshReconcileState,
    RequiresHumanAction,
    DeniedPermanentlyForScope,
    OutcomeUnknown,
}

/// Server-observed request execution phase from Decapod Cloud `error.recovery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPhase {
    PreDispatch,
    AfterSend,
}

/// Bounded, privacy-safe recovery facts parsed from a same-origin Decapod Cloud
/// `error.recovery` envelope.
///
/// Correlation identifiers such as `attempt_ref` are redacted in
/// [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct CloudRecoveryFacts {
    version: u16,
    action_category: RecoveryActionCategory,
    execution_phase: ExecutionPhase,
    missing_fact: Option<String>,
    authority_freshness: Option<String>,
    grant_generation: Option<u64>,
    session_generation: Option<u64>,
    attempt_ref: Option<String>,
    retry_after_seconds: Option<u64>,
}

impl std::fmt::Debug for CloudRecoveryFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudRecoveryFacts")
            .field("version", &self.version)
            .field("action_category", &self.action_category)
            .field("execution_phase", &self.execution_phase)
            .field("missing_fact", &self.missing_fact)
            .field("authority_freshness", &self.authority_freshness)
            .field("grant_generation", &self.grant_generation)
            .field("session_generation", &self.session_generation)
            .field("has_attempt_ref", &self.attempt_ref.is_some())
            .field("retry_after_seconds", &self.retry_after_seconds)
            .finish()
    }
}

impl CloudRecoveryFacts {
    #[cfg(feature = "supabase")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        version: u16,
        action_category: RecoveryActionCategory,
        execution_phase: ExecutionPhase,
        missing_fact: Option<String>,
        authority_freshness: Option<String>,
        grant_generation: Option<u64>,
        session_generation: Option<u64>,
        attempt_ref: Option<String>,
        retry_after_seconds: Option<u64>,
    ) -> Self {
        Self {
            version,
            action_category,
            execution_phase,
            missing_fact,
            authority_freshness,
            grant_generation,
            session_generation,
            attempt_ref,
            retry_after_seconds,
        }
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn action_category(&self) -> RecoveryActionCategory {
        self.action_category
    }

    pub fn execution_phase(&self) -> ExecutionPhase {
        self.execution_phase
    }

    pub fn missing_fact(&self) -> Option<&str> {
        self.missing_fact.as_deref()
    }

    pub fn authority_freshness(&self) -> Option<&str> {
        self.authority_freshness.as_deref()
    }

    pub fn grant_generation(&self) -> Option<u64> {
        self.grant_generation
    }

    pub fn session_generation(&self) -> Option<u64> {
        self.session_generation
    }

    pub fn attempt_ref(&self) -> Option<&str> {
        self.attempt_ref.as_deref()
    }

    pub fn retry_after_seconds(&self) -> Option<u64> {
        self.retry_after_seconds
    }
}

/// Bounded, redacted `DPoP-Nonce` and `Decapod-Cloud-*` diagnostic/sunset
/// metadata and validated decision/effect provenance captured from Decapod Cloud
/// HTTP responses.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CloudResponseMetadata {
    dpop_nonce: Option<String>,
    sunset: Option<String>,
    deprecation: Option<String>,
    retry_after: Option<String>,
    cloud_headers: Vec<(String, String)>,
    provenance: Option<EffectProvenance>,
    recovery: Option<CloudRecoveryFacts>,
    operation_id: Option<String>,
}

impl std::fmt::Debug for CloudResponseMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudResponseMetadata")
            .field("has_dpop_nonce", &self.dpop_nonce.is_some())
            .field("has_sunset", &self.sunset.is_some())
            .field("has_deprecation", &self.deprecation.is_some())
            .field("has_retry_after", &self.retry_after.is_some())
            .field("cloud_header_count", &self.cloud_headers.len())
            .field("provenance", &self.provenance)
            .field("recovery", &self.recovery)
            .field("has_operation_id", &self.operation_id.is_some())
            .finish()
    }
}

impl CloudResponseMetadata {
    pub fn dpop_nonce(&self) -> Option<&str> {
        self.dpop_nonce.as_deref()
    }

    pub fn sunset(&self) -> Option<&str> {
        self.sunset.as_deref()
    }

    pub fn deprecation(&self) -> Option<&str> {
        self.deprecation.as_deref()
    }

    /// Bounded `Retry-After` header as sent by the service, when present and valid.
    pub fn retry_after(&self) -> Option<&str> {
        self.retry_after.as_deref()
    }

    /// Parsed, bounded delta-seconds (`<= MAX_RETRY_AFTER_SECONDS`) from
    /// [`Self::retry_after`] (strict RFC 9110 `delay-seconds` or IMF-fixdate
    /// `HTTP-date`), or from [`CloudRecoveryFacts::retry_after_seconds`] when
    /// no valid header value is present. Returns `None` when absent or malformed.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        self.retry_after
            .as_deref()
            .and_then(parse_retry_after_seconds_now)
            .or_else(|| self.recovery.as_ref().and_then(|r| r.retry_after_seconds()))
    }

    pub fn cloud_headers(&self) -> &[(String, String)] {
        &self.cloud_headers
    }

    pub fn cloud_header(&self, name: &str) -> Option<&str> {
        self.cloud_headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Validated, origin- and auth-bound decision/effect provenance for this response.
    pub fn provenance(&self) -> Option<&EffectProvenance> {
        self.provenance.as_ref()
    }

    /// Validated, same-origin `error.recovery` facts for this error response.
    pub fn recovery(&self) -> Option<&CloudRecoveryFacts> {
        self.recovery.as_ref()
    }

    /// Retained operation/attempt identifier from validated provenance,
    /// `Decapod-Cloud-Operation-Id` / `Decapod-Cloud-Attempt-Id` headers, JSON
    /// `operation_id`, or `error.recovery.attempt_ref`, for read-only
    /// reconciliation (`#165`).
    pub fn operation_id(&self) -> Option<&str> {
        self.provenance
            .as_ref()
            .and_then(|p| p.attempt_id())
            .or(self.operation_id.as_deref())
            .or_else(|| self.cloud_header("decapod-cloud-operation-id"))
            .or_else(|| self.cloud_header("decapod-cloud-attempt-id"))
            .or_else(|| self.recovery.as_ref().and_then(|r| r.attempt_ref()))
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn set_dpop_nonce(&mut self, nonce: String) {
        self.dpop_nonce = Some(nonce);
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn set_sunset(&mut self, sunset: String) {
        self.sunset = Some(sunset);
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn set_deprecation(&mut self, deprecation: String) {
        self.deprecation = Some(deprecation);
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn set_retry_after(&mut self, retry_after: String) {
        self.retry_after = Some(retry_after);
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn push_cloud_header(&mut self, name: String, value: String) {
        self.cloud_headers.push((name, value));
    }

    pub(crate) fn set_provenance(&mut self, provenance: EffectProvenance) {
        self.provenance = Some(provenance);
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn set_recovery(&mut self, recovery: CloudRecoveryFacts) {
        self.recovery = Some(recovery);
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn set_operation_id(&mut self, operation_id: String) {
        self.operation_id = Some(operation_id);
    }
}

/// Account, device-enrollment, and billing operations have fixed backend routes;
/// their versioned payloads, membership, repository authority, seats, pricing,
/// and entitlement decisions remain hosted-service policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountOperation {
    Register,
    Status,
    Quote,
    Checkout,
    Manage,
    Portal,
    BillingOveragePolicy,
    RepositoryEnroll,
    ResourceLimits,
    OrgAdmins,
    OrgRecovery,
    PolicyTemplates,
    OrgUpgrades,
    DeviceChallenge,
    DeviceEnroll,
    DeviceKeys,
    DeviceSessions,
    /// Issue a project-scoped device session. Keep the returned credentials private.
    DeviceSession,
    /// Rotate a DPoP-bound device session. Keep the returned credentials private.
    DeviceRefresh,
    DeviceStepUp,
    DeviceRevoke,
}

impl AccountOperation {
    /// Fixed onboarding function segment beneath `/functions/v1/decapod-onboarding/`
    /// (with transitional fallback to `/functions/v1/propodus-onboarding/`).
    pub fn action(self) -> &'static str {
        match self {
            Self::Register => "account-register",
            Self::Status => "account-status",
            Self::Quote => "billing-quote",
            Self::Checkout => "billing-checkout",
            Self::Manage => "billing-manage",
            Self::Portal => "billing-portal",
            Self::BillingOveragePolicy => "billing-overage-policy",
            Self::RepositoryEnroll => "repository-enroll",
            Self::ResourceLimits => "resource-limits",
            Self::OrgAdmins => "org-admins",
            Self::OrgRecovery => "org-recovery",
            Self::PolicyTemplates => "policy-templates",
            Self::OrgUpgrades => "org-upgrades",
            Self::DeviceChallenge => "device-challenge",
            Self::DeviceEnroll => "device-enroll",
            Self::DeviceKeys => "device-keys",
            Self::DeviceSessions => "device-sessions",
            Self::DeviceSession => "device-session",
            Self::DeviceRefresh => "device-refresh",
            Self::DeviceStepUp => "device-step-up",
            Self::DeviceRevoke => "device-revoke",
        }
    }

    /// Whether transport loss after dispatch leaves server state uncertain.
    pub fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::Register
                | Self::Checkout
                | Self::Manage
                | Self::Portal
                | Self::BillingOveragePolicy
                | Self::RepositoryEnroll
                | Self::ResourceLimits
                | Self::OrgAdmins
                | Self::OrgRecovery
                | Self::PolicyTemplates
                | Self::OrgUpgrades
                | Self::DeviceEnroll
                | Self::DeviceSession
                | Self::DeviceRefresh
                | Self::DeviceStepUp
                | Self::DeviceRevoke
        )
    }

    /// Whether this operation is provably read-only and eligible for bounded
    /// transport-level retry under an explicit [`crate::ReadRetryPolicy`].
    ///
    /// Excludes all mutating operations as well as [`Self::DeviceChallenge`],
    /// which issues a server-side challenge state.
    pub const fn is_safe_read_retry(self) -> bool {
        matches!(
            self,
            Self::Status | Self::Quote | Self::DeviceKeys | Self::DeviceSessions
        )
    }

    /// Whether this onboarding or administrative operation requires a human
    /// user bearer session and must reject `dpc_at_` device session tokens.
    pub fn requires_human_bearer(self) -> bool {
        !matches!(self, Self::DeviceRefresh | Self::DeviceRevoke)
    }
}

/// Transport labels for an explicitly supplied SCM linking credential.
/// These labels do not establish identity or backend authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmProvider {
    GitHub,
    GitLab,
}

impl ScmProvider {
    #[cfg(feature = "supabase")]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
        }
    }

    pub fn host(self) -> &'static str {
        match self {
            Self::GitHub => "github.com",
            Self::GitLab => "gitlab.com",
        }
    }
}

/// An optional, explicit SCM linking credential for the account channel.
/// The backend independently verifies its provider, subject and freshness.
#[derive(Clone)]
pub struct ScmCredential {
    provider: ScmProvider,
    #[cfg_attr(not(feature = "supabase"), allow(dead_code))]
    token: String,
}

impl std::fmt::Debug for ScmCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScmCredential")
            .field("provider", &self.provider)
            .field("host", &self.host())
            .field("token", &"[redacted]")
            .finish()
    }
}

impl ScmCredential {
    pub fn github(token: impl Into<String>) -> Result<Self, DactylError> {
        Self::new(ScmProvider::GitHub, token.into())
    }

    pub fn gitlab(token: impl Into<String>) -> Result<Self, DactylError> {
        Self::new(ScmProvider::GitLab, token.into())
    }

    pub fn provider(&self) -> ScmProvider {
        self.provider
    }

    pub fn host(&self) -> &'static str {
        self.provider.host()
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    fn new(provider: ScmProvider, token: String) -> Result<Self, DactylError> {
        validate_opaque_credential(&token, "invalid SCM credential")?;
        Ok(Self { provider, token })
    }
}

/// Durable pending-flow secrets. Serialize only to the caller's private store.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthenticationSecrets {
    pub(crate) verifier: String,
    pub(crate) poll_secret: String,
}

impl std::fmt::Debug for AuthenticationSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthenticationSecrets([redacted])")
    }
}

impl AuthenticationSecrets {
    pub fn generate() -> Result<Self, DactylError> {
        #[cfg(feature = "supabase")]
        {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
            fn random() -> Result<String, DactylError> {
                let mut bytes = [0_u8; 32];
                getrandom::getrandom(&mut bytes).map_err(|_| {
                    DactylError::adapter(
                        AdapterErrorKind::Protocol,
                        "secure randomness unavailable",
                    )
                })?;
                Ok(URL_SAFE_NO_PAD.encode(bytes))
            }
            Ok(Self {
                verifier: random()?,
                poll_secret: random()?,
            })
        }
        #[cfg(not(feature = "supabase"))]
        {
            Err(DactylError::Config(
                "cloud support is disabled; enable the `supabase` feature".into(),
            ))
        }
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn challenge(value: &str) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};
        URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
    }

    #[cfg(feature = "supabase")]
    pub(crate) fn validate(&self) -> Result<(), DactylError> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        for value in [&self.verifier, &self.poll_secret] {
            if value.len() != 43
                || URL_SAFE_NO_PAD
                    .decode(value)
                    .map_or(true, |decoded| decoded.len() != 32)
            {
                return Err(DactylError::adapter(
                    AdapterErrorKind::Protocol,
                    "invalid pending authentication secrets",
                ));
            }
        }
        Ok(())
    }
}

/// Validated browser handoff metadata for a pending cloud authentication flow.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthenticationStart {
    pub flow_id: String,
    pub browser_url: String,
    pub expires_at: String,
}

impl std::fmt::Debug for AuthenticationStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthenticationStart([redacted])")
    }
}

/// A user session issued by managed Auth, never a separate Decapod Cloud session.
#[derive(Clone, Serialize, Deserialize)]
pub struct UserSession {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_unix: u64,
    /// Optional credential returned by the sign-in provider. This is not proof
    /// of a linked SCM identity; the account backend verifies that binding.
    /// Refresh may omit it. The caller decides whether to retain prior custody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_token: Option<String>,
}

impl std::fmt::Debug for UserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserSession([redacted])")
    }
}

/// Explicit per-workspace logical connector selection without ambient routing.
#[derive(Clone, PartialEq, Eq)]
pub struct LogicalTarget {
    inner: TargetKind,
}

#[derive(Clone, PartialEq, Eq)]
enum TargetKind {
    Local { path: String },
    Cloud { origin: String },
}

impl std::fmt::Debug for LogicalTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogicalTarget")
            .field("backend", &self.backend())
            .field("target", &"[redacted]")
            .finish()
    }
}

impl LogicalTarget {
    /// Select local SQLite storage at an explicit caller-supplied path.
    pub fn local(path: impl Into<String>) -> Self {
        Self {
            inner: TargetKind::Local { path: path.into() },
        }
    }

    /// Select the built-in first-party cloud deployment origin
    /// ([`DEFAULT_CLOUD_ORIGIN`] = `https://api.decapodlabs.ai`) without
    /// reading ambient process environment variables or falling back to legacy
    /// hostnames (`#165`).
    pub fn cloud() -> Self {
        Self {
            inner: TargetKind::Cloud {
                origin: DEFAULT_CLOUD_ORIGIN.to_owned(),
            },
        }
    }

    /// Select the first-party custom HTTPS cloud origin
    /// ([`FIRST_PARTY_CLOUD_ORIGIN`]) without reading ambient process
    /// environment variables.
    pub fn first_party_cloud() -> Self {
        Self::cloud_with_origin(FIRST_PARTY_CLOUD_ORIGIN)
    }

    /// Select an explicit cloud deployment origin (such as a private deployment
    /// or loopback test fixture) scoped solely to this target instance.
    pub fn cloud_with_origin(origin: impl Into<String>) -> Self {
        Self {
            inner: TargetKind::Cloud {
                origin: origin.into(),
            },
        }
    }

    pub fn backend(&self) -> Backend {
        match &self.inner {
            TargetKind::Local { .. } => Backend::Local,
            TargetKind::Cloud { .. } => Backend::Cloud,
        }
    }
}

/// Resolved per-workspace connector unifying local SQLite and cloud session,
/// readiness, and native RPC datastore access without global state or fallback.
#[derive(Clone)]
pub struct LogicalConnector {
    inner: ConnectorKind,
}

#[derive(Clone)]
enum ConnectorKind {
    Local {
        path: String,
    },
    #[cfg(feature = "supabase")]
    Cloud(Box<CloudConnector>),
}

impl std::fmt::Debug for LogicalConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogicalConnector")
            .field("backend", &self.backend())
            .field("target", &"[redacted]")
            .finish()
    }
}

impl LogicalConnector {
    /// Resolve an explicit [`LogicalTarget`], returning bounded discovery metadata.
    pub fn resolve_with_metadata(
        target: LogicalTarget,
    ) -> Result<(Self, CloudResponseMetadata), DactylError> {
        match target.inner {
            TargetKind::Local { path } => {
                if path.trim().is_empty() {
                    return Err(DactylError::Config(
                        "local storage path must not be empty".into(),
                    ));
                }
                Ok((
                    Self {
                        inner: ConnectorKind::Local { path },
                    },
                    CloudResponseMetadata::default(),
                ))
            }
            TargetKind::Cloud { origin } => {
                #[cfg(feature = "supabase")]
                {
                    let (connector, metadata) = CloudConnector::discover_with_metadata(&origin)?;
                    Ok((
                        Self {
                            inner: ConnectorKind::Cloud(Box::new(connector)),
                        },
                        metadata,
                    ))
                }
                #[cfg(not(feature = "supabase"))]
                {
                    let _ = origin;
                    Err(DactylError::Config(
                        "cloud support is disabled; enable the `supabase` feature".into(),
                    ))
                }
            }
        }
    }

    /// Asynchronously resolve an explicit [`LogicalTarget`], returning bounded discovery metadata.
    pub async fn resolve_with_metadata_async(
        target: LogicalTarget,
    ) -> Result<(Self, CloudResponseMetadata), DactylError> {
        match target.inner {
            TargetKind::Local { path } => {
                if path.trim().is_empty() {
                    return Err(DactylError::Config(
                        "local storage path must not be empty".into(),
                    ));
                }
                Ok((
                    Self {
                        inner: ConnectorKind::Local { path },
                    },
                    CloudResponseMetadata::default(),
                ))
            }
            TargetKind::Cloud { origin } => {
                #[cfg(feature = "supabase")]
                {
                    let (connector, metadata) =
                        CloudConnector::discover_with_metadata_async(&origin).await?;
                    Ok((
                        Self {
                            inner: ConnectorKind::Cloud(Box::new(connector)),
                        },
                        metadata,
                    ))
                }
                #[cfg(not(feature = "supabase"))]
                {
                    let _ = origin;
                    Err(DactylError::Config(
                        "cloud support is disabled; enable the `supabase` feature".into(),
                    ))
                }
            }
        }
    }

    /// Resolve an explicit [`LogicalTarget`].
    ///
    /// Decapod Cloud resolution discovers and validates version 1 of the public
    /// deployment profile without sending user credentials. A failed cloud
    /// discovery or disabled `supabase` feature never falls back to local SQLite.
    pub fn resolve(target: LogicalTarget) -> Result<Self, DactylError> {
        Self::resolve_with_metadata(target).map(|(connector, _)| connector)
    }

    /// Asynchronously resolve an explicit [`LogicalTarget`].
    pub async fn resolve_async(target: LogicalTarget) -> Result<Self, DactylError> {
        Self::resolve_with_metadata_async(target)
            .await
            .map(|(connector, _)| connector)
    }

    /// Configure the HTTP pool and timeout budget for this connector's cloud
    /// auth/account transport (validates `budget` and is otherwise a no-op on
    /// local SQLite connectors).
    pub fn with_http_budget(mut self, budget: ResourceBudget) -> Result<Self, DactylError> {
        budget.validate()?;
        match &mut self.inner {
            ConnectorKind::Local { .. } => {}
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                **connector = (**connector).clone().with_http_budget(budget)?;
            }
        }
        Ok(self)
    }

    /// Attach a caller-supplied [`RequestProofSigner`] for Decapod Cloud and
    /// Supabase RPC requests on this connector (no-op on local SQLite connectors).
    pub fn with_proof_signer(mut self, signer: Arc<dyn RequestProofSigner>) -> Self {
        match &mut self.inner {
            ConnectorKind::Local { .. } => {
                let _ = signer;
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                **connector = (**connector).clone().with_proof_signer(signer);
            }
        }
        self
    }

    /// Supply an initial server `DPoP-Nonce` challenge value for this connector
    /// (no-op on local SQLite connectors).
    pub fn with_dpop_nonce(mut self, nonce: impl Into<String>) -> Self {
        let nonce = nonce.into();
        match &mut self.inner {
            ConnectorKind::Local { .. } => {
                let _ = nonce;
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                **connector = (**connector).clone().with_dpop_nonce(nonce);
            }
        }
        self
    }

    /// Route authenticated Decapod Cloud control and datastore RPCs through the
    /// Edge gateway endpoints (`/functions/v1/decapod-onboarding/cloud-*`) on
    /// this connector (no-op on local SQLite connectors).
    pub fn with_device_gateway(mut self) -> Self {
        match &mut self.inner {
            ConnectorKind::Local { .. } => {}
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                **connector = (**connector).clone().with_device_gateway();
            }
        }
        self
    }

    /// Whether Cloud requests on this connector route through the Edge gateway
    /// (`/functions/v1/decapod-onboarding/cloud-*`). Always `false` for local
    /// SQLite connectors.
    pub fn uses_device_gateway(&self) -> bool {
        match &self.inner {
            ConnectorKind::Local { .. } => false,
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.uses_device_gateway(),
        }
    }

    /// Require a fresh payload-bound `AuthScheme::DPoP` request proof on every
    /// protected data, control, reconciliation, account, and logout request
    /// emitted through this Cloud connector (no-op on local SQLite connectors;
    /// automatically active for [`FIRST_PARTY_CLOUD_ORIGIN`]).
    pub fn with_strict_request_proof(mut self) -> Self {
        match &mut self.inner {
            ConnectorKind::Local { .. } => {}
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                **connector = (**connector).clone().with_strict_request_proof();
            }
        }
        self
    }

    /// Whether protected requests on this connector require a fresh
    /// payload-bound `DPoP` request proof and fail closed before network I/O
    /// when no signer is attached or the signer returns [`RequestProof::bearer`].
    /// Always `false` for local SQLite connectors.
    pub fn requires_request_proof(&self) -> bool {
        match &self.inner {
            ConnectorKind::Local { .. } => false,
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.requires_request_proof(),
        }
    }

    pub fn local(path: impl Into<String>) -> Result<Self, DactylError> {
        Self::resolve(LogicalTarget::local(path))
    }

    pub fn cloud() -> Result<Self, DactylError> {
        Self::resolve(LogicalTarget::cloud())
    }

    pub async fn cloud_async() -> Result<Self, DactylError> {
        Self::resolve_async(LogicalTarget::cloud()).await
    }

    /// Resolve an explicit opt-in connector against the staged first-party
    /// custom HTTPS origin ([`FIRST_PARTY_CLOUD_ORIGIN`]).
    pub fn first_party_cloud() -> Result<Self, DactylError> {
        Self::resolve(LogicalTarget::first_party_cloud())
    }

    /// Asynchronously resolve an explicit opt-in connector against the staged
    /// first-party custom HTTPS origin ([`FIRST_PARTY_CLOUD_ORIGIN`]).
    pub async fn first_party_cloud_async() -> Result<Self, DactylError> {
        Self::resolve_async(LogicalTarget::first_party_cloud()).await
    }

    /// Build the canonical `/auth` application URL bound strictly to this
    /// resolved cloud connector's verified origin (`#138`).
    ///
    /// Fails closed on local SQLite connectors with
    /// `AdapterErrorKind::Capability` (`cloud_connector_required`). Does not
    /// perform network I/O or alter existing managed onboarding endpoints.
    pub fn canonical_auth_url(&self) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => Err(local_cloud_capability_error()),
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.canonical_auth_url(),
        }
    }

    /// Build the canonical `/decapod/<org>/<repo>` application URL bound
    /// strictly to this resolved cloud connector's verified origin (`#138`).
    ///
    /// Rejects path traversal, slashes, query strings, fragments, and
    /// non-identifier characters in `org` or `repo`. Fails closed on local
    /// SQLite connectors with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`).
    pub fn canonical_repository_url(&self, org: &str, repo: &str) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (org, repo);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.canonical_repository_url(org, repo),
        }
    }

    /// Build the canonical first-party signup/activation URL
    /// (`https://decapodlabs.ai/signup/?repo=<org>%2F<repo>`) for an
    /// unactivated Cloud repository (`#165`).
    ///
    /// Rejects path traversal, slashes, query strings, fragments, and
    /// non-identifier characters in `org` or `repo`. Fails closed on local
    /// SQLite connectors with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`).
    pub fn canonical_signup_url(&self, org: &str, repo: &str) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (org, repo);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.canonical_signup_url(org, repo),
        }
    }

    pub fn cloud_with_origin(origin: impl Into<String>) -> Result<Self, DactylError> {
        Self::resolve(LogicalTarget::cloud_with_origin(origin))
    }

    pub async fn cloud_with_origin_async(origin: impl Into<String>) -> Result<Self, DactylError> {
        Self::resolve_async(LogicalTarget::cloud_with_origin(origin)).await
    }

    /// Construct a cloud connector from an already verified deployment profile
    /// or offline test fixture without performing network discovery.
    pub fn cloud_with_config(config: SupabaseRpcConfig) -> Result<Self, DactylError> {
        #[cfg(feature = "supabase")]
        {
            Ok(Self {
                inner: ConnectorKind::Cloud(Box::new(CloudConnector::with_config(config)?)),
            })
        }
        #[cfg(not(feature = "supabase"))]
        {
            let _ = config;
            Err(DactylError::Config(
                "cloud support is disabled; enable the `supabase` feature".into(),
            ))
        }
    }

    pub fn backend(&self) -> Backend {
        match &self.inner {
            ConnectorKind::Local { .. } => Backend::Local,
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(_) => Backend::Cloud,
        }
    }

    #[cfg(feature = "supabase")]
    pub fn cloud_connector(&self) -> Result<&CloudConnector, DactylError> {
        match &self.inner {
            ConnectorKind::Cloud(connector) => Ok(connector),
            ConnectorKind::Local { .. } => Err(local_cloud_capability_error()),
        }
    }

    /// Build a [`DatastoreRoute`] for the resolved connector.
    ///
    /// Local connectors reject cloud bearer credentials. Cloud connectors
    /// validate any supplied bearer token for header safety without network I/O.
    pub fn route(&self, bearer: Option<String>) -> Result<DatastoreRoute, DactylError> {
        match &self.inner {
            ConnectorKind::Local { path } => {
                if bearer.is_some() {
                    return Err(DactylError::Config(
                        "local storage does not accept a cloud credential".into(),
                    ));
                }
                Ok(DatastoreRoute::sqlite(path.clone()))
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                if let Some(ref token) = bearer {
                    validate_bearer_token(token)?;
                }
                Ok(connector.route(bearer))
            }
        }
    }

    /// Open a datastore [`Connection`] for the resolved workspace connector.
    ///
    /// - `Local` opens SQLite with `options` and rejects cloud bearer tokens.
    /// - `Cloud` requires a valid current user `bearer` (failing closed with
    ///   `AdapterErrorKind::Authentication` and code `"authentication_required"`
    ///   when `None` so callers can initiate the missing-session flow on the
    ///   same connector) and requires a caller-owned [`StorageContext`].
    pub fn open(
        &self,
        options: OpenOptions,
        context: Option<StorageContext>,
        bearer: Option<String>,
    ) -> Result<Connection, DactylError> {
        match &self.inner {
            ConnectorKind::Local { path } => {
                if bearer.is_some() {
                    return Err(DactylError::Config(
                        "local storage does not accept a cloud credential".into(),
                    ));
                }
                Connection::open_with_options_and_context(
                    DatastoreRoute::sqlite(path.clone()),
                    options,
                    context,
                )
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                let token = bearer.ok_or_else(|| {
                    DactylError::adapter_with_code(
                        AdapterErrorKind::Authentication,
                        "authentication_required",
                        "cloud storage requires a managed user bearer",
                    )
                })?;
                validate_bearer_token(&token)?;
                Connection::open_with_options_and_context(
                    connector.route(Some(token)),
                    options,
                    context,
                )
            }
        }
    }

    pub fn start_authentication(
        &self,
        repository: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<AuthenticationStart, DactylError> {
        self.start_authentication_with_purpose(repository, secrets, None)
    }

    /// Forward a caller-declared authentication purpose to the cloud service.
    pub fn start_authentication_with_purpose(
        &self,
        repository: &str,
        secrets: &AuthenticationSecrets,
        purpose: Option<&str>,
    ) -> Result<AuthenticationStart, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (repository, secrets, purpose);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.start_authentication_with_purpose(repository, secrets, purpose)
            }
        }
    }

    pub async fn start_authentication_async(
        &self,
        repository: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<AuthenticationStart, DactylError> {
        self.start_authentication_with_purpose_async(repository, secrets, None)
            .await
    }

    /// Asynchronous counterpart to [Self::start_authentication_with_purpose].
    pub async fn start_authentication_with_purpose_async(
        &self,
        repository: &str,
        secrets: &AuthenticationSecrets,
        purpose: Option<&str>,
    ) -> Result<AuthenticationStart, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (repository, secrets, purpose);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .start_authentication_with_purpose_async(repository, secrets, purpose)
                    .await
            }
        }
    }

    pub fn authentication_status(
        &self,
        flow_id: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (flow_id, secrets);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.authentication_status(flow_id, secrets),
        }
    }

    pub async fn authentication_status_async(
        &self,
        flow_id: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (flow_id, secrets);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .authentication_status_async(flow_id, secrets)
                    .await
            }
        }
    }

    /// One-time authorization code exchange. If transport fails after dispatch,
    /// returns error code `"outcome_unknown"` so callers restart rather than replay.
    pub fn exchange_authentication_code(
        &self,
        flow_id: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (flow_id, secrets);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.exchange_authentication_code(flow_id, secrets)
            }
        }
    }

    pub async fn exchange_authentication_code_async(
        &self,
        flow_id: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<String, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (flow_id, secrets);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .exchange_authentication_code_async(flow_id, secrets)
                    .await
            }
        }
    }

    /// One-time PKCE verifier exchange. Post-send transport loss returns code
    /// `"outcome_unknown"`.
    pub fn exchange_session(
        &self,
        code: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<UserSession, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (code, secrets);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.exchange_session(code, secrets),
        }
    }

    pub async fn exchange_session_async(
        &self,
        code: &str,
        secrets: &AuthenticationSecrets,
    ) -> Result<UserSession, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (code, secrets);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.exchange_session_async(code, secrets).await
            }
        }
    }

    /// Refresh a managed user session. Post-send transport loss returns code
    /// `"outcome_unknown"` because refresh tokens are single-use.
    pub fn refresh_session(&self, refresh_token: &str) -> Result<UserSession, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = refresh_token;
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.refresh_session(refresh_token),
        }
    }

    pub async fn refresh_session_async(
        &self,
        refresh_token: &str,
    ) -> Result<UserSession, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = refresh_token;
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.refresh_session_async(refresh_token).await,
        }
    }

    pub fn complete_authentication(
        &self,
        flow_id: &str,
        secrets: &AuthenticationSecrets,
        bearer: &str,
    ) -> Result<(), DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (flow_id, secrets, bearer);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.complete_authentication(flow_id, secrets, bearer)
            }
        }
    }

    pub async fn complete_authentication_async(
        &self,
        flow_id: &str,
        secrets: &AuthenticationSecrets,
        bearer: &str,
    ) -> Result<(), DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (flow_id, secrets, bearer);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .complete_authentication_async(flow_id, secrets, bearer)
                    .await
            }
        }
    }

    /// Revoke the current session scope on the managed Auth service.
    pub fn revoke_session(&self, bearer: &str) -> Result<(), DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = bearer;
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.revoke_session(bearer),
        }
    }

    pub async fn revoke_session_async(&self, bearer: &str) -> Result<(), DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = bearer;
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.revoke_session_async(bearer).await,
        }
    }

    /// Invoke a trusted native JSON control function on this cloud connector.
    ///
    /// The function is one SQL identifier in the discovered API schema, with a
    /// single opaque `request` argument. No SQL, URL, caller identity label or
    /// policy interpretation is added. `bearer` must be the current managed user
    /// access token; `None` fails before dispatch. Local connectors return a
    /// capability error, never substitute local authority.
    ///
    /// `kind` classifies acknowledgement loss, not authorization or physical
    /// read-only enforcement. Use `Write` whenever the server might mutate,
    /// including audit writes or unknown behavior. `Read` is only for a verified
    /// side-effect-free operation. Dactyl never infers this from JSON actions.
    /// A lost mutation acknowledgement returns `outcome_unknown` and
    /// [`crate::MutationOutcome::Uncertain`]; reconcile rather than replay.
    ///
    /// The wire bytes and connect/total timeouts use `budget`; datastore row,
    /// SQL and cell limits do not apply to opaque JSON. JSON nesting is bounded.
    /// No automatic refresh, retry, redirect or durable session storage occurs.
    pub fn control_request(
        &self,
        function: &str,
        request: &serde_json::Value,
        bearer: Option<&str>,
        kind: OperationKind,
        budget: ResourceBudget,
    ) -> Result<serde_json::Value, DactylError> {
        let mut metadata = CloudResponseMetadata::default();
        self.control_request_with_metadata(
            function,
            request,
            bearer,
            None,
            kind,
            budget,
            &mut metadata,
        )
    }

    /// Invoke a trusted native JSON control function while capturing bounded
    /// response/challenge metadata (`DPoP-Nonce` and `Decapod-Cloud-*` headers),
    /// including when the server returns a `401` challenge or denial.
    #[allow(clippy::too_many_arguments)]
    pub fn control_request_with_metadata(
        &self,
        function: &str,
        request: &serde_json::Value,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        kind: OperationKind,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    request,
                    bearer,
                    dpop_nonce,
                    kind,
                    budget,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.control_request_with_metadata(
                function,
                request,
                bearer,
                dpop_nonce,
                kind,
                budget,
                metadata_out,
            ),
        }
    }

    /// Asynchronously invoke a trusted native JSON control function on this cloud connector.
    pub async fn control_request_async(
        &self,
        function: &str,
        request: &serde_json::Value,
        bearer: Option<&str>,
        kind: OperationKind,
        budget: ResourceBudget,
    ) -> Result<serde_json::Value, DactylError> {
        let mut metadata = CloudResponseMetadata::default();
        self.control_request_with_metadata_async(
            function,
            request,
            bearer,
            None,
            kind,
            budget,
            &mut metadata,
        )
        .await
    }

    /// Asynchronously invoke a trusted native JSON control function while capturing
    /// bounded response/challenge metadata and validated effect provenance.
    #[allow(clippy::too_many_arguments)]
    pub async fn control_request_with_metadata_async(
        &self,
        function: &str,
        request: &serde_json::Value,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        kind: OperationKind,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    request,
                    bearer,
                    dpop_nonce,
                    kind,
                    budget,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .control_request_with_metadata_async(
                        function,
                        request,
                        bearer,
                        dpop_nonce,
                        kind,
                        budget,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Invoke a trusted native JSON control function carrying caller-supplied
    /// attempt/idempotency identity and capturing bounded provenance.
    #[allow(clippy::too_many_arguments)]
    pub fn control_request_with_attempt(
        &self,
        function: &str,
        request: &serde_json::Value,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        kind: OperationKind,
        budget: ResourceBudget,
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    request,
                    bearer,
                    dpop_nonce,
                    kind,
                    budget,
                    attempt,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.control_request_with_attempt(
                function,
                request,
                bearer,
                dpop_nonce,
                kind,
                budget,
                attempt,
                metadata_out,
            ),
        }
    }

    /// Asynchronously invoke a trusted native JSON control function carrying
    /// caller-supplied attempt/idempotency identity and capturing bounded provenance.
    #[allow(clippy::too_many_arguments)]
    pub async fn control_request_with_attempt_async(
        &self,
        function: &str,
        request: &serde_json::Value,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        kind: OperationKind,
        budget: ResourceBudget,
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    request,
                    bearer,
                    dpop_nonce,
                    kind,
                    budget,
                    attempt,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .control_request_with_attempt_async(
                        function,
                        request,
                        bearer,
                        dpop_nonce,
                        kind,
                        budget,
                        attempt,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Transport a hosted account, device-enrollment, or billing request using
    /// the current user bearer. Customer membership, repository/project
    /// authority, seats, pricing, and entitlements stay on Decapod Cloud; its
    /// structured readiness and denial responses are returned without policy
    /// reproduction.
    pub fn account_request(
        &self,
        operation: AccountOperation,
        body: &serde_json::Value,
        bearer: &str,
        scm: Option<&ScmCredential>,
    ) -> Result<serde_json::Value, DactylError> {
        let mut metadata = CloudResponseMetadata::default();
        self.account_request_with_metadata(operation, body, bearer, scm, None, &mut metadata)
    }

    /// Transport a hosted account, device-enrollment, or billing request while
    /// capturing bounded response/challenge metadata (`DPoP-Nonce` and
    /// `Decapod-Cloud-*` headers), including on `401` replay/nonce challenges.
    pub fn account_request_with_metadata(
        &self,
        operation: AccountOperation,
        body: &serde_json::Value,
        bearer: &str,
        scm: Option<&ScmCredential>,
        dpop_nonce: Option<&str>,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (operation, body, bearer, scm, dpop_nonce, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.account_request_with_metadata(
                operation,
                body,
                bearer,
                scm,
                dpop_nonce,
                metadata_out,
            ),
        }
    }

    /// Asynchronously transport a hosted account, device-enrollment, or billing request.
    pub async fn account_request_async(
        &self,
        operation: AccountOperation,
        body: &serde_json::Value,
        bearer: &str,
        scm: Option<&ScmCredential>,
    ) -> Result<serde_json::Value, DactylError> {
        let mut metadata = CloudResponseMetadata::default();
        self.account_request_with_metadata_async(operation, body, bearer, scm, None, &mut metadata)
            .await
    }

    /// Asynchronously transport a hosted account, device-enrollment, or billing
    /// request while capturing bounded response/challenge metadata and provenance.
    pub async fn account_request_with_metadata_async(
        &self,
        operation: AccountOperation,
        body: &serde_json::Value,
        bearer: &str,
        scm: Option<&ScmCredential>,
        dpop_nonce: Option<&str>,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (operation, body, bearer, scm, dpop_nonce, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .account_request_with_metadata_async(
                        operation,
                        body,
                        bearer,
                        scm,
                        dpop_nonce,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Transport a hosted account, device-enrollment, or billing request carrying
    /// caller-supplied attempt/idempotency identity and capturing bounded provenance.
    #[allow(clippy::too_many_arguments)]
    pub fn account_request_with_attempt(
        &self,
        operation: AccountOperation,
        body: &serde_json::Value,
        bearer: &str,
        scm: Option<&ScmCredential>,
        dpop_nonce: Option<&str>,
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    operation,
                    body,
                    bearer,
                    scm,
                    dpop_nonce,
                    attempt,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.account_request_with_attempt(
                operation,
                body,
                bearer,
                scm,
                dpop_nonce,
                attempt,
                metadata_out,
            ),
        }
    }

    /// Asynchronously transport a hosted account, device-enrollment, or billing
    /// request carrying caller-supplied attempt/idempotency identity.
    #[allow(clippy::too_many_arguments)]
    pub async fn account_request_with_attempt_async(
        &self,
        operation: AccountOperation,
        body: &serde_json::Value,
        bearer: &str,
        scm: Option<&ScmCredential>,
        dpop_nonce: Option<&str>,
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<serde_json::Value, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    operation,
                    body,
                    bearer,
                    scm,
                    dpop_nonce,
                    attempt,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .account_request_with_attempt_async(
                        operation,
                        body,
                        bearer,
                        scm,
                        dpop_nonce,
                        attempt,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Execute a separate, non-mutating server readback to reconcile an earlier
    /// onboarding/gateway operation attempt without repeating the write.
    pub fn reconcile_operation(
        &self,
        attempt: &OperationAttempt,
        bearer: &str,
        dpop_nonce: Option<&str>,
        prior_client_status: Option<EffectStatus>,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<ReconciliationObservation, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    attempt,
                    bearer,
                    dpop_nonce,
                    prior_client_status,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.reconcile_operation(
                attempt,
                bearer,
                dpop_nonce,
                prior_client_status,
                metadata_out,
            ),
        }
    }

    /// Asynchronously execute a separate, non-mutating server readback to reconcile
    /// an earlier onboarding/gateway operation attempt without repeating the write.
    pub async fn reconcile_operation_async(
        &self,
        attempt: &OperationAttempt,
        bearer: &str,
        dpop_nonce: Option<&str>,
        prior_client_status: Option<EffectStatus>,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<ReconciliationObservation, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    attempt,
                    bearer,
                    dpop_nonce,
                    prior_client_status,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .reconcile_operation_async(
                        attempt,
                        bearer,
                        dpop_nonce,
                        prior_client_status,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Execute a separate, non-mutating control RPC readback to reconcile an earlier
    /// control operation attempt without repeating the write.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_control_attempt(
        &self,
        function: &str,
        attempt: &OperationAttempt,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        budget: ResourceBudget,
        prior_client_status: Option<EffectStatus>,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<ReconciliationObservation, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    attempt,
                    bearer,
                    dpop_nonce,
                    budget,
                    prior_client_status,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.reconcile_control_attempt(
                function,
                attempt,
                bearer,
                dpop_nonce,
                budget,
                prior_client_status,
                metadata_out,
            ),
        }
    }

    /// Asynchronously execute a separate, non-mutating control RPC readback to reconcile
    /// an earlier control operation attempt without repeating the write.
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile_control_attempt_async(
        &self,
        function: &str,
        attempt: &OperationAttempt,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        budget: ResourceBudget,
        prior_client_status: Option<EffectStatus>,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<ReconciliationObservation, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    attempt,
                    bearer,
                    dpop_nonce,
                    budget,
                    prior_client_status,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .reconcile_control_attempt_async(
                        function,
                        attempt,
                        bearer,
                        dpop_nonce,
                        budget,
                        prior_client_status,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// List enrolled MFA factors for the authenticated human session
    /// (`DecapodLabs/decapod#2042`, `#165`). Fails closed on local SQLite.
    pub fn list_mfa_factors(&self, bearer: &str) -> Result<Vec<MfaFactorSummary>, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = bearer;
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.list_mfa_factors(bearer),
        }
    }

    /// Asynchronously list enrolled MFA factors for the authenticated human session.
    pub async fn list_mfa_factors_async(
        &self,
        bearer: &str,
    ) -> Result<Vec<MfaFactorSummary>, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = bearer;
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.list_mfa_factors_async(bearer).await,
        }
    }

    /// Enroll a new TOTP MFA factor for the authenticated human session
    /// (`DecapodLabs/decapod#2042`, `#165`). Keeps setup secrets out of
    /// connector diagnostics. Fails closed on local SQLite.
    pub fn enroll_mfa_totp(
        &self,
        bearer: &str,
        friendly_name: Option<&str>,
    ) -> Result<MfaTotpEnrollment, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (bearer, friendly_name);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.enroll_mfa_totp(bearer, friendly_name),
        }
    }

    /// Asynchronously enroll a new TOTP MFA factor for the authenticated human session.
    pub async fn enroll_mfa_totp_async(
        &self,
        bearer: &str,
        friendly_name: Option<&str>,
    ) -> Result<MfaTotpEnrollment, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (bearer, friendly_name);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.enroll_mfa_totp_async(bearer, friendly_name).await
            }
        }
    }

    /// Issue a fresh one-time MFA challenge for `factor_id`
    /// (`DecapodLabs/decapod#2042`, `#165`). Never auto-retried; fails closed
    /// on local SQLite.
    pub fn challenge_mfa_factor(
        &self,
        factor_id: &str,
        bearer: &str,
    ) -> Result<MfaChallenge, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (factor_id, bearer);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.challenge_mfa_factor(factor_id, bearer),
        }
    }

    /// Asynchronously issue a fresh one-time MFA challenge for `factor_id`.
    pub async fn challenge_mfa_factor_async(
        &self,
        factor_id: &str,
        bearer: &str,
    ) -> Result<MfaChallenge, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (factor_id, bearer);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .challenge_mfa_factor_async(factor_id, bearer)
                    .await
            }
        }
    }

    /// Verify a one-time MFA code against an active challenge, returning the
    /// refreshed AAL2 [`UserSession`] (`DecapodLabs/decapod#2042`, `#165`).
    /// Never echoes the code or auto-replays rejected/expired attempts.
    pub fn verify_mfa_challenge(
        &self,
        factor_id: &str,
        challenge_id: &str,
        code: &str,
        bearer: &str,
    ) -> Result<UserSession, DactylError> {
        let mut metadata = CloudResponseMetadata::default();
        self.verify_mfa_challenge_with_metadata(
            factor_id,
            challenge_id,
            code,
            bearer,
            &mut metadata,
        )
    }

    /// Verify a one-time MFA code while capturing bounded response metadata
    /// for reconciliation on ambiguous transport faults.
    pub fn verify_mfa_challenge_with_metadata(
        &self,
        factor_id: &str,
        challenge_id: &str,
        code: &str,
        bearer: &str,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<UserSession, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (factor_id, challenge_id, code, bearer, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.verify_mfa_challenge_with_metadata(
                factor_id,
                challenge_id,
                code,
                bearer,
                metadata_out,
            ),
        }
    }

    /// Asynchronously verify a one-time MFA code against an active challenge.
    pub async fn verify_mfa_challenge_async(
        &self,
        factor_id: &str,
        challenge_id: &str,
        code: &str,
        bearer: &str,
    ) -> Result<UserSession, DactylError> {
        let mut metadata = CloudResponseMetadata::default();
        self.verify_mfa_challenge_with_metadata_async(
            factor_id,
            challenge_id,
            code,
            bearer,
            &mut metadata,
        )
        .await
    }

    /// Asynchronously verify a one-time MFA code while capturing bounded
    /// response metadata for reconciliation.
    pub async fn verify_mfa_challenge_with_metadata_async(
        &self,
        factor_id: &str,
        challenge_id: &str,
        code: &str,
        bearer: &str,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<UserSession, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (factor_id, challenge_id, code, bearer, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .verify_mfa_challenge_with_metadata_async(
                        factor_id,
                        challenge_id,
                        code,
                        bearer,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Unenroll a superseded or abandoned MFA factor (`DecapodLabs/decapod#2042`, `#165`).
    pub fn unenroll_mfa_factor(&self, factor_id: &str, bearer: &str) -> Result<(), DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (factor_id, bearer);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.unenroll_mfa_factor(factor_id, bearer),
        }
    }

    /// Asynchronously unenroll a superseded or abandoned MFA factor.
    pub async fn unenroll_mfa_factor_async(
        &self,
        factor_id: &str,
        bearer: &str,
    ) -> Result<(), DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (factor_id, bearer);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.unenroll_mfa_factor_async(factor_id, bearer).await
            }
        }
    }

    /// Atomically commit Memoria binary objects, CAS ref mutations, hash-chained
    /// ledger appends, sealed archives, indexed records, and adjacency edges
    /// (`DecapodLabs/dactyl#210`).
    ///
    /// Fails closed locally with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`) and zero egress on local SQLite connectors.
    #[allow(clippy::too_many_arguments)]
    pub fn memoria_commit(
        &self,
        function: &str,
        req: &MemoriaCommitRequest,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        attempt: &OperationAttempt,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<MemoriaCommitDisposition, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    req,
                    bearer,
                    dpop_nonce,
                    attempt,
                    budget,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.memoria_commit(
                function,
                req,
                bearer,
                dpop_nonce,
                attempt,
                budget,
                metadata_out,
            ),
        }
    }

    /// Asynchronously commit Memoria objects, CAS refs, ledger appends, sealed
    /// archives, indexed records, and edges (`DecapodLabs/dactyl#210`).
    ///
    /// Fails closed locally with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`) and zero egress on local SQLite connectors.
    #[allow(clippy::too_many_arguments)]
    pub async fn memoria_commit_async(
        &self,
        function: &str,
        req: &MemoriaCommitRequest,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        attempt: &OperationAttempt,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<MemoriaCommitDisposition, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (
                    function,
                    req,
                    bearer,
                    dpop_nonce,
                    attempt,
                    budget,
                    metadata_out,
                );
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .memoria_commit_async(
                        function,
                        req,
                        bearer,
                        dpop_nonce,
                        attempt,
                        budget,
                        metadata_out,
                    )
                    .await
            }
        }
    }

    /// Read persisted Memoria objects, HEAD metadata, listings, refs, ledger
    /// pages, sealed archives, indexed records, or edges via a strictly
    /// read-only control RPC (`DecapodLabs/dactyl#210`).
    ///
    /// Fails closed locally with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`) and zero egress on local SQLite connectors.
    #[allow(clippy::too_many_arguments)]
    pub fn memoria_read(
        &self,
        function: &str,
        req: &MemoriaReadRequest,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<MemoriaReadResponse, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (function, req, bearer, dpop_nonce, budget, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector.memoria_read(function, req, bearer, dpop_nonce, budget, metadata_out)
            }
        }
    }

    /// Asynchronously read persisted Memoria objects, refs, ledgers, archives,
    /// indexed records, or edges (`DecapodLabs/dactyl#210`).
    ///
    /// Fails closed locally with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`) and zero egress on local SQLite connectors.
    #[allow(clippy::too_many_arguments)]
    pub async fn memoria_read_async(
        &self,
        function: &str,
        req: &MemoriaReadRequest,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<MemoriaReadResponse, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (function, req, bearer, dpop_nonce, budget, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .memoria_read_async(function, req, bearer, dpop_nonce, budget, metadata_out)
                    .await
            }
        }
    }

    /// Independently read back server refs, object heads/digests, ledger tips,
    /// and sealed archives to reconcile an uncertain [`MemoriaCommitRequest`]
    /// without replaying the write (`DecapodLabs/dactyl#210`).
    ///
    /// Fails closed locally with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`) and zero egress on local SQLite connectors.
    #[allow(clippy::too_many_arguments)]
    pub fn memoria_reconcile_commit(
        &self,
        read_function: &str,
        req: &MemoriaCommitRequest,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<MemoriaCommitReconciliation, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (read_function, req, bearer, dpop_nonce, budget, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => connector.memoria_reconcile_commit(
                read_function,
                req,
                bearer,
                dpop_nonce,
                budget,
                metadata_out,
            ),
        }
    }

    /// Asynchronously reconcile an uncertain [`MemoriaCommitRequest`] via
    /// independent server readback (`DecapodLabs/dactyl#210`).
    ///
    /// Fails closed locally with `AdapterErrorKind::Capability`
    /// (`cloud_connector_required`) and zero egress on local SQLite connectors.
    #[allow(clippy::too_many_arguments)]
    pub async fn memoria_reconcile_commit_async(
        &self,
        read_function: &str,
        req: &MemoriaCommitRequest,
        bearer: Option<&str>,
        dpop_nonce: Option<&str>,
        budget: ResourceBudget,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<MemoriaCommitReconciliation, DactylError> {
        match &self.inner {
            ConnectorKind::Local { .. } => {
                let _ = (read_function, req, bearer, dpop_nonce, budget, metadata_out);
                Err(local_cloud_capability_error())
            }
            #[cfg(feature = "supabase")]
            ConnectorKind::Cloud(connector) => {
                connector
                    .memoria_reconcile_commit_async(
                        read_function,
                        req,
                        bearer,
                        dpop_nonce,
                        budget,
                        metadata_out,
                    )
                    .await
            }
        }
    }
}

fn local_cloud_capability_error() -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Capability,
        "cloud_connector_required",
        "managed cloud session and account operations require a cloud connector",
    )
}

/// Parse an RFC 9110 `Retry-After` value relative to the current wall clock,
/// clamping valid values to [`MAX_RETRY_AFTER_SECONDS`] and rejecting malformed
/// values as `None`.
pub(crate) fn parse_retry_after_seconds_now(raw: &str) -> Option<u64> {
    parse_retry_after_seconds(raw, std::time::SystemTime::now())
}

/// Parse an RFC 9110 `Retry-After` value (`delay-seconds = 1*DIGIT` or
/// IMF-fixdate `HTTP-date` in `GMT`) relative to `now`, clamping valid delays
/// to `0..=MAX_RETRY_AFTER_SECONDS` and returning `None` for any malformed
/// input.
pub(crate) fn parse_retry_after_seconds(raw: &str, now: std::time::SystemTime) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().unwrap_or(u64::MAX);
        return Some(secs.min(MAX_RETRY_AFTER_SECONDS));
    }
    let target_unix = parse_imf_fixdate_unix(trimmed)?;
    let now_unix = now.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(
        target_unix
            .saturating_sub(now_unix)
            .min(MAX_RETRY_AFTER_SECONDS),
    )
}

/// Strictly parse RFC 9110 §5.6.7 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`)
/// into Unix epoch seconds without external crate dependencies.
fn parse_imf_fixdate_unix(raw: &str) -> Option<u64> {
    // Exact fixed length: "Day, DD Mon YYYY HH:MM:SS GMT" = 29 ASCII bytes.
    let bytes = raw.as_bytes();
    if bytes.len() != 29 || !bytes.is_ascii() {
        return None;
    }
    if &raw[3..5] != ", "
        || bytes[7] != b' '
        || bytes[11] != b' '
        || bytes[16] != b' '
        || bytes[19] != b':'
        || bytes[22] != b':'
        || &raw[25..29] != " GMT"
    {
        return None;
    }
    let expected_dow: i64 = match &raw[0..3] {
        "Sun" => 0,
        "Mon" => 1,
        "Tue" => 2,
        "Wed" => 3,
        "Thu" => 4,
        "Fri" => 5,
        "Sat" => 6,
        _ => return None,
    };
    let day = parse_fixed_digits(&raw[5..7])? as u32;
    let month: u32 = match &raw[8..11] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = parse_fixed_digits(&raw[12..16])? as i64;
    let hour = parse_fixed_digits(&raw[17..19])?;
    let minute = parse_fixed_digits(&raw[20..22])?;
    let second = parse_fixed_digits(&raw[23..25])?;

    if !(1970..=9999).contains(&year) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }

    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
    let adj_year = year - i64::from(month <= 2);
    let era = adj_year.div_euclid(400);
    let yoe = adj_year - era * 400; // [0, 399]
    let adj_month = i64::from(month) + if month > 2 { -3 } else { 9 }; // [0, 11]
    let doy = (153 * adj_month + 2) / 5 + i64::from(day) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    // 1970-01-01 was Thursday (4).
    let actual_dow = (days + 4).rem_euclid(7);
    if actual_dow != expected_dow {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    Some(secs)
}

fn parse_fixed_digits(slice: &str) -> Option<u64> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn retry_after_parser_handles_valid_clamped_http_date_and_rejects_malformed() {
        // 2026-12-04 07:30:00 UTC = 1796369400
        let now = UNIX_EPOCH + Duration::from_secs(1_796_369_400);
        assert_eq!(parse_retry_after_seconds("0", now), Some(0));
        assert_eq!(parse_retry_after_seconds(" 42 ", now), Some(42));
        assert_eq!(parse_retry_after_seconds("3600", now), Some(3600));
        assert_eq!(
            parse_retry_after_seconds("999999", now),
            Some(MAX_RETRY_AFTER_SECONDS)
        );
        assert_eq!(
            parse_retry_after_seconds("99999999999999999999999999999", now),
            Some(MAX_RETRY_AFTER_SECONDS)
        );

        // Valid IMF-fixdate 120 seconds after `now` (2026-12-04 is a Friday).
        assert_eq!(
            parse_retry_after_seconds("Fri, 04 Dec 2026 07:32:00 GMT", now),
            Some(120)
        );
        // Past IMF-fixdate saturates cleanly to 0.
        assert_eq!(
            parse_retry_after_seconds("Fri, 04 Dec 2026 07:20:00 GMT", now),
            Some(0)
        );
        // Far future IMF-fixdate clamps to MAX_RETRY_AFTER_SECONDS.
        assert_eq!(
            parse_retry_after_seconds("Sat, 05 Dec 2026 07:30:00 GMT", now),
            Some(MAX_RETRY_AFTER_SECONDS)
        );

        // Malformed values are rejected cleanly as None.
        for bad in [
            "",
            "   ",
            "-5",
            "+5",
            "1.5",
            "10s",
            "bogus",
            "Mon, 04 Dec 2026 07:32:00 GMT", // wrong weekday (2026-12-04 is Friday)
            "Fri, 04 Dec 2026 07:32:00 UTC", // non-GMT timezone
            "Sun, 29 Feb 2026 07:32:00 GMT", // 2026 is not a leap year
            "Fri, 04 Dec 2026 24:00:00 GMT", // invalid hour
        ] {
            assert_eq!(
                parse_retry_after_seconds(bad, now),
                None,
                "malformed Retry-After `{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn account_operation_read_retry_safety_never_includes_mutating_or_challenge_ops() {
        for safe in [
            AccountOperation::Status,
            AccountOperation::Quote,
            AccountOperation::DeviceKeys,
            AccountOperation::DeviceSessions,
        ] {
            assert!(safe.is_safe_read_retry());
            assert!(!safe.is_mutating());
        }
        assert!(!AccountOperation::DeviceChallenge.is_safe_read_retry());
        for mutating in [
            AccountOperation::Register,
            AccountOperation::Checkout,
            AccountOperation::Manage,
            AccountOperation::Portal,
            AccountOperation::BillingOveragePolicy,
            AccountOperation::RepositoryEnroll,
            AccountOperation::ResourceLimits,
            AccountOperation::OrgAdmins,
            AccountOperation::OrgRecovery,
            AccountOperation::PolicyTemplates,
            AccountOperation::OrgUpgrades,
            AccountOperation::DeviceEnroll,
            AccountOperation::DeviceSession,
            AccountOperation::DeviceRefresh,
            AccountOperation::DeviceStepUp,
            AccountOperation::DeviceRevoke,
        ] {
            assert!(mutating.is_mutating());
            assert!(!mutating.is_safe_read_retry());
        }
    }
}
