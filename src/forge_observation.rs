//! Authenticated forge PR merge observation schema, anti-spoofing normalization,
//! deterministic digests, `#163` receipt bridging, and bounded HTTP client (`#164`).
//!
//! Dactyl observes forge pull-request state truthfully and fails closed into
//! [`MergeObservationState::Unknown`] on any authentication, authorization,
//! rate-limit, redirect/move, ambiguity, stale-cache, SHA-mismatch, or
//! transport uncertainty. Unverified local hints can never produce a
//! `Merged`/`Open`/`Draft`/`ClosedUnmerged` state, and a PR API read alone
//! never claims `alternate_merge_paths_blocked_proven = true`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::action_receipt::{
    sha256_prefixed, validate_sha256_digest, write_canonical_json, ActionReceiptAppendRequest,
    ActionReceiptEnvelope, ActionReceiptStatus, ACTION_RECEIPT_ENVELOPE_VERSION,
};
use crate::error::{AdapterErrorKind, DactylError};

/// Current version of the pull-request merge observation schema.
pub const FORGE_OBSERVATION_SCHEMA_VERSION: u32 = 1;

/// Canonical payload kind identifier when bridged into a `#163` action receipt.
pub const FORGE_OBSERVATION_RECEIPT_KIND: &str = "dactyl.forge_observation.v1";

/// Hard upper bound on HTTP pages fetched for a single forge observation query.
pub const MAX_FORGE_OBSERVATION_PAGES: usize = 5;

const MAX_FORGE_FIELD_BYTES: usize = 256;
const MAX_DETAIL_BYTES: usize = 512;

/// Supported external forge provider identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeProvider {
    GitHub,
    GitHubEnterprise,
    GitLab,
}

impl ForgeProvider {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "git_hub",
            Self::GitHubEnterprise => "git_hub_enterprise",
            Self::GitLab => "git_lab",
        }
    }

    /// Returns `true` when the GitHub REST API v3 schema applies.
    pub const fn is_github_rest(self) -> bool {
        matches!(self, Self::GitHub | Self::GitHubEnterprise)
    }
}

/// Canonical forge repository identity bound into every observation and digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RepositoryIdentity {
    pub provider: ForgeProvider,
    pub api_origin: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<u64>,
}

impl RepositoryIdentity {
    /// Construct and validate a repository identity.
    pub fn new(
        provider: ForgeProvider,
        api_origin: impl Into<String>,
        owner: impl Into<String>,
        repo: impl Into<String>,
    ) -> Result<Self, DactylError> {
        let identity = Self {
            provider,
            api_origin: api_origin.into().trim_end_matches('/').to_owned(),
            owner: owner.into(),
            repo: repo.into(),
            repo_id: None,
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Construct a GitHub.com repository identity (`https://api.github.com`).
    pub fn github(owner: impl Into<String>, repo: impl Into<String>) -> Result<Self, DactylError> {
        Self::new(ForgeProvider::GitHub, "https://api.github.com", owner, repo)
    }

    /// Attach an expected immutable numeric forge repository ID for move/fork detection.
    pub fn with_repo_id(mut self, repo_id: u64) -> Self {
        self.repo_id = Some(repo_id);
        self
    }

    /// Canonical `owner/repo` string.
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    /// Validate repository identity fields without network access.
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_safe_segment("owner", &self.owner)?;
        validate_safe_segment("repo", &self.repo)?;
        validate_api_origin(&self.api_origin)?;
        Ok(())
    }
}

/// Observed pull-request merge lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeObservationState {
    Open,
    Draft,
    ClosedUnmerged,
    Merged,
    Unknown,
}

impl MergeObservationState {
    /// Returns `true` only when the forge confirmed the pull request merged.
    pub const fn is_confirmed_merged(self) -> bool {
        matches!(self, Self::Merged)
    }

    /// Returns `true` when the observation could not be established safely.
    pub const fn is_unknown(self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Observed merge strategy recorded when a pull request is merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethodObserved {
    MergeCommit,
    Squash,
    Rebase,
    Unknown,
}

/// Machine-readable reason why a [`PullRequestObservation`] is [`MergeObservationState::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationUnknownReason {
    UnverifiedInput,
    StaleCache,
    RepositoryMovedOrForked,
    Unauthenticated,
    Forbidden,
    RateLimited,
    NotFound,
    TransportOfflineOrTimeout,
    AmbiguousHeadMatch,
    CandidateShaMismatch,
    PaginationLimitExceeded,
    MalformedResponse,
    UnsupportedProvider,
}

/// HTTP cache, conditional-revalidation, pagination, and rate-limit provenance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub revalidated_304: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_http_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_remaining: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_reset_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    pub pages_fetched: usize,
}

/// Individual check-run observation attached to a pull request's head commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredCheckObservation {
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_run_id: Option<u64>,
    /// True whenever two or more check runs on the observed commit share the same `name`.
    pub same_name_collision: bool,
}

/// Observed base-branch protection facts (never proves alternate merge paths are blocked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchProtectionObservation {
    pub branch: String,
    pub observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_status_checks: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_status_checks: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforce_admins: Option<bool>,
    /// Always `false` from PR/branch-protection REST API reads alone.
    pub alternate_merge_paths_blocked_proven: bool,
}

/// Parameters controlling an authenticated pull-request observation lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestObservationQuery {
    pub repository: RepositoryIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_candidate_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match_etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_observation: Option<Box<PullRequestObservation>>,
    pub max_pages: usize,
    #[serde(default)]
    pub fetch_checks: bool,
    #[serde(default)]
    pub fetch_branch_protection: bool,
    #[serde(default)]
    pub check_head_ref_deleted: bool,
    #[serde(default)]
    pub fetch_merge_commit: bool,
}

impl PullRequestObservationQuery {
    /// Query a pull request by explicit number.
    pub fn by_number(repository: RepositoryIdentity, pr_number: u64) -> Self {
        Self {
            repository,
            pr_number: Some(pr_number),
            head_ref: None,
            base_ref: None,
            expected_candidate_sha: None,
            if_none_match_etag: None,
            cached_observation: None,
            max_pages: MAX_FORGE_OBSERVATION_PAGES,
            fetch_checks: false,
            fetch_branch_protection: false,
            check_head_ref_deleted: false,
            fetch_merge_commit: false,
        }
    }

    /// Query a pull request by head branch ref (with bounded pagination and ambiguity checks).
    pub fn by_head_ref(repository: RepositoryIdentity, head_ref: impl Into<String>) -> Self {
        Self {
            repository,
            pr_number: None,
            head_ref: Some(head_ref.into()),
            base_ref: None,
            expected_candidate_sha: None,
            if_none_match_etag: None,
            cached_observation: None,
            max_pages: MAX_FORGE_OBSERVATION_PAGES,
            fetch_checks: false,
            fetch_branch_protection: false,
            check_head_ref_deleted: false,
            fetch_merge_commit: false,
        }
    }

    /// Bind an expected head candidate commit SHA for anti-spoofing verification.
    pub fn with_candidate_sha(mut self, sha: impl Into<String>) -> Self {
        self.expected_candidate_sha = Some(sha.into().to_ascii_lowercase());
        self
    }

    /// Restrict head-ref lookup to a specific base branch.
    pub fn with_base_ref(mut self, base_ref: impl Into<String>) -> Self {
        self.base_ref = Some(base_ref.into());
        self
    }

    /// Supply an `If-None-Match` ETag and optional cached observation for strict `304` revalidation.
    pub fn with_conditional_cache(
        mut self,
        etag: impl Into<String>,
        cached_observation: Option<PullRequestObservation>,
    ) -> Self {
        self.if_none_match_etag = Some(etag.into());
        self.cached_observation = cached_observation.map(Box::new);
        self
    }

    /// Override maximum pages fetched (must remain in `1..=MAX_FORGE_OBSERVATION_PAGES`).
    pub fn with_max_pages(mut self, max_pages: usize) -> Self {
        self.max_pages = max_pages;
        self
    }

    /// Request commit check-run inspection for same-name check collision detection.
    pub fn with_checks(mut self, enabled: bool) -> Self {
        self.fetch_checks = enabled;
        self
    }

    /// Request best-effort base branch protection observation.
    pub fn with_branch_protection(mut self, enabled: bool) -> Self {
        self.fetch_branch_protection = enabled;
        self
    }

    /// Request explicit head-branch ref existence check when merged/closed.
    pub fn with_head_ref_deleted_check(mut self, enabled: bool) -> Self {
        self.check_head_ref_deleted = enabled;
        self
    }

    /// Request merge-commit inspection to classify merge method when omitted from PR JSON.
    pub fn with_merge_commit_inspection(mut self, enabled: bool) -> Self {
        self.fetch_merge_commit = enabled;
        self
    }

    /// Validate query invariants before dispatch.
    pub fn validate(&self) -> Result<(), DactylError> {
        self.repository.validate()?;
        if self.pr_number.is_none() && self.head_ref.is_none() {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::InvalidOperation,
                "invalid_forge_query",
                "local preflight: forge observation query requires pr_number or head_ref",
            ));
        }
        if let Some(num) = self.pr_number {
            if num == 0 {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::InvalidOperation,
                    "invalid_forge_query",
                    "local preflight: pr_number must be >= 1",
                ));
            }
        }
        if let Some(ref head_ref) = self.head_ref {
            validate_bounded_text("head_ref", head_ref, MAX_FORGE_FIELD_BYTES)?;
        }
        if let Some(ref base_ref) = self.base_ref {
            validate_bounded_text("base_ref", base_ref, MAX_FORGE_FIELD_BYTES)?;
        }
        if let Some(ref sha) = self.expected_candidate_sha {
            validate_git_sha("expected_candidate_sha", sha)?;
        }
        if let Some(ref etag) = self.if_none_match_etag {
            validate_bounded_text("if_none_match_etag", etag, MAX_FORGE_FIELD_BYTES)?;
        }
        if self.max_pages == 0 || self.max_pages > MAX_FORGE_OBSERVATION_PAGES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "forge_pagination_budget_invalid",
                format!(
                    "local preflight: max_pages {} must be within 1..={}",
                    self.max_pages, MAX_FORGE_OBSERVATION_PAGES
                ),
            ));
        }
        Ok(())
    }

    /// Compute canonical deterministic SHA-256 input digest of the query identity.
    pub fn query_digest(&self) -> Result<String, DactylError> {
        self.validate()?;
        let canonical = serde_json::json!({
            "schema_version": FORGE_OBSERVATION_SCHEMA_VERSION,
            "repository": self.repository,
            "pr_number": self.pr_number,
            "head_ref": self.head_ref,
            "base_ref": self.base_ref,
            "expected_candidate_sha": self.expected_candidate_sha.as_deref().map(str::to_ascii_lowercase),
        });
        let mut out = String::new();
        write_canonical_json(&canonical, &mut out)?;
        Ok(sha256_prefixed(out.as_bytes()))
    }
}

/// Authenticated (or explicitly unverified/unknown) pull-request merge observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestObservation {
    pub schema_version: u32,
    pub repository: RepositoryIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    pub state: MergeObservationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<ObservationUnknownReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_detail: Option<String>,
    pub merge_method: MergeMethodObserved,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_candidate_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref_deleted: Option<bool>,
    /// Always `false` from a PR API read alone; Dactyl never claims out-of-band merge paths are blocked.
    pub alternate_merge_paths_blocked_proven: bool,
    #[serde(default)]
    pub required_checks: Vec<RequiredCheckObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_protection: Option<BranchProtectionObservation>,
    pub cache: CacheProvenance,
    pub authenticated_observation: bool,
    pub observation_digest: String,
}

impl PullRequestObservation {
    /// Construct an observation from an unverified local or user-supplied hint.
    ///
    /// Unverified inputs ALWAYS fail closed into
    /// `MergeObservationState::Unknown` with `ObservationUnknownReason::UnverifiedInput`
    /// and `authenticated_observation = false`.
    pub fn from_unverified_hint(
        repository: RepositoryIdentity,
        pr_number: Option<u64>,
        head_ref: Option<String>,
        expected_candidate_sha: Option<String>,
        detail: impl Into<String>,
    ) -> Result<Self, DactylError> {
        repository.validate()?;
        let sanitized_detail = sanitize_detail(&detail.into());
        let mut obs = Self {
            schema_version: FORGE_OBSERVATION_SCHEMA_VERSION,
            repository,
            pr_number,
            state: MergeObservationState::Unknown,
            unknown_reason: Some(ObservationUnknownReason::UnverifiedInput),
            unknown_detail: Some(sanitized_detail),
            merge_method: MergeMethodObserved::Unknown,
            base_ref: None,
            base_sha: None,
            head_ref,
            head_sha: None,
            expected_candidate_sha: expected_candidate_sha.map(|s| s.to_ascii_lowercase()),
            merge_commit_sha: None,
            merged_at: None,
            head_ref_deleted: None,
            alternate_merge_paths_blocked_proven: false,
            required_checks: Vec::new(),
            branch_protection: None,
            cache: CacheProvenance::default(),
            authenticated_observation: false,
            observation_digest: String::new(),
        };
        obs.observation_digest = obs.compute_digest()?;
        obs.validate()?;
        Ok(obs)
    }

    /// Construct a typed `Unknown` observation for a query/transport/auth/anti-spoofing fault.
    pub fn unknown_for_query(
        query: &PullRequestObservationQuery,
        reason: ObservationUnknownReason,
        detail: impl Into<String>,
        cache: CacheProvenance,
        authenticated_observation: bool,
    ) -> Result<Self, DactylError> {
        query.repository.validate()?;
        let mut obs = Self {
            schema_version: FORGE_OBSERVATION_SCHEMA_VERSION,
            repository: query.repository.clone(),
            pr_number: query.pr_number,
            state: MergeObservationState::Unknown,
            unknown_reason: Some(reason),
            unknown_detail: Some(sanitize_detail(&detail.into())),
            merge_method: MergeMethodObserved::Unknown,
            base_ref: query.base_ref.clone(),
            base_sha: None,
            head_ref: query.head_ref.clone(),
            head_sha: None,
            expected_candidate_sha: query
                .expected_candidate_sha
                .as_deref()
                .map(str::to_ascii_lowercase),
            merge_commit_sha: None,
            merged_at: None,
            head_ref_deleted: None,
            alternate_merge_paths_blocked_proven: false,
            required_checks: Vec::new(),
            branch_protection: None,
            cache,
            authenticated_observation,
            observation_digest: String::new(),
        };
        obs.observation_digest = obs.compute_digest()?;
        obs.validate()?;
        Ok(obs)
    }

    /// Returns `true` when any observed check run collided on name with another check run.
    pub fn has_same_name_check_collision(&self) -> bool {
        self.required_checks.iter().any(|c| c.same_name_collision)
    }

    /// Compute the deterministic canonical SHA-256 digest of all observation fields
    /// (excluding `observation_digest`).
    pub fn compute_digest(&self) -> Result<String, DactylError> {
        let canonical_value = serde_json::json!({
            "schema_version": self.schema_version,
            "repository": self.repository,
            "pr_number": self.pr_number,
            "state": self.state,
            "unknown_reason": self.unknown_reason,
            "unknown_detail": self.unknown_detail,
            "merge_method": self.merge_method,
            "base_ref": self.base_ref,
            "base_sha": self.base_sha,
            "head_ref": self.head_ref,
            "head_sha": self.head_sha,
            "expected_candidate_sha": self.expected_candidate_sha,
            "merge_commit_sha": self.merge_commit_sha,
            "merged_at": self.merged_at,
            "head_ref_deleted": self.head_ref_deleted,
            "alternate_merge_paths_blocked_proven": self.alternate_merge_paths_blocked_proven,
            "required_checks": self.required_checks,
            "branch_protection": self.branch_protection,
            "cache": self.cache,
            "authenticated_observation": self.authenticated_observation,
        });
        let mut out = String::new();
        write_canonical_json(&canonical_value, &mut out)?;
        Ok(sha256_prefixed(out.as_bytes()))
    }

    /// Strictly validate schema version, truth invariants, anti-spoofing guards, and digest.
    pub fn validate(&self) -> Result<(), DactylError> {
        if self.schema_version != FORGE_OBSERVATION_SCHEMA_VERSION {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "forge_observation_schema_mismatch",
                format!(
                    "unsupported forge observation schema_version {}",
                    self.schema_version
                ),
            ));
        }
        self.repository.validate()?;
        if self.alternate_merge_paths_blocked_proven {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "forge_observation_invalid",
                "PR API observations cannot prove alternate_merge_paths_blocked_proven=true",
            ));
        }
        if let Some(ref bp) = self.branch_protection {
            if bp.alternate_merge_paths_blocked_proven {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Protocol,
                    "forge_observation_invalid",
                    "branch protection API observations cannot prove alternate_merge_paths_blocked_proven=true",
                ));
            }
        }
        match self.state {
            MergeObservationState::Unknown => {
                if self.unknown_reason.is_none() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "forge_observation_invalid",
                        "unknown forge observation requires unknown_reason",
                    ));
                }
            }
            _ => {
                if self.unknown_reason.is_some() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "forge_observation_invalid",
                        "non-unknown forge observation must not carry unknown_reason",
                    ));
                }
                if !self.authenticated_observation {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Protocol,
                        "forge_observation_unverified",
                        "unauthenticated observation cannot claim non-unknown state",
                    ));
                }
            }
        }
        validate_sha256_digest("observation_digest", &self.observation_digest)?;
        let expected = self.compute_digest()?;
        if self.observation_digest != expected {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "forge observation_digest mismatch",
            ));
        }
        Ok(())
    }

    /// Bridge this observation into a `#163` [`ActionReceiptAppendRequest`].
    ///
    /// Confirmed authenticated observations map to [`ActionReceiptStatus::Completed`]
    /// with `effect_digest = Some(self.observation_digest)`. Any
    /// [`MergeObservationState::Unknown`] observation maps to
    /// [`ActionReceiptStatus::OutcomeUnknown`] with `effect_digest = None`.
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
            "schema_version": FORGE_OBSERVATION_SCHEMA_VERSION,
            "repository": self.repository,
            "pr_number": self.pr_number,
            "head_ref": self.head_ref,
            "base_ref": self.base_ref,
            "expected_candidate_sha": self.expected_candidate_sha,
        });
        let mut input_str = String::new();
        write_canonical_json(&input_canonical, &mut input_str)?;
        let input_digest = sha256_prefixed(input_str.as_bytes());

        let (status, effect_digest) = if self.state == MergeObservationState::Unknown {
            (ActionReceiptStatus::OutcomeUnknown, None)
        } else {
            (
                ActionReceiptStatus::Completed,
                Some(self.observation_digest.clone()),
            )
        };

        let payload = serde_json::json!({
            "kind": FORGE_OBSERVATION_RECEIPT_KIND,
            "observation": self,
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

    /// Extract and validate a [`PullRequestObservation`] from a persisted `#163`
    /// [`ActionReceiptEnvelope`], verifying status parity against status laundering.
    pub fn from_action_receipt_envelope(
        envelope: &ActionReceiptEnvelope,
    ) -> Result<Self, DactylError> {
        let kind = envelope
            .payload
            .get("kind")
            .and_then(serde_json::Value::as_str);
        if kind != Some(FORGE_OBSERVATION_RECEIPT_KIND) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "forge_observation_receipt_kind_mismatch",
                "action receipt payload kind does not match forge observation v1",
            ));
        }
        let raw_obs = envelope.payload.get("observation").ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "forge_observation_invalid",
                "action receipt payload missing observation field",
            )
        })?;
        let obs: Self = serde_json::from_value(raw_obs.clone()).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Protocol,
                "forge_observation_invalid",
                "failed to deserialize forge observation from action receipt payload",
            )
        })?;
        obs.validate()?;
        let expected_status = if obs.state == MergeObservationState::Unknown {
            ActionReceiptStatus::OutcomeUnknown
        } else {
            ActionReceiptStatus::Completed
        };
        if envelope.status != expected_status {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "action receipt envelope status disagrees with forge observation state",
            ));
        }
        let expected_effect_digest = if obs.state == MergeObservationState::Unknown {
            None
        } else {
            Some(obs.observation_digest.as_str())
        };
        if envelope.effect_digest.as_deref() != expected_effect_digest {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "action receipt envelope effect_digest disagrees with forge observation digest",
            ));
        }
        Ok(obs)
    }
}

/// Normalize a GitHub REST API pull-request payload (plus optional check-runs,
/// branch-protection, merge-commit, and head-ref deletion observations) into a
/// validated, digest-bound [`PullRequestObservation`].
///
/// Enforces repository identity matching, candidate SHA binding, same-name check
/// collision detection, and `alternate_merge_paths_blocked_proven = false`.
#[allow(clippy::too_many_arguments)]
pub fn normalize_github_pr_observation(
    pr_json: &serde_json::Value,
    check_runs_json: Option<&serde_json::Value>,
    branch_protection_json: Option<&serde_json::Value>,
    merge_commit_json: Option<&serde_json::Value>,
    head_ref_deleted: Option<bool>,
    query: &PullRequestObservationQuery,
    cache: CacheProvenance,
) -> Result<PullRequestObservation, DactylError> {
    query.validate()?;
    if !query.repository.provider.is_github_rest() {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::UnsupportedProvider,
            "GitHub REST normalizer cannot process non-GitHub provider",
            cache,
            true,
        );
    }

    let Some(pr_obj) = pr_json.as_object() else {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::MalformedResponse,
            "GitHub PR response payload was not a JSON object",
            cache,
            true,
        );
    };

    // Anti-spoofing: verify base.repo identity and optional immutable repo_id.
    let base_obj = pr_obj.get("base").and_then(serde_json::Value::as_object);
    let head_obj = pr_obj.get("head").and_then(serde_json::Value::as_object);
    let (Some(base_obj), Some(head_obj)) = (base_obj, head_obj) else {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::MalformedResponse,
            "GitHub PR payload missing base or head object",
            cache,
            true,
        );
    };

    let Some(base_repo) = base_obj.get("repo").and_then(serde_json::Value::as_object) else {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::MalformedResponse,
            "GitHub PR payload missing base.repo object required for repository identity verification",
            cache,
            true,
        );
    };
    let Some(observed_name) = base_repo
        .get("full_name")
        .and_then(serde_json::Value::as_str)
    else {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::MalformedResponse,
            "GitHub PR payload missing base.repo.full_name",
            cache,
            true,
        );
    };
    if !observed_name.eq_ignore_ascii_case(&query.repository.full_name()) {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::RepositoryMovedOrForked,
            format!(
                "base repository full_name '{}' did not match expected '{}'",
                sanitize_detail(observed_name),
                query.repository.full_name()
            ),
            cache,
            true,
        );
    }
    if let Some(expected_id) = query.repository.repo_id {
        let observed_id = base_repo.get("id").and_then(serde_json::Value::as_u64);
        if observed_id != Some(expected_id) {
            return PullRequestObservation::unknown_for_query(
                query,
                ObservationUnknownReason::RepositoryMovedOrForked,
                "base repository immutable repo_id did not match expected repository",
                cache,
                true,
            );
        }
    }

    let Some(pr_number) = pr_obj.get("number").and_then(serde_json::Value::as_u64) else {
        return PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::MalformedResponse,
            "GitHub PR payload missing numeric PR number",
            cache,
            true,
        );
    };
    if let Some(expected_num) = query.pr_number {
        if pr_number != expected_num {
            return PullRequestObservation::unknown_for_query(
                query,
                ObservationUnknownReason::MalformedResponse,
                format!("observed PR #{pr_number} did not match queried PR #{expected_num}"),
                cache,
                true,
            );
        }
    }

    let base_ref = base_obj
        .get("ref")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    if let Some(ref expected_base) = query.base_ref {
        if base_ref.as_deref() != Some(expected_base.as_str()) {
            return PullRequestObservation::unknown_for_query(
                query,
                ObservationUnknownReason::MalformedResponse,
                "observed PR base.ref did not match queried base_ref",
                cache,
                true,
            );
        }
    }
    let base_sha = base_obj
        .get("sha")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase);
    let head_ref = head_obj
        .get("ref")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    if let Some(ref expected_head) = query.head_ref {
        if head_ref.as_deref() != Some(expected_head.as_str()) {
            return PullRequestObservation::unknown_for_query(
                query,
                ObservationUnknownReason::MalformedResponse,
                "observed PR head.ref did not match queried head_ref",
                cache,
                true,
            );
        }
    }
    let head_sha = head_obj
        .get("sha")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase);

    // Anti-spoofing: bind expected_candidate_sha strictly against observed head.sha.
    if let Some(ref expected_sha) = query.expected_candidate_sha {
        let normalized_expected = expected_sha.to_ascii_lowercase();
        match head_sha.as_deref() {
            Some(observed_sha) if observed_sha == normalized_expected => {}
            _ => {
                return PullRequestObservation::unknown_for_query(
                    query,
                    ObservationUnknownReason::CandidateShaMismatch,
                    "observed PR head.sha did not match expected_candidate_sha",
                    cache,
                    true,
                );
            }
        }
    }

    let raw_state = pr_obj
        .get("state")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase);
    let draft = pr_obj
        .get("draft")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let merged_flag = pr_obj.get("merged").and_then(serde_json::Value::as_bool);
    let merged_at = pr_obj
        .get("merged_at")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let merge_commit_sha = pr_obj
        .get("merge_commit_sha")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let is_merged = merged_flag == Some(true) || merged_at.is_some();
    let state = match raw_state.as_deref() {
        Some("open") => {
            if is_merged {
                return PullRequestObservation::unknown_for_query(
                    query,
                    ObservationUnknownReason::MalformedResponse,
                    "contradictory GitHub PR payload: state=open with merged indicator",
                    cache,
                    true,
                );
            }
            if draft {
                MergeObservationState::Draft
            } else {
                MergeObservationState::Open
            }
        }
        Some("closed") => {
            if is_merged {
                MergeObservationState::Merged
            } else {
                MergeObservationState::ClosedUnmerged
            }
        }
        _ => {
            return PullRequestObservation::unknown_for_query(
                query,
                ObservationUnknownReason::MalformedResponse,
                "GitHub PR payload had missing or unrecognized state field",
                cache,
                true,
            );
        }
    };

    let merge_method = if state == MergeObservationState::Merged {
        classify_merge_method(
            pr_obj,
            merge_commit_json,
            head_sha.as_deref(),
            merge_commit_sha.as_deref(),
        )
    } else {
        MergeMethodObserved::Unknown
    };

    let resolved_head_ref_deleted = head_ref_deleted.or_else(|| {
        if let Some(explicit) = pr_obj
            .get("head_ref_deleted")
            .and_then(serde_json::Value::as_bool)
        {
            return Some(explicit);
        }
        // GitHub sets `head.repo` to `null` when the source fork repository was deleted.
        if head_obj.get("repo").is_some_and(serde_json::Value::is_null) {
            Some(true)
        } else {
            None
        }
    });

    let required_checks = match check_runs_json {
        Some(raw) => match parse_github_check_runs(raw) {
            Ok(checks) => checks,
            Err((reason, detail)) => {
                return PullRequestObservation::unknown_for_query(
                    query, reason, detail, cache, true,
                );
            }
        },
        None => Vec::new(),
    };

    let branch_protection = branch_protection_json
        .map(|bp_json| parse_github_branch_protection(base_ref.as_deref().unwrap_or(""), bp_json));

    let mut obs = PullRequestObservation {
        schema_version: FORGE_OBSERVATION_SCHEMA_VERSION,
        repository: query.repository.clone(),
        pr_number: Some(pr_number),
        state,
        unknown_reason: None,
        unknown_detail: None,
        merge_method,
        base_ref,
        base_sha,
        head_ref,
        head_sha,
        expected_candidate_sha: query
            .expected_candidate_sha
            .as_deref()
            .map(str::to_ascii_lowercase),
        merge_commit_sha,
        merged_at,
        head_ref_deleted: resolved_head_ref_deleted,
        alternate_merge_paths_blocked_proven: false,
        required_checks,
        branch_protection,
        cache,
        authenticated_observation: true,
        observation_digest: String::new(),
    };
    obs.observation_digest = obs.compute_digest()?;
    obs.validate()?;
    Ok(obs)
}

fn classify_merge_method(
    pr_obj: &serde_json::Map<String, serde_json::Value>,
    merge_commit_json: Option<&serde_json::Value>,
    head_sha: Option<&str>,
    merge_commit_sha: Option<&str>,
) -> MergeMethodObserved {
    if let Some(raw_method) = pr_obj
        .get("merge_method")
        .or_else(|| pr_obj.get("merged_method"))
        .and_then(serde_json::Value::as_str)
    {
        match raw_method.to_ascii_lowercase().as_str() {
            "merge" | "merge_commit" => return MergeMethodObserved::MergeCommit,
            "squash" => return MergeMethodObserved::Squash,
            "rebase" => return MergeMethodObserved::Rebase,
            _ => {}
        }
    }

    let commits_count = pr_obj.get("commits").and_then(serde_json::Value::as_u64);
    let parent_count = merge_commit_json
        .and_then(|c| c.get("parents"))
        .and_then(serde_json::Value::as_array)
        .map(Vec::len)
        .or_else(|| {
            pr_obj
                .get("merge_commit_parents")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
        });

    match parent_count {
        Some(n) if n >= 2 => MergeMethodObserved::MergeCommit,
        Some(1) => {
            if let (Some(h), Some(m)) = (head_sha, merge_commit_sha) {
                if h == m {
                    return MergeMethodObserved::Rebase;
                }
            }
            let pr_num_suffix = pr_obj
                .get("number")
                .and_then(serde_json::Value::as_u64)
                .map(|n| format!("(#{n})"));
            let commit_msg = merge_commit_json
                .and_then(|c| c.get("commit"))
                .and_then(|c| c.get("message"))
                .and_then(serde_json::Value::as_str);
            if let (Some(msg), Some(suffix)) = (commit_msg, pr_num_suffix.as_deref()) {
                if msg.contains(suffix) {
                    return MergeMethodObserved::Squash;
                }
            }
            if commits_count.is_some_and(|c| c > 1) {
                MergeMethodObserved::Squash
            } else {
                MergeMethodObserved::Rebase
            }
        }
        _ => MergeMethodObserved::Unknown,
    }
}

fn parse_github_check_runs(
    value: &serde_json::Value,
) -> Result<Vec<RequiredCheckObservation>, (ObservationUnknownReason, String)> {
    let Some(runs) = value
        .get("check_runs")
        .and_then(serde_json::Value::as_array)
    else {
        return Err((
            ObservationUnknownReason::MalformedResponse,
            "GitHub check-runs payload missing check_runs array".to_owned(),
        ));
    };
    if let Some(total_count) = value.get("total_count").and_then(serde_json::Value::as_u64) {
        if (runs.len() as u64) < total_count {
            return Err((
                ObservationUnknownReason::PaginationLimitExceeded,
                format!(
                    "GitHub check-runs response truncated ({} of {} total_count returned)",
                    runs.len(),
                    total_count
                ),
            ));
        }
    }
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut parsed = Vec::with_capacity(runs.len());
    for run in runs {
        let Some(name) = run
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|n| !n.trim().is_empty())
        else {
            return Err((
                ObservationUnknownReason::MalformedResponse,
                "GitHub check-runs entry missing non-empty name".to_owned(),
            ));
        };
        *name_counts.entry(name.to_owned()).or_insert(0) += 1;
        let status = run
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let conclusion = run
            .get("conclusion")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let app = run.get("app").and_then(serde_json::Value::as_object);
        let app_slug = app
            .and_then(|a| a.get("slug"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let app_id = app
            .and_then(|a| a.get("id"))
            .and_then(serde_json::Value::as_u64);
        let check_run_id = run.get("id").and_then(serde_json::Value::as_u64);
        parsed.push(RequiredCheckObservation {
            name: name.to_owned(),
            status,
            conclusion,
            app_slug,
            app_id,
            check_run_id,
            same_name_collision: false,
        });
    }
    for item in &mut parsed {
        if name_counts.get(&item.name).copied().unwrap_or(0) > 1 {
            item.same_name_collision = true;
        }
    }
    parsed.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.app_slug.cmp(&b.app_slug))
            .then_with(|| a.check_run_id.cmp(&b.check_run_id))
    });
    Ok(parsed)
}

fn parse_github_branch_protection(
    branch: &str,
    value: &serde_json::Value,
) -> BranchProtectionObservation {
    let required_checks = value
        .get("required_status_checks")
        .and_then(serde_json::Value::as_object);
    let contexts = required_checks.and_then(|obj| {
        obj.get("contexts")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                let mut items: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                items.sort();
                items
            })
            .or_else(|| {
                obj.get("checks")
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        let mut items: Vec<String> = arr
                            .iter()
                            .filter_map(|v| {
                                v.get("context")
                                    .and_then(serde_json::Value::as_str)
                                    .map(str::to_owned)
                            })
                            .collect();
                        items.sort();
                        items
                    })
            })
    });
    let strict = required_checks
        .and_then(|obj| obj.get("strict"))
        .and_then(serde_json::Value::as_bool);
    let enforce_admins = value
        .get("enforce_admins")
        .and_then(|v| v.get("enabled").or(Some(v)))
        .and_then(serde_json::Value::as_bool);
    BranchProtectionObservation {
        branch: branch.to_owned(),
        observed: true,
        required_status_checks: contexts,
        strict_status_checks: strict,
        enforce_admins,
        alternate_merge_paths_blocked_proven: false,
    }
}

fn validate_safe_segment(field: &str, value: &str) -> Result<(), DactylError> {
    if value.is_empty()
        || value.len() > 128
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_forge_query",
            format!("local preflight: invalid repository field '{field}'"),
        ));
    }
    Ok(())
}

fn validate_api_origin(origin: &str) -> Result<(), DactylError> {
    if origin.is_empty()
        || origin.len() > 256
        || origin.contains('?')
        || origin.contains('#')
        || origin.contains('@')
        || origin.bytes().any(|b| b < 0x21 || b == 0x7F)
    {
        return Err(DactylError::Config("invalid forge API origin URL".into()));
    }
    let rest = if let Some(r) = origin.strip_prefix("https://") {
        r
    } else if let Some(r) = origin.strip_prefix("http://") {
        let host_port = r.split('/').next().unwrap_or("");
        let host = if let Some(stripped) = host_port.strip_prefix('[') {
            stripped.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        let is_loopback = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return Err(DactylError::Config(
                "forge API origin requires HTTPS (HTTP allowed only for literal loopback)".into(),
            ));
        }
        r
    } else {
        return Err(DactylError::Config(
            "forge API origin requires HTTPS (HTTP allowed only for literal loopback)".into(),
        ));
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(DactylError::Config("invalid forge API origin URL".into()));
    }
    Ok(())
}

fn validate_bounded_text(field: &str, value: &str, max_len: usize) -> Result<(), DactylError> {
    if value.trim().is_empty()
        || value.len() > max_len
        || value.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_forge_query",
            format!("local preflight: invalid forge field '{field}'"),
        ));
    }
    Ok(())
}

fn validate_git_sha(field: &str, value: &str) -> Result<(), DactylError> {
    let valid_len = value.len() == 40 || value.len() == 64;
    let valid_hex = value.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid_len || !valid_hex {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_forge_query",
            format!("local preflight: invalid git SHA in '{field}'"),
        ));
    }
    Ok(())
}

fn sanitize_detail(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_DETAIL_BYTES)
        .collect();
    if filtered.trim().is_empty() {
        "unspecified".to_owned()
    } else {
        filtered
    }
}

/// Strictly revalidate a `304 Not Modified` response against a caller-supplied
/// cached observation. Returns `Unknown(StaleCache)` whenever cache provenance,
/// ETag, repository, PR identity, SHA binding, or integrity fails to match.
#[cfg_attr(not(any(feature = "neon", feature = "supabase")), allow(dead_code))]
pub(crate) fn revalidate_304_against_cache(
    query: &PullRequestObservationQuery,
    response_etag: Option<String>,
    observed_at_http_date: Option<String>,
    rate_limit_remaining: Option<u64>,
    rate_limit_reset_epoch: Option<u64>,
    pages_fetched: usize,
) -> Result<PullRequestObservation, DactylError> {
    let stale = |detail: &str| {
        PullRequestObservation::unknown_for_query(
            query,
            ObservationUnknownReason::StaleCache,
            detail,
            CacheProvenance {
                etag: response_etag
                    .clone()
                    .or_else(|| query.if_none_match_etag.clone()),
                revalidated_304: false,
                observed_at_http_date: observed_at_http_date.clone(),
                rate_limit_remaining,
                rate_limit_reset_epoch,
                retry_after_seconds: None,
                pages_fetched,
            },
            true,
        )
    };

    let Some(cached_box) = query.cached_observation.as_ref() else {
        return stale("304 Not Modified received without a cached_observation to revalidate");
    };
    let cached = cached_box.as_ref();
    if cached.validate().is_err() {
        return stale("304 Not Modified cached_observation failed digest/schema validation");
    }
    if !cached.authenticated_observation || cached.state == MergeObservationState::Unknown {
        return stale(
            "304 Not Modified cannot revalidate an unauthenticated or unknown cached observation",
        );
    }
    if cached.repository != query.repository {
        return stale("304 Not Modified cached_observation repository did not match query");
    }
    if let Some(expected_pr) = query.pr_number {
        if cached.pr_number != Some(expected_pr) {
            return stale("304 Not Modified cached_observation pr_number did not match query");
        }
    }
    if let Some(ref expected_head) = query.head_ref {
        if cached.head_ref.as_deref() != Some(expected_head.as_str()) {
            return stale("304 Not Modified cached_observation head_ref did not match query");
        }
    }
    if let Some(ref expected_base) = query.base_ref {
        if cached.base_ref.as_deref() != Some(expected_base.as_str()) {
            return stale("304 Not Modified cached_observation base_ref did not match query");
        }
    }
    if query.fetch_branch_protection && cached.branch_protection.is_none() {
        return stale(
            "304 Not Modified cached_observation missing requested branch_protection observation",
        );
    }
    if query.check_head_ref_deleted && cached.head_ref_deleted.is_none() {
        return stale(
            "304 Not Modified cached_observation missing requested head_ref_deleted observation",
        );
    }
    if let Some(ref expected_sha) = query.expected_candidate_sha {
        let expected_lower = expected_sha.to_ascii_lowercase();
        if cached.head_sha.as_deref() != Some(expected_lower.as_str()) {
            return stale(
                "304 Not Modified cached_observation head_sha did not match expected_candidate_sha",
            );
        }
    }
    let Some(req_etag) = query.if_none_match_etag.as_deref() else {
        return stale("304 Not Modified received without If-None-Match ETag");
    };
    if cached.cache.etag.as_deref() != Some(req_etag) {
        return stale(
            "304 Not Modified cached_observation ETag did not match request If-None-Match",
        );
    }
    if let Some(ref resp_etag) = response_etag {
        if resp_etag != req_etag {
            return stale("304 Not Modified response ETag differed from cached ETag");
        }
    }

    let mut refreshed = cached.clone();
    refreshed.cache.revalidated_304 = true;
    refreshed.cache.pages_fetched = pages_fetched;
    if observed_at_http_date.is_some() {
        refreshed.cache.observed_at_http_date = observed_at_http_date;
    }
    if rate_limit_remaining.is_some() {
        refreshed.cache.rate_limit_remaining = rate_limit_remaining;
    }
    if rate_limit_reset_epoch.is_some() {
        refreshed.cache.rate_limit_reset_epoch = rate_limit_reset_epoch;
    }
    refreshed.observation_digest = refreshed.compute_digest()?;
    refreshed.validate()?;
    Ok(refreshed)
}

#[cfg(any(feature = "neon", feature = "supabase"))]
mod client {
    use std::io::Read as _;
    use std::sync::Arc;
    use std::time::Instant;

    use reqwest::header::{
        HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, IF_NONE_MATCH, USER_AGENT,
    };

    use super::*;
    use crate::budget::ResourceBudget;
    use crate::http_pool::{
        acquire_client, in_tokio_runtime, read_bounded_body_async, validate_endpoint,
        AsyncBodyError, SharedHttpClient,
    };

    /// Authenticated, bounded HTTP forge observation client built on Dactyl's
    /// shared [`SharedHttpClient`] (`redirect::Policy::none()`, `retry::never()`).
    ///
    /// Credentials are redacted in [`std::fmt::Debug`] and never echoed in
    /// errors or serialized observations.
    #[derive(Clone)]
    pub struct ForgeObservationClient {
        api_origin: String,
        token: String,
        user_agent: String,
        budget: ResourceBudget,
        http: Arc<SharedHttpClient>,
    }

    impl std::fmt::Debug for ForgeObservationClient {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ForgeObservationClient")
                .field("api_origin", &"[redacted]")
                .field("token", &"[redacted]")
                .field("user_agent", &self.user_agent)
                .field("budget", &self.budget)
                .finish()
        }
    }

    struct RawHttpResponse {
        status: u16,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl ForgeObservationClient {
        /// Construct a validated forge observation client bound to `api_origin`.
        pub fn new(
            api_origin: impl Into<String>,
            token: impl Into<String>,
            budget: ResourceBudget,
        ) -> Result<Self, DactylError> {
            budget.validate()?;
            let api_origin = api_origin.into().trim_end_matches('/').to_owned();
            validate_endpoint(&api_origin)?;
            let token = token.into();
            if token.is_empty()
                || token.len() > 16384
                || !token.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Authentication,
                    "invalid_token",
                    "local preflight: invalid forge authentication token",
                ));
            }
            let http = acquire_client(budget)?;
            Ok(Self {
                api_origin,
                token,
                user_agent: "dactyl-db/forge-observation".to_owned(),
                budget,
                http,
            })
        }

        /// Override the `User-Agent` header sent on forge API requests.
        pub fn with_user_agent(
            mut self,
            user_agent: impl Into<String>,
        ) -> Result<Self, DactylError> {
            let ua = user_agent.into();
            validate_bounded_text("user_agent", &ua, 128)?;
            self.user_agent = ua;
            Ok(self)
        }

        /// Synchronously observe pull-request state against the authenticated forge API.
        pub fn observe_pull_request(
            &self,
            query: &PullRequestObservationQuery,
        ) -> Result<PullRequestObservation, DactylError> {
            query.validate()?;
            if !query.repository.provider.is_github_rest() {
                return PullRequestObservation::unknown_for_query(
                    query,
                    ObservationUnknownReason::UnsupportedProvider,
                    "forge observation client only supports GitHub REST API providers",
                    CacheProvenance::default(),
                    false,
                );
            }
            if query.repository.api_origin != self.api_origin {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::InvalidOperation,
                    "forge_origin_mismatch",
                    "local preflight: query repository api_origin does not match client api_origin",
                ));
            }

            let this = self.clone();
            let query_owned = query.clone();
            if in_tokio_runtime() {
                std::thread::Builder::new()
                    .name("dactyl-forge-obs".into())
                    .spawn(move || this.observe_pull_request_sync_inner(&query_owned))
                    .map_err(|_| {
                        DactylError::adapter(
                            AdapterErrorKind::Unavailable,
                            "local preflight: forge observation worker thread failed",
                        )
                    })?
                    .join()
                    .map_err(|_| {
                        DactylError::adapter(
                            AdapterErrorKind::Unavailable,
                            "local preflight: forge observation worker thread panicked",
                        )
                    })?
            } else {
                self.observe_pull_request_sync_inner(query)
            }
        }

        /// Asynchronously observe pull-request state against the authenticated forge API.
        pub async fn observe_pull_request_async(
            &self,
            query: &PullRequestObservationQuery,
        ) -> Result<PullRequestObservation, DactylError> {
            query.validate()?;
            if !query.repository.provider.is_github_rest() {
                return PullRequestObservation::unknown_for_query(
                    query,
                    ObservationUnknownReason::UnsupportedProvider,
                    "forge observation client only supports GitHub REST API providers",
                    CacheProvenance::default(),
                    false,
                );
            }
            if query.repository.api_origin != self.api_origin {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::InvalidOperation,
                    "forge_origin_mismatch",
                    "local preflight: query repository api_origin does not match client api_origin",
                ));
            }

            let mut pages_fetched = 0usize;
            let (pr_json, primary_headers) = if let Some(pr_number) = query.pr_number {
                let url = format!(
                    "{}/repos/{}/{}/pulls/{}",
                    self.api_origin, query.repository.owner, query.repository.repo, pr_number
                );
                pages_fetched += 1;
                let resp = match self
                    .get_async(&url, query.if_none_match_etag.as_deref())
                    .await
                {
                    Ok(r) => r,
                    Err(reason) => {
                        return PullRequestObservation::unknown_for_query(
                            query,
                            reason,
                            "forge PR request failed before receiving a valid response",
                            CacheProvenance {
                                pages_fetched,
                                ..CacheProvenance::default()
                            },
                            false,
                        );
                    }
                };
                if resp.status == 304 {
                    return revalidate_304_against_cache(
                        query,
                        extract_header_str(&resp.headers, "etag"),
                        extract_header_str(&resp.headers, "date"),
                        extract_header_u64(&resp.headers, "x-ratelimit-remaining"),
                        extract_header_u64(&resp.headers, "x-ratelimit-reset"),
                        pages_fetched,
                    );
                }
                if let Some(unknown) =
                    classify_non_200_status(query, resp.status, &resp.headers, pages_fetched)?
                {
                    return Ok(unknown);
                }
                let json: serde_json::Value = match serde_json::from_slice(&resp.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return PullRequestObservation::unknown_for_query(
                            query,
                            ObservationUnknownReason::MalformedResponse,
                            "failed to parse GitHub PR JSON body",
                            cache_from_headers(&resp.headers, pages_fetched),
                            true,
                        );
                    }
                };
                (json, resp.headers)
            } else {
                let head_ref = query.head_ref.as_deref().unwrap_or("");
                let mut matches: Vec<serde_json::Value> = Vec::new();
                let mut last_headers = HeaderMap::new();
                let mut has_more_pages = false;
                for page in 1..=query.max_pages {
                    let mut url = format!(
                        "{}/repos/{}/{}/pulls?state=all&per_page=100&page={}",
                        self.api_origin, query.repository.owner, query.repository.repo, page
                    );
                    if let Some(ref base_ref) = query.base_ref {
                        url.push_str("&base=");
                        url.push_str(&percent_encode_query_value(base_ref));
                    }
                    pages_fetched += 1;
                    let etag_for_req = if page == 1 {
                        query.if_none_match_etag.as_deref()
                    } else {
                        None
                    };
                    let resp = match self.get_async(&url, etag_for_req).await {
                        Ok(r) => r,
                        Err(reason) => {
                            return PullRequestObservation::unknown_for_query(
                                query,
                                reason,
                                "forge PR list request failed before receiving a valid response",
                                CacheProvenance {
                                    pages_fetched,
                                    ..CacheProvenance::default()
                                },
                                false,
                            );
                        }
                    };
                    if resp.status == 304 && page == 1 {
                        return revalidate_304_against_cache(
                            query,
                            extract_header_str(&resp.headers, "etag"),
                            extract_header_str(&resp.headers, "date"),
                            extract_header_u64(&resp.headers, "x-ratelimit-remaining"),
                            extract_header_u64(&resp.headers, "x-ratelimit-reset"),
                            pages_fetched,
                        );
                    }
                    if let Some(unknown) =
                        classify_non_200_status(query, resp.status, &resp.headers, pages_fetched)?
                    {
                        return Ok(unknown);
                    }
                    let list: Vec<serde_json::Value> = match serde_json::from_slice(&resp.body) {
                        Ok(v) => v,
                        Err(_) => {
                            return PullRequestObservation::unknown_for_query(
                                query,
                                ObservationUnknownReason::MalformedResponse,
                                "failed to parse GitHub PR list JSON array",
                                cache_from_headers(&resp.headers, pages_fetched),
                                true,
                            );
                        }
                    };
                    for item in list {
                        if pr_matches_head_and_base(&item, head_ref, query.base_ref.as_deref()) {
                            matches.push(item);
                        }
                    }
                    has_more_pages = link_header_has_next(&resp.headers);
                    last_headers = resp.headers;
                    if matches.len() > 1 {
                        return PullRequestObservation::unknown_for_query(
                            query,
                            ObservationUnknownReason::AmbiguousHeadMatch,
                            format!(
                                "multiple pull requests ({}) matched head_ref '{}'",
                                matches.len(),
                                sanitize_detail(head_ref)
                            ),
                            cache_from_headers(&last_headers, pages_fetched),
                            true,
                        );
                    }
                    if !has_more_pages {
                        break;
                    }
                }
                if matches.len() > 1 {
                    return PullRequestObservation::unknown_for_query(
                        query,
                        ObservationUnknownReason::AmbiguousHeadMatch,
                        format!(
                            "multiple pull requests ({}) matched head_ref '{}'",
                            matches.len(),
                            sanitize_detail(head_ref)
                        ),
                        cache_from_headers(&last_headers, pages_fetched),
                        true,
                    );
                }
                if matches.is_empty() {
                    let reason = if has_more_pages {
                        ObservationUnknownReason::PaginationLimitExceeded
                    } else {
                        ObservationUnknownReason::NotFound
                    };
                    let detail = if has_more_pages {
                        format!(
                            "head_ref '{}' not found within bounded {} pages",
                            sanitize_detail(head_ref),
                            query.max_pages
                        )
                    } else {
                        format!(
                            "no pull request found matching head_ref '{}'",
                            sanitize_detail(head_ref)
                        )
                    };
                    return PullRequestObservation::unknown_for_query(
                        query,
                        reason,
                        detail,
                        cache_from_headers(&last_headers, pages_fetched),
                        true,
                    );
                }
                if has_more_pages {
                    // Could be another same-name head on a subsequent page beyond max_pages.
                    return PullRequestObservation::unknown_for_query(
                        query,
                        ObservationUnknownReason::PaginationLimitExceeded,
                        format!(
                            "pagination bound ({}) reached while verifying unique head_ref match",
                            query.max_pages
                        ),
                        cache_from_headers(&last_headers, pages_fetched),
                        true,
                    );
                }
                (matches.remove(0), last_headers)
            };

            let head_sha = pr_json
                .get("head")
                .and_then(|h| h.get("sha"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_ascii_lowercase);
            let base_ref = pr_json
                .get("base")
                .and_then(|b| b.get("ref"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let head_ref_str = pr_json
                .get("head")
                .and_then(|h| h.get("ref"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let merge_commit_sha = pr_json
                .get("merge_commit_sha")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);

            let check_runs_json = if query.fetch_checks {
                if let Some(ref sha) = head_sha {
                    let url = format!(
                        "{}/repos/{}/{}/commits/{}/check-runs?per_page=100",
                        self.api_origin, query.repository.owner, query.repository.repo, sha
                    );
                    match self.get_async(&url, None).await {
                        Ok(resp) if resp.status == 200 => {
                            match serde_json::from_slice::<serde_json::Value>(&resp.body) {
                                Ok(parsed) => Some(parsed),
                                Err(_) => {
                                    return PullRequestObservation::unknown_for_query(
                                        query,
                                        ObservationUnknownReason::MalformedResponse,
                                        "GitHub check-runs response was not valid JSON",
                                        cache_from_headers(&primary_headers, pages_fetched),
                                        true,
                                    );
                                }
                            }
                        }
                        Ok(resp) => {
                            if let Some(unknown) = classify_non_200_status(
                                query,
                                resp.status,
                                &resp.headers,
                                pages_fetched,
                            )? {
                                return Ok(unknown);
                            }
                            return PullRequestObservation::unknown_for_query(
                                query,
                                ObservationUnknownReason::MalformedResponse,
                                format!("GitHub check-runs request returned HTTP {}", resp.status),
                                cache_from_headers(&primary_headers, pages_fetched),
                                true,
                            );
                        }
                        Err(reason) => {
                            return PullRequestObservation::unknown_for_query(
                                query,
                                reason,
                                "GitHub check-runs request failed or timed out",
                                cache_from_headers(&primary_headers, pages_fetched),
                                true,
                            );
                        }
                    }
                } else {
                    return PullRequestObservation::unknown_for_query(
                        query,
                        ObservationUnknownReason::MalformedResponse,
                        "fetch_checks requested but PR payload omitted head.sha",
                        cache_from_headers(&primary_headers, pages_fetched),
                        true,
                    );
                }
            } else {
                None
            };

            let branch_protection_json = if query.fetch_branch_protection {
                if let Some(ref branch) = base_ref {
                    let url = format!(
                        "{}/repos/{}/{}/branches/{}/protection",
                        self.api_origin,
                        query.repository.owner,
                        query.repository.repo,
                        percent_encode_path_segment(branch)
                    );
                    if let Ok(resp) = self.get_async(&url, None).await {
                        if resp.status == 200 {
                            serde_json::from_slice::<serde_json::Value>(&resp.body).ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let merge_commit_json = if query.fetch_merge_commit {
                if let Some(ref mc_sha) = merge_commit_sha {
                    let url = format!(
                        "{}/repos/{}/{}/commits/{}",
                        self.api_origin, query.repository.owner, query.repository.repo, mc_sha
                    );
                    if let Ok(resp) = self.get_async(&url, None).await {
                        if resp.status == 200 {
                            serde_json::from_slice::<serde_json::Value>(&resp.body).ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let head_ref_deleted = if query.check_head_ref_deleted {
                if let Some(ref branch) = head_ref_str {
                    let url = format!(
                        "{}/repos/{}/{}/git/ref/heads/{}",
                        self.api_origin,
                        query.repository.owner,
                        query.repository.repo,
                        percent_encode_ref_path(branch)
                    );
                    match self.get_async(&url, None).await {
                        Ok(resp) if resp.status == 404 => Some(true),
                        Ok(resp) if resp.status == 200 => Some(false),
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let cache = cache_from_headers(&primary_headers, pages_fetched);
            normalize_github_pr_observation(
                &pr_json,
                check_runs_json.as_ref(),
                branch_protection_json.as_ref(),
                merge_commit_json.as_ref(),
                head_ref_deleted,
                query,
                cache,
            )
        }

        fn observe_pull_request_sync_inner(
            &self,
            query: &PullRequestObservationQuery,
        ) -> Result<PullRequestObservation, DactylError> {
            let mut pages_fetched = 0usize;
            let (pr_json, primary_headers) = if let Some(pr_number) = query.pr_number {
                let url = format!(
                    "{}/repos/{}/{}/pulls/{}",
                    self.api_origin, query.repository.owner, query.repository.repo, pr_number
                );
                pages_fetched += 1;
                let resp = match self.get_sync(&url, query.if_none_match_etag.as_deref()) {
                    Ok(r) => r,
                    Err(reason) => {
                        return PullRequestObservation::unknown_for_query(
                            query,
                            reason,
                            "forge PR request failed before receiving a valid response",
                            CacheProvenance {
                                pages_fetched,
                                ..CacheProvenance::default()
                            },
                            false,
                        );
                    }
                };
                if resp.status == 304 {
                    return revalidate_304_against_cache(
                        query,
                        extract_header_str(&resp.headers, "etag"),
                        extract_header_str(&resp.headers, "date"),
                        extract_header_u64(&resp.headers, "x-ratelimit-remaining"),
                        extract_header_u64(&resp.headers, "x-ratelimit-reset"),
                        pages_fetched,
                    );
                }
                if let Some(unknown) =
                    classify_non_200_status(query, resp.status, &resp.headers, pages_fetched)?
                {
                    return Ok(unknown);
                }
                let json: serde_json::Value = match serde_json::from_slice(&resp.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return PullRequestObservation::unknown_for_query(
                            query,
                            ObservationUnknownReason::MalformedResponse,
                            "failed to parse GitHub PR JSON body",
                            cache_from_headers(&resp.headers, pages_fetched),
                            true,
                        );
                    }
                };
                (json, resp.headers)
            } else {
                let head_ref = query.head_ref.as_deref().unwrap_or("");
                let mut matches: Vec<serde_json::Value> = Vec::new();
                let mut last_headers = HeaderMap::new();
                let mut has_more_pages = false;
                for page in 1..=query.max_pages {
                    let mut url = format!(
                        "{}/repos/{}/{}/pulls?state=all&per_page=100&page={}",
                        self.api_origin, query.repository.owner, query.repository.repo, page
                    );
                    if let Some(ref base_ref) = query.base_ref {
                        url.push_str("&base=");
                        url.push_str(&percent_encode_query_value(base_ref));
                    }
                    pages_fetched += 1;
                    let etag_for_req = if page == 1 {
                        query.if_none_match_etag.as_deref()
                    } else {
                        None
                    };
                    let resp = match self.get_sync(&url, etag_for_req) {
                        Ok(r) => r,
                        Err(reason) => {
                            return PullRequestObservation::unknown_for_query(
                                query,
                                reason,
                                "forge PR list request failed before receiving a valid response",
                                CacheProvenance {
                                    pages_fetched,
                                    ..CacheProvenance::default()
                                },
                                false,
                            );
                        }
                    };
                    if resp.status == 304 && page == 1 {
                        return revalidate_304_against_cache(
                            query,
                            extract_header_str(&resp.headers, "etag"),
                            extract_header_str(&resp.headers, "date"),
                            extract_header_u64(&resp.headers, "x-ratelimit-remaining"),
                            extract_header_u64(&resp.headers, "x-ratelimit-reset"),
                            pages_fetched,
                        );
                    }
                    if let Some(unknown) =
                        classify_non_200_status(query, resp.status, &resp.headers, pages_fetched)?
                    {
                        return Ok(unknown);
                    }
                    let list: Vec<serde_json::Value> = match serde_json::from_slice(&resp.body) {
                        Ok(v) => v,
                        Err(_) => {
                            return PullRequestObservation::unknown_for_query(
                                query,
                                ObservationUnknownReason::MalformedResponse,
                                "failed to parse GitHub PR list JSON array",
                                cache_from_headers(&resp.headers, pages_fetched),
                                true,
                            );
                        }
                    };
                    for item in list {
                        if pr_matches_head_and_base(&item, head_ref, query.base_ref.as_deref()) {
                            matches.push(item);
                        }
                    }
                    has_more_pages = link_header_has_next(&resp.headers);
                    last_headers = resp.headers;
                    if matches.len() > 1 {
                        return PullRequestObservation::unknown_for_query(
                            query,
                            ObservationUnknownReason::AmbiguousHeadMatch,
                            format!(
                                "multiple pull requests ({}) matched head_ref '{}'",
                                matches.len(),
                                sanitize_detail(head_ref)
                            ),
                            cache_from_headers(&last_headers, pages_fetched),
                            true,
                        );
                    }
                    if !has_more_pages {
                        break;
                    }
                }
                if matches.len() > 1 {
                    return PullRequestObservation::unknown_for_query(
                        query,
                        ObservationUnknownReason::AmbiguousHeadMatch,
                        format!(
                            "multiple pull requests ({}) matched head_ref '{}'",
                            matches.len(),
                            sanitize_detail(head_ref)
                        ),
                        cache_from_headers(&last_headers, pages_fetched),
                        true,
                    );
                }
                if matches.is_empty() {
                    let reason = if has_more_pages {
                        ObservationUnknownReason::PaginationLimitExceeded
                    } else {
                        ObservationUnknownReason::NotFound
                    };
                    let detail = if has_more_pages {
                        format!(
                            "head_ref '{}' not found within bounded {} pages",
                            sanitize_detail(head_ref),
                            query.max_pages
                        )
                    } else {
                        format!(
                            "no pull request found matching head_ref '{}'",
                            sanitize_detail(head_ref)
                        )
                    };
                    return PullRequestObservation::unknown_for_query(
                        query,
                        reason,
                        detail,
                        cache_from_headers(&last_headers, pages_fetched),
                        true,
                    );
                }
                if has_more_pages {
                    return PullRequestObservation::unknown_for_query(
                        query,
                        ObservationUnknownReason::PaginationLimitExceeded,
                        format!(
                            "pagination bound ({}) reached while verifying unique head_ref match",
                            query.max_pages
                        ),
                        cache_from_headers(&last_headers, pages_fetched),
                        true,
                    );
                }
                (matches.remove(0), last_headers)
            };

            let head_sha = pr_json
                .get("head")
                .and_then(|h| h.get("sha"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_ascii_lowercase);
            let base_ref = pr_json
                .get("base")
                .and_then(|b| b.get("ref"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let head_ref_str = pr_json
                .get("head")
                .and_then(|h| h.get("ref"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let merge_commit_sha = pr_json
                .get("merge_commit_sha")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);

            let check_runs_json = if query.fetch_checks {
                if let Some(ref sha) = head_sha {
                    let url = format!(
                        "{}/repos/{}/{}/commits/{}/check-runs?per_page=100",
                        self.api_origin, query.repository.owner, query.repository.repo, sha
                    );
                    match self.get_sync(&url, None) {
                        Ok(resp) if resp.status == 200 => {
                            match serde_json::from_slice::<serde_json::Value>(&resp.body) {
                                Ok(parsed) => Some(parsed),
                                Err(_) => {
                                    return PullRequestObservation::unknown_for_query(
                                        query,
                                        ObservationUnknownReason::MalformedResponse,
                                        "GitHub check-runs response was not valid JSON",
                                        cache_from_headers(&primary_headers, pages_fetched),
                                        true,
                                    );
                                }
                            }
                        }
                        Ok(resp) => {
                            if let Some(unknown) = classify_non_200_status(
                                query,
                                resp.status,
                                &resp.headers,
                                pages_fetched,
                            )? {
                                return Ok(unknown);
                            }
                            return PullRequestObservation::unknown_for_query(
                                query,
                                ObservationUnknownReason::MalformedResponse,
                                format!("GitHub check-runs request returned HTTP {}", resp.status),
                                cache_from_headers(&primary_headers, pages_fetched),
                                true,
                            );
                        }
                        Err(reason) => {
                            return PullRequestObservation::unknown_for_query(
                                query,
                                reason,
                                "GitHub check-runs request failed or timed out",
                                cache_from_headers(&primary_headers, pages_fetched),
                                true,
                            );
                        }
                    }
                } else {
                    return PullRequestObservation::unknown_for_query(
                        query,
                        ObservationUnknownReason::MalformedResponse,
                        "fetch_checks requested but PR payload omitted head.sha",
                        cache_from_headers(&primary_headers, pages_fetched),
                        true,
                    );
                }
            } else {
                None
            };

            let branch_protection_json = if query.fetch_branch_protection {
                if let Some(ref branch) = base_ref {
                    let url = format!(
                        "{}/repos/{}/{}/branches/{}/protection",
                        self.api_origin,
                        query.repository.owner,
                        query.repository.repo,
                        percent_encode_path_segment(branch)
                    );
                    if let Ok(resp) = self.get_sync(&url, None) {
                        if resp.status == 200 {
                            serde_json::from_slice::<serde_json::Value>(&resp.body).ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let merge_commit_json = if query.fetch_merge_commit {
                if let Some(ref mc_sha) = merge_commit_sha {
                    let url = format!(
                        "{}/repos/{}/{}/commits/{}",
                        self.api_origin, query.repository.owner, query.repository.repo, mc_sha
                    );
                    if let Ok(resp) = self.get_sync(&url, None) {
                        if resp.status == 200 {
                            serde_json::from_slice::<serde_json::Value>(&resp.body).ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let head_ref_deleted = if query.check_head_ref_deleted {
                if let Some(ref branch) = head_ref_str {
                    let url = format!(
                        "{}/repos/{}/{}/git/ref/heads/{}",
                        self.api_origin,
                        query.repository.owner,
                        query.repository.repo,
                        percent_encode_ref_path(branch)
                    );
                    match self.get_sync(&url, None) {
                        Ok(resp) if resp.status == 404 => Some(true),
                        Ok(resp) if resp.status == 200 => Some(false),
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let cache = cache_from_headers(&primary_headers, pages_fetched);
            normalize_github_pr_observation(
                &pr_json,
                check_runs_json.as_ref(),
                branch_protection_json.as_ref(),
                merge_commit_json.as_ref(),
                head_ref_deleted,
                query,
                cache,
            )
        }

        fn build_headers(
            &self,
            if_none_match: Option<&str>,
        ) -> Result<HeaderMap, ObservationUnknownReason> {
            let mut headers = HeaderMap::new();
            let mut auth = HeaderValue::from_str(&format!("Bearer {}", self.token))
                .map_err(|_| ObservationUnknownReason::Unauthenticated)?;
            auth.set_sensitive(true);
            headers.insert(AUTHORIZATION, auth);
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            );
            headers.insert(
                "x-github-api-version",
                HeaderValue::from_static("2022-11-28"),
            );
            let ua = HeaderValue::from_str(&self.user_agent)
                .map_err(|_| ObservationUnknownReason::MalformedResponse)?;
            headers.insert(USER_AGENT, ua);
            if let Some(etag) = if_none_match {
                let etag_val = HeaderValue::from_str(etag)
                    .map_err(|_| ObservationUnknownReason::StaleCache)?;
                headers.insert(IF_NONE_MATCH, etag_val);
            }
            Ok(headers)
        }

        fn get_sync(
            &self,
            url: &str,
            if_none_match: Option<&str>,
        ) -> Result<RawHttpResponse, ObservationUnknownReason> {
            let deadline = Instant::now() + self.budget.request_timeout();
            let _permit = self
                .http
                .acquire_permit(deadline)
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            let client = self
                .http
                .blocking_client()
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            let headers = self.build_headers(if_none_match)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ObservationUnknownReason::TransportOfflineOrTimeout);
            }
            let response = client
                .get(url)
                .headers(headers)
                .timeout(remaining)
                .send()
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            let status = response.status().as_u16();
            let resp_headers = response.headers().clone();
            let max_bytes = self.budget.max_wire_bytes();
            if response
                .content_length()
                .is_some_and(|declared| declared > max_bytes)
            {
                return Err(ObservationUnknownReason::MalformedResponse);
            }
            let mut body = Vec::new();
            let mut limited = response.take(max_bytes.saturating_add(1));
            limited
                .read_to_end(&mut body)
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            if (body.len() as u64) > max_bytes {
                return Err(ObservationUnknownReason::MalformedResponse);
            }
            Ok(RawHttpResponse {
                status,
                headers: resp_headers,
                body,
            })
        }

        async fn get_async(
            &self,
            url: &str,
            if_none_match: Option<&str>,
        ) -> Result<RawHttpResponse, ObservationUnknownReason> {
            let deadline = Instant::now() + self.budget.request_timeout();
            let _permit = self
                .http
                .acquire_permit_async(deadline)
                .await
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            let client = self
                .http
                .async_client()
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            let headers = self.build_headers(if_none_match)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ObservationUnknownReason::TransportOfflineOrTimeout);
            }
            let response = client
                .get(url)
                .headers(headers)
                .timeout(remaining)
                .send()
                .await
                .map_err(|_| ObservationUnknownReason::TransportOfflineOrTimeout)?;
            let status = response.status().as_u16();
            let resp_headers = response.headers().clone();
            let body = read_bounded_body_async(response, self.budget.max_wire_bytes())
                .await
                .map_err(|err| match err {
                    AsyncBodyError::TooLarge => ObservationUnknownReason::MalformedResponse,
                    AsyncBodyError::Transport(_) => {
                        ObservationUnknownReason::TransportOfflineOrTimeout
                    }
                })?;
            Ok(RawHttpResponse {
                status,
                headers: resp_headers,
                body,
            })
        }
    }

    fn classify_non_200_status(
        query: &PullRequestObservationQuery,
        status: u16,
        headers: &HeaderMap,
        pages_fetched: usize,
    ) -> Result<Option<PullRequestObservation>, DactylError> {
        if status == 200 {
            return Ok(None);
        }
        let cache = cache_from_headers(headers, pages_fetched);
        let (reason, detail) = match status {
            301 | 302 | 303 | 307 | 308 => (
                ObservationUnknownReason::RepositoryMovedOrForked,
                format!("forge returned HTTP {status} redirect without following"),
            ),
            401 => (
                ObservationUnknownReason::Unauthenticated,
                "forge rejected credentials with HTTP 401".to_owned(),
            ),
            403 => {
                if cache.rate_limit_remaining == Some(0) || cache.retry_after_seconds.is_some() {
                    (
                        ObservationUnknownReason::RateLimited,
                        "forge rate-limited request with HTTP 403".to_owned(),
                    )
                } else {
                    (
                        ObservationUnknownReason::Forbidden,
                        "forge denied access with HTTP 403".to_owned(),
                    )
                }
            }
            404 => (
                ObservationUnknownReason::NotFound,
                "forge returned HTTP 404 (not found or inaccessible)".to_owned(),
            ),
            429 => (
                ObservationUnknownReason::RateLimited,
                "forge rate-limited request with HTTP 429".to_owned(),
            ),
            _ => (
                ObservationUnknownReason::MalformedResponse,
                format!("forge returned unexpected HTTP status {status}"),
            ),
        };
        Ok(Some(PullRequestObservation::unknown_for_query(
            query, reason, detail, cache, true,
        )?))
    }

    fn cache_from_headers(headers: &HeaderMap, pages_fetched: usize) -> CacheProvenance {
        CacheProvenance {
            etag: extract_header_str(headers, "etag"),
            revalidated_304: false,
            observed_at_http_date: extract_header_str(headers, "date"),
            rate_limit_remaining: extract_header_u64(headers, "x-ratelimit-remaining"),
            rate_limit_reset_epoch: extract_header_u64(headers, "x-ratelimit-reset"),
            retry_after_seconds: extract_header_u64(headers, "retry-after"),
            pages_fetched,
        }
    }

    fn extract_header_str(headers: &HeaderMap, name: &str) -> Option<String> {
        let raw = headers.get(name)?.to_str().ok()?.trim();
        if raw.is_empty() || raw.len() > MAX_FORGE_FIELD_BYTES {
            return None;
        }
        Some(raw.to_owned())
    }

    fn extract_header_u64(headers: &HeaderMap, name: &str) -> Option<u64> {
        headers.get(name)?.to_str().ok()?.trim().parse::<u64>().ok()
    }

    fn link_header_has_next(headers: &HeaderMap) -> bool {
        headers
            .get_all("link")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|header| {
                header.split(',').any(|part| {
                    part.split(';').skip(1).any(|param| {
                        let trimmed = param.trim();
                        trimmed.eq_ignore_ascii_case("rel=\"next\"")
                            || trimmed.eq_ignore_ascii_case("rel=next")
                    })
                })
            })
    }

    fn pr_matches_head_and_base(
        item: &serde_json::Value,
        expected_head: &str,
        expected_base: Option<&str>,
    ) -> bool {
        let head = item.get("head").and_then(serde_json::Value::as_object);
        let base = item.get("base").and_then(serde_json::Value::as_object);
        let (Some(head), Some(base)) = (head, base) else {
            return false;
        };
        if let Some(exp_base) = expected_base {
            let obs_base = base.get("ref").and_then(serde_json::Value::as_str);
            if obs_base != Some(exp_base) {
                return false;
            }
        }
        let obs_ref = head.get("ref").and_then(serde_json::Value::as_str);
        let obs_label = head.get("label").and_then(serde_json::Value::as_str);
        if expected_head.contains(':') {
            obs_label == Some(expected_head)
        } else {
            obs_ref == Some(expected_head)
        }
    }

    fn percent_encode_query_value(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for byte in raw.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(byte as char);
            } else {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{byte:02X}");
            }
        }
        out
    }

    fn percent_encode_path_segment(raw: &str) -> String {
        percent_encode_query_value(raw)
    }

    fn percent_encode_ref_path(raw: &str) -> String {
        raw.split('/')
            .map(percent_encode_path_segment)
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[cfg(any(feature = "neon", feature = "supabase"))]
pub use client::ForgeObservationClient;
