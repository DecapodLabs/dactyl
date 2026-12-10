//! Explicit native Supabase RPC configuration; authentication remains caller-owned.

pub const SUPABASE_RPC_CONTRACT_VERSION: u16 = 1;

/// Project configuration is separate from the current user's bearer token.
/// Validation is performed when the route is validated/opened, without network I/O.
#[derive(Clone, PartialEq, Eq)]
pub struct SupabaseRpcConfig {
    project_origin: String,
    publishable_key: String,
    schema: String,
    device_gateway: bool,
    strict_request_proof: bool,
}
impl SupabaseRpcConfig {
    /// Select version 1 and the default `dactyl_api` API schema.
    pub fn v1(origin: impl Into<String>, publishable_key: impl Into<String>) -> Self {
        Self {
            project_origin: origin.into(),
            publishable_key: publishable_key.into(),
            schema: "dactyl_api".into(),
            device_gateway: false,
            strict_request_proof: false,
        }
    }
    pub fn with_schema(mut self, schema: impl Into<String>) -> Self {
        self.schema = schema.into();
        self
    }
    /// Route sender-constrained (`AuthScheme::DPoP`) data and control RPCs
    /// through the configured origin's Edge gateway endpoints instead of direct
    /// `/rest/v1/rpc/*` paths.
    pub fn with_device_gateway(mut self) -> Self {
        self.device_gateway = true;
        self
    }
    pub fn uses_device_gateway(&self) -> bool {
        self.device_gateway
    }
    /// Require a fresh payload-bound `AuthScheme::DPoP` request proof on every
    /// protected data, control, reconciliation, account, and logout request
    /// emitted through this configuration (`#167`).
    ///
    /// Automatically active for [`crate::FIRST_PARTY_CLOUD_ORIGIN`]
    /// (`https://api.decapodlabs.ai`); callers may also opt in explicitly on
    /// staging, private, or loopback test origins.
    pub fn with_strict_request_proof(mut self) -> Self {
        self.strict_request_proof = true;
        self
    }
    /// Whether protected requests through this configuration require a fresh
    /// payload-bound `DPoP` proof and fail closed before network I/O when no
    /// signer is configured or the signer returns [`crate::RequestProof::bearer`].
    pub fn requires_request_proof(&self) -> bool {
        self.strict_request_proof
            || crate::connector::is_first_party_cloud_origin(&self.project_origin)
    }
    pub fn project_origin(&self) -> &str {
        &self.project_origin
    }
    /// Explicit access for the credential owner; never log this value.
    pub fn publishable_key(&self) -> &str {
        &self.publishable_key
    }
    pub fn schema(&self) -> &str {
        &self.schema
    }
    pub fn contract_version(&self) -> u16 {
        SUPABASE_RPC_CONTRACT_VERSION
    }
}
impl std::fmt::Debug for SupabaseRpcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupabaseRpcConfig")
            .field("project_origin", &"[redacted]")
            .field("publishable_key", &"[redacted]")
            .field("schema", &"[redacted]")
            .field("contract_version", &SUPABASE_RPC_CONTRACT_VERSION)
            .field("device_gateway", &self.device_gateway)
            .field("strict_request_proof", &self.requires_request_proof())
            .finish()
    }
}
