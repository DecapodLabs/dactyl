//! Dactyl — a lightweight Rust storage driver for local SQLite, Decapod Cloud
//! (native Supabase RPC), and explicit Neon/Supabase service routes.
//!
//! Applications select local SQLite ([`LogicalTarget::local`]) or Decapod Cloud
//! ([`LogicalTarget::cloud`]) per workspace. Dactyl owns backend selection,
//! parameter binding, response normalization, physical atomic batches, access
//! mode, and local durability. It does not own schema policy, migration
//! ids/order, retries, analytics, or business logic.

mod action_receipt;
mod adapter;
mod budget;
mod cleanup_receipt;
#[cfg(feature = "supabase")]
mod cloud;
mod connector;
mod contract;
mod forge_observation;
#[cfg(any(feature = "neon", feature = "supabase"))]
mod http_pool;
mod inspection;
mod memoria_transport;
mod observation;
mod receipt_numeric_v2;
mod rows;
mod runner_cleanup;
mod schema;
mod supabase_rpc;

pub mod error;

pub use crate::action_receipt::{
    ActionReceiptAppendOutcome, ActionReceiptAppendRequest, ActionReceiptEnvelope,
    ActionReceiptPage, ActionReceiptReconciliation, ActionReceiptStatus, ReceiptCursor,
    ACTION_RECEIPT_ENVELOPE_VERSION, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION,
    GENESIS_RECEIPT_CHAIN_HASH, MAX_ACTION_RECEIPT_CAUSAL_PARENTS,
    MAX_ACTION_RECEIPT_PAYLOAD_BYTES, MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES,
    MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS,
};
pub use crate::budget::{
    FailureOrigin, MutationOutcome, ReadRetryPolicy, ResourceBudget, RESOURCE_BUDGET_VERSION,
};
pub use crate::cleanup_receipt::{
    CleanupEffectOutcome, CleanupEffectReceipt, CleanupTarget, CleanupTargetKind,
    ObservedResourceState, OwnershipTag, ReclaimMeasurementTruth, ReclaimedBytesReport,
    ResourceOwnerScope, RetentionClass, RunnerBackendKind, RunnerStoreScope, CLEANUP_RECEIPT_KIND,
    CLEANUP_RECEIPT_SCHEMA_VERSION,
};
pub use crate::connector::{
    canonical_signup_url, AccountOperation, AuthScheme, AuthenticationSecrets, AuthenticationStart,
    CloudEnrollmentDiagnostic, CloudRecoveryFacts, CloudResponseMetadata, DecisionOutcome,
    EffectProvenance, EffectStatus, ExecutionPhase, LogicalConnector, LogicalTarget, MfaChallenge,
    MfaFactorSummary, MfaTotpEnrollment, ObservationSource, OperationAttempt,
    ReconciliationObservation, RecoveryActionCategory, RequestProof, RequestProofInput,
    RequestProofIntegrity, RequestProofSigner, ScmCredential, ScmProvider, UserSession,
    CLOUD_SIGNUP_URL, DEFAULT_CLOUD_ORIGIN, FIRST_PARTY_AUTH_PATH, FIRST_PARTY_CLOUD_ORIGIN,
    FIRST_PARTY_REPO_PATH_PREFIX, FIRST_PARTY_WEBAPP_ORIGIN, MAX_RETRY_AFTER_SECONDS,
    PROVENANCE_CONTRACT_VERSION,
};
pub use crate::contract::{
    AccessMode, AtomicResult, BackupResult, GeneratedKey, IntegrityReport, OpenOptions, Operation,
    OperationKind, OperationResult, RecoveryJournalMode, RecoveryOptions, RecoveryResult,
    StorageContext, WriteResult, STORAGE_CONTEXT_VERSION,
};
pub use crate::error::{
    AdapterErrorKind, DactylError, OperationalAction, OperationalDisposition, ServiceOutcomeClass,
};
#[cfg(any(feature = "neon", feature = "supabase"))]
pub use crate::forge_observation::ForgeObservationClient;
pub use crate::forge_observation::{
    normalize_github_pr_observation, BranchProtectionObservation, CacheProvenance, ForgeProvider,
    MergeMethodObserved, MergeObservationState, ObservationUnknownReason, PullRequestObservation,
    PullRequestObservationQuery, RepositoryIdentity, RequiredCheckObservation,
    FORGE_OBSERVATION_RECEIPT_KIND, FORGE_OBSERVATION_SCHEMA_VERSION, MAX_FORGE_OBSERVATION_PAGES,
};
pub use crate::inspection::{ScanOutcome, SnapshotLimits, SnapshotReader};
pub use crate::memoria_transport::{
    classify_memoria_commit_error, compute_memoria_ledger_entry_sha256, memoria_base64_decode,
    memoria_base64_encode, memoria_sha256_hex, validate_hex64, validate_memoria_archive_id,
    validate_memoria_ledger_name, validate_memoria_object_key, validate_memoria_ref_name,
    MemoriaArchiveFormat, MemoriaArchiveListQuery, MemoriaArchiveRecord, MemoriaArchiveSealRequest,
    MemoriaCommitDisposition, MemoriaCommitReconciliation, MemoriaCommitRequest,
    MemoriaCommitResponse, MemoriaEdgeQuery, MemoriaEdgeRecord, MemoriaLedgerAppendRequest,
    MemoriaLedgerEntry, MemoriaLedgerPage, MemoriaLedgerReadQuery, MemoriaObject,
    MemoriaObjectHead, MemoriaObjectKind, MemoriaObjectListQuery, MemoriaReadRequest,
    MemoriaReadResponse, MemoriaRecordIndexRow, MemoriaRecordQuery, MemoriaRefCasOp,
    MemoriaRefState, MemoriaTransportConfig, DEFAULT_MEMORIA_READ_RPC, DEFAULT_MEMORIA_WRITE_RPC,
    MAX_MEMORIA_ARCHIVE_CHUNKS, MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT,
    MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT, MAX_MEMORIA_LEDGER_PAYLOAD_BYTES,
    MAX_MEMORIA_LIST_LIMIT, MAX_MEMORIA_METADATA_BYTES, MAX_MEMORIA_OBJECTS_PER_COMMIT,
    MAX_MEMORIA_OBJECT_BYTES, MAX_MEMORIA_REF_OPS_PER_COMMIT, MAX_MEMORIA_REQUEST_BYTES,
    MEMORIA_LEDGER_GENESIS_SHA256, MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION,
    MEMORIA_OBJECT_STORE_CONTRACT_VERSION,
};
pub use crate::observation::{
    classify_observation_publish_error, compute_observation_payload_digest,
    ObservationLatestReadback, ObservationPublishDisposition, ObservationPublishReceipt,
    ObservationPublishStatus, ObservationReadQuery, ObservationReadback,
    ObservationRevisionSummary, ObservationUnitReadback, ObservationUnitRequest,
    ObservationUnitSummary, MAX_OBSERVATION_COMPLETENESS_BYTES, MAX_OBSERVATION_PAYLOAD_BYTES,
    MAX_OBSERVATION_REVISIONS_PAGE, MAX_OBSERVATION_SCOPE_BYTES, MAX_OBSERVATION_UNIT_KEY_BYTES,
    MAX_OBSERVATION_UNIT_KIND_BYTES, MAX_OBSERVATION_VERSION_BYTES,
    OBSERVATION_TRANSPORT_CONTRACT_VERSION,
};
pub use crate::receipt_numeric_v2::{
    decode_receipt_numeric_payload_v2, encode_receipt_numeric_payload_v2,
};
pub use crate::rows::{Parameter, Row, Rows};
pub use crate::runner_cleanup::{
    ownership_labels, retire_and_record, retire_and_record_async, retire_owned_resource,
    verify_ownership_labels, write_scratch_ownership_sidecar, AppleContainerDriver,
    CleanupDriverFault, DockerDriver, LocalScratchDriver, PodmanDriver, RunnerBackendDriver,
    RunnerCleanupRequest, RunnerHeadroomStatus, LABEL_AGENT_ID, LABEL_LEASE_ID, LABEL_MANAGED_BY,
    LABEL_MANAGED_BY_VALUE, LABEL_OWNER_SCOPE, LABEL_REPO_ID, LABEL_RETENTION_CLASS, LABEL_RUN_ID,
    LABEL_TASK_ID, SCRATCH_ACTIVE_LOCK_FILE, SCRATCH_OWNERSHIP_SIDECAR,
};
pub use crate::schema::{
    ColumnSchema, ForeignKeyAction, ForeignKeySchema, IndexSchema, StoreSchema, TableSchema,
};

#[cfg(feature = "supabase")]
pub use crate::cloud::CloudConnector;
pub use crate::supabase_rpc::{SupabaseRpcConfig, SUPABASE_RPC_CONTRACT_VERSION};

/// The application-facing choice; Dactyl owns its physical connector mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Local,
    Cloud,
}

impl Backend {
    /// The datastore selected by a project's logical backend.
    pub const fn datastore(self) -> Datastore {
        match self {
            Self::Local => Datastore::Sqlite,
            Self::Cloud => Datastore::Supabase,
        }
    }
}

use crate::adapter::Adapter;

/// A supported application datastore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datastore {
    Sqlite,
    Neon,
    Supabase,
}

impl Datastore {
    /// Return the canonical `DATASTORE` value for this runtime datastore.
    /// Resolution and inspection leave the process environment alone.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Neon => "neon",
            Self::Supabase => "supabase",
        }
    }
}

/// Physical connection transport, independent of the database provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatastoreTransport {
    Local,
    Http,
}

/// The route needed to send an application read or write.
#[derive(Clone)]
pub struct DatastoreRoute {
    datastore: Datastore,
    route: String,
    token: Option<String>,
    rpc: Option<SupabaseRpcConfig>,
    proof_signer: Option<std::sync::Arc<dyn RequestProofSigner>>,
    dpop_nonce: Option<String>,
}

impl PartialEq for DatastoreRoute {
    fn eq(&self, other: &Self) -> bool {
        let same_signer = match (&self.proof_signer, &other.proof_signer) {
            (None, None) => true,
            (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
            _ => false,
        };
        self.datastore == other.datastore
            && self.route == other.route
            && self.token == other.token
            && self.rpc == other.rpc
            && self.dpop_nonce == other.dpop_nonce
            && same_signer
    }
}

impl Eq for DatastoreRoute {}

impl std::fmt::Debug for DatastoreRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatastoreRoute")
            .field("datastore", &self.datastore)
            .field("transport", &self.transport())
            .field("route", &"[redacted]")
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .field("has_proof_signer", &self.proof_signer.is_some())
            .field("has_dpop_nonce", &self.dpop_nonce.is_some())
            .finish()
    }
}

const DATASTORE_ENV: &str = "DATASTORE";
const DATASTORE_ROUTE_ENV: &str = "DATASTORE_ROUTE";
const DATASTORE_TOKEN_ENV: &str = "DATASTORE_TOKEN";

impl DatastoreRoute {
    /// Resolve the logical backend. Cloud discovers the public deployment profile;
    /// user credentials remain separate from that profile.
    pub fn for_backend(
        backend: Backend,
        target: &str,
        token: Option<String>,
    ) -> Result<Self, DactylError> {
        match backend {
            Backend::Local => {
                if token.is_some() {
                    return Err(DactylError::Config(
                        "local storage does not accept a cloud credential".into(),
                    ));
                }
                Ok(Self::sqlite(target))
            }
            Backend::Cloud => {
                #[cfg(feature = "supabase")]
                {
                    Ok(CloudConnector::from_runtime(target)?.route(token))
                }
                #[cfg(not(feature = "supabase"))]
                {
                    let _ = (target, token);
                    Err(DactylError::Config(
                        "cloud support is disabled; enable the `supabase` feature".into(),
                    ))
                }
            }
        }
    }
    pub fn sqlite(path: impl Into<String>) -> Self {
        Self {
            datastore: Backend::Local.datastore(),
            route: path.into(),
            token: None,
            rpc: None,
            proof_signer: None,
            dpop_nonce: None,
        }
    }

    pub fn neon(endpoint: impl Into<String>, token: Option<String>) -> Self {
        Self {
            datastore: Datastore::Neon,
            route: endpoint.into(),
            token,
            rpc: None,
            proof_signer: None,
            dpop_nonce: None,
        }
    }

    /// Connect to an authenticated, Supabase-backed storage service.
    ///
    /// The endpoint is an HTTPS service base exposing `/query` and `/batch`,
    /// not a PostgreSQL URL or the Supabase REST API. Supply a user bearer
    /// token and open with a caller-owned [`StorageContext`]. Database secrets
    /// stay on the service. No native PostgreSQL transport is implied.
    pub fn supabase(endpoint: impl Into<String>, token: Option<String>) -> Self {
        Self {
            datastore: Datastore::Supabase,
            route: endpoint.into(),
            token,
            rpc: None,
            proof_signer: None,
            dpop_nonce: None,
        }
    }

    /// Explicit native Decapod Cloud (Supabase RPC) route; existing Supabase
    /// service routes retain their meaning.
    pub fn supabase_rpc(config: SupabaseRpcConfig, token: Option<String>) -> Self {
        Self {
            datastore: Backend::Cloud.datastore(),
            route: config.project_origin().to_owned(),
            token,
            rpc: Some(config),
            proof_signer: None,
            dpop_nonce: None,
        }
    }

    /// Attach a synchronous caller-supplied [`RequestProofSigner`] so remote
    /// requests on this route carry fresh RFC 9449 `DPoP` proofs (or explicit
    /// `Bearer` mode).
    pub fn with_proof_signer(mut self, signer: std::sync::Arc<dyn RequestProofSigner>) -> Self {
        self.proof_signer = Some(signer);
        self
    }

    /// Supply an initial server `DPoP-Nonce` challenge value for this route.
    pub fn with_dpop_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.dpop_nonce = Some(nonce.into());
        self
    }

    pub fn proof_signer(&self) -> Option<&std::sync::Arc<dyn RequestProofSigner>> {
        self.proof_signer.as_ref()
    }

    pub fn dpop_nonce(&self) -> Option<&str> {
        self.dpop_nonce.as_deref()
    }

    pub fn supabase_rpc_config(&self) -> Option<&SupabaseRpcConfig> {
        self.rpc.as_ref()
    }

    /// Validate the provider's endpoint policy without network I/O or credentials.
    ///
    /// Neon and Supabase enforce their secure service URL policy here so callers
    /// can check an origin before sending credentials. This does not authenticate,
    /// check context, or verify service capabilities. SQLite accepts local paths.
    pub fn validate(&self) -> Result<(), DactylError> {
        if let Some(nonce) = &self.dpop_nonce {
            crate::connector::validate_dpop_nonce(nonce)?;
        }
        match self.datastore {
            Datastore::Sqlite => Ok(()),
            Datastore::Neon => {
                #[cfg(feature = "neon")]
                {
                    crate::http_pool::validate_endpoint(&self.route).map(|_| ())
                }
                #[cfg(not(feature = "neon"))]
                {
                    Err(DactylError::Config(
                        "neon support is disabled; enable the `neon` feature".into(),
                    ))
                }
            }
            Datastore::Supabase => {
                #[cfg(feature = "supabase")]
                {
                    match &self.rpc {
                        Some(config) => crate::adapter::supabase::validate_rpc(config).map(|_| ()),
                        None => {
                            crate::adapter::supabase::validate_endpoint(&self.route).map(|_| ())
                        }
                    }
                }
                #[cfg(not(feature = "supabase"))]
                {
                    Err(DactylError::Config(
                        "supabase support is disabled; enable the `supabase` feature".into(),
                    ))
                }
            }
        }
    }

    pub fn transport(&self) -> DatastoreTransport {
        match self.datastore {
            Datastore::Sqlite => DatastoreTransport::Local,
            Datastore::Neon | Datastore::Supabase => DatastoreTransport::Http,
        }
    }

    pub fn datastore(&self) -> Datastore {
        self.datastore
    }

    pub fn route(&self) -> &str {
        &self.route
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Resolve the ambient route configuration.
    ///
    /// `DATASTORE` is the sole selector. `DATASTORE_ROUTE` is required for
    /// the selected backend, and `DATASTORE_TOKEN` is read only for remote providers.
    /// There is deliberately no implicit local fallback: a missing or empty
    /// selector/route fails before an adapter is constructed.
    pub fn from_env() -> Result<Self, DactylError> {
        let datastore = std::env::var(DATASTORE_ENV).map_err(|_| {
            DactylError::Config("DATASTORE is not set: use sqlite, neon or supabase".into())
        })?;
        let route = std::env::var(DATASTORE_ROUTE_ENV)
            .map_err(|_| DactylError::Config("DATASTORE_ROUTE is not set".into()))?;
        Self::from_env_values(
            Some(&datastore),
            Some(&route),
            std::env::var(DATASTORE_TOKEN_ENV).ok().as_deref(),
        )
    }

    fn from_env_values(
        datastore: Option<&str>,
        route: Option<&str>,
        token: Option<&str>,
    ) -> Result<Self, DactylError> {
        let datastore = datastore.ok_or_else(|| {
            DactylError::Config("DATASTORE is not set: use sqlite, neon or supabase".into())
        })?;
        let route =
            route.ok_or_else(|| DactylError::Config("DATASTORE_ROUTE is not set".into()))?;
        if route.trim().is_empty() {
            return Err(DactylError::Config(
                "DATASTORE_ROUTE must not be empty".into(),
            ));
        }

        match datastore {
            "sqlite" => Ok(Self::sqlite(route)),
            "neon" => Ok(Self::neon(
                route,
                token
                    .filter(|value| !value.trim().is_empty())
                    .map(str::to_owned),
            )),
            "supabase" => Ok(Self::supabase(
                route,
                token
                    .filter(|value| !value.trim().is_empty())
                    .map(str::to_owned),
            )),
            _ => Err(DactylError::Config(
                "invalid DATASTORE value: use sqlite, neon or supabase".into(),
            )),
        }
    }
}

/// A route-scoped application driver. Backend handles remain private.
pub struct Connection {
    adapter: Box<dyn Adapter>,
    route: DatastoreRoute,
    context: Option<StorageContext>,
    budget: ResourceBudget,
}

impl Connection {
    pub fn open(route: DatastoreRoute) -> Result<Self, DactylError> {
        Self::open_with_budget(
            route,
            OpenOptions::default(),
            None,
            ResourceBudget::default(),
        )
    }

    pub fn open_with_options(
        route: DatastoreRoute,
        options: OpenOptions,
    ) -> Result<Self, DactylError> {
        Self::open_with_budget(route, options, None, ResourceBudget::default())
    }

    /// Open a route with an optional caller-owned storage context.
    ///
    /// Local routes ignore the context. Remote routes require it for every
    /// operation and forward it without interpreting its payload.
    pub fn open_with_context(
        route: DatastoreRoute,
        context: Option<StorageContext>,
    ) -> Result<Self, DactylError> {
        Self::open_with_budget(
            route,
            OpenOptions::default(),
            context,
            ResourceBudget::default(),
        )
    }

    pub fn open_with_options_and_context(
        route: DatastoreRoute,
        options: OpenOptions,
        context: Option<StorageContext>,
    ) -> Result<Self, DactylError> {
        Self::open_with_budget(route, options, context, ResourceBudget::default())
    }

    /// Open a route with explicit [`OpenOptions`], optional [`StorageContext`], and
    /// a versioned per-operation [`ResourceBudget`].
    ///
    /// Existing [`OpenOptions`] struct literals remain source-compatible; callers
    /// that do not customize budgets receive [`ResourceBudget::v1`].
    pub fn open_with_budget(
        route: DatastoreRoute,
        options: OpenOptions,
        context: Option<StorageContext>,
        budget: ResourceBudget,
    ) -> Result<Self, DactylError> {
        budget.validate()?;
        if let Some(context) = &context {
            context.validate()?;
        }
        crate::budget::preflight_context(&budget, context.as_ref())?;
        let adapter = build_adapter(&route, options, context.clone(), budget)?;
        Ok(Self {
            adapter,
            route,
            context,
            budget,
        })
    }

    pub fn from_env() -> Result<Self, DactylError> {
        Self::open(DatastoreRoute::from_env()?)
    }

    pub fn datastore(&self) -> Datastore {
        self.route.datastore
    }

    pub fn route(&self) -> &DatastoreRoute {
        &self.route
    }

    pub fn context(&self) -> Option<&StorageContext> {
        self.context.as_ref()
    }

    /// Return the active per-operation [`ResourceBudget`] for this connection.
    pub fn budget(&self) -> &ResourceBudget {
        &self.budget
    }

    /// Read application rows from the selected backend.
    pub fn read(&self, sql: &str, params: &[Parameter]) -> Result<Rows, DactylError> {
        self.adapter.read(sql, params)
    }

    /// Asynchronously read application rows from the selected backend.
    pub async fn read_async(&self, sql: &str, params: &[Parameter]) -> Result<Rows, DactylError> {
        self.adapter.read_async(sql, params).await
    }

    /// Visit application rows incrementally without materializing an owned [`Rows`] vector.
    ///
    /// When `visitor` returns `Ok(false)`, scanning stops immediately with
    /// `ScanOutcome { rows, complete: false }` and local SQLite statements are finalized
    /// before returning. Budget violations always return `Err(DactylError)`, never a
    /// truncated `Ok(ScanOutcome)`.
    ///
    /// On HTTP-backed routes (`Neon` and `Supabase`), each call executes one bounded HTTP
    /// query (`max_wire_bytes`, `max_rows`, and `max_result_bytes`); callers own keyset
    /// `WHERE ... ORDER BY ... LIMIT` pagination across round-trips.
    pub fn visit_rows<F>(
        &self,
        sql: &str,
        params: &[Parameter],
        mut visitor: F,
    ) -> Result<ScanOutcome, DactylError>
    where
        F: FnMut(&Row) -> Result<bool, DactylError>,
    {
        self.adapter.visit_rows(sql, params, &mut visitor)
    }

    /// Asynchronously visit application rows incrementally without materializing [`Rows`].
    pub async fn visit_rows_async<F>(
        &self,
        sql: &str,
        params: &[Parameter],
        mut visitor: F,
    ) -> Result<ScanOutcome, DactylError>
    where
        F: FnMut(&Row) -> Result<bool, DactylError> + Send,
    {
        self.adapter
            .visit_rows_async(sql, params, &mut visitor)
            .await
    }

    /// Write application data and return the explicit physical result.
    pub fn write_result(
        &self,
        sql: &str,
        params: &[Parameter],
    ) -> Result<WriteResult, DactylError> {
        self.adapter.write(sql, params)
    }

    /// Asynchronously write application data and return the explicit physical result.
    pub async fn write_result_async(
        &self,
        sql: &str,
        params: &[Parameter],
    ) -> Result<WriteResult, DactylError> {
        self.adapter.write_async(sql, params).await
    }

    /// Write application data and return the affected count for compatibility.
    pub fn write(&self, sql: &str, params: &[Parameter]) -> Result<u64, DactylError> {
        Ok(self.write_result(sql, params)?.affected_rows)
    }

    /// Asynchronously write application data and return the affected count.
    pub async fn write_async(&self, sql: &str, params: &[Parameter]) -> Result<u64, DactylError> {
        Ok(self.write_result_async(sql, params).await?.affected_rows)
    }

    /// Execute a single write carrying caller-supplied attempt/idempotency identity
    /// and capturing bounded server effect provenance on both success and failure.
    pub fn write_with_attempt(
        &self,
        sql: &str,
        params: &[Parameter],
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<WriteResult, DactylError> {
        self.adapter
            .write_with_attempt(sql, params, attempt, metadata_out)
    }

    /// Asynchronously execute a single write carrying caller-supplied attempt
    /// identity and capturing bounded server effect provenance.
    pub async fn write_with_attempt_async(
        &self,
        sql: &str,
        params: &[Parameter],
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<WriteResult, DactylError> {
        self.adapter
            .write_with_attempt_async(sql, params, attempt, metadata_out)
            .await
    }

    pub fn atomic(&self, operations: &[Operation]) -> Result<AtomicResult, DactylError> {
        self.adapter.atomic(operations)
    }

    /// Asynchronously execute an atomic batch of operations.
    pub async fn atomic_async(
        &self,
        operations: &[Operation],
    ) -> Result<AtomicResult, DactylError> {
        self.adapter.atomic_async(operations).await
    }

    /// Execute an atomic batch carrying caller-supplied attempt/idempotency identity
    /// and capturing bounded server effect provenance on both success and failure.
    pub fn atomic_with_attempt(
        &self,
        operations: &[Operation],
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<AtomicResult, DactylError> {
        self.adapter
            .atomic_with_attempt(operations, attempt, metadata_out)
    }

    /// Asynchronously execute an atomic batch carrying caller-supplied attempt
    /// identity and capturing bounded server effect provenance.
    pub async fn atomic_with_attempt_async(
        &self,
        operations: &[Operation],
        attempt: &OperationAttempt,
        metadata_out: &mut CloudResponseMetadata,
    ) -> Result<AtomicResult, DactylError> {
        self.adapter
            .atomic_with_attempt_async(operations, attempt, metadata_out)
            .await
    }

    pub fn access_mode(&self) -> AccessMode {
        self.adapter.access_mode()
    }

    /// Inspect the local SQLite catalog through the backend-neutral schema type.
    pub fn inspect_schema(&self) -> Result<StoreSchema, DactylError> {
        self.adapter.inspect_schema()
    }

    /// Test table visibility without inspecting indexes or counting data rows.
    ///
    /// SQLite follows [`StoreSchema::table`]'s original/ASCII-lowercase name
    /// matching and existing catalog visibility rules. Each call reads current
    /// schema state; no cache is maintained. Remote adapters return a typed
    /// capability error without network access or local fallback.
    pub fn has_table(&self, table: &str) -> Result<bool, DactylError> {
        self.adapter.has_table(table)
    }

    /// Test for an exact column name in a visible table without counting rows.
    ///
    /// Uses the same table lookup and `table_info` visibility as full inspection,
    /// including its temporary-table shadowing behavior. Generated/hidden columns
    /// excluded by `table_info` remain excluded. The SQLite implementation uses
    /// one bounded catalog query and requires table-valued pragmas (SQLite 3.16+).
    /// Remote adapters return a typed capability error without a network call.
    pub fn has_column(&self, table: &str, column: &str) -> Result<bool, DactylError> {
        self.adapter.has_column(table, column)
    }

    /// Run caller-owned diagnostics in one consistent read transaction.
    /// Requires a read-only route. Does not initialize, repair, checkpoint,
    /// migrate or update activity metadata. Remote support is explicit.
    pub fn inspect_snapshot(
        &self,
        limits: SnapshotLimits,
        inspect: &mut dyn FnMut(&mut dyn SnapshotReader) -> Result<(), DactylError>,
    ) -> Result<(), DactylError> {
        self.adapter.inspect_snapshot(limits, inspect)
    }

    /// Verify the selected datastore without mutating it.
    ///
    /// SQLite returns an [`IntegrityReport`] only when `PRAGMA integrity_check`
    /// succeeds. A malformed or damaged database is returned as a typed
    /// `AdapterErrorKind::Corrupt`; lock, I/O, and unavailable failures retain
    /// their independent typed categories.
    pub fn verify_integrity(&self) -> Result<IntegrityReport, DactylError> {
        self.adapter.verify_integrity()
    }

    /// Create a durable, consistent SQLite online-backup snapshot.
    ///
    /// The destination is published atomically after SQLite's online backup
    /// API and a full integrity check succeed. SQLite WAL/SHM sidecars are
    /// read through the source connection and are not copied as backup
    /// inputs; the result is a standalone database file.
    pub fn backup(
        &self,
        destination: impl AsRef<std::path::Path>,
    ) -> Result<BackupResult, DactylError> {
        self.adapter.backup(destination.as_ref())
    }

    /// Explicitly recover a local SQLite database through logical
    /// dump/reload and atomically activate the verified replacement.
    pub fn recover_from_dump_reload(
        &mut self,
        options: RecoveryOptions,
    ) -> Result<RecoveryResult, DactylError> {
        self.adapter.recover_from_dump_reload(&options)
    }

    /// Durably and idempotently append a versioned action receipt envelope.
    ///
    /// Exact replays of `(stream_id, action_nonce, attempt_id)` with an
    /// identical `request_digest` return
    /// [`ActionReceiptAppendOutcome::DuplicateIdempotent`]. Mutating any field
    /// under an existing idempotency key fails closed with
    /// `AdapterErrorKind::IdempotencyConflict` (`idempotency_conflict`).
    pub fn append_action_receipt(
        &self,
        req: &ActionReceiptAppendRequest,
    ) -> Result<ActionReceiptAppendOutcome, DactylError> {
        self.adapter.append_action_receipt(req)
    }

    /// Asynchronously append a versioned action receipt envelope.
    pub async fn append_action_receipt_async(
        &self,
        req: &ActionReceiptAppendRequest,
    ) -> Result<ActionReceiptAppendOutcome, DactylError> {
        self.adapter.append_action_receipt_async(req).await
    }

    /// Independently read back and reconcile an action receipt by its
    /// `(stream_id, action_nonce, attempt_id)` key without mutating state.
    pub fn reconcile_action_receipt(
        &self,
        stream_id: &str,
        action_nonce: &str,
        attempt_id: &str,
        expected_request_digest: Option<&str>,
    ) -> Result<ActionReceiptReconciliation, DactylError> {
        self.adapter.reconcile_action_receipt(
            stream_id,
            action_nonce,
            attempt_id,
            expected_request_digest,
        )
    }

    /// Asynchronously read back and reconcile an action receipt without mutating state.
    pub async fn reconcile_action_receipt_async(
        &self,
        stream_id: &str,
        action_nonce: &str,
        attempt_id: &str,
        expected_request_digest: Option<&str>,
    ) -> Result<ActionReceiptReconciliation, DactylError> {
        self.adapter
            .reconcile_action_receipt_async(
                stream_id,
                action_nonce,
                attempt_id,
                expected_request_digest,
            )
            .await
    }

    /// Stream a bounded, integrity-verified page of contiguous action receipt
    /// envelopes starting strictly after `cursor.after_sequence`.
    pub fn stream_action_receipts(
        &self,
        cursor: &ReceiptCursor,
    ) -> Result<ActionReceiptPage, DactylError> {
        self.adapter.stream_action_receipts(cursor)
    }

    /// Asynchronously stream a bounded, integrity-verified page of action receipts.
    pub async fn stream_action_receipts_async(
        &self,
        cursor: &ReceiptCursor,
    ) -> Result<ActionReceiptPage, DactylError> {
        self.adapter.stream_action_receipts_async(cursor).await
    }
}

/// Alias that makes the application-driver role explicit.
pub type Driver = Connection;

pub fn read(sql: &str, params: &[Parameter]) -> Result<Rows, DactylError> {
    Connection::from_env()?.read(sql, params)
}

pub fn read_with_context(
    context: Option<StorageContext>,
    sql: &str,
    params: &[Parameter],
) -> Result<Rows, DactylError> {
    Connection::open_with_context(DatastoreRoute::from_env()?, context)?.read(sql, params)
}

pub fn write(sql: &str, params: &[Parameter]) -> Result<u64, DactylError> {
    Connection::from_env()?.write(sql, params)
}

pub fn write_with_context(
    context: Option<StorageContext>,
    sql: &str,
    params: &[Parameter],
) -> Result<u64, DactylError> {
    Connection::open_with_context(DatastoreRoute::from_env()?, context)?.write(sql, params)
}

#[deprecated(note = "use dactyl_db::read")]
pub fn query(sql: &str, params: &[Parameter]) -> Result<Rows, DactylError> {
    read(sql, params)
}

#[deprecated(note = "use dactyl_db::write")]
pub fn execute(sql: &str, params: &[Parameter]) -> Result<u64, DactylError> {
    write(sql, params)
}

fn build_adapter(
    route: &DatastoreRoute,
    _options: OpenOptions,
    _context: Option<StorageContext>,
    _budget: ResourceBudget,
) -> Result<Box<dyn Adapter>, DactylError> {
    match route.datastore {
        Datastore::Supabase => {
            #[cfg(feature = "supabase")]
            {
                Ok(Box::new(crate::adapter::supabase::SupabaseAdapter::new(
                    &route.route,
                    route.token.clone(),
                    _options,
                    _context,
                    route.rpc.as_ref(),
                    _budget,
                    route.proof_signer.clone(),
                    route.dpop_nonce.as_deref(),
                )?))
            }
            #[cfg(not(feature = "supabase"))]
            {
                Err(DactylError::Config(
                    "supabase support is disabled; enable the `supabase` feature".into(),
                ))
            }
        }
        Datastore::Sqlite => {
            #[cfg(feature = "sqlite")]
            {
                Ok(Box::new(
                    crate::adapter::sqlite::SqliteAdapter::open_with_options_and_budget(
                        &route.route,
                        _options,
                        _budget,
                    )?,
                ))
            }
            #[cfg(not(feature = "sqlite"))]
            {
                Err(DactylError::Config(
                    "sqlite support is disabled; enable the `sqlite` feature".into(),
                ))
            }
        }
        Datastore::Neon => {
            #[cfg(feature = "neon")]
            {
                Ok(Box::new(
                    crate::adapter::neon::NeonAdapter::new_with_options_and_budget(
                        &route.route,
                        route.token.clone(),
                        _options,
                        _context,
                        _budget,
                    )?,
                ))
            }
            #[cfg(not(feature = "neon"))]
            {
                Err(DactylError::Config(
                    "neon support is disabled; enable the `neon` feature".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Datastore, DatastoreRoute};

    #[test]
    fn ambient_supabase_selector_is_explicit_and_keeps_credentials_out_of_debug() {
        let route = DatastoreRoute::from_env_values(
            Some("supabase"),
            Some("https://storage.example"),
            Some("user-token"),
        )
        .unwrap();
        assert_eq!(route.datastore(), Datastore::Supabase);
        assert_eq!(route.token(), Some("user-token"));
        assert!(!format!("{route:?}").contains("user-token"));
    }

    #[test]
    fn ambient_route_requires_selector_and_non_empty_route() {
        assert!(DatastoreRoute::from_env_values(None, Some("/tmp/app.db"), None).is_err());
        assert!(DatastoreRoute::from_env_values(Some("sqlite"), None, None).is_err());
        assert!(DatastoreRoute::from_env_values(Some("sqlite"), Some("  "), None).is_err());
        assert!(DatastoreRoute::from_env_values(Some("unknown"), Some("route"), None).is_err());
    }

    #[test]
    fn ambient_selector_controls_backend_and_token_is_neon_only() {
        let sqlite =
            DatastoreRoute::from_env_values(Some("sqlite"), Some("/tmp/app.db"), Some("secret"))
                .unwrap();
        assert_eq!(sqlite.datastore(), Datastore::Sqlite);
        assert_eq!(sqlite.route(), "/tmp/app.db");
        assert_eq!(sqlite.token(), None);

        let neon = DatastoreRoute::from_env_values(
            Some("neon"),
            Some("https://propodus.example"),
            Some("secret"),
        )
        .unwrap();
        assert_eq!(neon.datastore(), Datastore::Neon);
        assert_eq!(neon.route(), "https://propodus.example");
        assert_eq!(neon.token(), Some("secret"));

        let blank_token = DatastoreRoute::from_env_values(
            Some("neon"),
            Some("https://propodus.example"),
            Some("  "),
        )
        .unwrap();
        assert_eq!(blank_token.token(), None);
    }
}
