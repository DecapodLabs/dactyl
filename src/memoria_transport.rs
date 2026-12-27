//! Unconditional Memoria S3-style object, append-only ledger, sealed archive,
//! CAS-ref, and indexed-record cloud transport contract (`DecapodLabs/dactyl#210`).
//!
//! Defines the `memoria.object-store.v1` wire envelope (backward-compatible with
//! `memoria.supabase-native.v1`), pure-Rust FIPS 180-4 SHA-256 and strict
//! RFC 4648 base64 content verification, deterministic ledger hash-chain
//! verification, fail-closed response validation, typed commit dispositions, and
//! readback reconciliation types across all Cargo feature combinations with zero
//! network, environment, or optional cryptographic crate dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action_receipt::{sha256_bytes, sha256_prefixed, write_canonical_json};
use crate::budget::{ensure_json_depth, FailureOrigin, MutationOutcome};
use crate::connector::{CloudResponseMetadata, EffectProvenance, OperationAttempt};
use crate::contract::OperationKind;
use crate::error::{AdapterErrorKind, DactylError, OperationalAction, ServiceOutcomeClass};

/// Primary contract schema version for Memoria object, ledger, archive, and CAS-ref transport.
pub const MEMORIA_OBJECT_STORE_CONTRACT_VERSION: &str = "memoria.object-store.v1";

/// Backward-compatible native schema version supported alongside `memoria.object-store.v1`.
pub const MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION: &str = "memoria.supabase-native.v1";

/// Configurable default control RPC name for Memoria commits.
pub const DEFAULT_MEMORIA_WRITE_RPC: &str = "propodus_memoria_write_v1";

/// Configurable default control RPC name for Memoria reads and reconciliation readbacks.
pub const DEFAULT_MEMORIA_READ_RPC: &str = "propodus_memoria_read_v1";

/// Genesis predecessor hash (64 lowercase hex zeros) for sequence `1` of any Memoria ledger.
pub const MEMORIA_LEDGER_GENESIS_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Ceiling for the complete serialized Memoria HTTP request, including the RPC
/// or device gateway envelope. The caller can impose a smaller control budget.
pub const MAX_MEMORIA_REQUEST_BYTES: u64 = 1_572_864;

/// Maximum raw binary byte length for a single Memoria object (1 MiB).
pub const MAX_MEMORIA_OBJECT_BYTES: usize = 1_048_576;

/// Maximum number of binary objects accepted in one atomic commit request.
pub const MAX_MEMORIA_OBJECTS_PER_COMMIT: usize = 64;

/// Maximum number of CAS ref operations accepted in one atomic commit request.
pub const MAX_MEMORIA_REF_OPS_PER_COMMIT: usize = 64;

/// Maximum number of ledger append requests accepted in one atomic commit request.
pub const MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT: usize = 64;

/// Maximum raw binary byte length for a single ledger entry payload (256 KiB).
pub const MAX_MEMORIA_LEDGER_PAYLOAD_BYTES: usize = 262_144;

/// Maximum number of archive seal requests accepted in one atomic commit request.
pub const MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT: usize = 16;

/// Maximum number of chunk object keys referenced by a single sealed archive.
pub const MAX_MEMORIA_ARCHIVE_CHUNKS: usize = 256;

/// Maximum bounded page size for object, ledger, archive, record, or edge listings.
pub const MAX_MEMORIA_LIST_LIMIT: u32 = 500;

/// Maximum serialized UTF-8 byte length for optional metadata JSON objects (4 KiB).
pub const MAX_MEMORIA_METADATA_BYTES: usize = 4_096;

const MAX_OBJECT_KEY_BYTES: usize = 512;
const MAX_REF_NAME_BYTES: usize = 512;
const MAX_LEDGER_NAME_BYTES: usize = 128;
const MAX_ARCHIVE_ID_BYTES: usize = 128;
const MAX_SCOPE_BYTES: usize = 512;
const MAX_ACTOR_BYTES: usize = 256;
const MAX_TARGET_OID_BYTES: usize = 128;
const MAX_ENTRY_KIND_BYTES: usize = 64;
const MAX_CONTENT_TYPE_BYTES: usize = 128;
const MAX_RPC_NAME_BYTES: usize = 128;
const MAX_LEDGER_READ_BYTES: usize = MAX_MEMORIA_OBJECT_BYTES * 4;

/// Configurable RPC target and schema selection for Memoria cloud transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaTransportConfig {
    pub write_rpc: String,
    pub read_rpc: String,
    pub schema_version: String,
}

impl Default for MemoriaTransportConfig {
    fn default() -> Self {
        Self {
            write_rpc: DEFAULT_MEMORIA_WRITE_RPC.to_owned(),
            read_rpc: DEFAULT_MEMORIA_READ_RPC.to_owned(),
            schema_version: MEMORIA_OBJECT_STORE_CONTRACT_VERSION.to_owned(),
        }
    }
}

impl MemoriaTransportConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_write_rpc(mut self, write_rpc: impl Into<String>) -> Self {
        self.write_rpc = write_rpc.into();
        self
    }

    pub fn with_read_rpc(mut self, read_rpc: impl Into<String>) -> Self {
        self.read_rpc = read_rpc.into();
        self
    }

    pub fn with_schema_version(mut self, schema_version: impl Into<String>) -> Self {
        self.schema_version = schema_version.into();
        self
    }

    pub fn validate(&self) -> Result<(), DactylError> {
        validate_rpc_identifier(&self.write_rpc, "write_rpc")?;
        validate_rpc_identifier(&self.read_rpc, "read_rpc")?;
        validate_schema_version(&self.schema_version)?;
        Ok(())
    }
}

/// Compute a 64-character lowercase hexadecimal SHA-256 digest using pure-Rust
/// FIPS 180-4 SHA-256 without optional crypto crates.
pub fn memoria_sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Encode binary bytes as strict RFC 4648 standard base64 (`A-Za-z0-9+/`, `=` padded).
pub fn memoria_base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if data.is_empty() {
        return String::new();
    }
    let out_len = data.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(out_len);
    let chunks = data.chunks_exact(3);
    let rem = chunks.remainder();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Decode strict RFC 4648 standard base64 (`A-Za-z0-9+/`, `=` padded).
///
/// Rejects whitespace, URL-safe characters, non-ASCII bytes, unpadded strings,
/// misplaced padding, and non-canonical non-zero trailing pad bits.
pub fn memoria_base64_decode(input: &str) -> Result<Vec<u8>, DactylError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(preflight_invalid(
            "invalid base64 payload: length must be a multiple of 4",
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let b0 = decode_b64_sextet(chunk[0])?;
        let b1 = decode_b64_sextet(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(preflight_invalid(
                    "invalid base64 payload: malformed '=' padding",
                ));
            }
            if (b1 & 0x0F) != 0 {
                return Err(preflight_invalid(
                    "invalid base64 payload: non-canonical trailing bits",
                ));
            }
            out.push((b0 << 2) | (b1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(preflight_invalid(
                    "invalid base64 payload: '=' padding before final quantum",
                ));
            }
            let b2 = decode_b64_sextet(chunk[2])?;
            if (b2 & 0x03) != 0 {
                return Err(preflight_invalid(
                    "invalid base64 payload: non-canonical trailing bits",
                ));
            }
            out.push((b0 << 2) | (b1 >> 4));
            out.push((b1 << 4) | (b2 >> 2));
        } else {
            let b2 = decode_b64_sextet(chunk[2])?;
            let b3 = decode_b64_sextet(chunk[3])?;
            out.push((b0 << 2) | (b1 >> 4));
            out.push((b1 << 4) | (b2 >> 2));
            out.push((b2 << 6) | b3);
        }
    }
    Ok(out)
}

fn decode_b64_sextet(byte: u8) -> Result<u8, DactylError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(preflight_invalid(
            "invalid base64 payload: unexpected character",
        )),
    }
}

/// Compute the deterministic SHA-256 chain hash for a Memoria ledger entry.
pub fn compute_memoria_ledger_entry_sha256(
    ledger_name: &str,
    seq: u64,
    prev_entry_sha256: &str,
    entry_kind: &str,
    payload_sha256: &str,
) -> String {
    memoria_sha256_hex(
        format!(
            "memoria.ledger.v1\n{ledger_name}\n{seq}\n{prev_entry_sha256}\n{entry_kind}\n{payload_sha256}"
        )
        .as_bytes(),
    )
}

/// Validate a strict 64-character lowercase hexadecimal SHA-256 digest.
pub fn validate_hex64(value: &str, field: &str) -> Result<(), DactylError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(preflight_invalid(format!(
            "memoria field '{field}' must be 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

/// Validate an S3-style relative Memoria object key.
pub fn validate_memoria_object_key(key: &str) -> Result<(), DactylError> {
    if key.is_empty()
        || key.len() > MAX_OBJECT_KEY_BYTES
        || key.starts_with('/')
        || key.ends_with('/')
        || key.contains("..")
        || key.contains("//")
        || key.contains('\\')
        || key
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(preflight_invalid(
            "invalid memoria object_key: must be 1..=512 safe relative path bytes",
        ));
    }
    Ok(())
}

/// Validate a CAS reference name (`refs/...`).
pub fn validate_memoria_ref_name(ref_name: &str) -> Result<(), DactylError> {
    if ref_name.len() < 6
        || ref_name.len() > MAX_REF_NAME_BYTES
        || !ref_name.starts_with("refs/")
        || ref_name.ends_with('/')
        || ref_name.ends_with('.')
        || ref_name.contains("..")
        || ref_name.contains("//")
        || ref_name.contains('\\')
        || ref_name.contains("@{")
        || ref_name
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(preflight_invalid(
            "invalid memoria ref_name: must start with 'refs/' and contain 6..=512 safe bytes",
        ));
    }
    Ok(())
}

/// Validate a logical Memoria ledger stream identifier.
pub fn validate_memoria_ledger_name(ledger_name: &str) -> Result<(), DactylError> {
    if ledger_name.is_empty()
        || ledger_name.len() > MAX_LEDGER_NAME_BYTES
        || ledger_name.starts_with('/')
        || ledger_name.ends_with('/')
        || ledger_name.contains("..")
        || ledger_name.contains("//")
        || !ledger_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
    {
        return Err(preflight_invalid(
            "invalid memoria ledger_name: must be 1..=128 safe identifier bytes",
        ));
    }
    Ok(())
}

/// Validate a sealed Memoria archive identifier.
pub fn validate_memoria_archive_id(archive_id: &str) -> Result<(), DactylError> {
    if archive_id.is_empty()
        || archive_id.len() > MAX_ARCHIVE_ID_BYTES
        || archive_id.contains("..")
        || !archive_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(preflight_invalid(
            "invalid memoria archive_id: must be 1..=128 safe identifier bytes",
        ));
    }
    Ok(())
}

/// Typed storage classification for S3-style Memoria binary objects.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoriaObjectKind {
    GlacierV2Segment,
    GlacierV2ArchiveBlock,
    GlacierV2Ledger,
    GlacierV2Directory,
    OverflowBlob,
    LedgerSegment,
    ArchiveManifest,
    ArchiveChunk,
    FrontierState,
    LeaseState,
    ResourceLock,
    PolicyGrants,
    GovernanceAudit,
    Presence,
    Manifest,
    #[default]
    Raw,
}

impl MemoriaObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GlacierV2Segment => "glacier_v2_segment",
            Self::GlacierV2ArchiveBlock => "glacier_v2_archive_block",
            Self::GlacierV2Ledger => "glacier_v2_ledger",
            Self::GlacierV2Directory => "glacier_v2_directory",
            Self::OverflowBlob => "overflow_blob",
            Self::LedgerSegment => "ledger_segment",
            Self::ArchiveManifest => "archive_manifest",
            Self::ArchiveChunk => "archive_chunk",
            Self::FrontierState => "frontier_state",
            Self::LeaseState => "lease_state",
            Self::ResourceLock => "resource_lock",
            Self::PolicyGrants => "policy_grants",
            Self::GovernanceAudit => "governance_audit",
            Self::Presence => "presence",
            Self::Manifest => "manifest",
            Self::Raw => "raw",
        }
    }
}

/// Binary object envelope transported with end-to-end SHA-256 content verification.
///
/// Raw base64 content and metadata are redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaObject {
    pub object_key: String,
    pub content_sha256: String,
    #[serde(default)]
    pub object_kind: MemoriaObjectKind,
    pub byte_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub data_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match: Option<String>,
}

impl std::fmt::Debug for MemoriaObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoriaObject")
            .field("object_key", &self.object_key)
            .field("content_sha256", &self.content_sha256)
            .field("object_kind", &self.object_kind)
            .field("byte_len", &self.byte_len)
            .field("content_type", &self.content_type)
            .field("data_b64", &"[redacted]")
            .field("has_metadata", &self.metadata.is_some())
            .field("if_none_match", &self.if_none_match)
            .finish()
    }
}

impl MemoriaObject {
    /// Construct a verified [`MemoriaObject`] from raw binary bytes.
    pub fn from_bytes(
        object_key: impl Into<String>,
        object_kind: MemoriaObjectKind,
        data: &[u8],
    ) -> Result<Self, DactylError> {
        let object_key = object_key.into();
        validate_memoria_object_key(&object_key)?;
        if data.len() > MAX_MEMORIA_OBJECT_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "object_too_large",
                format!(
                    "local preflight: memoria object exceeds {} bytes (got {} bytes)",
                    MAX_MEMORIA_OBJECT_BYTES,
                    data.len()
                ),
            ));
        }
        Ok(Self {
            object_key,
            content_sha256: memoria_sha256_hex(data),
            object_kind,
            byte_len: data.len(),
            content_type: Some("application/octet-stream".to_owned()),
            data_b64: memoria_base64_encode(data),
            metadata: None,
            if_none_match: None,
        })
    }

    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn with_if_none_match(mut self, if_none_match: impl Into<String>) -> Self {
        self.if_none_match = Some(if_none_match.into());
        self
    }

    /// Validate object key, bounds, metadata, and strict base64/SHA-256 integrity.
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_memoria_object_key(&self.object_key)?;
        validate_hex64(&self.content_sha256, "content_sha256")?;
        if self.byte_len > MAX_MEMORIA_OBJECT_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "object_too_large",
                format!(
                    "local preflight: memoria object byte_len {} exceeds limit {}",
                    self.byte_len, MAX_MEMORIA_OBJECT_BYTES
                ),
            ));
        }
        if let Some(ct) = self.content_type.as_deref() {
            validate_printable_non_empty(ct, MAX_CONTENT_TYPE_BYTES, "content_type")?;
        }
        if let Some(meta) = self.metadata.as_ref() {
            validate_metadata_object(meta, "object.metadata")?;
        }
        if let Some(inm) = self.if_none_match.as_deref() {
            validate_printable_non_empty(inm, 128, "if_none_match")?;
        }
        let _ = self.decode_verified_bytes()?;
        Ok(())
    }

    /// Decode `data_b64` and fail closed with `AdapterErrorKind::Corrupt` /
    /// `"content_digest_mismatch"` if base64 is malformed, decoded length
    /// disagrees with `byte_len`, or SHA-256 disagrees with `content_sha256`.
    pub fn decode_verified_bytes(&self) -> Result<Vec<u8>, DactylError> {
        if self.byte_len > MAX_MEMORIA_OBJECT_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "object_too_large",
                format!(
                    "memoria object exceeds {} bytes (declared {})",
                    MAX_MEMORIA_OBJECT_BYTES, self.byte_len
                ),
            ));
        }
        if validate_hex64(&self.content_sha256, "content_sha256").is_err() {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "memoria object has malformed content_sha256",
            ));
        }
        let decoded = memoria_base64_decode(&self.data_b64).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "memoria object data_b64 failed strict RFC 4648 base64 decoding",
            )
        })?;
        if decoded.len() > MAX_MEMORIA_OBJECT_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "object_too_large",
                format!(
                    "memoria object decoded payload exceeds {} bytes",
                    MAX_MEMORIA_OBJECT_BYTES
                ),
            ));
        }
        if decoded.len() != self.byte_len {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                format!(
                    "memoria object byte_len mismatch: declared {}, decoded {}",
                    self.byte_len,
                    decoded.len()
                ),
            ));
        }
        let actual_sha = memoria_sha256_hex(&decoded);
        if actual_sha != self.content_sha256 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "memoria object SHA-256 digest mismatch",
            ));
        }
        Ok(decoded)
    }
}

/// Metadata-only S3 HEAD summary for a persisted Memoria object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaObjectHead {
    pub object_key: String,
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default)]
    pub object_kind: MemoriaObjectKind,
    pub byte_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl MemoriaObjectHead {
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_memoria_object_key(&self.object_key).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria object head returned invalid object_key",
            )
        })?;
        validate_hex64(&self.content_sha256, "content_sha256").map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "memoria object head returned invalid content_sha256",
            )
        })?;
        if self.byte_len > MAX_MEMORIA_OBJECT_BYTES as u64 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria object head byte_len exceeds MAX_MEMORIA_OBJECT_BYTES",
            ));
        }
        Ok(())
    }
}

/// Bounded S3-style object listing query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaObjectListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_kind: Option<MemoriaObjectKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default)]
    pub include_data: bool,
}

impl MemoriaObjectListQuery {
    pub fn validate(&self) -> Result<(), DactylError> {
        if let Some(prefix) = self.prefix.as_deref() {
            validate_object_prefix(prefix)?;
        }
        if let Some(cursor) = self.cursor.as_deref() {
            validate_printable_non_empty(cursor, MAX_OBJECT_KEY_BYTES, "list_objects.cursor")?;
        }
        if let Some(limit) = self.limit {
            validate_list_limit(limit, "list_objects.limit")?;
        }
        Ok(())
    }
}

/// Current state of an atomic CAS reference pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaRefState {
    pub ref_name: String,
    pub target_oid: String,
    pub generation: u64,
}

/// Single compare-and-swap ref mutation (`update` or `delete`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaRefCasOp {
    pub op: String,
    pub ref_name: String,
    #[serde(
        default,
        alias = "expected_oid",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_target_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    #[serde(default, alias = "new_oid", skip_serializing_if = "Option::is_none")]
    pub new_target_oid: Option<String>,
}

impl MemoriaRefCasOp {
    pub fn update(
        ref_name: impl Into<String>,
        expected_target_oid: Option<String>,
        expected_generation: Option<u64>,
        new_target_oid: impl Into<String>,
    ) -> Self {
        Self {
            op: "update".to_owned(),
            ref_name: ref_name.into(),
            expected_target_oid,
            expected_generation,
            new_target_oid: Some(new_target_oid.into()),
        }
    }

    pub fn delete(
        ref_name: impl Into<String>,
        expected_target_oid: Option<String>,
        expected_generation: Option<u64>,
    ) -> Self {
        Self {
            op: "delete".to_owned(),
            ref_name: ref_name.into(),
            expected_target_oid,
            expected_generation,
            new_target_oid: None,
        }
    }

    pub fn validate(&self) -> Result<(), DactylError> {
        validate_memoria_ref_name(&self.ref_name)?;
        if let Some(expected_oid) = self.expected_target_oid.as_deref() {
            validate_target_oid(expected_oid, "expected_target_oid")?;
        }
        if let Some(gen) = self.expected_generation {
            if gen == 0 {
                return Err(preflight_invalid(
                    "memoria ref_op expected_generation must be >= 1",
                ));
            }
        }
        match self.op.as_str() {
            "update" => {
                let new_oid = self.new_target_oid.as_deref().ok_or_else(|| {
                    preflight_invalid("memoria ref update requires new_target_oid")
                })?;
                validate_target_oid(new_oid, "new_target_oid")?;
            }
            "delete" => {
                if self.new_target_oid.is_some() {
                    return Err(preflight_invalid(
                        "memoria ref delete must not carry new_target_oid",
                    ));
                }
            }
            _ => {
                return Err(preflight_invalid(
                    "memoria ref_op.op must be 'update' or 'delete'",
                ));
            }
        }
        Ok(())
    }

    fn to_control_value(&self, compat_native: bool) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("op".to_owned(), Value::from(self.op.as_str()));
        map.insert("ref_name".to_owned(), Value::from(self.ref_name.as_str()));
        if let Some(expected_oid) = &self.expected_target_oid {
            let key = if compat_native {
                "expected_oid"
            } else {
                "expected_target_oid"
            };
            map.insert(key.to_owned(), Value::from(expected_oid.as_str()));
        }
        if let Some(expected_generation) = self.expected_generation {
            map.insert(
                "expected_generation".to_owned(),
                Value::from(expected_generation),
            );
        }
        if let Some(new_oid) = &self.new_target_oid {
            let key = if compat_native {
                "new_oid"
            } else {
                "new_target_oid"
            };
            map.insert(key.to_owned(), Value::from(new_oid.as_str()));
        }
        Value::Object(map)
    }
}

/// Request to append one hash-chained, idempotent entry to a Memoria ledger.
///
/// Raw base64 payload and metadata are redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaLedgerAppendRequest {
    pub ledger_name: String,
    pub idempotency_key: String,
    pub entry_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_prev_sha256: Option<String>,
    pub payload_sha256: String,
    pub byte_len: usize,
    pub payload_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_meta: Option<Value>,
}

impl std::fmt::Debug for MemoriaLedgerAppendRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoriaLedgerAppendRequest")
            .field("ledger_name", &self.ledger_name)
            .field("idempotency_key", &"[redacted]")
            .field("entry_kind", &self.entry_kind)
            .field("expected_prev_sha256", &self.expected_prev_sha256)
            .field("payload_sha256", &self.payload_sha256)
            .field("byte_len", &self.byte_len)
            .field("payload_b64", &"[redacted]")
            .field("has_payload_meta", &self.payload_meta.is_some())
            .finish()
    }
}

impl MemoriaLedgerAppendRequest {
    /// Construct a verified ledger append request from raw payload bytes.
    pub fn from_bytes(
        ledger_name: impl Into<String>,
        idempotency_key: impl Into<String>,
        entry_kind: impl Into<String>,
        expected_prev_sha256: Option<String>,
        payload: &[u8],
        payload_meta: Option<Value>,
    ) -> Result<Self, DactylError> {
        let req = Self {
            ledger_name: ledger_name.into(),
            idempotency_key: idempotency_key.into(),
            entry_kind: entry_kind.into(),
            expected_prev_sha256,
            payload_sha256: memoria_sha256_hex(payload),
            byte_len: payload.len(),
            payload_b64: memoria_base64_encode(payload),
            payload_meta,
        };
        req.validate()?;
        Ok(req)
    }

    pub fn validate(&self) -> Result<(), DactylError> {
        validate_memoria_ledger_name(&self.ledger_name)?;
        OperationAttempt::new(&self.idempotency_key)?;
        validate_token(&self.entry_kind, MAX_ENTRY_KIND_BYTES, "entry_kind")?;
        if let Some(prev) = self.expected_prev_sha256.as_deref() {
            validate_hex64(prev, "expected_prev_sha256")?;
        }
        validate_hex64(&self.payload_sha256, "payload_sha256")?;
        if self.byte_len > MAX_MEMORIA_LEDGER_PAYLOAD_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "object_too_large",
                format!(
                    "local preflight: ledger payload exceeds {} bytes (got {} bytes)",
                    MAX_MEMORIA_LEDGER_PAYLOAD_BYTES, self.byte_len
                ),
            ));
        }
        let decoded = memoria_base64_decode(&self.payload_b64).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "ledger append payload_b64 failed strict base64 decoding",
            )
        })?;
        if decoded.len() > MAX_MEMORIA_LEDGER_PAYLOAD_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "object_too_large",
                format!(
                    "local preflight: decoded ledger payload exceeds {} bytes",
                    MAX_MEMORIA_LEDGER_PAYLOAD_BYTES
                ),
            ));
        }
        if decoded.len() != self.byte_len || memoria_sha256_hex(&decoded) != self.payload_sha256 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "ledger append payload bytes disagree with byte_len or payload_sha256",
            ));
        }
        if let Some(meta) = self.payload_meta.as_ref() {
            validate_metadata_object(meta, "ledger_append.payload_meta")?;
        }
        Ok(())
    }
}

/// Persisted append-only hash-chained ledger entry returned on commit or readback.
///
/// Raw base64 payload and metadata are redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaLedgerEntry {
    pub ledger_name: String,
    pub seq: u64,
    pub idempotency_key: String,
    pub entry_kind: String,
    pub prev_entry_sha256: String,
    pub entry_sha256: String,
    pub payload_sha256: String,
    pub byte_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_meta: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

impl std::fmt::Debug for MemoriaLedgerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoriaLedgerEntry")
            .field("ledger_name", &self.ledger_name)
            .field("seq", &self.seq)
            .field("idempotency_key", &"[redacted]")
            .field("entry_kind", &self.entry_kind)
            .field("prev_entry_sha256", &self.prev_entry_sha256)
            .field("entry_sha256", &self.entry_sha256)
            .field("payload_sha256", &self.payload_sha256)
            .field("byte_len", &self.byte_len)
            .field("has_payload_b64", &self.payload_b64.is_some())
            .field("has_payload_meta", &self.payload_meta.is_some())
            .field("actor", &self.actor)
            .field("created_at", &self.created_at)
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl MemoriaLedgerEntry {
    /// Decode and verify `payload_b64` when present against `byte_len` and `payload_sha256`.
    pub fn decode_verified_payload(&self) -> Result<Option<Vec<u8>>, DactylError> {
        let Some(b64) = self.payload_b64.as_deref() else {
            return Ok(None);
        };
        if self.byte_len > MAX_MEMORIA_LEDGER_PAYLOAD_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "ledger entry byte_len exceeds MAX_MEMORIA_LEDGER_PAYLOAD_BYTES",
            ));
        }
        let decoded = memoria_base64_decode(b64).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "ledger entry payload_b64 failed strict base64 decoding",
            )
        })?;
        if decoded.len() != self.byte_len || memoria_sha256_hex(&decoded) != self.payload_sha256 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "ledger entry payload disagrees with declared byte_len or payload_sha256",
            ));
        }
        Ok(Some(decoded))
    }

    /// Verify chain hash, predecessor anchor, sequence bounds, and optional payload bytes.
    pub fn verify_integrity(&self, expected_prev_sha256: Option<&str>) -> Result<(), DactylError> {
        if validate_memoria_ledger_name(&self.ledger_name).is_err()
            || self.seq == 0
            || self.idempotency_key.trim().is_empty()
            || self.entry_kind.trim().is_empty()
            || validate_hex64(&self.prev_entry_sha256, "prev_entry_sha256").is_err()
            || validate_hex64(&self.entry_sha256, "entry_sha256").is_err()
            || validate_hex64(&self.payload_sha256, "payload_sha256").is_err()
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger entry failed structural or hash format validation",
            ));
        }
        if self.seq == 1 && self.prev_entry_sha256 != MEMORIA_LEDGER_GENESIS_SHA256 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger entry seq=1 prev_entry_sha256 does not equal genesis hash",
            ));
        }
        if let Some(expected_prev) = expected_prev_sha256 {
            if self.prev_entry_sha256 != expected_prev {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "ledger entry prev_entry_sha256 does not match expected predecessor",
                ));
            }
        }
        let computed = compute_memoria_ledger_entry_sha256(
            &self.ledger_name,
            self.seq,
            &self.prev_entry_sha256,
            &self.entry_kind,
            &self.payload_sha256,
        );
        if self.entry_sha256 != computed {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger entry entry_sha256 disagrees with deterministic hash formula",
            ));
        }
        if self.byte_len > MAX_MEMORIA_LEDGER_PAYLOAD_BYTES {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "content_digest_mismatch",
                "ledger entry byte_len exceeds MAX_MEMORIA_LEDGER_PAYLOAD_BYTES",
            ));
        }
        let _ = self.decode_verified_payload()?;
        Ok(())
    }
}

/// Bounded read query for a hash-chained Memoria ledger stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaLedgerReadQuery {
    pub ledger_name: String,
    #[serde(default)]
    pub after_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_prev_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub include_payload: bool,
}

impl MemoriaLedgerReadQuery {
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_memoria_ledger_name(&self.ledger_name)?;
        if let Some(prev) = self.expected_prev_sha256.as_deref() {
            validate_hex64(prev, "expected_prev_sha256")?;
            if self.after_seq == 0 && prev != MEMORIA_LEDGER_GENESIS_SHA256 {
                return Err(preflight_invalid(
                    "ledger query with after_seq=0 requires genesis expected_prev_sha256",
                ));
            }
        }
        if let Some(max_items) = self.max_items {
            validate_list_limit(max_items, "ledger_query.max_items")?;
        }
        if let Some(max_bytes) = self.max_bytes {
            if max_bytes == 0 || max_bytes > MAX_LEDGER_READ_BYTES {
                return Err(preflight_invalid(
                    "ledger_query.max_bytes must be within 1..=4_194_304",
                ));
            }
        }
        Ok(())
    }
}

/// Bounded, hash-chain verified page of entries returned from a Memoria ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaLedgerPage {
    pub ledger_name: String,
    #[serde(default)]
    pub entries: Vec<MemoriaLedgerEntry>,
    pub next_after_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_entry_sha256: Option<String>,
    #[serde(default)]
    pub truncated: bool,
}

impl MemoriaLedgerPage {
    /// Fail closed unless the returned ledger page has strict contiguous sequence
    /// numbers starting at `q.after_seq + 1`, an unbroken predecessor hash chain
    /// matching `q.expected_prev_sha256` (or genesis when `after_seq == 0`), and
    /// valid per-entry digests and optional payloads.
    pub fn verify_against_query(&self, q: &MemoriaLedgerReadQuery) -> Result<(), DactylError> {
        if self.ledger_name != q.ledger_name {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger page ledger_name does not match query",
            ));
        }
        if let Some(max_items) = q.max_items {
            if self.entries.len() > max_items as usize {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "ledger page returned more entries than requested max_items",
                ));
            }
        }
        if self.entries.is_empty() {
            if self.next_after_seq != q.after_seq || self.truncated {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "empty ledger page reported inconsistent next_after_seq or truncated=true",
                ));
            }
            if let Some(last_sha) = self.last_entry_sha256.as_deref() {
                if validate_hex64(last_sha, "last_entry_sha256").is_err() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "ledger_chain_mismatch",
                        "empty ledger page returned malformed last_entry_sha256",
                    ));
                }
                if let Some(expected) = q.expected_prev_sha256.as_deref() {
                    if last_sha != expected {
                        return Err(DactylError::adapter_with_code(
                            AdapterErrorKind::Corrupt,
                            "ledger_chain_mismatch",
                            "empty ledger page last_entry_sha256 does not match query anchor",
                        ));
                    }
                } else if q.after_seq == 0 && last_sha != MEMORIA_LEDGER_GENESIS_SHA256 {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "ledger_chain_mismatch",
                        "empty genesis ledger page last_entry_sha256 does not match genesis hash",
                    ));
                }
            }
            return Ok(());
        }

        let mut expected_seq = q.after_seq.checked_add(1).ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger sequence overflow",
            )
        })?;
        let mut expected_prev: Option<&str> =
            q.expected_prev_sha256.as_deref().or(if q.after_seq == 0 {
                Some(MEMORIA_LEDGER_GENESIS_SHA256)
            } else {
                None
            });
        let mut total_payload_bytes: usize = 0;

        for entry in &self.entries {
            if entry.ledger_name != self.ledger_name || entry.seq != expected_seq {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "ledger page sequence gap, regression, or stream mismatch detected",
                ));
            }
            if q.include_payload && entry.payload_b64.is_none() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "ledger page omitted payload_b64 when include_payload=true",
                ));
            }
            entry.verify_integrity(expected_prev)?;
            total_payload_bytes = total_payload_bytes.saturating_add(entry.byte_len);
            expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "ledger sequence overflow",
                )
            })?;
            expected_prev = Some(entry.entry_sha256.as_str());
        }

        if let Some(max_bytes) = q.max_bytes {
            if q.include_payload && total_payload_bytes > max_bytes {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "ledger page payload bytes exceeded query max_bytes",
                ));
            }
        }

        let last = self
            .entries
            .last()
            .expect("entries checked non-empty above");
        if self.next_after_seq != last.seq {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger page next_after_seq does not match final entry sequence",
            ));
        }
        if self.last_entry_sha256.as_deref() != Some(last.entry_sha256.as_str()) {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "ledger page last_entry_sha256 does not match final entry_sha256",
            ));
        }
        Ok(())
    }
}

/// Supported sealed archive container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemoriaArchiveFormat {
    #[serde(rename = "mmba0002")]
    Mmba0002,
    #[serde(rename = "mmba0001")]
    Mmba0001,
    #[serde(rename = "tar.gz")]
    TarGz,
    #[serde(rename = "snapshot_v1")]
    SnapshotV1,
}

impl MemoriaArchiveFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mmba0002 => "mmba0002",
            Self::Mmba0001 => "mmba0001",
            Self::TarGz => "tar.gz",
            Self::SnapshotV1 => "snapshot_v1",
        }
    }
}

/// Request to atomically seal an immutable chunked archive manifest and catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaArchiveSealRequest {
    pub archive_id: String,
    pub archive_format: MemoriaArchiveFormat,
    pub manifest_object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_object_key: Option<String>,
    #[serde(default)]
    pub chunk_keys: Vec<String>,
    pub archive_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
    pub record_count: u64,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

fn validate_archive_bounds(
    chunk_keys: &[String],
    min: Option<&str>,
    max: Option<&str>,
) -> Result<(), DactylError> {
    if chunk_keys.is_empty() {
        return Err(preflight_invalid(
            "a sealed archive requires at least one chunk",
        ));
    }
    if chunk_keys.len() > MAX_MEMORIA_ARCHIVE_CHUNKS {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Quota,
            "object_too_large",
            format!(
                "local preflight: archive chunk count {} exceeds limit {}",
                chunk_keys.len(),
                MAX_MEMORIA_ARCHIVE_CHUNKS
            ),
        ));
    }
    let mut seen = BTreeSet::new();
    for key in chunk_keys {
        validate_memoria_object_key(key)?;
        if !seen.insert(key.as_str()) {
            return Err(preflight_invalid(
                "archive seal request contains duplicate chunk_keys",
            ));
        }
    }
    if let Some(id) = min {
        validate_hex32(id, "min_record_id")?;
    }
    if let Some(id) = max {
        validate_hex32(id, "max_record_id")?;
    }
    if matches!((min, max), (Some(lo), Some(hi)) if lo > hi) {
        return Err(preflight_invalid("archive record bounds are reversed"));
    }
    Ok(())
}

impl MemoriaArchiveSealRequest {
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_memoria_archive_id(&self.archive_id)?;
        validate_memoria_object_key(&self.manifest_object_key)?;
        if let Some(ledger_key) = self.ledger_object_key.as_deref() {
            validate_memoria_object_key(ledger_key)?;
        }
        validate_archive_bounds(
            &self.chunk_keys,
            self.min_record_id.as_deref(),
            self.max_record_id.as_deref(),
        )?;
        validate_hex64(&self.archive_sha256, "archive_sha256")?;
        if let Some(ledger_sha) = self.ledger_sha256.as_deref() {
            validate_hex64(ledger_sha, "ledger_sha256")?;
        }
        if let Some(meta) = self.metadata.as_ref() {
            validate_metadata_object(meta, "archive_seal.metadata")?;
        }
        Ok(())
    }
}

/// Persisted catalog record for a sealed Memoria archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaArchiveRecord {
    pub archive_id: String,
    pub archive_format: MemoriaArchiveFormat,
    pub manifest_object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_object_key: Option<String>,
    #[serde(default)]
    pub chunk_keys: Vec<String>,
    pub archive_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
    pub record_count: u64,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

impl MemoriaArchiveRecord {
    pub fn validate(&self) -> Result<(), DactylError> {
        if validate_memoria_archive_id(&self.archive_id).is_err()
            || validate_memoria_object_key(&self.manifest_object_key).is_err()
            || validate_hex64(&self.archive_sha256, "archive_sha256").is_err()
            || validate_archive_bounds(
                &self.chunk_keys,
                self.min_record_id.as_deref(),
                self.max_record_id.as_deref(),
            )
            .is_err()
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "sealed archive record failed integrity validation",
            ));
        }
        if let Some(ledger_key) = self.ledger_object_key.as_deref() {
            if validate_memoria_object_key(ledger_key).is_err() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "sealed archive record returned invalid ledger_object_key",
                ));
            }
        }
        if let Some(ledger_sha) = self.ledger_sha256.as_deref() {
            if validate_hex64(ledger_sha, "ledger_sha256").is_err() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "content_digest_mismatch",
                    "sealed archive record returned invalid ledger_sha256",
                ));
            }
        }
        Ok(())
    }
}

/// Bounded listing query for sealed Memoria archives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaArchiveListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_format: Option<MemoriaArchiveFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl MemoriaArchiveListQuery {
    pub fn validate(&self) -> Result<(), DactylError> {
        if let Some(prefix) = self.prefix.as_deref() {
            validate_printable_non_empty(prefix, MAX_ARCHIVE_ID_BYTES, "list_archives.prefix")?;
            if prefix.contains("..") || prefix.contains('/') {
                return Err(preflight_invalid(
                    "list_archives.prefix must not contain '..' or '/'",
                ));
            }
        }
        if let Some(cursor) = self.cursor.as_deref() {
            validate_printable_non_empty(cursor, MAX_ARCHIVE_ID_BYTES, "list_archives.cursor")?;
        }
        if let Some(limit) = self.limit {
            validate_list_limit(limit, "list_archives.limit")?;
        }
        Ok(())
    }
}

/// Narrow indexed record lookup row matching the `memoria.supabase-native.v1` JSON schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaRecordIndexRow {
    pub record_id: String,
    #[serde(default = "default_record_plane")]
    pub plane: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<u8>,
    #[serde(default)]
    pub metadata_bits: i64,
    #[serde(default)]
    pub metadata_present: i32,
    #[serde(default = "default_record_status")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_unix: Option<i64>,
    #[serde(default)]
    pub recorded_at_unix: i64,
    #[serde(default)]
    pub redacted: bool,
    pub writer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_id: Option<String>,
    pub object_key: String,
    #[serde(default)]
    pub block_idx: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_sha256: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub search_terms: Vec<String>,
    #[serde(default)]
    pub labels: Vec<i32>,
}

fn default_record_plane() -> String {
    "advisory_memory".to_owned()
}

fn default_record_status() -> String {
    "active".to_owned()
}

impl MemoriaRecordIndexRow {
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_hex32(&self.record_id, "record_id")?;
        if !matches!(self.plane.as_str(), "advisory_memory" | "control_plane") {
            return Err(preflight_invalid(
                "record index row plane must be 'advisory_memory' or 'control_plane'",
            ));
        }
        if let Some(sens) = self.sensitivity {
            if sens > 3 {
                return Err(preflight_invalid(
                    "record index row sensitivity must be within 0..=3",
                ));
            }
        }
        if !matches!(self.status.as_str(), "active" | "withdrawn" | "superseded") {
            return Err(preflight_invalid(
                "record index row status must be 'active', 'withdrawn', or 'superseded'",
            ));
        }
        validate_printable_non_empty(&self.writer_id, 128, "writer_id")?;
        validate_memoria_object_key(&self.object_key)?;
        if self.block_idx < 0 {
            return Err(preflight_invalid("record index row block_idx must be >= 0"));
        }
        if let Some(overflow) = self.overflow_sha256.as_deref() {
            validate_hex64(overflow, "overflow_sha256")?;
        }
        if let Some(entry_id) = self.entry_id.as_deref() {
            validate_printable_non_empty(entry_id, 256, "entry_id")?;
        }
        if let Some(scope) = self.scope.as_deref() {
            validate_printable_non_empty(scope, 512, "scope")?;
        }
        if let Some(merge_key) = self.merge_key.as_deref() {
            validate_printable_non_empty(merge_key, 256, "merge_key")?;
        }
        if let Some(sup) = self.supersedes_id.as_deref() {
            validate_printable_non_empty(sup, 256, "supersedes_id")?;
        }
        Ok(())
    }
}

/// 1-RTT indexed record filter query matching `memoria.supabase-native.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaRecordQuery {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_plane: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_label: Option<i32>,
    #[serde(default)]
    pub include_redacted: bool,
    #[serde(default)]
    pub include_withdrawn: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_objects: Option<bool>,
}

impl MemoriaRecordQuery {
    pub fn validate(&self) -> Result<(), DactylError> {
        if self.record_ids.len() > MAX_MEMORIA_LIST_LIMIT as usize {
            return Err(preflight_invalid(
                "record_query.record_ids exceeds MAX_MEMORIA_LIST_LIMIT",
            ));
        }
        for id in &self.record_ids {
            validate_hex32(id, "record_query.record_ids[]")?;
        }
        if let Some(plane) = self.required_plane.as_deref() {
            if !matches!(plane, "advisory_memory" | "control_plane") {
                return Err(preflight_invalid(
                    "record_query.required_plane must be 'advisory_memory' or 'control_plane'",
                ));
            }
        }
        if let Some(sens) = self.max_sensitivity {
            if sens > 3 {
                return Err(preflight_invalid(
                    "record_query.max_sensitivity must be within 0..=3",
                ));
            }
        }
        if let Some(limit) = self.limit {
            validate_list_limit(limit, "record_query.limit")?;
        }
        Ok(())
    }
}

/// Version-monotonic adjacency edge record matching `memoria.supabase-native.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaEdgeRecord {
    pub src: i64,
    pub dst: i64,
    pub kind: String,
    #[serde(default = "default_edge_version")]
    pub version: i64,
    #[serde(default = "default_edge_active")]
    pub active: bool,
    #[serde(default)]
    pub source_revision: String,
    #[serde(default)]
    pub asserted_by: String,
    #[serde(default)]
    pub evidence_ref: String,
}

fn default_edge_version() -> i64 {
    1
}

fn default_edge_active() -> bool {
    true
}

impl MemoriaEdgeRecord {
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_token(&self.kind, 64, "edge.kind")?;
        if self.version < 1 {
            return Err(preflight_invalid("edge.version must be >= 1"));
        }
        if self.source_revision.len() > 256
            || self.asserted_by.len() > 256
            || self.evidence_ref.len() > 512
        {
            return Err(preflight_invalid("edge provenance field exceeds max bytes"));
        }
        Ok(())
    }
}

/// Bounded adjacency edge filter query matching `memoria.supabase-native.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaEdgeQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl MemoriaEdgeQuery {
    pub fn validate(&self) -> Result<(), DactylError> {
        if let Some(kind) = self.kind.as_deref() {
            validate_token(kind, 64, "edge_query.kind")?;
        }
        if let Some(limit) = self.limit {
            validate_list_limit(limit, "edge_query.limit")?;
        }
        Ok(())
    }
}

/// Atomic commit request transporting binary objects, CAS refs, append-only
/// ledger entries, sealed archives, indexed record rows, and adjacency edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaCommitRequest {
    pub schema_version: String,
    pub repository_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub idempotency_key: String,
    #[serde(default)]
    pub objects: Vec<MemoriaObject>,
    #[serde(default)]
    pub ref_ops: Vec<MemoriaRefCasOp>,
    #[serde(default)]
    pub ledger_appends: Vec<MemoriaLedgerAppendRequest>,
    #[serde(default)]
    pub archive_seals: Vec<MemoriaArchiveSealRequest>,
    #[serde(default)]
    pub index_rows: Vec<MemoriaRecordIndexRow>,
    #[serde(default)]
    pub edges: Vec<MemoriaEdgeRecord>,
}

impl MemoriaCommitRequest {
    /// Construct an empty commit request targeting `repository_scope` using
    /// [`MEMORIA_OBJECT_STORE_CONTRACT_VERSION`].
    pub fn new(repository_scope: impl Into<String>, idempotency_key: impl Into<String>) -> Self {
        Self {
            schema_version: MEMORIA_OBJECT_STORE_CONTRACT_VERSION.to_owned(),
            repository_scope: repository_scope.into(),
            actor: None,
            idempotency_key: idempotency_key.into(),
            objects: Vec::new(),
            ref_ops: Vec::new(),
            ledger_appends: Vec::new(),
            archive_seals: Vec::new(),
            index_rows: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// Strictly validate schema version, scope, operation bounds, uniqueness,
    /// and all embedded SHA-256 / base64 payloads locally prior to dispatch.
    pub fn validate(&self) -> Result<(), DactylError> {
        validate_schema_version(&self.schema_version)?;
        validate_printable_non_empty(&self.repository_scope, MAX_SCOPE_BYTES, "repository_scope")?;
        if let Some(actor) = self.actor.as_deref() {
            validate_printable_non_empty(actor, MAX_ACTOR_BYTES, "actor")?;
        }
        OperationAttempt::new(&self.idempotency_key)?;

        if self.objects.is_empty()
            && self.ref_ops.is_empty()
            && self.ledger_appends.is_empty()
            && self.archive_seals.is_empty()
            && self.index_rows.is_empty()
            && self.edges.is_empty()
        {
            return Err(preflight_invalid(
                "memoria commit request must include at least one mutation",
            ));
        }

        if self.objects.len() > MAX_MEMORIA_OBJECTS_PER_COMMIT {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "memoria_quota_exceeded",
                format!(
                    "local preflight: objects count {} exceeds MAX_MEMORIA_OBJECTS_PER_COMMIT ({})",
                    self.objects.len(),
                    MAX_MEMORIA_OBJECTS_PER_COMMIT
                ),
            ));
        }
        if self.ref_ops.len() > MAX_MEMORIA_REF_OPS_PER_COMMIT {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "memoria_quota_exceeded",
                format!(
                    "local preflight: ref_ops count {} exceeds MAX_MEMORIA_REF_OPS_PER_COMMIT ({})",
                    self.ref_ops.len(),
                    MAX_MEMORIA_REF_OPS_PER_COMMIT
                ),
            ));
        }
        if self.ledger_appends.len() > MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "memoria_quota_exceeded",
                format!(
                    "local preflight: ledger_appends count {} exceeds MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT ({})",
                    self.ledger_appends.len(),
                    MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT
                ),
            ));
        }
        if self.archive_seals.len() > MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "memoria_quota_exceeded",
                format!(
                    "local preflight: archive_seals count {} exceeds MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT ({})",
                    self.archive_seals.len(),
                    MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT
                ),
            ));
        }
        if self.index_rows.len() > MAX_MEMORIA_LIST_LIMIT as usize
            || self.edges.len() > MAX_MEMORIA_LIST_LIMIT as usize
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Quota,
                "memoria_quota_exceeded",
                "local preflight: index_rows or edges exceeds MAX_MEMORIA_LIST_LIMIT",
            ));
        }

        let mut seen_objects = BTreeSet::new();
        for obj in &self.objects {
            obj.validate()?;
            if !seen_objects.insert(obj.object_key.as_str()) {
                return Err(preflight_invalid(
                    "memoria commit contains duplicate object_key",
                ));
            }
        }

        let mut seen_refs = BTreeSet::new();
        for op in &self.ref_ops {
            op.validate()?;
            if !seen_refs.insert(op.ref_name.as_str()) {
                return Err(preflight_invalid(
                    "memoria commit contains duplicate ref_name in ref_ops",
                ));
            }
        }

        let mut seen_ledger_keys = BTreeSet::new();
        for append in &self.ledger_appends {
            append.validate()?;
            if !seen_ledger_keys
                .insert((append.ledger_name.as_str(), append.idempotency_key.as_str()))
            {
                return Err(preflight_invalid(
                    "memoria commit contains duplicate (ledger_name, idempotency_key)",
                ));
            }
        }

        let mut seen_archives = BTreeSet::new();
        for seal in &self.archive_seals {
            seal.validate()?;
            if !seen_archives.insert(seal.archive_id.as_str()) {
                return Err(preflight_invalid(
                    "memoria commit contains duplicate archive_id",
                ));
            }
        }

        for row in &self.index_rows {
            row.validate()?;
        }
        for edge in &self.edges {
            edge.validate()?;
        }
        Ok(())
    }

    /// Serialize this request into the canonical JSON control-RPC request body.
    pub fn to_control_body(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "schema_version".to_owned(),
            Value::from(self.schema_version.as_str()),
        );
        let scope = self.repository_scope.trim();
        map.insert("repository_scope".to_owned(), Value::from(scope));
        // Native compatibility field for memoria.supabase-native.v1 servers.
        map.insert("project_id".to_owned(), Value::from(scope));
        if let Some(actor) = &self.actor {
            map.insert("actor".to_owned(), Value::from(actor.trim()));
        }
        map.insert(
            "idempotency_key".to_owned(),
            Value::from(self.idempotency_key.as_str()),
        );
        map.insert(
            "objects".to_owned(),
            serde_json::to_value(&self.objects).unwrap_or(Value::Array(Vec::new())),
        );
        let compat_native = self.schema_version == MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION;
        map.insert(
            "ref_ops".to_owned(),
            Value::Array(
                self.ref_ops
                    .iter()
                    .map(|op| op.to_control_value(compat_native))
                    .collect(),
            ),
        );
        map.insert(
            "ledger_appends".to_owned(),
            serde_json::to_value(&self.ledger_appends).unwrap_or(Value::Array(Vec::new())),
        );
        map.insert(
            "archive_seals".to_owned(),
            serde_json::to_value(&self.archive_seals).unwrap_or(Value::Array(Vec::new())),
        );
        map.insert(
            "index_rows".to_owned(),
            serde_json::to_value(&self.index_rows).unwrap_or(Value::Array(Vec::new())),
        );
        map.insert(
            "edges".to_owned(),
            serde_json::to_value(&self.edges).unwrap_or(Value::Array(Vec::new())),
        );
        Value::Object(map)
    }

    /// Compute the deterministic `sha256:<64-hex>` request digest binding this
    /// commit request for attempt provenance and idempotent reconciliation.
    pub fn request_digest(&self) -> Result<String, DactylError> {
        self.validate()?;
        let body = self.to_control_body();
        let mut canonical = String::new();
        write_canonical_json(&body, &mut canonical)?;
        Ok(sha256_prefixed(canonical.as_bytes()))
    }
}

/// Verified server response for a committed or idempotently replayed Memoria write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaCommitResponse {
    pub schema_version: String,
    #[serde(default)]
    pub commit_revision: u64,
    #[serde(default)]
    pub objects_written: u64,
    #[serde(default)]
    pub refs: Vec<MemoriaRefState>,
    #[serde(default)]
    pub ledger_entries: Vec<MemoriaLedgerEntry>,
    #[serde(default)]
    pub archives_sealed: Vec<MemoriaArchiveRecord>,
    #[serde(default)]
    pub index_rows_upserted: u64,
    #[serde(default)]
    pub edges_upserted: u64,
}

impl MemoriaCommitResponse {
    /// Parse and structurally verify a control-RPC commit response.
    ///
    /// Explicit `cas_conflict: true` envelopes return `AdapterErrorKind::Conflict`
    /// (`"ref_cas_conflict"`); malformed or tampered ledger/archive entries fail closed.
    pub fn from_control_response(raw: &Value) -> Result<Self, DactylError> {
        let obj = raw.as_object().ok_or_else(|| {
            invalid_memoria_response("memoria commit response must be a JSON object")
        })?;
        if obj
            .get("cas_conflict")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Conflict,
                "ref_cas_conflict",
                "memoria commit rejected due to ref CAS conflict",
            ));
        }
        if let Some(ok) = obj.get("ok").and_then(Value::as_bool) {
            if !ok {
                return Err(invalid_memoria_response(
                    "memoria commit response returned ok=false",
                ));
            }
        }
        if let Some(status) = obj.get("status").and_then(Value::as_str) {
            if status != "ok" {
                return Err(invalid_memoria_response(
                    "memoria commit response status is not 'ok'",
                ));
            }
        }
        let parsed: Self = serde_json::from_value(raw.clone())
            .map_err(|_| invalid_memoria_response("invalid memoria commit response payload"))?;
        validate_schema_version(&parsed.schema_version)
            .map_err(|_| invalid_memoria_response("unsupported memoria commit schema_version"))?;

        for r in &parsed.refs {
            if validate_memoria_ref_name(&r.ref_name).is_err()
                || validate_target_oid(&r.target_oid, "ref.target_oid").is_err()
                || r.generation == 0
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "memoria commit response returned malformed ref state",
                ));
            }
        }
        for entry in &parsed.ledger_entries {
            entry.verify_integrity(None)?;
        }
        for archive in &parsed.archives_sealed {
            archive.validate()?;
        }
        Ok(parsed)
    }

    /// Verify that the returned refs, hash-chained ledger entries, sealed
    /// archives, and mutation counts match the originating [`MemoriaCommitRequest`].
    pub fn validate_against_request(&self, req: &MemoriaCommitRequest) -> Result<(), DactylError> {
        if self.objects_written > req.objects.len() as u64 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria commit response objects_written exceeded request object count",
            ));
        }
        if self.index_rows_upserted > req.index_rows.len() as u64
            || self.edges_upserted > req.edges.len() as u64
        {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria commit response row/edge counts exceeded request counts",
            ));
        }

        let refs_by_name: BTreeMap<&str, &MemoriaRefState> =
            self.refs.iter().map(|r| (r.ref_name.as_str(), r)).collect();
        let updates = req.ref_ops.iter().filter(|op| op.op == "update").count();
        if self.refs.len() != updates || refs_by_name.len() != updates {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria commit response must contain exactly one ref state per update",
            ));
        }
        for op in &req.ref_ops {
            if op.op == "update" {
                let Some(state) = refs_by_name.get(op.ref_name.as_str()) else {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "memoria commit response omitted updated ref state",
                    ));
                };
                if Some(state.target_oid.as_str()) != op.new_target_oid.as_deref() {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "memoria commit response ref target_oid disagrees with request",
                    ));
                }
                // A recreated ref may already have a generation history. Only
                // infer an exact successor when the request pinned its predecessor.
                if state.generation == 0
                    || op
                        .expected_generation
                        .is_some_and(|old| old.checked_add(1) != Some(state.generation))
                {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "outcome_integrity_failed",
                        "memoria commit response returned an invalid ref generation",
                    ));
                }
            }
        }

        if self.ledger_entries.len() != req.ledger_appends.len() {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "ledger_chain_mismatch",
                "memoria commit response ledger_entries count does not match request",
            ));
        }
        let mut last_by_ledger: BTreeMap<&str, (u64, &str)> = BTreeMap::new();
        for (append, entry) in req.ledger_appends.iter().zip(&self.ledger_entries) {
            if entry.ledger_name != append.ledger_name
                || entry.idempotency_key != append.idempotency_key
                || entry.entry_kind != append.entry_kind
                || entry.payload_sha256 != append.payload_sha256
                || entry.byte_len != append.byte_len
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "memoria commit response ledger entry disagrees with append request",
                ));
            }
            let expected_prev = append.expected_prev_sha256.as_deref().or_else(|| {
                last_by_ledger
                    .get(append.ledger_name.as_str())
                    .map(|(_, sha)| *sha)
            });
            entry.verify_integrity(expected_prev)?;
            if let Some((prev_seq, _)) = last_by_ledger.get(append.ledger_name.as_str()) {
                if entry.seq != prev_seq.saturating_add(1) {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Corrupt,
                        "ledger_chain_mismatch",
                        "memoria commit response ledger sequences are not contiguous",
                    ));
                }
            }
            last_by_ledger.insert(
                entry.ledger_name.as_str(),
                (entry.seq, entry.entry_sha256.as_str()),
            );
        }

        if self.archives_sealed.len() != req.archive_seals.len() {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria commit response archives_sealed count does not match request",
            ));
        }
        for (seal, record) in req.archive_seals.iter().zip(&self.archives_sealed) {
            record.validate()?;
            if record.archive_id != seal.archive_id
                || record.archive_format != seal.archive_format
                || record.manifest_object_key != seal.manifest_object_key
                || record.chunk_keys != seal.chunk_keys
                || record.ledger_object_key != seal.ledger_object_key
                || record.ledger_sha256 != seal.ledger_sha256
                || record.min_record_id != seal.min_record_id
                || record.max_record_id != seal.max_record_id
                || record.archive_sha256 != seal.archive_sha256
                || record.record_count != seal.record_count
                || record.total_bytes != seal.total_bytes
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "memoria commit response sealed archive disagrees with request",
                ));
            }
        }
        Ok(())
    }
}

/// Complete typed disposition for a Memoria atomic commit attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoriaCommitDisposition {
    Committed(MemoriaCommitResponse),
    DuplicateIdempotent(MemoriaCommitResponse),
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

impl MemoriaCommitDisposition {
    pub fn response(&self) -> Option<&MemoriaCommitResponse> {
        match self {
            Self::Committed(resp) | Self::DuplicateIdempotent(resp) => Some(resp),
            _ => None,
        }
    }

    pub fn is_confirmed(&self) -> bool {
        matches!(self, Self::Committed(_) | Self::DuplicateIdempotent(_))
    }

    pub fn requires_readback_reconciliation(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Committed(_) => "committed",
            Self::DuplicateIdempotent(_) => "duplicate_idempotent",
            Self::Conflict { .. } => "conflict",
            Self::Denied { .. } => "denied",
            Self::Retryable { .. } => "retryable",
            Self::Unavailable { .. } => "unavailable",
            Self::Unknown { .. } => "unknown",
        }
    }
}

/// Classify a failed Memoria commit transport or integrity error into an exact
/// [`MemoriaCommitDisposition`].
pub fn classify_memoria_commit_error(
    error: &DactylError,
    attempt: &OperationAttempt,
    metadata: Option<&CloudResponseMetadata>,
) -> MemoriaCommitDisposition {
    let disposition =
        error.operational_disposition_with_context(OperationKind::Write, Some(attempt), metadata);
    let provenance = metadata.and_then(|m| m.provenance().cloned());
    let code = disposition
        .code()
        .or_else(|| error.adapter_code())
        .unwrap_or("memoria_commit_error")
        .to_owned();
    let detail = error.to_string();
    let retry_after_seconds = disposition.retry_after_seconds();

    // Post-send uncertainty or response/integrity corruption stays fail-closed
    // Unknown so callers reconcile via independent readback.
    if matches!(
        code.as_str(),
        "outcome_unknown"
            | "outcome_integrity_failed"
            | "content_digest_mismatch"
            | "ledger_chain_mismatch"
            | "invalid_memoria_response"
    ) || disposition.outcome_class() == ServiceOutcomeClass::UncertainOutcome
        || disposition.mutation_outcome() == Some(MutationOutcome::Uncertain)
    {
        return MemoriaCommitDisposition::Unknown {
            code,
            attempt_id: attempt.attempt_id().to_owned(),
            request_digest: attempt.request_digest().unwrap_or_default().to_owned(),
            detail,
            provenance,
        };
    }

    let is_conflict_code = matches!(
        code.as_str(),
        "ref_cas_conflict"
            | "object_already_exists"
            | "archive_conflict"
            | "ledger_idempotency_conflict"
            | "idempotency_conflict"
            | "version_conflict"
            | "revision_conflict"
            | "prestate_conflict"
            | "row_conflict"
    );
    if is_conflict_code
        || disposition.outcome_class() == ServiceOutcomeClass::StaleStateRequiresFreshRead
        || matches!(
            disposition.error_kind(),
            Some(
                AdapterErrorKind::Conflict
                    | AdapterErrorKind::VersionConflict
                    | AdapterErrorKind::IdempotencyConflict
            )
        )
    {
        return MemoriaCommitDisposition::Conflict {
            code,
            detail,
            provenance,
        };
    }

    let is_denied_code = matches!(
        code.as_str(),
        "authorization_denied"
            | "authentication_required"
            | "invalid_token"
            | "invalid_dpop_proof"
            | "device_proof_required"
            | "invalid_request"
            | "object_too_large"
            | "payload_too_large"
            | "memoria_quota_exceeded"
            | "quota_exceeded"
            | "unsupported_rpc"
            | "unsupported_schema"
            | "capability_unsupported"
            | "cloud_connector_required"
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
        return MemoriaCommitDisposition::Denied {
            code,
            detail,
            provenance,
        };
    }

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
            ) || matches!(
                code.as_str(),
                "memoria_backend_unavailable" | "service_unavailable"
            ) {
                return MemoriaCommitDisposition::Unavailable {
                    code,
                    retry_after_seconds,
                    detail,
                    provenance,
                };
            }
            return MemoriaCommitDisposition::Retryable {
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
            return MemoriaCommitDisposition::Unavailable {
                code,
                retry_after_seconds,
                detail,
                provenance,
            };
        }
    }

    MemoriaCommitDisposition::Unknown {
        code,
        attempt_id: attempt.attempt_id().to_owned(),
        request_digest: attempt.request_digest().unwrap_or_default().to_owned(),
        detail,
        provenance,
    }
}

/// Strictly read-only request for objects, HEAD metadata, listings, refs,
/// hash-chained ledgers, sealed archives, indexed records, and adjacency edges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaReadRequest {
    pub schema_version: String,
    pub repository_scope: String,
    #[serde(default)]
    pub object_keys: Vec<String>,
    #[serde(default)]
    pub object_sha256s: Vec<String>,
    #[serde(default)]
    pub head_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_objects: Option<MemoriaObjectListQuery>,
    #[serde(default)]
    pub ref_names: Vec<String>,
    #[serde(default)]
    pub ref_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_query: Option<MemoriaLedgerReadQuery>,
    #[serde(default)]
    pub archive_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_archives: Option<MemoriaArchiveListQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_query: Option<MemoriaRecordQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_query: Option<MemoriaEdgeQuery>,
}

impl MemoriaReadRequest {
    pub fn new(repository_scope: impl Into<String>) -> Self {
        Self {
            schema_version: MEMORIA_OBJECT_STORE_CONTRACT_VERSION.to_owned(),
            repository_scope: repository_scope.into(),
            ..Self::default()
        }
    }

    /// Build a strictly read-only reconciliation request covering all objects,
    /// refs, ledger stream, archives, and records mutated by `commit`.
    pub fn for_commit_reconciliation(commit: &MemoriaCommitRequest) -> Result<Self, DactylError> {
        commit.validate()?;
        let mut req = Self {
            schema_version: commit.schema_version.clone(),
            repository_scope: commit.repository_scope.clone(),
            ..Self::default()
        };
        if commit.schema_version == MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION {
            req.object_keys = commit
                .objects
                .iter()
                .map(|o| o.object_key.clone())
                .collect();
        } else {
            req.head_keys = commit
                .objects
                .iter()
                .map(|o| o.object_key.clone())
                .collect();
        }
        req.ref_names = commit.ref_ops.iter().map(|r| r.ref_name.clone()).collect();
        if let Some(first_append) = commit.ledger_appends.first() {
            req.ledger_query = Some(MemoriaLedgerReadQuery {
                ledger_name: first_append.ledger_name.clone(),
                after_seq: 0,
                expected_prev_sha256: Some(MEMORIA_LEDGER_GENESIS_SHA256.to_owned()),
                max_items: Some(MAX_MEMORIA_LIST_LIMIT),
                max_bytes: None,
                include_payload: false,
            });
        }
        req.archive_ids = commit
            .archive_seals
            .iter()
            .map(|a| a.archive_id.clone())
            .collect();
        if !commit.index_rows.is_empty() {
            req.record_query = Some(MemoriaRecordQuery {
                record_ids: commit
                    .index_rows
                    .iter()
                    .map(|r| r.record_id.clone())
                    .collect(),
                include_redacted: true,
                include_withdrawn: true,
                limit: Some(MAX_MEMORIA_LIST_LIMIT),
                include_objects: Some(false),
                ..MemoriaRecordQuery::default()
            });
        }
        if !commit.edges.is_empty() && req.is_empty_selectors() {
            req.edge_query = Some(MemoriaEdgeQuery {
                active_only: Some(false),
                src: Some(commit.edges[0].src),
                dst: None,
                kind: None,
                limit: Some(MAX_MEMORIA_LIST_LIMIT),
            });
        }
        req.validate()?;
        Ok(req)
    }

    fn is_empty_selectors(&self) -> bool {
        self.object_keys.is_empty()
            && self.object_sha256s.is_empty()
            && self.head_keys.is_empty()
            && self.list_objects.is_none()
            && self.ref_names.is_empty()
            && self.ref_prefixes.is_empty()
            && self.ledger_query.is_none()
            && self.archive_ids.is_empty()
            && self.list_archives.is_none()
            && self.record_query.is_none()
            && self.edge_query.is_none()
    }

    pub fn validate(&self) -> Result<(), DactylError> {
        validate_schema_version(&self.schema_version)?;
        validate_printable_non_empty(&self.repository_scope, MAX_SCOPE_BYTES, "repository_scope")?;
        if self.is_empty_selectors() {
            return Err(preflight_invalid(
                "memoria read request must specify at least one read selector",
            ));
        }
        let max_len = MAX_MEMORIA_LIST_LIMIT as usize;
        if self.object_keys.len() > max_len
            || self.object_sha256s.len() > max_len
            || self.head_keys.len() > max_len
            || self.ref_names.len() > max_len
            || self.ref_prefixes.len() > max_len
            || self.archive_ids.len() > max_len
        {
            return Err(preflight_invalid(
                "memoria read selector list exceeds MAX_MEMORIA_LIST_LIMIT",
            ));
        }
        for key in &self.object_keys {
            validate_memoria_object_key(key)?;
        }
        for sha in &self.object_sha256s {
            validate_hex64(sha, "object_sha256s[]")?;
        }
        for key in &self.head_keys {
            validate_memoria_object_key(key)?;
        }
        if let Some(list) = &self.list_objects {
            list.validate()?;
        }
        for ref_name in &self.ref_names {
            validate_memoria_ref_name(ref_name)?;
        }
        for prefix in &self.ref_prefixes {
            validate_ref_prefix(prefix)?;
        }
        if let Some(lq) = &self.ledger_query {
            lq.validate()?;
        }
        for id in &self.archive_ids {
            validate_memoria_archive_id(id)?;
        }
        if let Some(la) = &self.list_archives {
            la.validate()?;
        }
        if let Some(rq) = &self.record_query {
            rq.validate()?;
        }
        if let Some(eq) = &self.edge_query {
            eq.validate()?;
        }
        Ok(())
    }

    pub fn to_control_body(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "schema_version".to_owned(),
            Value::from(self.schema_version.as_str()),
        );
        let scope = self.repository_scope.trim();
        map.insert("repository_scope".to_owned(), Value::from(scope));
        map.insert("project_id".to_owned(), Value::from(scope));
        if !self.object_keys.is_empty() {
            map.insert(
                "object_keys".to_owned(),
                serde_json::to_value(&self.object_keys).unwrap_or(Value::Array(Vec::new())),
            );
        }
        if !self.object_sha256s.is_empty() {
            map.insert(
                "object_sha256s".to_owned(),
                serde_json::to_value(&self.object_sha256s).unwrap_or(Value::Array(Vec::new())),
            );
        }
        if !self.head_keys.is_empty() {
            map.insert(
                "head_keys".to_owned(),
                serde_json::to_value(&self.head_keys).unwrap_or(Value::Array(Vec::new())),
            );
        }
        if let Some(list_objects) = &self.list_objects {
            map.insert(
                "list_objects".to_owned(),
                serde_json::to_value(list_objects).unwrap_or(Value::Null),
            );
        }
        if !self.ref_names.is_empty() {
            map.insert(
                "ref_names".to_owned(),
                serde_json::to_value(&self.ref_names).unwrap_or(Value::Array(Vec::new())),
            );
        }
        if !self.ref_prefixes.is_empty() {
            map.insert(
                "ref_prefixes".to_owned(),
                serde_json::to_value(&self.ref_prefixes).unwrap_or(Value::Array(Vec::new())),
            );
        }
        if let Some(ledger_query) = &self.ledger_query {
            map.insert(
                "ledger_query".to_owned(),
                serde_json::to_value(ledger_query).unwrap_or(Value::Null),
            );
        }
        if !self.archive_ids.is_empty() {
            map.insert(
                "archive_ids".to_owned(),
                serde_json::to_value(&self.archive_ids).unwrap_or(Value::Array(Vec::new())),
            );
        }
        if let Some(list_archives) = &self.list_archives {
            map.insert(
                "list_archives".to_owned(),
                serde_json::to_value(list_archives).unwrap_or(Value::Null),
            );
        }
        if let Some(record_query) = &self.record_query {
            map.insert(
                "record_query".to_owned(),
                serde_json::to_value(record_query).unwrap_or(Value::Null),
            );
        }
        if let Some(edge_query) = &self.edge_query {
            map.insert(
                "edge_query".to_owned(),
                serde_json::to_value(edge_query).unwrap_or(Value::Null),
            );
        }
        Value::Object(map)
    }
}

/// Verified readback response from a Memoria read control RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaReadResponse {
    pub schema_version: String,
    #[serde(default)]
    pub objects: Vec<MemoriaObject>,
    #[serde(default)]
    pub heads: Vec<MemoriaObjectHead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_object_cursor: Option<String>,
    #[serde(default)]
    pub objects_truncated: bool,
    #[serde(default)]
    pub refs: Vec<MemoriaRefState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_page: Option<MemoriaLedgerPage>,
    #[serde(default)]
    pub archives: Vec<MemoriaArchiveRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_archive_cursor: Option<String>,
    #[serde(default)]
    pub archives_truncated: bool,
    #[serde(default)]
    pub records: Vec<MemoriaRecordIndexRow>,
    #[serde(default)]
    pub edges: Vec<MemoriaEdgeRecord>,
}

impl MemoriaReadResponse {
    /// Parse a Memoria read control response and fail closed on any tampered
    /// object digest, malformed head/ref/archive metadata, broken ledger hash
    /// chain, or inconsistent pagination cursor.
    pub fn from_control_response(
        raw: &Value,
        req: &MemoriaReadRequest,
    ) -> Result<Self, DactylError> {
        let obj = raw.as_object().ok_or_else(|| {
            invalid_memoria_response("memoria read response must be a JSON object")
        })?;
        if let Some(ok) = obj.get("ok").and_then(Value::as_bool) {
            if !ok {
                return Err(invalid_memoria_response(
                    "memoria read response returned ok=false",
                ));
            }
        }
        if let Some(status) = obj.get("status").and_then(Value::as_str) {
            if status != "ok" {
                return Err(invalid_memoria_response(
                    "memoria read response status is not 'ok'",
                ));
            }
        }
        let parsed: Self = serde_json::from_value(raw.clone())
            .map_err(|_| invalid_memoria_response("invalid memoria read response payload"))?;
        validate_schema_version(&parsed.schema_version)
            .map_err(|_| invalid_memoria_response("unsupported memoria read schema_version"))?;

        if parsed.next_object_cursor.is_some() && !parsed.objects_truncated {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria read response supplied next_object_cursor while objects_truncated=false",
            ));
        }
        if parsed.next_archive_cursor.is_some() && !parsed.archives_truncated {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "memoria read response supplied next_archive_cursor while archives_truncated=false",
            ));
        }

        for object in &parsed.objects {
            if validate_memoria_object_key(&object.object_key).is_err() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "memoria read response returned invalid object_key",
                ));
            }
            let _ = object.decode_verified_bytes()?;
        }
        for head in &parsed.heads {
            head.validate()?;
        }
        for r in &parsed.refs {
            if validate_memoria_ref_name(&r.ref_name).is_err()
                || validate_target_oid(&r.target_oid, "ref.target_oid").is_err()
                || r.generation == 0
            {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "memoria read response returned malformed ref state",
                ));
            }
        }
        if let Some(query) = req.ledger_query.as_ref() {
            let page = parsed.ledger_page.as_ref().ok_or_else(|| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "ledger_chain_mismatch",
                    "memoria read response omitted requested ledger_page",
                )
            })?;
            page.verify_against_query(query)?;
        } else if let Some(page) = parsed.ledger_page.as_ref() {
            for entry in &page.entries {
                entry.verify_integrity(None)?;
            }
        }
        for archive in &parsed.archives {
            archive.validate()?;
        }
        Ok(parsed)
    }
}

/// Truthful outcome of independently reading back server state after an
/// uncertain ([`MemoriaCommitDisposition::Unknown`]) commit attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoriaCommitReconciliation {
    /// Every requested object, ref mutation, ledger entry, and sealed archive
    /// was independently observed in persisted server state with exact digests.
    Committed(MemoriaReadResponse),
    /// Server readback proved none of the requested mutations persisted.
    NotApplied(MemoriaReadResponse),
    /// Server state diverged (another writer won, a digest conflicted, or only
    /// a subset of mutations was observed).
    Diverged {
        reason: String,
        readback: MemoriaReadResponse,
    },
    /// Readback could not prove presence or absence (for example, a truncated
    /// ledger page or multiple distinct ledgers in one commit).
    Uncertain {
        reason: String,
        readback: MemoriaReadResponse,
    },
}

impl MemoriaCommitReconciliation {
    /// Compare an integrity-verified [`MemoriaReadResponse`] against the
    /// originating [`MemoriaCommitRequest`].
    pub fn verify_readback(req: &MemoriaCommitRequest, readback: MemoriaReadResponse) -> Self {
        let mut matched = 0usize;
        let mut absent = 0usize;
        let mut total_checks = 0usize;

        let heads_by_key: BTreeMap<&str, (&str, u64)> = readback
            .heads
            .iter()
            .map(|h| {
                (
                    h.object_key.as_str(),
                    (h.content_sha256.as_str(), h.byte_len),
                )
            })
            .collect();
        let objs_by_key: BTreeMap<&str, (&str, u64)> = readback
            .objects
            .iter()
            .map(|o| {
                (
                    o.object_key.as_str(),
                    (o.content_sha256.as_str(), o.byte_len as u64),
                )
            })
            .collect();

        for obj in &req.objects {
            total_checks += 1;
            let observed = heads_by_key
                .get(obj.object_key.as_str())
                .or_else(|| objs_by_key.get(obj.object_key.as_str()));
            match observed {
                Some((sha, len)) if *sha == obj.content_sha256 && *len == obj.byte_len as u64 => {
                    matched += 1;
                }
                Some(_) => {
                    return Self::Diverged {
                        reason: format!(
                            "persisted object '{}' has different digest or length",
                            obj.object_key
                        ),
                        readback,
                    };
                }
                None => absent += 1,
            }
        }

        let refs_by_name: BTreeMap<&str, &MemoriaRefState> = readback
            .refs
            .iter()
            .map(|r| (r.ref_name.as_str(), r))
            .collect();
        for op in &req.ref_ops {
            total_checks += 1;
            let current = refs_by_name.get(op.ref_name.as_str()).copied();
            match op.op.as_str() {
                "update" => match current {
                    Some(state)
                        if Some(state.target_oid.as_str()) == op.new_target_oid.as_deref() =>
                    {
                        matched += 1;
                    }
                    Some(state)
                        if op
                            .expected_target_oid
                            .as_deref()
                            .is_some_and(|exp| exp == state.target_oid) =>
                    {
                        absent += 1;
                    }
                    None if op.expected_target_oid.is_none() => {
                        absent += 1;
                    }
                    _ => {
                        return Self::Diverged {
                            reason: format!(
                                "persisted ref '{}' diverged from both prestate and target",
                                op.ref_name
                            ),
                            readback,
                        };
                    }
                },
                "delete" => match current {
                    None => matched += 1,
                    Some(state)
                        if op
                            .expected_target_oid
                            .as_deref()
                            .is_none_or(|exp| exp == state.target_oid) =>
                    {
                        absent += 1;
                    }
                    Some(_) => {
                        return Self::Diverged {
                            reason: format!(
                                "persisted ref '{}' moved to an unexpected target",
                                op.ref_name
                            ),
                            readback,
                        };
                    }
                },
                _ => {
                    return Self::Uncertain {
                        reason: "unsupported ref_op in reconciliation".to_owned(),
                        readback,
                    };
                }
            }
        }

        if !req.ledger_appends.is_empty() {
            let distinct_ledgers: BTreeSet<&str> = req
                .ledger_appends
                .iter()
                .map(|a| a.ledger_name.as_str())
                .collect();
            if distinct_ledgers.len() > 1 {
                return Self::Uncertain {
                    reason:
                        "single readback cannot reconcile appends spanning multiple ledger streams"
                            .to_owned(),
                    readback,
                };
            }
            let Some(page) = readback.ledger_page.as_ref() else {
                return Self::Uncertain {
                    reason: "reconciliation readback omitted ledger_page".to_owned(),
                    readback,
                };
            };
            let entries_by_key: BTreeMap<&str, &MemoriaLedgerEntry> = page
                .entries
                .iter()
                .map(|e| (e.idempotency_key.as_str(), e))
                .collect();
            for append in &req.ledger_appends {
                total_checks += 1;
                match entries_by_key.get(append.idempotency_key.as_str()) {
                    Some(entry)
                        if entry.payload_sha256 == append.payload_sha256
                            && entry.entry_kind == append.entry_kind
                            && entry.byte_len == append.byte_len =>
                    {
                        matched += 1;
                    }
                    Some(_) => {
                        return Self::Diverged {
                            reason: format!(
                                "ledger '{}' idempotency key matched conflicting payload",
                                append.ledger_name
                            ),
                            readback,
                        };
                    }
                    None if page.truncated => {
                        return Self::Uncertain {
                            reason: format!(
                                "ledger '{}' readback page was truncated before proving absence",
                                append.ledger_name
                            ),
                            readback,
                        };
                    }
                    None => absent += 1,
                }
            }
        }

        let archives_by_id: BTreeMap<&str, &MemoriaArchiveRecord> = readback
            .archives
            .iter()
            .map(|a| (a.archive_id.as_str(), a))
            .collect();
        for seal in &req.archive_seals {
            total_checks += 1;
            match archives_by_id.get(seal.archive_id.as_str()) {
                Some(rec)
                    if rec.archive_sha256 == seal.archive_sha256
                        && rec.manifest_object_key == seal.manifest_object_key
                        && rec.archive_format == seal.archive_format =>
                {
                    matched += 1;
                }
                Some(_) => {
                    return Self::Diverged {
                        reason: format!(
                            "persisted archive '{}' disagrees with seal digest or manifest",
                            seal.archive_id
                        ),
                        readback,
                    };
                }
                None => absent += 1,
            }
        }

        let records_by_id: BTreeMap<&str, &MemoriaRecordIndexRow> = readback
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), r))
            .collect();
        for row in &req.index_rows {
            total_checks += 1;
            match records_by_id.get(row.record_id.as_str()) {
                Some(obs)
                    if obs.object_key == row.object_key
                        && obs.plane == row.plane
                        && obs.block_idx == row.block_idx =>
                {
                    matched += 1;
                }
                Some(_) => {
                    return Self::Diverged {
                        reason: format!(
                            "persisted record index '{}' disagrees with commit row",
                            row.record_id
                        ),
                        readback,
                    };
                }
                None => absent += 1,
            }
        }

        if total_checks == 0 {
            return Self::Uncertain {
                reason: "commit contained no directly reconcilable objects, refs, ledgers, archives, or index rows".to_owned(),
                readback,
            };
        }
        if matched == total_checks {
            Self::Committed(readback)
        } else if absent == total_checks {
            Self::NotApplied(readback)
        } else {
            Self::Diverged {
                reason: format!(
                    "partial or conflicting commit state observed ({matched} matched, {absent} absent of {total_checks})"
                ),
                readback,
            }
        }
    }
}

/// Detect whether a raw control response indicates an idempotent replay.
#[cfg_attr(not(feature = "supabase"), allow(dead_code))]
pub(crate) fn response_is_duplicate_idempotent(raw: &Value) -> bool {
    let Some(obj) = raw.as_object() else {
        return false;
    };
    if obj
        .get("duplicate_idempotent")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    matches!(
        obj.get("outcome").and_then(Value::as_str),
        Some("duplicate_idempotent" | "accepted_replay" | "replayed")
    )
}

fn preflight_invalid(message: impl Into<String>) -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::InvalidOperation,
        "invalid_request",
        format!("local preflight: {}", message.into()),
    )
}

fn invalid_memoria_response(message: &'static str) -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Protocol,
        "invalid_memoria_response",
        message,
    )
}

fn validate_schema_version(version: &str) -> Result<(), DactylError> {
    if version == MEMORIA_OBJECT_STORE_CONTRACT_VERSION
        || version == MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION
    {
        Ok(())
    } else {
        Err(preflight_invalid(format!(
            "unsupported memoria schema_version '{version}'"
        )))
    }
}

fn validate_rpc_identifier(name: &str, field: &str) -> Result<(), DactylError> {
    if name.is_empty()
        || name.len() > MAX_RPC_NAME_BYTES
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || name.as_bytes()[0].is_ascii_digit()
    {
        return Err(preflight_invalid(format!(
            "invalid memoria RPC identifier '{field}'"
        )));
    }
    Ok(())
}

fn validate_hex32(value: &str, field: &str) -> Result<(), DactylError> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(preflight_invalid(format!(
            "memoria field '{field}' must be 32 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

fn validate_printable_non_empty(
    value: &str,
    max_bytes: usize,
    field: &str,
) -> Result<(), DactylError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_bytes
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(preflight_invalid(format!(
            "memoria field '{field}' must be 1..={max_bytes} printable bytes"
        )));
    }
    Ok(())
}

fn validate_token(value: &str, max_bytes: usize, field: &str) -> Result<(), DactylError> {
    if value.is_empty()
        || value.len() > max_bytes
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(preflight_invalid(format!(
            "memoria field '{field}' must be 1..={max_bytes} non-whitespace ASCII bytes"
        )));
    }
    Ok(())
}

fn validate_target_oid(value: &str, field: &str) -> Result<(), DactylError> {
    validate_token(value, MAX_TARGET_OID_BYTES, field)
}

fn validate_list_limit(limit: u32, field: &str) -> Result<(), DactylError> {
    if limit == 0 || limit > MAX_MEMORIA_LIST_LIMIT {
        return Err(preflight_invalid(format!(
            "memoria field '{field}' must be within 1..={MAX_MEMORIA_LIST_LIMIT}"
        )));
    }
    Ok(())
}

fn validate_object_prefix(prefix: &str) -> Result<(), DactylError> {
    if prefix.len() > MAX_OBJECT_KEY_BYTES
        || prefix.starts_with('/')
        || prefix.contains("..")
        || prefix.contains("//")
        || prefix.contains('\\')
        || prefix
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(preflight_invalid("invalid memoria list_objects.prefix"));
    }
    Ok(())
}

fn validate_ref_prefix(prefix: &str) -> Result<(), DactylError> {
    if prefix.len() < 5
        || prefix.len() > MAX_REF_NAME_BYTES
        || !prefix.starts_with("refs/")
        || prefix.contains("..")
        || prefix.contains("//")
        || prefix.contains('\\')
        || prefix
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(preflight_invalid(
            "invalid memoria ref_prefixes entry: must start with 'refs/'",
        ));
    }
    Ok(())
}

fn validate_metadata_object(value: &Value, field: &str) -> Result<(), DactylError> {
    if !value.is_object() {
        return Err(preflight_invalid(format!(
            "memoria field '{field}' must be a JSON object"
        )));
    }
    ensure_json_depth(value).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Quota,
            "object_too_large",
            format!("local preflight: memoria field '{field}' exceeds JSON nesting limit"),
        )
    })?;
    let bytes = serde_json::to_vec(value)
        .map_err(|_| preflight_invalid(format!("failed to serialize '{field}'")))?;
    if bytes.len() > MAX_MEMORIA_METADATA_BYTES {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Quota,
            "object_too_large",
            format!(
                "local preflight: memoria field '{field}' exceeds {} bytes",
                MAX_MEMORIA_METADATA_BYTES
            ),
        ));
    }
    Ok(())
}
