//! Durable, append-only SQLite persistence and replay-verified streaming for
//! Dactyl `#163` action receipts.

use crate::action_receipt::{
    validate_reconcile_lookup, ActionReceiptAppendOutcome, ActionReceiptAppendRequest,
    ActionReceiptEnvelope, ActionReceiptPage, ActionReceiptReconciliation, ActionReceiptStatus,
    ReceiptCursor, GENESIS_RECEIPT_CHAIN_HASH,
};
use crate::adapter::sqlite::{
    catalog_predicate, ensure_writable, exec_sql, execute_write, prefix_local_preflight,
    query_rows, row_i64, row_string, row_value, SqliteAdapter, SqliteConnection,
};
use crate::budget::{mark_local_rollback, mark_remote_uncertain};
use crate::error::{AdapterErrorKind, DactylError};
use crate::rows::{Parameter, Row};

const RECEIPTS_TABLE: &str = "dactyl_action_receipts";

const CREATE_RECEIPTS_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS dactyl_action_receipts (\
    stream_id TEXT NOT NULL, \
    sequence INTEGER NOT NULL, \
    schema_version INTEGER NOT NULL, \
    action_nonce TEXT NOT NULL, \
    attempt_id TEXT NOT NULL, \
    source_custody TEXT NOT NULL, \
    policy_decision_ref TEXT NOT NULL, \
    input_digest TEXT NOT NULL, \
    effect_digest TEXT, \
    status TEXT NOT NULL, \
    causal_parents_json TEXT NOT NULL, \
    timestamp_basis TEXT NOT NULL, \
    producer_identity TEXT NOT NULL, \
    payload_json TEXT NOT NULL, \
    expected_custody_generation INTEGER, \
    request_digest TEXT NOT NULL, \
    prev_chain_hash TEXT NOT NULL, \
    envelope_digest TEXT NOT NULL, \
    PRIMARY KEY (stream_id, sequence), \
    UNIQUE (stream_id, action_nonce, attempt_id)\
)";

const SELECT_RECEIPT_COLUMNS: &str = "\
    schema_version, stream_id, sequence, action_nonce, attempt_id, \
    source_custody, policy_decision_ref, input_digest, effect_digest, \
    status, causal_parents_json, timestamp_basis, producer_identity, \
    payload_json, expected_custody_generation, request_digest, \
    prev_chain_hash, envelope_digest";

pub(super) fn append_action_receipt(
    adapter: &SqliteAdapter,
    req: &ActionReceiptAppendRequest,
) -> Result<ActionReceiptAppendOutcome, DactylError> {
    ensure_writable(adapter.options.access_mode)?;
    let request_digest = req.request_digest()?;
    let expected_custody_generation = match req.expected_custody_generation {
        Some(gen) => Some(i64::try_from(gen).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Value,
                "unsupported_value",
                "local preflight: expected_custody_generation exceeds SQLite signed 64-bit integer range",
            )
        })?),
        None => None,
    };
    let causal_parents_json = serde_json::to_string(&req.causal_parents).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "invalid_request",
            "local preflight: failed to serialize causal_parents",
        )
    })?;
    let payload_json = serde_json::to_string(&req.payload).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "invalid_request",
            "local preflight: failed to serialize payload",
        )
    })?;

    let connection = adapter.connection()?;
    exec_sql(&connection, "BEGIN IMMEDIATE").map_err(|error| {
        prefix_local_preflight(connection.error_from_failure("begin SQLite transaction", error))
    })?;

    let result = (|| {
        exec_sql(&connection, CREATE_RECEIPTS_TABLE_SQL).map_err(|error| {
            connection.error_from_failure("ensure dactyl_action_receipts table", error)
        })?;

        if let Some(existing) = lookup_by_idempotency_key(
            &connection,
            &req.stream_id,
            &req.action_nonce,
            &req.attempt_id,
        )? {
            verify_stored_envelope(&connection, &existing)?;
            if existing.request_digest == request_digest {
                return Ok(ActionReceiptAppendOutcome::DuplicateIdempotent(existing));
            }
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::IdempotencyConflict,
                "idempotency_conflict",
                "action receipt idempotency key already bound to a different request_digest",
            ));
        }

        if let Some(max_gen) = max_observed_custody_generation(&connection, &req.stream_id)? {
            match expected_custody_generation {
                Some(req_gen) if req_gen >= max_gen => {}
                Some(req_gen) => {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Conflict,
                        "custody_conflict",
                        format!(
                            "stale expected_custody_generation {req_gen} for stream '{}' (observed generation {max_gen})",
                            req.stream_id
                        ),
                    ));
                }
                None => {
                    return Err(DactylError::adapter_with_code(
                        AdapterErrorKind::Conflict,
                        "custody_conflict",
                        format!(
                            "missing expected_custody_generation for custody-fenced stream '{}' (observed generation {max_gen})",
                            req.stream_id
                        ),
                    ));
                }
            }
        }

        let (next_seq, prev_chain_hash) =
            next_sequence_and_prev_hash(&connection, &req.stream_id, req.schema_version)?;
        let next_seq_i64 = i64::try_from(next_seq).map_err(|_| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                "action receipt sequence exceeds SQLite integer range",
            )
        })?;
        let envelope = ActionReceiptEnvelope::from_request(req, next_seq, &prev_chain_hash)?;

        let insert_sql = format!(
            "INSERT INTO {RECEIPTS_TABLE} (\
                schema_version, stream_id, sequence, action_nonce, attempt_id, \
                source_custody, policy_decision_ref, input_digest, effect_digest, \
                status, causal_parents_json, timestamp_basis, producer_identity, \
                payload_json, expected_custody_generation, request_digest, \
                prev_chain_hash, envelope_digest\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)"
        );
        let params = [
            Parameter::Integer(i64::from(envelope.schema_version)),
            Parameter::Text(envelope.stream_id.clone()),
            Parameter::Integer(next_seq_i64),
            Parameter::Text(envelope.action_nonce.clone()),
            Parameter::Text(envelope.attempt_id.clone()),
            Parameter::Text(envelope.source_custody.clone()),
            Parameter::Text(envelope.policy_decision_ref.clone()),
            Parameter::Text(envelope.input_digest.clone()),
            match envelope.effect_digest.as_ref() {
                Some(digest) => Parameter::Text(digest.clone()),
                None => Parameter::Null,
            },
            Parameter::Text(envelope.status.as_str().to_owned()),
            Parameter::Text(causal_parents_json),
            Parameter::Text(envelope.timestamp_basis.clone()),
            Parameter::Text(envelope.producer_identity.clone()),
            Parameter::Text(payload_json),
            match expected_custody_generation {
                Some(gen) => Parameter::Integer(gen),
                None => Parameter::Null,
            },
            Parameter::Text(envelope.request_digest.clone()),
            Parameter::Text(envelope.prev_chain_hash.clone()),
            Parameter::Text(envelope.envelope_digest.clone()),
        ];
        execute_write(&connection, &insert_sql, &params)?;
        Ok(ActionReceiptAppendOutcome::Appended(envelope))
    })();

    match result {
        Ok(outcome) => {
            if let Err(error) = exec_sql(&connection, "COMMIT") {
                let commit_error =
                    connection.error_from_failure("commit SQLite action receipt", error);
                if exec_sql(&connection, "ROLLBACK").is_ok() {
                    Err(mark_local_rollback(commit_error))
                } else {
                    Err(mark_remote_uncertain(commit_error))
                }
            } else {
                Ok(outcome)
            }
        }
        Err(error) => {
            if exec_sql(&connection, "ROLLBACK").is_ok() {
                if error.adapter_kind() == Some(AdapterErrorKind::IdempotencyConflict) {
                    Err(error)
                } else {
                    Err(mark_local_rollback(error))
                }
            } else {
                Err(mark_remote_uncertain(error))
            }
        }
    }
}

pub(super) fn reconcile_action_receipt(
    adapter: &SqliteAdapter,
    stream_id: &str,
    action_nonce: &str,
    attempt_id: &str,
    expected_request_digest: Option<&str>,
) -> Result<ActionReceiptReconciliation, DactylError> {
    validate_reconcile_lookup(stream_id, action_nonce, attempt_id, expected_request_digest)?;
    let connection = adapter.connection()?;
    if !receipt_table_exists(&connection)? {
        return Ok(ActionReceiptReconciliation::NotFound);
    }

    exec_sql(&connection, "BEGIN").map_err(|error| {
        prefix_local_preflight(connection.error_from_failure("begin SQLite read snapshot", error))
    })?;

    let result = (|| {
        let Some(envelope) =
            lookup_by_idempotency_key(&connection, stream_id, action_nonce, attempt_id)?
        else {
            return Ok(ActionReceiptReconciliation::NotFound);
        };
        verify_stored_envelope(&connection, &envelope)?;
        if let Some(expected) = expected_request_digest {
            if envelope.request_digest != expected {
                return Ok(ActionReceiptReconciliation::Conflict {
                    existing_request_digest: envelope.request_digest.clone(),
                    existing_envelope: envelope,
                });
            }
        }
        Ok(ActionReceiptReconciliation::Found(envelope))
    })();

    let _ = exec_sql(&connection, "ROLLBACK");
    result
}

pub(super) fn stream_action_receipts(
    adapter: &SqliteAdapter,
    cursor: &ReceiptCursor,
) -> Result<ActionReceiptPage, DactylError> {
    cursor.validate()?;
    let connection = adapter.connection()?;
    if !receipt_table_exists(&connection)? {
        if cursor.after_sequence > 0 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_stream_truncated",
                format!(
                    "action receipt stream '{}' has no persisted history at cursor after_sequence {}",
                    cursor.stream_id, cursor.after_sequence
                ),
            ));
        }
        return Ok(ActionReceiptPage {
            stream_id: cursor.stream_id.clone(),
            items: Vec::new(),
            next_cursor: None,
            has_more: false,
            high_water_sequence: 0,
        });
    }

    exec_sql(&connection, "BEGIN").map_err(|error| {
        prefix_local_preflight(connection.error_from_failure("begin SQLite read snapshot", error))
    })?;

    let result = stream_in_snapshot(&connection, cursor);
    let _ = exec_sql(&connection, "ROLLBACK");
    result
}

fn stream_in_snapshot(
    connection: &SqliteConnection,
    cursor: &ReceiptCursor,
) -> Result<ActionReceiptPage, DactylError> {
    let bounds_sql = format!(
        "SELECT MIN(sequence), MAX(sequence), COUNT(*) FROM {RECEIPTS_TABLE} WHERE stream_id = ?1"
    );
    let bounds_rows = query_rows(
        connection,
        &bounds_sql,
        &[Parameter::Text(cursor.stream_id.clone())],
    )?;
    let bounds = bounds_rows.as_slice().first().ok_or_else(|| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Storage,
            "storage_failure",
            "SQLite returned no aggregate bounds for action receipt stream",
        )
    })?;
    let total_count = row_i64(bounds, 2)?;
    if total_count == 0 {
        if cursor.after_sequence > 0 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_stream_truncated",
                format!(
                    "action receipt stream '{}' is empty while cursor expects after_sequence {}",
                    cursor.stream_id, cursor.after_sequence
                ),
            ));
        }
        return Ok(ActionReceiptPage {
            stream_id: cursor.stream_id.clone(),
            items: Vec::new(),
            next_cursor: None,
            has_more: false,
            high_water_sequence: 0,
        });
    }

    let min_seq_i64 = row_i64(bounds, 0)?;
    let max_seq_i64 = row_i64(bounds, 1)?;
    if min_seq_i64 < 1 || max_seq_i64 < 1 {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_sequence_regression",
            "stored action receipt sequence regressed below 1",
        ));
    }
    let min_seq = min_seq_i64 as u64;
    let high_water_sequence = max_seq_i64 as u64;

    if cursor.after_sequence > high_water_sequence {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_stream_truncated",
            format!(
                "action receipt stream '{}' high_water_sequence {} is below cursor after_sequence {}",
                cursor.stream_id, high_water_sequence, cursor.after_sequence
            ),
        ));
    }

    let mut expected_prev_hash = if cursor.after_sequence == 0 {
        if min_seq > 1 {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_stream_truncated",
                format!(
                    "action receipt stream '{}' prefix is truncated (earliest sequence is {})",
                    cursor.stream_id, min_seq
                ),
            ));
        }
        GENESIS_RECEIPT_CHAIN_HASH.to_owned()
    } else {
        let Some(anchor) =
            lookup_by_sequence(connection, &cursor.stream_id, cursor.after_sequence)?
        else {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_stream_truncated",
                format!(
                    "action receipt stream '{}' missing anchor sequence {}",
                    cursor.stream_id, cursor.after_sequence
                ),
            ));
        };
        if let Some(expected_digest) = cursor.last_envelope_digest.as_deref() {
            if anchor.envelope_digest != expected_digest {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Conflict,
                    "receipt_cursor_mismatch",
                    "cursor last_envelope_digest did not match stored receipt at after_sequence",
                ));
            }
        }
        verify_stored_envelope(connection, &anchor)?;
        anchor.envelope_digest
    };

    let after_seq_i64 = i64::try_from(cursor.after_sequence).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_stream_truncated",
            "cursor after_sequence exceeds SQLite integer range",
        )
    })?;
    let fetch_limit = i64::try_from(cursor.max_items.saturating_add(1)).unwrap_or(i64::MAX);
    let page_sql = format!(
        "SELECT {SELECT_RECEIPT_COLUMNS} FROM {RECEIPTS_TABLE} \
         WHERE stream_id = ?1 AND sequence > ?2 \
         ORDER BY sequence ASC LIMIT ?3"
    );
    let rows = query_rows(
        connection,
        &page_sql,
        &[
            Parameter::Text(cursor.stream_id.clone()),
            Parameter::Integer(after_seq_i64),
            Parameter::Integer(fetch_limit),
        ],
    )?;

    let mut expected_seq = cursor.after_sequence.checked_add(1).ok_or_else(|| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_sequence_regression",
            "action receipt sequence overflow",
        )
    })?;
    let mut items = Vec::new();
    let mut total_bytes: usize = 0;
    let mut has_more = false;

    for row in rows.iter() {
        let env = decode_receipt_row(row)?;
        if env.sequence < expected_seq {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                format!(
                    "action receipt sequence {} regressed below expected {}",
                    env.sequence, expected_seq
                ),
            ));
        }
        if env.sequence > expected_seq {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_cursor_gap",
                format!(
                    "action receipt stream '{}' missing sequence {} before {}",
                    cursor.stream_id, expected_seq, env.sequence
                ),
            ));
        }

        if items.len() >= cursor.max_items {
            has_more = true;
            break;
        }

        env.verify_integrity(&expected_prev_hash)?;
        let item_bytes = env.serialized_byte_len()?;
        if total_bytes.saturating_add(item_bytes) > cursor.max_bytes {
            if items.is_empty() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Quota,
                    "receipt_payload_too_large",
                    format!(
                        "local preflight: next action receipt ({item_bytes} bytes) exceeds cursor max_bytes ({})",
                        cursor.max_bytes
                    ),
                ));
            }
            has_more = true;
            break;
        }

        total_bytes = total_bytes.saturating_add(item_bytes);
        expected_prev_hash = env.envelope_digest.clone();
        expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
            DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_sequence_regression",
                "action receipt sequence overflow",
            )
        })?;
        items.push(env);
    }

    let last_seq = items
        .last()
        .map(|item| item.sequence)
        .unwrap_or(cursor.after_sequence);
    if !has_more && high_water_sequence > last_seq {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_cursor_gap",
            format!(
                "action receipt stream '{}' ended at sequence {} before high_water_sequence {}",
                cursor.stream_id, last_seq, high_water_sequence
            ),
        ));
    }

    let next_cursor = if has_more {
        items.last().map(|last| ReceiptCursor {
            stream_id: cursor.stream_id.clone(),
            after_sequence: last.sequence,
            last_envelope_digest: Some(last.envelope_digest.clone()),
            max_items: cursor.max_items,
            max_bytes: cursor.max_bytes,
        })
    } else {
        None
    };

    let page = ActionReceiptPage {
        stream_id: cursor.stream_id.clone(),
        items,
        next_cursor,
        has_more,
        high_water_sequence,
    };
    page.validate_against_cursor(cursor)?;
    Ok(page)
}

fn receipt_table_exists(connection: &SqliteConnection) -> Result<bool, DactylError> {
    catalog_predicate(
        connection,
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        &[Parameter::Text(RECEIPTS_TABLE.to_owned())],
    )
}

fn lookup_by_idempotency_key(
    connection: &SqliteConnection,
    stream_id: &str,
    action_nonce: &str,
    attempt_id: &str,
) -> Result<Option<ActionReceiptEnvelope>, DactylError> {
    let sql = format!(
        "SELECT {SELECT_RECEIPT_COLUMNS} FROM {RECEIPTS_TABLE} \
         WHERE stream_id = ?1 AND action_nonce = ?2 AND attempt_id = ?3 LIMIT 1"
    );
    let rows = query_rows(
        connection,
        &sql,
        &[
            Parameter::Text(stream_id.to_owned()),
            Parameter::Text(action_nonce.to_owned()),
            Parameter::Text(attempt_id.to_owned()),
        ],
    )?;
    rows.as_slice().first().map(decode_receipt_row).transpose()
}

fn lookup_by_sequence(
    connection: &SqliteConnection,
    stream_id: &str,
    sequence: u64,
) -> Result<Option<ActionReceiptEnvelope>, DactylError> {
    let seq_i64 = i64::try_from(sequence).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_stream_truncated",
            "sequence exceeds SQLite integer range",
        )
    })?;
    let sql = format!(
        "SELECT {SELECT_RECEIPT_COLUMNS} FROM {RECEIPTS_TABLE} \
         WHERE stream_id = ?1 AND sequence = ?2 LIMIT 1"
    );
    let rows = query_rows(
        connection,
        &sql,
        &[
            Parameter::Text(stream_id.to_owned()),
            Parameter::Integer(seq_i64),
        ],
    )?;
    rows.as_slice().first().map(decode_receipt_row).transpose()
}

fn max_observed_custody_generation(
    connection: &SqliteConnection,
    stream_id: &str,
) -> Result<Option<i64>, DactylError> {
    let sql = format!(
        "SELECT MAX(expected_custody_generation) FROM {RECEIPTS_TABLE} \
         WHERE stream_id = ?1 AND expected_custody_generation IS NOT NULL"
    );
    let rows = query_rows(connection, &sql, &[Parameter::Text(stream_id.to_owned())])?;
    let Some(row) = rows.as_slice().first() else {
        return Ok(None);
    };
    match row_value(row, 0) {
        Some(serde_json::Value::Null) | None => Ok(None),
        Some(value) => {
            let gen_i64 = value.as_i64().ok_or_else(|| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "stored action receipt expected_custody_generation has unexpected type",
                )
            })?;
            if gen_i64 < 0 {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "stored action receipt expected_custody_generation is negative",
                ));
            }
            Ok(Some(gen_i64))
        }
    }
}

fn next_sequence_and_prev_hash(
    connection: &SqliteConnection,
    stream_id: &str,
    schema_version: u32,
) -> Result<(u64, String), DactylError> {
    let sql = format!(
        "SELECT sequence, envelope_digest, schema_version FROM {RECEIPTS_TABLE} \
         WHERE stream_id = ?1 ORDER BY sequence DESC LIMIT 1"
    );
    let rows = query_rows(connection, &sql, &[Parameter::Text(stream_id.to_owned())])?;
    let Some(row) = rows.as_slice().first() else {
        return Ok((1, GENESIS_RECEIPT_CHAIN_HASH.to_owned()));
    };
    let prior_profile = u32::try_from(row_i64(row, 2)?).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_schema_mismatch",
            "stored action receipt has an invalid schema version",
        )
    })?;
    crate::action_receipt::require_receipt_profile(prior_profile, schema_version)?;
    let latest_seq = row_i64(row, 0)?;
    if latest_seq < 1 {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_sequence_regression",
            "stored latest action receipt sequence is invalid",
        ));
    }
    let next_seq = (latest_seq as u64).checked_add(1).ok_or_else(|| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_sequence_regression",
            "action receipt sequence overflow",
        )
    })?;
    let prev_hash = row_string(row, 1)?;
    Ok((next_seq, prev_hash))
}

fn verify_stored_envelope(
    connection: &SqliteConnection,
    envelope: &ActionReceiptEnvelope,
) -> Result<(), DactylError> {
    let expected_prev = if envelope.sequence == 1 {
        GENESIS_RECEIPT_CHAIN_HASH.to_owned()
    } else if envelope.sequence > 1 {
        let Some(prev) =
            lookup_by_sequence(connection, &envelope.stream_id, envelope.sequence - 1)?
        else {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "receipt_cursor_gap",
                format!(
                    "action receipt stream '{}' missing predecessor sequence {}",
                    envelope.stream_id,
                    envelope.sequence - 1
                ),
            ));
        };
        prev.envelope_digest
    } else {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_sequence_regression",
            "stored action receipt sequence must be >= 1",
        ));
    };
    envelope.verify_integrity(&expected_prev)
}

fn decode_receipt_row(row: &Row) -> Result<ActionReceiptEnvelope, DactylError> {
    let schema_version_i64 = row_i64(row, 0)?;
    let schema_version = u32::try_from(schema_version_i64).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "receipt_schema_mismatch",
            format!("stored action receipt has invalid schema_version {schema_version_i64}"),
        )
    })?;
    let stream_id = row_string(row, 1)?;
    let sequence_i64 = row_i64(row, 2)?;
    if sequence_i64 < 1 {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "receipt_sequence_regression",
            format!("stored action receipt has invalid sequence {sequence_i64}"),
        ));
    }
    let sequence = sequence_i64 as u64;
    let action_nonce = row_string(row, 3)?;
    let attempt_id = row_string(row, 4)?;
    let source_custody = row_string(row, 5)?;
    let policy_decision_ref = row_string(row, 6)?;
    let input_digest = row_string(row, 7)?;
    let effect_digest = match row_value(row, 8) {
        Some(serde_json::Value::Null) | None => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Corrupt,
                "outcome_integrity_failed",
                "stored action receipt effect_digest has unexpected type",
            ));
        }
    };
    let status_raw = row_string(row, 9)?;
    let status = ActionReceiptStatus::parse_str(&status_raw).ok_or_else(|| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "outcome_integrity_failed",
            format!("stored action receipt has unknown status '{status_raw}'"),
        )
    })?;
    let causal_parents_json = row_string(row, 10)?;
    let causal_parents: Vec<String> = serde_json::from_str(&causal_parents_json).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "outcome_integrity_failed",
            "stored action receipt causal_parents_json is corrupt",
        )
    })?;
    let timestamp_basis = row_string(row, 11)?;
    let producer_identity = row_string(row, 12)?;
    let payload_json = row_string(row, 13)?;
    let payload: serde_json::Value = serde_json::from_str(&payload_json).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "outcome_integrity_failed",
            "stored action receipt payload_json is corrupt",
        )
    })?;
    let expected_custody_generation = match row_value(row, 14) {
        Some(serde_json::Value::Null) | None => None,
        Some(value) => {
            let gen_i64 = value.as_i64().ok_or_else(|| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "stored action receipt expected_custody_generation has unexpected type",
                )
            })?;
            let gen_u64 = u64::try_from(gen_i64).map_err(|_| {
                DactylError::adapter_with_code(
                    AdapterErrorKind::Corrupt,
                    "outcome_integrity_failed",
                    "stored action receipt expected_custody_generation is negative",
                )
            })?;
            Some(gen_u64)
        }
    };
    let request_digest = row_string(row, 15)?;
    let prev_chain_hash = row_string(row, 16)?;
    let envelope_digest = row_string(row, 17)?;

    Ok(ActionReceiptEnvelope {
        schema_version,
        stream_id,
        sequence,
        action_nonce,
        attempt_id,
        source_custody,
        policy_decision_ref,
        input_digest,
        effect_digest,
        status,
        causal_parents,
        timestamp_basis,
        producer_identity,
        payload,
        expected_custody_generation,
        request_digest,
        prev_chain_hash,
        envelope_digest,
    })
}
