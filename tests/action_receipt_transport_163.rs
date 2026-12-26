//! Comprehensive integration & fault-injection test suite for Dactyl #163:
//! "Durable idempotent action receipts and bounded streaming with replay integrity".
//!
//! Covers:
//! - Deterministic wire fixtures (`tests/fixtures/wire_compat/action_receipt_fixtures.json`)
//!   consumable by Decapod and Darkmatter, including four-way subject positive
//!   and mixed-epoch / wrong-tenant / wrong-custody variants.
//! - Real SQLite concurrent multi-thread appends, crash-after-commit / dropped-ack
//!   idempotent replay & conflict refusal, independent readback reconciliation,
//!   `OutcomeUnknown` non-conversion, multi-page byte/item backpressure streaming,
//!   and tamper / gap / truncation / stale-cursor / schema-mismatch detection.
//! - Cloud HTTP/RPC parity (`Connection` + `CloudConnector`, sync + async) with
//!   `OperationAttempt` headers, RFC 9449 `DPoP` + `RequestProofIntegrity`, fault
//!   injection (dropped ack, `409 custody_conflict`, gapped/reordered/truncated/tampered
//!   responses, status-laundering refusal), and zero silent local SQLite fallback.
//! - Identical logical ordering, digests, and hash chains across Local SQLite and Cloud HTTP.

use dactyl_db::{
    ActionReceiptAppendOutcome, ActionReceiptAppendRequest, ActionReceiptEnvelope,
    ActionReceiptPage, ActionReceiptReconciliation, ActionReceiptStatus, AdapterErrorKind,
    FailureOrigin, MutationOutcome, OperationKind, OperationalAction, ReceiptCursor,
    ACTION_RECEIPT_ENVELOPE_VERSION, GENESIS_RECEIPT_CHAIN_HASH, MAX_ACTION_RECEIPT_CAUSAL_PARENTS,
    MAX_ACTION_RECEIPT_PAYLOAD_BYTES, MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES,
    MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS,
};
use serde_json::{json, Value};

const RECEIPT_FIXTURES: &str = include_str!("fixtures/wire_compat/action_receipt_fixtures.json");

fn make_request(
    stream_id: &str,
    action_nonce: &str,
    attempt_id: &str,
    status: ActionReceiptStatus,
    payload: Value,
) -> ActionReceiptAppendRequest {
    ActionReceiptAppendRequest {
        schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
        stream_id: stream_id.to_owned(),
        action_nonce: action_nonce.to_owned(),
        attempt_id: attempt_id.to_owned(),
        source_custody: "custody:org-acme:repo-dactyl:gen-1:agent-alpha".to_owned(),
        policy_decision_ref: "policy:dec-163".to_owned(),
        input_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            .to_owned(),
        effect_digest: if status == ActionReceiptStatus::Completed {
            Some(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                    .to_owned(),
            )
        } else {
            None
        },
        status,
        causal_parents: Vec::new(),
        timestamp_basis: "2026-12-03T00:00:00Z".to_owned(),
        producer_identity: "decapod-kernel/0.166.2".to_owned(),
        payload,
        expected_custody_generation: Some(1),
    }
}

#[test]
fn wire_fixture_envelopes_pages_and_reconciliations_roundtrip_and_verify() {
    let fixture: Value = serde_json::from_str(RECEIPT_FIXTURES).expect("valid JSON fixture");
    assert_eq!(fixture["schema_version"], 1);
    assert_eq!(fixture["genesis_chain_hash"], GENESIS_RECEIPT_CHAIN_HASH);

    let reqs: Vec<ActionReceiptAppendRequest> =
        serde_json::from_value(fixture["supported"]["canonical_chain_requests"].clone()).unwrap();
    let envs: Vec<ActionReceiptEnvelope> =
        serde_json::from_value(fixture["supported"]["canonical_chain_envelopes"].clone()).unwrap();
    assert_eq!(reqs.len(), 4);
    assert_eq!(envs.len(), 4);

    let mut prev = GENESIS_RECEIPT_CHAIN_HASH.to_owned();
    for (idx, (req, expected_env)) in reqs.iter().zip(envs.iter()).enumerate() {
        let computed = ActionReceiptEnvelope::from_request(req, (idx + 1) as u64, &prev).unwrap();
        assert_eq!(computed, *expected_env);
        computed.verify_integrity(&prev).unwrap();
        prev = computed.envelope_digest;
    }

    // Verify paginated stream pages from fixture.
    let first_page: ActionReceiptPage =
        serde_json::from_value(fixture["supported"]["first_page"].clone()).unwrap();
    let start_cursor = ReceiptCursor::start(&envs[0].stream_id).with_bounds(2, 65536);
    first_page.validate_against_cursor(&start_cursor).unwrap();
    assert!(first_page.has_more);
    let next_cursor = first_page.next_cursor.clone().expect("next_cursor present");
    assert_eq!(next_cursor.after_sequence, 2);

    let second_page: ActionReceiptPage =
        serde_json::from_value(fixture["supported"]["second_page"].clone()).unwrap();
    second_page.validate_against_cursor(&next_cursor).unwrap();
    assert!(!second_page.has_more);
    assert!(second_page.next_cursor.is_none());
    assert_eq!(
        second_page.items[1].status,
        ActionReceiptStatus::OutcomeUnknown
    );
    assert!(second_page.items[1].status.is_uncertain());
    assert!(!second_page.items[1].status.is_terminal());

    // Verify all reconciliation fixture dispositions deserialize and validate cleanly.
    let found_completed: ActionReceiptReconciliation =
        serde_json::from_value(fixture["supported"]["reconciliations"]["found_completed"].clone())
            .unwrap();
    let found_completed = found_completed
        .validate_for_lookup(
            &envs[2].stream_id,
            &envs[2].action_nonce,
            &envs[2].attempt_id,
            Some(&envs[2].request_digest),
        )
        .unwrap();
    assert!(matches!(found_completed, ActionReceiptReconciliation::Found(ref e) if e == &envs[2]));

    let found_unknown: ActionReceiptReconciliation = serde_json::from_value(
        fixture["supported"]["reconciliations"]["found_outcome_unknown"].clone(),
    )
    .unwrap();
    let found_unknown = found_unknown
        .validate_for_lookup(
            &envs[3].stream_id,
            &envs[3].action_nonce,
            &envs[3].attempt_id,
            Some(&envs[3].request_digest),
        )
        .unwrap();
    assert!(
        matches!(found_unknown, ActionReceiptReconciliation::Found(ref e) if e.status == ActionReceiptStatus::OutcomeUnknown)
    );

    let not_found: ActionReceiptReconciliation =
        serde_json::from_value(fixture["supported"]["reconciliations"]["not_found"].clone())
            .unwrap();
    assert_eq!(not_found, ActionReceiptReconciliation::NotFound);

    let conflict: ActionReceiptReconciliation =
        serde_json::from_value(fixture["supported"]["reconciliations"]["conflict"].clone())
            .unwrap();
    assert!(matches!(
        conflict
            .validate_for_lookup(
                &envs[2].stream_id,
                &envs[2].action_nonce,
                &envs[2].attempt_id,
                None
            )
            .unwrap(),
        ActionReceiptReconciliation::Conflict { .. }
    ));

    let uncertain: ActionReceiptReconciliation =
        serde_json::from_value(fixture["supported"]["reconciliations"]["uncertain"].clone())
            .unwrap();
    assert!(matches!(
        uncertain.validate_for_lookup("s", "n", "a", None).unwrap(),
        ActionReceiptReconciliation::Uncertain { .. }
    ));

    // Verify rejected fixtures fail with exact codes.
    let bad_v0: ActionReceiptAppendRequest =
        serde_json::from_value(fixture["rejected"]["schema_v0_downgrade"].clone()).unwrap();
    let err = bad_v0.validate().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Protocol));
    assert_eq!(err.adapter_code(), Some("receipt_schema_mismatch"));
    assert_eq!(err.mutation_outcome(), MutationOutcome::NotAttempted);

    let bad_v2: ActionReceiptAppendRequest =
        serde_json::from_value(fixture["rejected"]["schema_v2_unsupported"].clone()).unwrap();
    let err = bad_v2.validate().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Protocol));
    assert_eq!(err.adapter_code(), Some("receipt_schema_mismatch"));

    let tampered: ActionReceiptEnvelope =
        serde_json::from_value(fixture["rejected"]["tampered_payload_envelope"].clone()).unwrap();
    let err = tampered
        .verify_integrity(GENESIS_RECEIPT_CHAIN_HASH)
        .unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));

    let broken: ActionReceiptEnvelope =
        serde_json::from_value(fixture["rejected"]["broken_chain_envelope"].clone()).unwrap();
    let err = broken
        .verify_integrity(&envs[0].envelope_digest)
        .unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));

    let gapped: ActionReceiptPage =
        serde_json::from_value(fixture["rejected"]["gapped_page"].clone()).unwrap();
    let err = gapped.validate_against_cursor(&start_cursor).unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("receipt_cursor_gap"));

    let truncated: ActionReceiptPage =
        serde_json::from_value(fixture["rejected"]["truncated_page"].clone()).unwrap();
    let err = truncated
        .validate_against_cursor(&start_cursor)
        .unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("receipt_stream_truncated"));
}

#[test]
fn four_way_subject_positive_and_mixed_epoch_wrong_tenant_wrong_custody_variants() {
    let fixture: Value = serde_json::from_str(RECEIPT_FIXTURES).unwrap();
    let pos: ActionReceiptAppendRequest =
        serde_json::from_value(fixture["supported"]["four_way_subject"]["positive"].clone())
            .unwrap();
    let mixed_epoch: ActionReceiptAppendRequest = serde_json::from_value(
        fixture["supported"]["four_way_subject"]["mixed_epoch_conflict"].clone(),
    )
    .unwrap();
    let wrong_tenant: ActionReceiptAppendRequest = serde_json::from_value(
        fixture["supported"]["four_way_subject"]["wrong_tenant_subject"].clone(),
    )
    .unwrap();
    let wrong_custody: ActionReceiptAppendRequest = serde_json::from_value(
        fixture["supported"]["four_way_subject"]["wrong_custody_generation"].clone(),
    )
    .unwrap();

    let pos_digest = pos.request_digest().unwrap();
    assert_ne!(pos_digest, mixed_epoch.request_digest().unwrap());
    assert_ne!(pos_digest, wrong_tenant.request_digest().unwrap());
    assert_ne!(pos_digest, wrong_custody.request_digest().unwrap());

    // Outcome validation refuses any attempt to launder a positive envelope under
    // mixed-epoch, wrong-tenant, or wrong-custody requests.
    let pos_env = ActionReceiptEnvelope::from_request(&pos, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    let outcome = ActionReceiptAppendOutcome::Appended(pos_env);
    assert!(outcome.validate_against_request(&pos).is_ok());
    assert_eq!(
        outcome
            .validate_against_request(&mixed_epoch)
            .unwrap_err()
            .adapter_code(),
        Some("idempotency_conflict")
    );
    assert_eq!(
        outcome
            .validate_against_request(&wrong_tenant)
            .unwrap_err()
            .adapter_code(),
        Some("receipt_cursor_mismatch")
    );
    assert_eq!(
        outcome
            .validate_against_request(&wrong_custody)
            .unwrap_err()
            .adapter_code(),
        Some("idempotency_conflict")
    );
}

#[test]
fn schema_version_payload_size_causal_parents_and_cursor_bounds_enforced() {
    let mut oversized = make_request(
        "stream-bounds",
        "nonce-1",
        "att-1",
        ActionReceiptStatus::Admitted,
        json!({"blob": "x".repeat(MAX_ACTION_RECEIPT_PAYLOAD_BYTES + 64)}),
    );
    let err = oversized.validate().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Quota));
    assert_eq!(err.adapter_code(), Some("receipt_payload_too_large"));
    assert_eq!(err.failure_origin(), FailureOrigin::LocalBudget);
    assert_eq!(err.mutation_outcome(), MutationOutcome::NotAttempted);

    oversized.payload = json!({});
    oversized.causal_parents = (0..=MAX_ACTION_RECEIPT_CAUSAL_PARENTS)
        .map(|i| format!("parent-{i}"))
        .collect();
    let err = oversized.validate().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Quota));
    assert_eq!(err.adapter_code(), Some("receipt_payload_too_large"));

    // Cursor validation bounds.
    let bad_items = ReceiptCursor::start("s").with_bounds(0, 1024);
    assert_eq!(
        bad_items.validate().unwrap_err().adapter_code(),
        Some("receipt_payload_too_large")
    );
    let too_many_items =
        ReceiptCursor::start("s").with_bounds(MAX_ACTION_RECEIPT_STREAM_PAGE_ITEMS + 1, 1024);
    assert_eq!(
        too_many_items.validate().unwrap_err().adapter_code(),
        Some("receipt_payload_too_large")
    );
    let too_many_bytes =
        ReceiptCursor::start("s").with_bounds(1, MAX_ACTION_RECEIPT_STREAM_PAGE_BYTES + 1);
    assert_eq!(
        too_many_bytes.validate().unwrap_err().adapter_code(),
        Some("receipt_payload_too_large")
    );
    let mut bad_zero_digest = ReceiptCursor::start("s");
    bad_zero_digest.last_envelope_digest = Some(GENESIS_RECEIPT_CHAIN_HASH.to_owned());
    assert_eq!(
        bad_zero_digest.validate().unwrap_err().adapter_code(),
        Some("receipt_cursor_mismatch")
    );

    // Every status variant is distinct and uncertain statuses never report completed.
    for status in [
        ActionReceiptStatus::Admitted,
        ActionReceiptStatus::Started,
        ActionReceiptStatus::Completed,
        ActionReceiptStatus::Failed,
        ActionReceiptStatus::Denied,
        ActionReceiptStatus::TimedOut,
        ActionReceiptStatus::Interrupted,
        ActionReceiptStatus::OutcomeUnknown,
    ] {
        assert_eq!(
            ActionReceiptStatus::parse_str(status.as_str()),
            Some(status)
        );
        if status.is_uncertain() || !status.is_terminal() {
            assert!(!status.is_confirmed_completed());
        }
    }
    assert_eq!(
        ActionReceiptAppendRequest {
            schema_version: 0,
            ..make_request("s", "n", "a", ActionReceiptStatus::Admitted, json!({}))
        }
        .validate()
        .unwrap_err()
        .operational_disposition(OperationKind::Write)
        .action(),
        OperationalAction::Stop
    );
}

#[cfg(feature = "sqlite")]
mod sqlite_receipt_tests {
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    use dactyl_db::{
        AccessMode, ActionReceiptAppendOutcome, ActionReceiptEnvelope, ActionReceiptReconciliation,
        ActionReceiptStatus, AdapterErrorKind, Connection, DatastoreRoute, OpenOptions, Parameter,
        ReceiptCursor, GENESIS_RECEIPT_CHAIN_HASH,
    };
    use serde_json::json;
    use tempfile::tempdir;

    use super::make_request;

    fn open_rw(path: &std::path::Path) -> Connection {
        Connection::open_with_options(
            DatastoreRoute::sqlite(path.to_string_lossy().into_owned()),
            OpenOptions {
                access_mode: AccessMode::ReadWrite,
                lock_timeout: Duration::from_secs(5),
            },
        )
        .unwrap()
    }

    fn open_ro(path: &std::path::Path) -> Connection {
        Connection::open_with_options(
            DatastoreRoute::sqlite(path.to_string_lossy().into_owned()),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(5),
            },
        )
        .unwrap()
    }

    #[test]
    fn sqlite_numeric_profile_preserves_legacy_receipts_and_rejects_downgrade() {
        let dir = tempdir().unwrap();
        let conn = open_rw(&dir.path().join("mixed-receipts.sqlite"));
        let stream = "stream:typed-sqlite";
        let first = make_request(
            stream,
            "old",
            "attempt-old",
            ActionReceiptStatus::Completed,
            json!({"value": 42}),
        );
        let legacy = conn.append_action_receipt(&first).unwrap();
        let typed = make_request(
            stream,
            "new",
            "attempt-new",
            ActionReceiptStatus::Completed,
            json!({"values": [u64::MAX, -0.0f64, f64::from_bits(1)]}),
        )
        .into_exact_numeric_profile()
        .unwrap();
        let exact = conn.append_action_receipt(&typed).unwrap();
        assert_eq!(
            exact.envelope().prev_chain_hash,
            legacy.envelope().envelope_digest
        );
        for (request, outcome) in [(&first, &legacy), (&typed, &exact)] {
            match conn.append_action_receipt(request).unwrap() {
                ActionReceiptAppendOutcome::DuplicateIdempotent(existing) => {
                    assert_eq!(&existing, outcome.envelope());
                }
                _ => panic!("replay created another receipt"),
            }
        }

        let next_legacy = make_request(
            stream,
            "after",
            "attempt-after",
            ActionReceiptStatus::Completed,
            json!({"value": 18}),
        );
        let error = conn.append_action_receipt(&next_legacy).unwrap_err();
        assert_eq!(error.adapter_code(), Some("receipt_schema_mismatch"));
        let page = conn
            .stream_action_receipts(&ReceiptCursor::start(stream))
            .unwrap();
        assert_eq!(
            page.items,
            vec![legacy.envelope().clone(), exact.envelope().clone()]
        );
        let decoded = dactyl_db::decode_receipt_numeric_payload_v2(&page.items[1].payload).unwrap();
        assert_eq!(decoded["values"][0].as_u64(), Some(u64::MAX));
        assert_eq!(
            decoded["values"][1].as_f64().unwrap().to_bits(),
            (-0.0f64).to_bits()
        );
        assert_eq!(decoded["values"][2].as_f64().unwrap().to_bits(), 1);
    }

    #[test]
    fn concurrent_multithread_appends_preserve_monotonic_sequence_and_hash_chain() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("concurrent_receipts.sqlite");
        // Seed DB in WAL mode for high concurrency across threads.
        {
            let setup = open_rw(&db_path);
            let _ = setup.write("PRAGMA journal_mode = WAL", &[]).unwrap();
        }

        const THREADS: usize = 8;
        const PER_THREAD: usize = 10;
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);

        for tid in 0..THREADS {
            let path = db_path.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                let conn = open_rw(&path);
                barrier.wait();
                let mut appended = Vec::with_capacity(PER_THREAD);
                for idx in 0..PER_THREAD {
                    let req = make_request(
                        "stream:concurrent:163",
                        &format!("nonce-t{tid}-{idx}"),
                        &format!("att-t{tid}-{idx}"),
                        ActionReceiptStatus::Completed,
                        json!({"thread": tid, "idx": idx}),
                    );
                    let outcome = conn.append_action_receipt(&req).unwrap();
                    match outcome {
                        ActionReceiptAppendOutcome::Appended(env) => appended.push(env),
                        ActionReceiptAppendOutcome::DuplicateIdempotent(_) => {
                            panic!("unique receipt unexpectedly reported duplicate")
                        }
                    }
                }
                appended
            }));
        }

        let mut all_returned = Vec::new();
        for handle in handles {
            all_returned.extend(handle.join().unwrap());
        }
        assert_eq!(all_returned.len(), THREADS * PER_THREAD);

        // Stream back via independent read-only connection and verify contiguous 1..=80 chain.
        let ro = open_ro(&db_path);
        let mut cursor = ReceiptCursor::start("stream:concurrent:163").with_bounds(17, 65536);
        let mut streamed = Vec::new();
        loop {
            let page = ro.stream_action_receipts(&cursor).unwrap();
            assert_eq!(page.high_water_sequence, (THREADS * PER_THREAD) as u64);
            streamed.extend(page.items);
            if let Some(next) = page.next_cursor {
                assert!(page.has_more);
                cursor = next;
            } else {
                assert!(!page.has_more);
                break;
            }
        }
        assert_eq!(streamed.len(), THREADS * PER_THREAD);
        let mut prev = GENESIS_RECEIPT_CHAIN_HASH.to_owned();
        for (idx, env) in streamed.iter().enumerate() {
            assert_eq!(env.sequence, (idx + 1) as u64);
            env.verify_integrity(&prev).unwrap();
            prev = env.envelope_digest.clone();
        }
    }

    #[test]
    fn crash_after_commit_replay_conflict_reconcile_and_outcome_unknown_preservation() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("crash_recovery.sqlite");

        let req_completed = make_request(
            "stream:crash:163",
            "nonce-action-1",
            "att-001",
            ActionReceiptStatus::Completed,
            json!({"step": "apply_patch", "files": 2}),
        );
        let digest_completed = req_completed.request_digest().unwrap();

        let req_unknown = make_request(
            "stream:crash:163",
            "nonce-action-2",
            "att-002",
            ActionReceiptStatus::OutcomeUnknown,
            json!({"step": "remote_dispatch", "ack": "dropped"}),
        );
        let digest_unknown = req_unknown.request_digest().unwrap();

        let first_env: ActionReceiptEnvelope;
        let unknown_env: ActionReceiptEnvelope;
        {
            let conn = open_rw(&db_path);
            let out1 = conn.append_action_receipt(&req_completed).unwrap();
            first_env = match out1 {
                ActionReceiptAppendOutcome::Appended(env) => env,
                _ => panic!("expected Appended"),
            };
            let out2 = conn.append_action_receipt(&req_unknown).unwrap();
            unknown_env = match out2 {
                ActionReceiptAppendOutcome::Appended(env) => env,
                _ => panic!("expected Appended"),
            };
            // Drop connection to simulate process crash after commit / lost ack.
        }

        // Reopen fresh connection after restart.
        let conn = open_rw(&db_path);

        // 1. Exact replay (even with reordered JSON object keys in payload!) returns DuplicateIdempotent.
        let mut replay_reordered = req_completed.clone();
        replay_reordered.payload = json!({"files": 2, "step": "apply_patch"});
        let replay = conn.append_action_receipt(&replay_reordered).unwrap();
        assert_eq!(
            replay,
            ActionReceiptAppendOutcome::DuplicateIdempotent(first_env.clone())
        );

        // 2. Mutated payload with same (stream_id, action_nonce, attempt_id) returns IdempotencyConflict.
        let mut mutated_payload = req_completed.clone();
        mutated_payload.payload = json!({"step": "apply_patch", "files": 99});
        let err = conn.append_action_receipt(&mutated_payload).unwrap_err();
        assert_eq!(
            err.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );
        assert_eq!(err.adapter_code(), Some("idempotency_conflict"));

        // 3. Mutated custody generation with same idempotency key also returns IdempotencyConflict.
        let mut mutated_custody = req_completed.clone();
        mutated_custody.expected_custody_generation = Some(2);
        let err = conn.append_action_receipt(&mutated_custody).unwrap_err();
        assert_eq!(
            err.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );
        assert_eq!(err.adapter_code(), Some("idempotency_conflict"));

        // 4. Attempting to upgrade an OutcomeUnknown receipt to Completed under the same key fails closed.
        let mut upgraded_unknown = req_unknown.clone();
        upgraded_unknown.status = ActionReceiptStatus::Completed;
        let err = conn.append_action_receipt(&upgraded_unknown).unwrap_err();
        assert_eq!(
            err.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );
        assert_eq!(err.adapter_code(), Some("idempotency_conflict"));

        // 5. Independent read-only reconciliation resolves lost acks truthfully.
        let ro = open_ro(&db_path);
        assert_eq!(
            ro.reconcile_action_receipt(
                "stream:crash:163",
                "nonce-action-1",
                "att-001",
                Some(&digest_completed),
            )
            .unwrap(),
            ActionReceiptReconciliation::Found(first_env.clone())
        );
        let unknown_reconciled = ro
            .reconcile_action_receipt(
                "stream:crash:163",
                "nonce-action-2",
                "att-002",
                Some(&digest_unknown),
            )
            .unwrap();
        match unknown_reconciled {
            ActionReceiptReconciliation::Found(env) => {
                assert_eq!(env, unknown_env);
                assert_eq!(env.status, ActionReceiptStatus::OutcomeUnknown);
                assert!(env.status.is_uncertain());
                assert!(!env.status.is_confirmed_completed());
            }
            other => panic!("expected Found(OutcomeUnknown), got {other:?}"),
        }

        // Reconciling with a mismatched expected digest returns Conflict with existing record.
        let wrong_digest =
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let conflict = ro
            .reconcile_action_receipt(
                "stream:crash:163",
                "nonce-action-1",
                "att-001",
                Some(wrong_digest),
            )
            .unwrap();
        assert_eq!(
            conflict,
            ActionReceiptReconciliation::Conflict {
                existing_request_digest: digest_completed,
                existing_envelope: first_env,
            }
        );

        // Unknown attempt returns NotFound.
        assert_eq!(
            ro.reconcile_action_receipt("stream:crash:163", "nonce-missing", "att-999", None)
                .unwrap(),
            ActionReceiptReconciliation::NotFound
        );
    }

    #[test]
    fn cursor_streaming_multipage_byte_and_item_backpressure_and_resume() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("streaming.sqlite");
        let conn = open_rw(&db_path);

        // Streaming before any writes returns an empty page at high_water=0.
        let empty = conn
            .stream_action_receipts(&ReceiptCursor::start("stream:paging"))
            .unwrap();
        assert!(empty.items.is_empty());
        assert!(!empty.has_more);
        assert_eq!(empty.high_water_sequence, 0);

        let mut expected = Vec::new();
        for i in 1..=6 {
            let req = make_request(
                "stream:paging",
                &format!("nonce-{i}"),
                &format!("att-{i}"),
                ActionReceiptStatus::Completed,
                json!({"idx": i, "pad": "a".repeat(400)}),
            );
            expected.push(conn.append_action_receipt(&req).unwrap().envelope().clone());
        }

        // 1. Item-bounded pagination (max_items = 2).
        let mut cursor = ReceiptCursor::start("stream:paging").with_bounds(2, 65536);
        let mut pages = 0;
        let mut collected = Vec::new();
        loop {
            let page = conn.stream_action_receipts(&cursor).unwrap();
            pages += 1;
            assert!(page.items.len() <= 2);
            collected.extend(page.items.clone());
            if let Some(next) = page.next_cursor {
                cursor = next;
            } else {
                cursor = page.resume_cursor(&cursor);
                break;
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(collected, expected);

        // 2. Append 2 more receipts and resume seamlessly from resume_cursor!
        for i in 7..=8 {
            let req = make_request(
                "stream:paging",
                &format!("nonce-{i}"),
                &format!("att-{i}"),
                ActionReceiptStatus::Started,
                json!({"idx": i, "pad": "b".repeat(400)}),
            );
            expected.push(conn.append_action_receipt(&req).unwrap().envelope().clone());
        }
        let resumed = conn.stream_action_receipts(&cursor).unwrap();
        assert_eq!(resumed.items.len(), 2);
        assert_eq!(resumed.items[0].sequence, 7);
        assert_eq!(resumed.items[1].sequence, 8);
        assert!(!resumed.has_more);

        // 3. Byte-bounded backpressure: each envelope is ~1000 bytes; max_bytes = 2400 forces <=2 per page.
        let one_size = expected[0].serialized_byte_len().unwrap();
        let byte_limit = one_size * 2 + 50;
        let mut byte_cursor = ReceiptCursor::start("stream:paging").with_bounds(100, byte_limit);
        let mut byte_collected = Vec::new();
        let mut byte_pages = 0;
        loop {
            let page = conn.stream_action_receipts(&byte_cursor).unwrap();
            byte_pages += 1;
            let page_bytes: usize = page
                .items
                .iter()
                .map(|e| e.serialized_byte_len().unwrap())
                .sum();
            assert!(page_bytes <= byte_limit);
            byte_collected.extend(page.items);
            if let Some(next) = page.next_cursor {
                byte_cursor = next;
            } else {
                break;
            }
        }
        assert!(byte_pages >= 4);
        assert_eq!(byte_collected, expected);

        // 4. Cursor max_bytes smaller than a single envelope fails closed with receipt_payload_too_large.
        let tiny_cursor = ReceiptCursor::start("stream:paging").with_bounds(10, 64);
        let err = conn.stream_action_receipts(&tiny_cursor).unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Quota));
        assert_eq!(err.adapter_code(), Some("receipt_payload_too_large"));
    }

    #[test]
    fn tamper_gap_truncation_stale_cursor_schema_and_regression_detection() {
        let dir = tempdir().unwrap();

        // Case A: Stale/mismatched cursor digest & cursor past high-water.
        {
            let db = dir.path().join("cursor_mismatch.sqlite");
            let conn = open_rw(&db);
            let e1 = conn
                .append_action_receipt(&make_request(
                    "s1",
                    "n1",
                    "a1",
                    ActionReceiptStatus::Admitted,
                    json!({}),
                ))
                .unwrap()
                .envelope()
                .clone();
            let _e2 = conn
                .append_action_receipt(&make_request(
                    "s1",
                    "n2",
                    "a2",
                    ActionReceiptStatus::Completed,
                    json!({}),
                ))
                .unwrap();

            let stale = ReceiptCursor {
                stream_id: "s1".into(),
                after_sequence: e1.sequence,
                last_envelope_digest: Some(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                ),
                max_items: 10,
                max_bytes: 65536,
            };
            let err = conn.stream_action_receipts(&stale).unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Conflict));
            assert_eq!(err.adapter_code(), Some("receipt_cursor_mismatch"));

            let past_hw = ReceiptCursor {
                stream_id: "s1".into(),
                after_sequence: 99,
                last_envelope_digest: None,
                max_items: 10,
                max_bytes: 65536,
            };
            let err = conn.stream_action_receipts(&past_hw).unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("receipt_stream_truncated"));
        }

        // Case B: Injected middle sequence gap in SQLite -> receipt_cursor_gap.
        {
            let db = dir.path().join("middle_gap.sqlite");
            let conn = open_rw(&db);
            for i in 1..=3 {
                conn.append_action_receipt(&make_request(
                    "s-gap",
                    &format!("n{i}"),
                    &format!("a{i}"),
                    ActionReceiptStatus::Completed,
                    json!({"i": i}),
                ))
                .unwrap();
            }
            conn.write(
                "DELETE FROM dactyl_action_receipts WHERE stream_id = ?1 AND sequence = 2",
                &[Parameter::Text("s-gap".into())],
            )
            .unwrap();
            let err = conn
                .stream_action_receipts(&ReceiptCursor::start("s-gap"))
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("receipt_cursor_gap"));
        }

        // Case C: Injected truncated head history -> receipt_stream_truncated.
        {
            let db = dir.path().join("truncated_head.sqlite");
            let conn = open_rw(&db);
            for i in 1..=3 {
                conn.append_action_receipt(&make_request(
                    "s-trunc",
                    &format!("n{i}"),
                    &format!("a{i}"),
                    ActionReceiptStatus::Completed,
                    json!({"i": i}),
                ))
                .unwrap();
            }
            conn.write(
                "DELETE FROM dactyl_action_receipts WHERE stream_id = ?1 AND sequence = 1",
                &[Parameter::Text("s-trunc".into())],
            )
            .unwrap();
            let err = conn
                .stream_action_receipts(&ReceiptCursor::start("s-trunc"))
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("receipt_stream_truncated"));

            let anchor_missing = ReceiptCursor {
                stream_id: "s-trunc".into(),
                after_sequence: 1,
                last_envelope_digest: None,
                max_items: 10,
                max_bytes: 65536,
            };
            let err = conn.stream_action_receipts(&anchor_missing).unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("receipt_stream_truncated"));
        }

        // Case D: Tampered payload / status / envelope_digest in SQLite -> outcome_integrity_failed.
        {
            let db = dir.path().join("tampered.sqlite");
            let conn = open_rw(&db);
            conn.append_action_receipt(&make_request(
                "s-tamper",
                "n1",
                "a1",
                ActionReceiptStatus::OutcomeUnknown,
                json!({"ok": false}),
            ))
            .unwrap();
            conn.write(
                "UPDATE dactyl_action_receipts SET status = 'completed' WHERE stream_id = ?1 AND sequence = 1",
                &[Parameter::Text("s-tamper".into())],
            )
            .unwrap();
            let err = conn
                .stream_action_receipts(&ReceiptCursor::start("s-tamper"))
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));

            let err = conn
                .reconcile_action_receipt("s-tamper", "n1", "a1", None)
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));
        }

        // Case E: Stored schema_version mismatch & sequence regression.
        {
            let db = dir.path().join("schema_and_reg.sqlite");
            let conn = open_rw(&db);
            conn.append_action_receipt(&make_request(
                "s-bad",
                "n1",
                "a1",
                ActionReceiptStatus::Admitted,
                json!({}),
            ))
            .unwrap();
            conn.write(
                "UPDATE dactyl_action_receipts SET schema_version = 2 WHERE stream_id = ?1 AND sequence = 1",
                &[Parameter::Text("s-bad".into())],
            )
            .unwrap();
            let err = conn
                .stream_action_receipts(&ReceiptCursor::start("s-bad"))
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Protocol));
            assert_eq!(err.adapter_code(), Some("receipt_schema_mismatch"));

            conn.write(
                "UPDATE dactyl_action_receipts SET schema_version = 1, sequence = 0 WHERE stream_id = ?1",
                &[Parameter::Text("s-bad".into())],
            )
            .unwrap();
            let err = conn
                .stream_action_receipts(&ReceiptCursor::start("s-bad"))
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
            assert_eq!(err.adapter_code(), Some("receipt_sequence_regression"));
        }
    }

    #[test]
    fn read_only_sqlite_refuses_append_and_allows_reconcile_and_stream() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("readonly.sqlite");
        {
            let rw = open_rw(&db);
            rw.write("CREATE TABLE sentinel(id INTEGER PRIMARY KEY)", &[])
                .unwrap();
        }
        let ro = open_ro(&db);
        // On a DB without dactyl_action_receipts table, read-only reconcile/stream succeed cleanly without DDL!
        assert_eq!(
            ro.reconcile_action_receipt("s", "n", "a", None).unwrap(),
            ActionReceiptReconciliation::NotFound
        );
        let empty = ro
            .stream_action_receipts(&ReceiptCursor::start("s"))
            .unwrap();
        assert!(empty.items.is_empty());

        // Read-only append fails closed before any write.
        let err = ro
            .append_action_receipt(&make_request(
                "s",
                "n",
                "a",
                ActionReceiptStatus::Admitted,
                json!({}),
            ))
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::ReadOnly));
        assert_eq!(err.adapter_code(), Some("read_only"));
    }
}

#[cfg(feature = "neon")]
mod neon_receipt_tests {
    use dactyl_db::{
        ActionReceiptStatus, AdapterErrorKind, Connection, DatastoreRoute, MutationOutcome,
        ReceiptCursor, StorageContext, STORAGE_CONTEXT_VERSION,
    };
    use serde_json::json;

    use super::make_request;

    #[test]
    fn neon_adapter_fails_closed_with_unsupported_action_receipts_without_sqlite_fallback() {
        let ctx = StorageContext::new(STORAGE_CONTEXT_VERSION, json!({"org": "acme"})).unwrap();
        let conn = Connection::open_with_context(
            DatastoreRoute::neon("http://127.0.0.1:1", Some("neon-token".into())),
            Some(ctx),
        )
        .unwrap();

        let err = conn
            .append_action_receipt(&make_request(
                "s",
                "n",
                "a",
                ActionReceiptStatus::Admitted,
                json!({}),
            ))
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Capability));
        assert_eq!(err.adapter_code(), Some("unsupported_action_receipts"));
        assert_eq!(err.mutation_outcome(), MutationOutcome::NotAttempted);

        let err = conn
            .reconcile_action_receipt("s", "n", "a", None)
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Capability));
        assert_eq!(err.adapter_code(), Some("unsupported_action_receipts"));

        let err = conn
            .stream_action_receipts(&ReceiptCursor::start("s"))
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Capability));
        assert_eq!(err.adapter_code(), Some("unsupported_action_receipts"));
    }
}

#[cfg(feature = "supabase")]
mod cloud_receipt_tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use dactyl_db::{
        ActionReceiptAppendOutcome, ActionReceiptAppendRequest, ActionReceiptEnvelope,
        ActionReceiptPage, ActionReceiptReconciliation, ActionReceiptStatus, AdapterErrorKind,
        AuthScheme, CloudConnector, CloudResponseMetadata, Connection, DactylError, DatastoreRoute,
        MutationOutcome, ObservationSource, OperationKind, OperationalAction, ReceiptCursor,
        RequestProof, RequestProofInput, RequestProofSigner, ResourceBudget, StorageContext,
        SupabaseRpcConfig, GENESIS_RECEIPT_CHAIN_HASH, STORAGE_CONTEXT_VERSION,
    };
    use serde_json::{json, Value};
    use tempfile::tempdir;

    use super::make_request;

    const PUB_KEY: &str = "sb_publishable_receipt163_test";
    const BEARER: &str = "cloud-receipt-token-163";

    struct RecordingDpopSigner {
        nonces: Mutex<Vec<String>>,
        integrities: Mutex<Vec<(String, String)>>,
    }

    impl RecordingDpopSigner {
        fn new() -> Self {
            Self {
                nonces: Mutex::new(Vec::new()),
                integrities: Mutex::new(Vec::new()),
            }
        }
    }

    impl RequestProofSigner for RecordingDpopSigner {
        fn sign_request(&self, input: &RequestProofInput<'_>) -> Result<RequestProof, DactylError> {
            let integrity = input
                .request_integrity()
                .expect("Dactyl must supply RequestProofIntegrity");
            self.integrities.lock().unwrap().push((
                integrity.target_sha256().to_owned(),
                integrity.body_sha256().to_owned(),
            ));
            let nonce = input.nonce().unwrap_or("none");
            let proof = format!(
                "dpop.{}.{}.{}.{}",
                input.method(),
                nonce,
                &integrity.target_sha256()[..8],
                &integrity.body_sha256()[..8]
            );
            RequestProof::dpop(proof)
        }

        fn observe_nonce(&self, _canonical_url: &str, nonce: &str) {
            self.nonces.lock().unwrap().push(nonce.to_owned());
        }
    }

    struct RecordedReq {
        headers: HashMap<String, String>,
        body: Value,
    }

    #[derive(Clone)]
    enum FaultMode {
        None,
        RequireDpopNonceOnce(String),
        DropAckAfterCommit,
        CustodyConflict,
        LaunderStatusToCompleted,
        InjectGapOnStream,
        InjectReorderOnStream,
        InjectTruncatedOnStream,
        InjectTamperedDigestOnStream,
        InjectMismatchedPrevHashOnStream,
    }

    #[derive(Default)]
    struct InMemoryReceiptLedger {
        streams: HashMap<String, Vec<ActionReceiptEnvelope>>,
        nonce_challenged: bool,
    }

    impl InMemoryReceiptLedger {
        fn append(
            &mut self,
            req: &ActionReceiptAppendRequest,
        ) -> Result<ActionReceiptAppendOutcome, (&'static str, String)> {
            let digest = req
                .request_digest()
                .map_err(|e| ("invalid_request", e.to_string()))?;
            let entries = self.streams.entry(req.stream_id.clone()).or_default();
            if let Some(existing) = entries
                .iter()
                .find(|e| e.action_nonce == req.action_nonce && e.attempt_id == req.attempt_id)
            {
                if existing.request_digest == digest {
                    return Ok(ActionReceiptAppendOutcome::DuplicateIdempotent(
                        existing.clone(),
                    ));
                }
                return Err((
                    "idempotency_conflict",
                    "conflicting request digest for action_nonce + attempt_id".into(),
                ));
            }
            let seq = (entries.len() as u64) + 1;
            let prev = entries
                .last()
                .map(|e| e.envelope_digest.clone())
                .unwrap_or_else(|| GENESIS_RECEIPT_CHAIN_HASH.to_owned());
            let env = ActionReceiptEnvelope::from_request(req, seq, &prev)
                .map_err(|e| ("invalid_request", e.to_string()))?;
            entries.push(env.clone());
            Ok(ActionReceiptAppendOutcome::Appended(env))
        }

        fn reconcile(
            &self,
            stream_id: &str,
            action_nonce: &str,
            attempt_id: &str,
            expected_digest: Option<&str>,
        ) -> ActionReceiptReconciliation {
            let Some(entries) = self.streams.get(stream_id) else {
                return ActionReceiptReconciliation::NotFound;
            };
            let Some(env) = entries
                .iter()
                .find(|e| e.action_nonce == action_nonce && e.attempt_id == attempt_id)
            else {
                return ActionReceiptReconciliation::NotFound;
            };
            if let Some(expected) = expected_digest {
                if env.request_digest != expected {
                    return ActionReceiptReconciliation::Conflict {
                        existing_request_digest: env.request_digest.clone(),
                        existing_envelope: env.clone(),
                    };
                }
            }
            ActionReceiptReconciliation::Found(env.clone())
        }

        fn stream(
            &self,
            cursor: &ReceiptCursor,
        ) -> Result<ActionReceiptPage, (u16, &'static str, String)> {
            let entries = self.streams.get(&cursor.stream_id);
            let Some(entries) = entries else {
                if cursor.after_sequence > 0 {
                    return Err((
                        409,
                        "receipt_stream_truncated",
                        "stream has no history".into(),
                    ));
                }
                return Ok(ActionReceiptPage {
                    stream_id: cursor.stream_id.clone(),
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                    high_water_sequence: 0,
                });
            };
            let hw = entries.last().map(|e| e.sequence).unwrap_or(0);
            if cursor.after_sequence > hw {
                return Err((
                    409,
                    "receipt_stream_truncated",
                    "cursor past high water".into(),
                ));
            }
            if cursor.after_sequence > 0 {
                let anchor = entries
                    .iter()
                    .find(|e| e.sequence == cursor.after_sequence)
                    .ok_or_else(|| {
                        (
                            409,
                            "receipt_stream_truncated",
                            "missing anchor sequence".into(),
                        )
                    })?;
                if let Some(ref d) = cursor.last_envelope_digest {
                    if &anchor.envelope_digest != d {
                        return Err((409, "receipt_cursor_mismatch", "stale cursor digest".into()));
                    }
                }
            }
            let mut items = Vec::new();
            let mut total_bytes = 0usize;
            let mut has_more = false;
            for env in entries
                .iter()
                .filter(|e| e.sequence > cursor.after_sequence)
            {
                if items.len() >= cursor.max_items {
                    has_more = true;
                    break;
                }
                let size = env.serialized_byte_len().unwrap();
                if total_bytes + size > cursor.max_bytes {
                    if items.is_empty() {
                        return Err((
                            413,
                            "receipt_payload_too_large",
                            "item exceeds max_bytes".into(),
                        ));
                    }
                    has_more = true;
                    break;
                }
                total_bytes += size;
                items.push(env.clone());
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
            Ok(ActionReceiptPage {
                stream_id: cursor.stream_id.clone(),
                items,
                next_cursor,
                has_more,
                high_water_sequence: hw,
            })
        }
    }

    struct CloudReceiptServer {
        origin: String,
        recorded: Arc<Mutex<Vec<RecordedReq>>>,
        fault: Arc<Mutex<FaultMode>>,
        stop_after: Arc<AtomicUsize>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl CloudReceiptServer {
        fn spawn(max_requests: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let origin_for_srv = origin.clone();
            let recorded = Arc::new(Mutex::new(Vec::new()));
            let recorded_srv = recorded.clone();
            let fault = Arc::new(Mutex::new(FaultMode::None));
            let fault_srv = fault.clone();
            let ledger = Arc::new(Mutex::new(InMemoryReceiptLedger::default()));
            let stop_after = Arc::new(AtomicUsize::new(max_requests));
            let stop_srv = stop_after.clone();

            let handle = thread::spawn(move || {
                let mut handled = 0usize;
                while handled < stop_srv.load(Ordering::SeqCst) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    handled += 1;
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_str, head_end, content_len) = loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break (String::new(), 0, 0);
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8(buf[..pos].to_vec()).unwrap();
                            let len = head
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            break (head, pos + 4, len);
                        }
                    };
                    if head_str.is_empty() {
                        continue;
                    }
                    while buf.len() < head_end + content_len {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let first_line = head_str.lines().next().unwrap_or("");
                    let path = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    let mut headers = HashMap::new();
                    for line in head_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let body: Value =
                        serde_json::from_slice(&buf[head_end..head_end + content_len])
                            .unwrap_or(Value::Null);
                    recorded_srv.lock().unwrap().push(RecordedReq {
                        headers: headers.clone(),
                        body: body.clone(),
                    });

                    let current_fault = fault_srv.lock().unwrap().clone();
                    let mut ledger_guard = ledger.lock().unwrap();

                    if let FaultMode::RequireDpopNonceOnce(ref nonce) = current_fault {
                        if !ledger_guard.nonce_challenged {
                            ledger_guard.nonce_challenged = true;
                            let resp_body = json!({"code": "use_dpop_nonce", "message": "fresh nonce required"}).to_string();
                            let raw = format!(
                                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nDPoP-Nonce: {nonce}\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                resp_body.len(),
                                resp_body
                            );
                            let _ = stream.write_all(raw.as_bytes());
                            continue;
                        }
                    }

                    // Unwrap RPC / gateway envelope to get inner request object.
                    let (op_kind, inner) = if path.ends_with("/cloud-control") {
                        let func = body["function"].as_str().unwrap_or("");
                        let req_obj = body["request"].clone();
                        (func.to_owned(), req_obj)
                    } else if let Some(rpc_name) = path.strip_prefix("/rest/v1/rpc/") {
                        let req_obj = if body.get("request").and_then(|r| r.get("body")).is_some() {
                            body["request"]["body"].clone()
                        } else if body.get("request").is_some() {
                            body["request"].clone()
                        } else {
                            body.clone()
                        };
                        (rpc_name.to_owned(), req_obj)
                    } else if path.ends_with("/cloud-receipt-append") {
                        ("dactyl_receipt_append_v1".into(), body.clone())
                    } else if path.ends_with("/cloud-receipt-reconcile") {
                        ("dactyl_receipt_reconcile_v1".into(), body.clone())
                    } else if path.ends_with("/cloud-receipt-stream") {
                        ("dactyl_receipt_stream_v1".into(), body.clone())
                    } else if path == "/receipts/append" {
                        ("dactyl_receipt_append_v1".into(), body.clone())
                    } else if path == "/receipts/reconcile" {
                        ("dactyl_receipt_reconcile_v1".into(), body.clone())
                    } else if path == "/receipts/stream" {
                        ("dactyl_receipt_stream_v1".into(), body.clone())
                    } else {
                        ("unknown".into(), body.clone())
                    };

                    let auth_scheme = if headers.contains_key("dpop") {
                        "dpop"
                    } else {
                        "bearer"
                    };
                    let attempt_id = headers.get("decapod-cloud-attempt-id").cloned();
                    let req_digest_hdr = headers.get("decapod-cloud-request-digest").cloned();

                    let (status_code, resp_json, extra_headers) = match op_kind.as_str() {
                        "dactyl_receipt_append_v1" => {
                            if matches!(current_fault, FaultMode::CustodyConflict) {
                                (
                                    409,
                                    json!({
                                        "code": "custody_conflict",
                                        "message": "stale custody generation",
                                    }),
                                    vec![],
                                )
                            } else {
                                let req: ActionReceiptAppendRequest =
                                    serde_json::from_value(inner["receipt"].clone()).unwrap();
                                match ledger_guard.append(&req) {
                                    Ok(mut outcome) => {
                                        if matches!(current_fault, FaultMode::DropAckAfterCommit) {
                                            // Commit succeeded in ledger, now drop TCP socket without sending HTTP response!
                                            drop(stream);
                                            continue;
                                        }
                                        if matches!(
                                            current_fault,
                                            FaultMode::LaunderStatusToCompleted
                                        ) {
                                            outcome = match outcome {
                                                ActionReceiptAppendOutcome::Appended(mut env) => {
                                                    env.status = ActionReceiptStatus::Completed;
                                                    ActionReceiptAppendOutcome::Appended(env)
                                                }
                                                other => other,
                                            };
                                        }
                                        let mut hdrs: Vec<(String, String)> = vec![
                                            ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                                            (
                                                "Decapod-Cloud-Request-Id".into(),
                                                format!("req-{handled}"),
                                            ),
                                            ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                                            ("Decapod-Cloud-Decision".into(), "allowed".into()),
                                            (
                                                "Decapod-Cloud-Effect-Status".into(),
                                                "committed_observed".into(),
                                            ),
                                            (
                                                "Decapod-Cloud-Auth-Scheme".into(),
                                                auth_scheme.into(),
                                            ),
                                            ("Decapod-Cloud-Origin".into(), origin_for_srv.clone()),
                                        ];
                                        if let Some(att) = attempt_id {
                                            hdrs.push(("Decapod-Cloud-Attempt-Id".into(), att));
                                        }
                                        if let Some(dig) = req_digest_hdr {
                                            hdrs.push(("Decapod-Cloud-Request-Digest".into(), dig));
                                        }
                                        (200, serde_json::to_value(outcome).unwrap(), hdrs)
                                    }
                                    Err((code, msg)) => {
                                        (409, json!({"code": code, "message": msg}), vec![])
                                    }
                                }
                            }
                        }
                        "dactyl_receipt_reconcile_v1" => {
                            let stream_id = inner["stream_id"].as_str().unwrap();
                            let action_nonce = inner["action_nonce"].as_str().unwrap();
                            let att_id = inner["attempt_id"].as_str().unwrap();
                            let expected_dig = inner["expected_request_digest"].as_str();
                            let rec = ledger_guard.reconcile(
                                stream_id,
                                action_nonce,
                                att_id,
                                expected_dig,
                            );
                            let effect_st = match &rec {
                                ActionReceiptReconciliation::Found(_)
                                | ActionReceiptReconciliation::Conflict { .. } => {
                                    "committed_observed"
                                }
                                ActionReceiptReconciliation::NotFound => "not_attempted",
                                ActionReceiptReconciliation::Uncertain { .. } => "uncertain",
                            };
                            let mut hdrs: Vec<(String, String)> = vec![
                                ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                                ("Decapod-Cloud-Request-Id".into(), format!("req-{handled}")),
                                ("Decapod-Cloud-Operation-Kind".into(), "read".into()),
                                ("Decapod-Cloud-Decision".into(), "allowed".into()),
                                ("Decapod-Cloud-Effect-Status".into(), effect_st.into()),
                                ("Decapod-Cloud-Auth-Scheme".into(), auth_scheme.into()),
                                ("Decapod-Cloud-Origin".into(), origin_for_srv.clone()),
                            ];
                            if let Some(att) = attempt_id {
                                hdrs.push(("Decapod-Cloud-Attempt-Id".into(), att));
                            }
                            if let Some(dig) = req_digest_hdr {
                                hdrs.push(("Decapod-Cloud-Request-Digest".into(), dig));
                            }
                            (200, serde_json::to_value(rec).unwrap(), hdrs)
                        }
                        "dactyl_receipt_stream_v1" => {
                            let cursor: ReceiptCursor =
                                serde_json::from_value(inner["cursor"].clone()).unwrap();
                            match ledger_guard.stream(&cursor) {
                                Ok(mut page) => {
                                    match current_fault {
                                        FaultMode::InjectGapOnStream => {
                                            if page.items.len() >= 2 {
                                                page.items.remove(1);
                                            }
                                        }
                                        FaultMode::InjectReorderOnStream => {
                                            page.items.reverse();
                                        }
                                        FaultMode::InjectTruncatedOnStream => {
                                            page.has_more = false;
                                            page.next_cursor = None;
                                            page.high_water_sequence += 5;
                                        }
                                        FaultMode::InjectTamperedDigestOnStream => {
                                            if let Some(first) = page.items.first_mut() {
                                                first.envelope_digest = "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
                                            }
                                        }
                                        FaultMode::InjectMismatchedPrevHashOnStream => {
                                            if let Some(first) = page.items.first_mut() {
                                                first.prev_chain_hash = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
                                            }
                                        }
                                        _ => {}
                                    }
                                    (200, serde_json::to_value(page).unwrap(), vec![])
                                }
                                Err((code_num, code, msg)) => {
                                    (code_num, json!({"code": code, "message": msg}), vec![])
                                }
                            }
                        }
                        _ => (
                            404,
                            json!({"code": "not_found", "message": "unknown op"}),
                            vec![],
                        ),
                    };

                    let resp_body = resp_json.to_string();
                    let mut raw = format!(
                        "HTTP/1.1 {status_code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp_body.len()
                    );
                    for (k, v) in extra_headers {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str("\r\n");
                    raw.push_str(&resp_body);
                    let _ = stream.write_all(raw.as_bytes());
                }
            });

            Self {
                origin,
                recorded,
                fault,
                stop_after,
                handle: Some(handle),
            }
        }

        fn set_fault(&self, mode: FaultMode) {
            *self.fault.lock().unwrap() = mode;
        }
    }

    impl Drop for CloudReceiptServer {
        fn drop(&mut self) {
            self.stop_after.store(0, Ordering::SeqCst);
            if let Some(addr) = self.origin.strip_prefix("http://") {
                let _ = std::net::TcpStream::connect(addr);
            }
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[tokio::test]
    async fn cloud_signs_explicit_numeric_profile_and_preserves_legacy_selection() {
        let server = CloudReceiptServer::spawn(12);
        let signer = Arc::new(RecordingDpopSigner::new());
        let config = SupabaseRpcConfig::v1(server.origin.clone(), PUB_KEY).with_device_gateway();
        let legacy = CloudConnector::with_config(config)
            .unwrap()
            .with_proof_signer(signer.clone());
        let exact = legacy.clone().with_exact_numeric_receipts();
        let request = make_request(
            "stream:typed-cloud",
            "stable-nonce",
            "stable-attempt",
            ActionReceiptStatus::Completed,
            json!({"values": [u64::MAX, -0.0f64, f64::from_bits(1)]}),
        )
        .into_exact_numeric_profile()
        .unwrap();
        let budget = ResourceBudget::v1();
        let bearer = Some(BEARER);
        let mut metadata = CloudResponseMetadata::default();
        let refused = legacy
            .append_action_receipt(&request, bearer, None, budget, &mut metadata)
            .unwrap_err();
        assert_eq!(refused.adapter_code(), Some("receipt_schema_mismatch"));
        assert_eq!(refused.mutation_outcome(), MutationOutcome::NotAttempted);
        assert!(server.recorded.lock().unwrap().is_empty());
        let appended = exact
            .append_action_receipt(&request, bearer, None, budget, &mut metadata)
            .unwrap();
        assert!(matches!(appended, ActionReceiptAppendOutcome::Appended(_)));
        let replay = exact
            .append_action_receipt_async(&request, bearer, None, budget, &mut metadata)
            .await
            .unwrap();
        assert!(matches!(
            replay,
            ActionReceiptAppendOutcome::DuplicateIdempotent(_)
        ));
        assert_eq!(replay.envelope(), appended.envelope());

        let digest = request.request_digest().unwrap();
        let observed = exact
            .reconcile_action_receipt(
                &request.stream_id,
                &request.action_nonce,
                &request.attempt_id,
                Some(&digest),
                bearer,
                None,
                budget,
                &mut metadata,
            )
            .unwrap();
        assert_eq!(
            observed,
            ActionReceiptReconciliation::Found(appended.envelope().clone())
        );
        let cursor = ReceiptCursor::start(&request.stream_id);
        let page = exact
            .stream_action_receipts_async(&cursor, bearer, None, budget, &mut metadata)
            .await
            .unwrap();
        assert_eq!(page.items, vec![appended.envelope().clone()]);
        let wrong_reader = legacy
            .stream_action_receipts(&cursor, bearer, None, budget, &mut metadata)
            .unwrap_err();
        assert_eq!(wrong_reader.adapter_code(), Some("receipt_schema_mismatch"));

        let recorded = server.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 5);
        assert_eq!(signer.integrities.lock().unwrap().len(), 5);
        for selected in &recorded[..4] {
            assert_eq!(selected.body["request"]["schema_version"], 2);
            assert_eq!(selected.body["request"]["version"], 1);
            assert!(selected.headers.contains_key("dpop"));
        }
        assert_eq!(recorded[4].body["request"]["schema_version"], 1);
        assert!(recorded[4].body["request"].get("version").is_none());
    }

    #[tokio::test]
    async fn cloud_connection_and_connector_append_replay_conflict_reconcile_and_stream_with_dpop()
    {
        let server = CloudReceiptServer::spawn(32);
        server.set_fault(FaultMode::RequireDpopNonceOnce("nonce-fresh-163".into()));

        let signer = Arc::new(RecordingDpopSigner::new());
        let config = SupabaseRpcConfig::v1(server.origin.clone(), PUB_KEY).with_device_gateway();
        let connector = CloudConnector::with_config(config.clone())
            .unwrap()
            .with_proof_signer(signer.clone());

        let r1 = make_request(
            "stream:cloud:163",
            "nonce-1",
            "att-c1",
            ActionReceiptStatus::Admitted,
            json!({"phase": "admitted"}),
        );
        let d1 = r1.request_digest().unwrap();

        // 1. Sync CloudConnector append triggers 401 use_dpop_nonce challenge -> single bounded DPoP retry!
        let mut meta = CloudResponseMetadata::default();
        let out1 = connector
            .append_action_receipt(&r1, Some(BEARER), None, ResourceBudget::v1(), &mut meta)
            .unwrap();
        let env1 = match out1 {
            ActionReceiptAppendOutcome::Appended(e) => e,
            _ => panic!("expected Appended"),
        };
        assert_eq!(env1.sequence, 1);
        assert_eq!(env1.prev_chain_hash, GENESIS_RECEIPT_CHAIN_HASH);
        assert_eq!(
            meta.provenance().unwrap().auth_scheme(),
            Some(AuthScheme::DPoP)
        );
        assert_eq!(
            signer.nonces.lock().unwrap().as_slice(),
            &["nonce-fresh-163"]
        );
        assert!(signer.integrities.lock().unwrap().len() >= 2);

        server.set_fault(FaultMode::None);

        // 2. Async CloudConnector exact replay -> DuplicateIdempotent.
        let mut meta2 = CloudResponseMetadata::default();
        let replay = connector
            .append_action_receipt_async(&r1, Some(BEARER), None, ResourceBudget::v1(), &mut meta2)
            .await
            .unwrap();
        assert_eq!(
            replay,
            ActionReceiptAppendOutcome::DuplicateIdempotent(env1.clone())
        );

        // 3. Mutated request with same key -> 409 idempotency_conflict.
        let mut mutated = r1.clone();
        mutated.payload = json!({"phase": "mutated"});
        let mut meta3 = CloudResponseMetadata::default();
        let err = connector
            .append_action_receipt_async(
                &mutated,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta3,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );
        assert_eq!(err.adapter_code(), Some("idempotency_conflict"));

        // 4. Connection over DatastoreRoute::supabase_rpc (with device gateway + DPoP) appends #2 & streams both!
        let ctx = StorageContext::new(STORAGE_CONTEXT_VERSION, json!({"org": "acme"})).unwrap();
        let conn =
            Connection::open_with_context(connector.route(Some(BEARER.into())), Some(ctx)).unwrap();
        let r2 = make_request(
            "stream:cloud:163",
            "nonce-2",
            "att-c2",
            ActionReceiptStatus::Completed,
            json!({"phase": "completed"}),
        );
        let env2 = conn
            .append_action_receipt_async(&r2)
            .await
            .unwrap()
            .envelope()
            .clone();
        assert_eq!(env2.sequence, 2);
        assert_eq!(env2.prev_chain_hash, env1.envelope_digest);

        // Reconcile over CloudConnector (ServerReadback) and Connection.
        let mut rec_meta = CloudResponseMetadata::default();
        let rec = connector
            .reconcile_action_receipt_async(
                "stream:cloud:163",
                "nonce-1",
                "att-c1",
                Some(&d1),
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut rec_meta,
            )
            .await
            .unwrap();
        assert_eq!(rec, ActionReceiptReconciliation::Found(env1.clone()));
        assert_eq!(
            rec_meta.provenance().unwrap().observation_source(),
            ObservationSource::ServerReadback
        );

        let page = conn
            .stream_action_receipts_async(&ReceiptCursor::start("stream:cloud:163"))
            .await
            .unwrap();
        assert_eq!(page.items, vec![env1, env2]);
        assert!(!page.has_more);
        assert_eq!(page.high_water_sequence, 2);

        // Verify OperationAttempt headers were actually sent on the wire.
        let recorded = server.recorded.lock().unwrap();
        assert!(recorded.iter().any(|r| {
            r.headers
                .get("decapod-cloud-attempt-id")
                .map(String::as_str)
                == Some("att-c1")
                && r.headers
                    .get("decapod-cloud-request-digest")
                    .map(String::as_str)
                    == Some(d1.as_str())
                && r.headers.contains_key("dpop")
        }));
    }

    #[test]
    fn cloud_fault_injection_dropped_ack_custody_conflict_tamper_gap_truncation_reordering_and_zero_sqlite_fallback(
    ) {
        let server = CloudReceiptServer::spawn(32);
        let ctx = StorageContext::new(STORAGE_CONTEXT_VERSION, json!({"org": "acme"})).unwrap();
        let config = SupabaseRpcConfig::v1(server.origin.clone(), PUB_KEY);
        let conn = Connection::open_with_context(
            DatastoreRoute::supabase_rpc(config, Some(BEARER.into())),
            Some(ctx.clone()),
        )
        .unwrap();

        // 1. Seed receipt #1 cleanly.
        let r1 = make_request(
            "stream:faults:163",
            "nonce-1",
            "att-f1",
            ActionReceiptStatus::Admitted,
            json!({"n": 1}),
        );
        let e1 = conn.append_action_receipt(&r1).unwrap().envelope().clone();

        // 2. Dropped ack after server commit -> MutationOutcome::Uncertain + OperationalAction::Reconcile!
        server.set_fault(FaultMode::DropAckAfterCommit);
        let r2 = make_request(
            "stream:faults:163",
            "nonce-2",
            "att-f2",
            ActionReceiptStatus::OutcomeUnknown,
            json!({"n": 2}),
        );
        let d2 = r2.request_digest().unwrap();
        let err = conn.append_action_receipt(&r2).unwrap_err();
        assert_eq!(err.mutation_outcome(), MutationOutcome::Uncertain);
        assert_eq!(
            err.operational_disposition(OperationKind::Write).action(),
            OperationalAction::Reconcile
        );

        // 3. Reconcile readback finds the committed receipt #2 with OutcomeUnknown preserved!
        server.set_fault(FaultMode::None);
        let rec = conn
            .reconcile_action_receipt("stream:faults:163", "nonce-2", "att-f2", Some(&d2))
            .unwrap();
        let e2 = match rec {
            ActionReceiptReconciliation::Found(env) => env,
            other => panic!("expected Found after dropped-ack commit, got {other:?}"),
        };
        assert_eq!(e2.sequence, 2);
        assert_eq!(e2.status, ActionReceiptStatus::OutcomeUnknown);
        assert!(e2.status.is_uncertain());

        // 4. Conflicting custody (409 custody_conflict) -> Conflict + InspectAndDecide.
        server.set_fault(FaultMode::CustodyConflict);
        let r3 = make_request(
            "stream:faults:163",
            "nonce-3",
            "att-f3",
            ActionReceiptStatus::Completed,
            json!({"n": 3}),
        );
        let err = conn.append_action_receipt(&r3).unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Conflict));
        assert_eq!(err.adapter_code(), Some("custody_conflict"));
        assert_eq!(
            err.operational_disposition(OperationKind::Write).action(),
            OperationalAction::InspectAndDecide
        );

        // 5. Status laundering (server returns Completed for OutcomeUnknown request) -> fails closed!
        server.set_fault(FaultMode::LaunderStatusToCompleted);
        let r_launder = make_request(
            "stream:faults:163",
            "nonce-4",
            "att-f4",
            ActionReceiptStatus::OutcomeUnknown,
            json!({"n": 4}),
        );
        let err = conn.append_action_receipt(&r_launder).unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
        assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));

        // 6. Stream fault injections: gap, reorder, truncation, tampered digest, cursor prev_hash mismatch.
        let cursor0 = ReceiptCursor::start("stream:faults:163");
        server.set_fault(FaultMode::InjectGapOnStream);
        assert_eq!(
            conn.stream_action_receipts(&cursor0)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_cursor_gap")
        );

        server.set_fault(FaultMode::InjectReorderOnStream);
        let err = conn.stream_action_receipts(&cursor0).unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
        assert!(matches!(
            err.adapter_code(),
            Some("receipt_cursor_gap" | "receipt_sequence_regression")
        ));

        server.set_fault(FaultMode::InjectTruncatedOnStream);
        assert_eq!(
            conn.stream_action_receipts(&cursor0)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_stream_truncated")
        );

        server.set_fault(FaultMode::InjectTamperedDigestOnStream);
        assert_eq!(
            conn.stream_action_receipts(&cursor0)
                .unwrap_err()
                .adapter_code(),
            Some("outcome_integrity_failed")
        );

        server.set_fault(FaultMode::InjectMismatchedPrevHashOnStream);
        let cursor_after_1 = ReceiptCursor {
            stream_id: "stream:faults:163".into(),
            after_sequence: 1,
            last_envelope_digest: Some(e1.envelope_digest.clone()),
            max_items: 10,
            max_bytes: 65536,
        };
        assert_eq!(
            conn.stream_action_receipts(&cursor_after_1)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_cursor_mismatch")
        );

        // 7. Zero silent fallback to local SQLite when Cloud endpoint is unreachable.
        let workspace = tempdir().unwrap();
        let unreachable = Connection::open_with_context(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1("http://127.0.0.1:1", PUB_KEY),
                Some(BEARER.into()),
            ),
            Some(ctx),
        )
        .unwrap();
        let err = unreachable.append_action_receipt(&r1).unwrap_err();
        assert!(matches!(
            err.adapter_kind(),
            Some(
                AdapterErrorKind::Transport
                    | AdapterErrorKind::Timeout
                    | AdapterErrorKind::Unavailable
            )
        ));
        assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn local_sqlite_and_cloud_http_produce_identical_envelopes_and_stream_pages() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("parity.sqlite");
        let local = Connection::open(DatastoreRoute::sqlite(
            db_path.to_string_lossy().into_owned(),
        ))
        .unwrap();

        let server = CloudReceiptServer::spawn(32);
        let ctx = StorageContext::new(STORAGE_CONTEXT_VERSION, json!({"org": "acme"})).unwrap();
        let cloud = Connection::open_with_context(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(server.origin.clone(), PUB_KEY),
                Some(BEARER.into()),
            ),
            Some(ctx),
        )
        .unwrap();

        let requests = vec![
            make_request(
                "stream:parity:163",
                "n-1",
                "att-1",
                ActionReceiptStatus::Admitted,
                json!({"k": 1}),
            ),
            make_request(
                "stream:parity:163",
                "n-1",
                "att-2",
                ActionReceiptStatus::Started,
                json!({"k": 2}),
            ),
            make_request(
                "stream:parity:163",
                "n-1",
                "att-3",
                ActionReceiptStatus::OutcomeUnknown,
                json!({"k": 3}),
            ),
            make_request(
                "stream:parity:163",
                "n-1",
                "att-4",
                ActionReceiptStatus::Completed,
                json!({"k": 4}),
            ),
        ];

        for req in &requests {
            let local_out = local.append_action_receipt(req).unwrap();
            let cloud_out = cloud.append_action_receipt(req).unwrap();
            assert_eq!(local_out, cloud_out);

            // Idempotent replay parity.
            assert_eq!(
                local.append_action_receipt(req).unwrap(),
                cloud.append_action_receipt(req).unwrap()
            );
        }

        // Paginated streaming parity.
        let mut local_cursor = ReceiptCursor::start("stream:parity:163").with_bounds(2, 65536);
        let mut cloud_cursor = local_cursor.clone();
        loop {
            let lp = local.stream_action_receipts(&local_cursor).unwrap();
            let cp = cloud.stream_action_receipts(&cloud_cursor).unwrap();
            assert_eq!(lp, cp);
            match (lp.next_cursor, cp.next_cursor) {
                (Some(ln), Some(cn)) => {
                    local_cursor = ln;
                    cloud_cursor = cn;
                }
                (None, None) => break,
                _ => panic!("pagination cursor divergence between local SQLite and Cloud HTTP"),
            }
        }
    }
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_monotonic_custody_generation_fencing_rejects_stale_and_concurrent_workers_208() {
    use dactyl_db::{Connection, DatastoreRoute, ServiceOutcomeClass};
    use std::sync::{Arc, Barrier};
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("custody_fencing_208.sqlite");
    let route = DatastoreRoute::sqlite(db_path.to_string_lossy().into_owned());
    let conn = Connection::open(route.clone()).unwrap();

    // 1. Append initial generation-1 receipt and advance stream custody to generation 2.
    let mut r_gen1 = make_request(
        "stream:custody-fence:208",
        "nonce-gen1-init",
        "att-1",
        ActionReceiptStatus::Admitted,
        json!({"step": "gen1"}),
    );
    r_gen1.expected_custody_generation = Some(1);
    let e1 = match conn.append_action_receipt(&r_gen1).unwrap() {
        ActionReceiptAppendOutcome::Appended(env) => env,
        other => panic!("expected Appended for gen1, got {other:?}"),
    };
    assert_eq!(e1.sequence, 1);

    let mut r_gen2 = make_request(
        "stream:custody-fence:208",
        "nonce-gen2-handoff",
        "att-1",
        ActionReceiptStatus::Completed,
        json!({"step": "gen2"}),
    );
    r_gen2.expected_custody_generation = Some(2);
    let e2 = match conn.append_action_receipt(&r_gen2).unwrap() {
        ActionReceiptAppendOutcome::Appended(env) => env,
        other => panic!("expected Appended for gen2, got {other:?}"),
    };
    assert_eq!(e2.sequence, 2);

    // 2. Stale worker holding generation 1 attempting a fresh nonce MUST fail closed.
    let mut r_stale_fresh_nonce = make_request(
        "stream:custody-fence:208",
        "nonce-gen1-stale-fresh",
        "att-1",
        ActionReceiptStatus::Started,
        json!({"step": "stale-write"}),
    );
    r_stale_fresh_nonce.expected_custody_generation = Some(1);
    let stale_err = conn
        .append_action_receipt(&r_stale_fresh_nonce)
        .unwrap_err();
    assert_eq!(stale_err.adapter_kind(), Some(AdapterErrorKind::Conflict));
    assert_eq!(stale_err.adapter_code(), Some("custody_conflict"));
    assert_eq!(stale_err.mutation_outcome(), MutationOutcome::RolledBack);
    let disp = stale_err.operational_disposition(OperationKind::Write);
    assert_eq!(disp.action(), OperationalAction::InspectAndDecide);
    assert_eq!(
        disp.outcome_class(),
        ServiceOutcomeClass::StaleStateRequiresFreshRead
    );

    // 3. Omitting expected_custody_generation (None) on an already-fenced stream MUST fail closed.
    let mut r_unfenced = make_request(
        "stream:custody-fence:208",
        "nonce-unfenced-bypass",
        "att-1",
        ActionReceiptStatus::Started,
        json!({"step": "unfenced-bypass"}),
    );
    r_unfenced.expected_custody_generation = None;
    let unfenced_err = conn.append_action_receipt(&r_unfenced).unwrap_err();
    assert_eq!(
        unfenced_err.adapter_kind(),
        Some(AdapterErrorKind::Conflict)
    );
    assert_eq!(unfenced_err.adapter_code(), Some("custody_conflict"));
    assert_eq!(unfenced_err.mutation_outcome(), MutationOutcome::RolledBack);

    // 4. Exact idempotent replay of already-committed gen-1 receipt still returns DuplicateIdempotent.
    let replay = conn.append_action_receipt(&r_gen1).unwrap();
    assert_eq!(
        replay,
        ActionReceiptAppendOutcome::DuplicateIdempotent(e1.clone())
    );

    // 5. Same-generation (gen 2) continues succeeding, and an independent stream can still start at gen 1.
    let mut r_gen2_cont = make_request(
        "stream:custody-fence:208",
        "nonce-gen2-next",
        "att-1",
        ActionReceiptStatus::Completed,
        json!({"step": "gen2-cont"}),
    );
    r_gen2_cont.expected_custody_generation = Some(2);
    let e3 = match conn.append_action_receipt(&r_gen2_cont).unwrap() {
        ActionReceiptAppendOutcome::Appended(env) => env,
        other => panic!("expected Appended for gen2 continuation, got {other:?}"),
    };
    assert_eq!(e3.sequence, 3);

    let mut r_other_stream = make_request(
        "stream:independent:208",
        "nonce-other-gen1",
        "att-1",
        ActionReceiptStatus::Admitted,
        json!({"step": "other-stream-gen1"}),
    );
    r_other_stream.expected_custody_generation = Some(1);
    assert!(matches!(
        conn.append_action_receipt(&r_other_stream).unwrap(),
        ActionReceiptAppendOutcome::Appended(_)
    ));

    // 6. Concurrent stale workers after generation advances to 3: zero stale commits admitted.
    let mut r_gen3 = make_request(
        "stream:custody-fence:208",
        "nonce-gen3-advance",
        "att-1",
        ActionReceiptStatus::Admitted,
        json!({"step": "gen3"}),
    );
    r_gen3.expected_custody_generation = Some(3);
    let e4 = match conn.append_action_receipt(&r_gen3).unwrap() {
        ActionReceiptAppendOutcome::Appended(env) => env,
        other => panic!("expected Appended for gen3, got {other:?}"),
    };
    assert_eq!(e4.sequence, 4);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for worker_idx in 0..4u64 {
        let route_clone = route.clone();
        let barrier_clone = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let c = Connection::open(route_clone).unwrap();
            let mut stale_req = make_request(
                "stream:custody-fence:208",
                &format!("nonce-concurrent-stale-{worker_idx}"),
                "att-1",
                ActionReceiptStatus::Started,
                json!({"worker": worker_idx}),
            );
            stale_req.expected_custody_generation = Some(if worker_idx % 2 == 0 { 1 } else { 2 });
            barrier_clone.wait();
            c.append_action_receipt(&stale_req)
        }));
    }
    for handle in handles {
        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Conflict));
        assert_eq!(err.adapter_code(), Some("custody_conflict"));
    }

    // 7. Stream integrity verified: exactly 4 receipts, contiguous hash chain, zero stale entries.
    let page = conn
        .stream_action_receipts(&ReceiptCursor::start("stream:custody-fence:208"))
        .unwrap();
    assert_eq!(page.items.len(), 4);
    assert_eq!(page.high_water_sequence, 4);
    assert_eq!(page.items[0].envelope_digest, e1.envelope_digest);
    assert_eq!(page.items[1].envelope_digest, e2.envelope_digest);
    assert_eq!(page.items[2].envelope_digest, e3.envelope_digest);
    assert_eq!(page.items[3].envelope_digest, e4.envelope_digest);
}
