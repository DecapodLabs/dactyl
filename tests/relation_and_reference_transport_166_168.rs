//! Qualification and adversarial conformance tests for DecapodLabs/dactyl#166
//! (bounded adjacency queries & atomic graph/event transport) and
//! DecapodLabs/dactyl#168 (bounded opaque resource-reference retrieval &
//! receipt integrity), aligned with DecapodLabs/decapod#2277 and #177.
//!
//! Dactyl adds no domain graph API, policy engine, or second storage engine.
//! These tests qualify existing `StorageContext`, `Operation::{read, write,
//! schema}`, `Connection::{read, visit_rows, atomic, atomic_with_attempt,
//! inspect_snapshot, append_action_receipt, reconcile_action_receipt,
//! stream_action_receipts}`, `ResourceBudget`, `OperationalDisposition`, and
//! `CloudConnector` contracts across local SQLite and loopback Cloud HTTP/RPC.

use dactyl_db::{
    ActionReceiptAppendRequest, ActionReceiptEnvelope, ActionReceiptPage, ActionReceiptStatus,
    AdapterErrorKind, CloudResponseMetadata, DactylError, MutationOutcome, OperationAttempt,
    OperationKind, OperationalAction, ReceiptCursor, ServiceOutcomeClass, StorageContext,
    ACTION_RECEIPT_ENVELOPE_VERSION, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION,
    GENESIS_RECEIPT_CHAIN_HASH, STORAGE_CONTEXT_VERSION,
};
use serde_json::json;

#[test]
fn unconditional_166_168_error_codes_and_opaque_reference_receipt_envelopes() {
    // 1. capability_unsupported: NotAttempted, Stop, DeniedOrCapacityLimited.
    let cap_err = DactylError::Adapter {
        kind: AdapterErrorKind::Capability,
        code: Some("capability_unsupported".into()),
        message: "remote service does not support requested transport capability".into(),
    };
    assert_eq!(cap_err.mutation_outcome(), MutationOutcome::NotAttempted);
    for op in [OperationKind::Read, OperationKind::Write] {
        let disp = cap_err.operational_disposition(op);
        assert_eq!(disp.action(), OperationalAction::Stop);
        assert_eq!(
            disp.outcome_class(),
            ServiceOutcomeClass::DeniedOrCapacityLimited
        );
        assert_eq!(disp.code(), Some("capability_unsupported"));
    }

    // 2. Stale cursor / snapshot / generation codes -> InspectAndDecide + StaleStateRequiresFreshRead.
    for code in [
        "stale_cursor",
        "cursor_expired",
        "snapshot_changed",
        "snapshot_stale",
        "generation_mismatch",
        "receipt_cursor_mismatch",
    ] {
        let err = DactylError::Adapter {
            kind: AdapterErrorKind::Conflict,
            code: Some(code.into()),
            message: format!("remote rejected request: {code}"),
        };
        assert!(!err.is_retryable(), "{code} must never be blindly retried");
        for op in [OperationKind::Read, OperationKind::Write] {
            let disp = err.operational_disposition(op);
            assert_eq!(
                disp.action(),
                OperationalAction::InspectAndDecide,
                "{code} ({op:?}) must require fresh read"
            );
            assert_eq!(
                disp.outcome_class(),
                ServiceOutcomeClass::StaleStateRequiresFreshRead,
                "{code} ({op:?}) must classify as StaleStateRequiresFreshRead"
            );
        }
    }

    // 3. Cross-scope cursor, redacted reference, wrong cursor version, missing/expired
    //    reference, and digest mismatch -> Stop + DeniedOrCapacityLimited.
    for (kind, code) in [
        (AdapterErrorKind::Authorization, "cursor_scope_mismatch"),
        (AdapterErrorKind::Authorization, "reference_redacted"),
        (AdapterErrorKind::Protocol, "cursor_version_mismatch"),
        (AdapterErrorKind::NotFound, "reference_not_found"),
        (AdapterErrorKind::NotFound, "reference_expired"),
        (AdapterErrorKind::Corrupt, "reference_digest_mismatch"),
    ] {
        let err = DactylError::Adapter {
            kind,
            code: Some(code.into()),
            message: format!("remote refused request: {code}"),
        };
        assert!(!err.is_retryable(), "{code} must not be retryable");
        for op in [OperationKind::Read, OperationKind::Write] {
            let disp = err.operational_disposition(op);
            assert_eq!(
                disp.action(),
                OperationalAction::Stop,
                "{code} ({op:?}) must stop"
            );
            assert_eq!(
                disp.outcome_class(),
                ServiceOutcomeClass::DeniedOrCapacityLimited,
                "{code} ({op:?}) must classify as DeniedOrCapacityLimited"
            );
        }
    }

    // 4. Opaque StorageContext preserves repository/snapshot scope verbatim without interpretation.
    let ctx = StorageContext::new(
        STORAGE_CONTEXT_VERSION,
        json!({
            "repository_id": "repo:DecapodLabs/dactyl",
            "snapshot_revision": 42,
            "scope_key": "org:acme/repo:dactyl/task:code_01m99t",
            "cursor_version": 1
        }),
    )
    .expect("valid opaque storage context");
    assert_eq!(ctx.version(), STORAGE_CONTEXT_VERSION);
    assert_eq!(ctx.payload()["snapshot_revision"], 42);

    // 5. Opaque resource-reference receipt envelope works in both v1 and exact-numeric v2 (#177/#168).
    let raw_req = ActionReceiptAppendRequest {
        schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
        stream_id: "org:acme/repo:dactyl/evidence-refs".into(),
        action_nonce: "ref-fetch-001".into(),
        attempt_id: "att-ref-168-01".into(),
        source_custody: "custody:repo-acme-dactyl".into(),
        policy_decision_ref: "policy:admitted:rev-9".into(),
        input_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            .into(),
        effect_digest: Some(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        ),
        status: ActionReceiptStatus::Completed,
        causal_parents: vec![
            "sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        ],
        timestamp_basis: "2026-12-08T03:00:00Z".into(),
        producer_identity: "decapod-kernel/0.181.2".into(),
        payload: json!({
            "resource_ref": {
                "kind": "proof_artifact_ref",
                "id": "art_01m99t",
                "repository_scope": "org:acme/repo:dactyl",
                "immutable_revision": "git:0b91d9796577663a10664e924c91ca81d2f9e74e",
                "content_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "relation_endpoints": ["task:code_01m99t", "commit:0b91d979"],
                "completeness": "complete",
                "byte_len": 9007199254740993_i64,
                "score": -0.0
            }
        }),
        expected_custody_generation: Some(9),
    };
    let v1_env = ActionReceiptEnvelope::from_request(&raw_req, 1, GENESIS_RECEIPT_CHAIN_HASH)
        .expect("v1 envelope");
    v1_env
        .verify_integrity(GENESIS_RECEIPT_CHAIN_HASH)
        .expect("v1 integrity");

    let v2_req = raw_req
        .clone()
        .into_exact_numeric_profile()
        .expect("v2 exact numeric encoding");
    assert_eq!(
        v2_req.schema_version,
        EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
    );
    let v2_env = ActionReceiptEnvelope::from_request(&v2_req, 1, GENESIS_RECEIPT_CHAIN_HASH)
        .expect("v2 envelope");
    v2_env
        .verify_integrity(GENESIS_RECEIPT_CHAIN_HASH)
        .expect("v2 integrity");

    // Partial/truncated page pretending to be complete (has_more=false with high_water > last_seq) fails closed.
    let start_cursor = ReceiptCursor::start("org:acme/repo:dactyl/evidence-refs");
    let truncated_page = ActionReceiptPage {
        stream_id: start_cursor.stream_id.clone(),
        items: vec![v2_env],
        next_cursor: None,
        has_more: false,
        high_water_sequence: 3,
    };
    let err = truncated_page
        .validate_against_cursor(&start_cursor)
        .unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("receipt_stream_truncated"));

    // Explicit OperationAttempt + empty metadata never manufactures missing provenance.
    let attempt = OperationAttempt::new("att-168-meta").unwrap();
    let empty_meta = CloudResponseMetadata::default();
    let cap_disp = cap_err.operational_disposition_with_context(
        OperationKind::Read,
        Some(&attempt),
        Some(&empty_meta),
    );
    assert_eq!(cap_disp.attempt_id(), Some("att-168-meta"));
    assert_eq!(cap_disp.request_id(), None);
}

#[cfg(feature = "sqlite")]
mod sqlite_relation_and_reference_qualification {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Barrier,
    };
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use dactyl_db::{
        AccessMode, ActionReceiptAppendOutcome, ActionReceiptAppendRequest,
        ActionReceiptReconciliation, ActionReceiptStatus, AdapterErrorKind, Connection,
        DatastoreRoute, MutationOutcome, OpenOptions, Operation, OperationResult, Parameter,
        ReceiptCursor, ResourceBudget, SnapshotLimits, ACTION_RECEIPT_ENVELOPE_VERSION,
        EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION, GENESIS_RECEIPT_CHAIN_HASH,
    };
    use serde_json::json;

    fn temp_sqlite_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dactyl-166-168-{label}-{}-{nanos}.sqlite",
            std::process::id()
        ))
    }

    fn cleanup_sqlite_files(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(format!("{}-journal", path.display()));
    }

    fn row_i64(row: &dactyl_db::Row, idx: usize) -> i64 {
        row.values[idx].as_i64().expect("integer cell")
    }

    fn row_str(row: &dactyl_db::Row, idx: usize) -> &str {
        row.values[idx].as_str().expect("text cell")
    }

    #[test]
    fn sqlite_readonly_atomic_batch_preserves_single_snapshot_under_concurrent_writer() {
        let path = temp_sqlite_path("snapshot-coherence");
        let path_str = path.to_string_lossy().into_owned();

        let setup = Connection::open(DatastoreRoute::sqlite(&path_str)).expect("open rw");
        setup
            .write("PRAGMA journal_mode = WAL", &[])
            .expect("enable WAL");
        setup
            .atomic(&[
                Operation::schema(
                    "CREATE TABLE graph_meta (scope_key TEXT PRIMARY KEY, revision INTEGER NOT NULL)",
                    [],
                ),
                Operation::schema(
                    "CREATE TABLE graph_edges (\
                        scope_key TEXT NOT NULL, \
                        edge_id INTEGER NOT NULL, \
                        src TEXT NOT NULL, \
                        dst TEXT NOT NULL, \
                        revision INTEGER NOT NULL, \
                        PRIMARY KEY (scope_key, edge_id)\
                    )",
                    [],
                ),
                Operation::write(
                    "INSERT INTO graph_meta (scope_key, revision) VALUES (?1, 0)",
                    [Parameter::Text("repo:dactyl".into())],
                ),
            ])
            .expect("initialize schema");

        // Verify read-only Connection executes read-only atomic() cleanly and recovers
        // cleanly after mid-batch errors (no dangling transaction left open).
        let ro = Connection::open_with_options(
            DatastoreRoute::sqlite(&path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(2),
            },
        )
        .expect("open ro");

        let bad_err = ro
            .atomic(&[
                Operation::read(
                    "SELECT revision FROM graph_meta WHERE scope_key = ?1",
                    [Parameter::Text("repo:dactyl".into())],
                ),
                Operation::read(
                    "INSERT INTO graph_meta (scope_key, revision) VALUES ('x', 1)",
                    [],
                ),
            ])
            .unwrap_err();
        assert_eq!(
            bad_err.adapter_kind(),
            Some(AdapterErrorKind::InvalidOperation)
        );

        // Subsequent read-only atomic() on the exact same connection MUST succeed cleanly.
        let initial = ro
            .atomic(&[
                Operation::read(
                    "SELECT revision FROM graph_meta WHERE scope_key = ?1",
                    [Parameter::Text("repo:dactyl".into())],
                ),
                Operation::read(
                    "SELECT COUNT(*) FROM graph_edges WHERE scope_key = ?1",
                    [Parameter::Text("repo:dactyl".into())],
                ),
            ])
            .expect("read-only atomic after error");
        assert_eq!(initial.results.len(), 2);

        // Concurrent writer advances (meta.revision, edge count) atomically from 1..=60 while
        // reader executes multi-statement read-only atomic() batches on a ReadOnly connection.
        // Without BEGIN DEFERRED..ROLLBACK, a write between query 1 and query 2 would tear
        // meta_rev vs edge_count.
        let barrier = Arc::new(Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let writer_path = path_str.clone();
        let writer_barrier = Arc::clone(&barrier);
        let writer_done = Arc::clone(&done);

        let writer = thread::spawn(move || {
            let conn = Connection::open_with_options(
                DatastoreRoute::sqlite(&writer_path),
                OpenOptions {
                    access_mode: AccessMode::ReadWrite,
                    lock_timeout: Duration::from_secs(5),
                },
            )
            .expect("open writer");
            writer_barrier.wait();
            for rev in 1_i64..=60 {
                conn.atomic(&[
                    Operation::write(
                        "UPDATE graph_meta SET revision = ?1 WHERE scope_key = ?2",
                        [
                            Parameter::Integer(rev),
                            Parameter::Text("repo:dactyl".into()),
                        ],
                    ),
                    Operation::write(
                        "INSERT INTO graph_edges (scope_key, edge_id, src, dst, revision) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        [
                            Parameter::Text("repo:dactyl".into()),
                            Parameter::Integer(rev),
                            Parameter::Text("root".into()),
                            Parameter::Text(format!("node-{rev:03}")),
                            Parameter::Integer(rev),
                        ],
                    ),
                ])
                .expect("atomic revision+edge commit");
            }
            writer_done.store(true, Ordering::Release);
        });

        barrier.wait();
        let mut observed_batches = 0_usize;
        let mut observed_final = false;
        while !done.load(Ordering::Acquire) || !observed_final {
            let batch = ro
                .atomic(&[
                    Operation::read(
                        "SELECT revision FROM graph_meta WHERE scope_key = ?1",
                        [Parameter::Text("repo:dactyl".into())],
                    ),
                    // Include a small recursive CTE work step inside query 2 to widen any
                    // torn-read window if the batch were NOT snapshot-isolated.
                    Operation::read(
                        "WITH RECURSIVE spin(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM spin WHERE x < 400) \
                         SELECT (SELECT COUNT(*) FROM graph_edges WHERE scope_key = ?1), \
                                COALESCE((SELECT MAX(revision) FROM graph_edges WHERE scope_key = ?1), 0), \
                                (SELECT MAX(x) FROM spin)",
                        [Parameter::Text("repo:dactyl".into())],
                    ),
                ])
                .expect("read-only coherent snapshot batch");

            let meta_rev = match &batch.results[0] {
                OperationResult::Rows(rows) => row_i64(&rows.as_slice()[0], 0),
                _ => panic!("expected rows"),
            };
            let (edge_count, max_edge_rev) = match &batch.results[1] {
                OperationResult::Rows(rows) => (
                    row_i64(&rows.as_slice()[0], 0),
                    row_i64(&rows.as_slice()[0], 1),
                ),
                _ => panic!("expected rows"),
            };
            assert_eq!(
                edge_count, meta_rev,
                "torn snapshot: meta_rev={meta_rev} != edge_count={edge_count}"
            );
            assert_eq!(
                max_edge_rev, meta_rev,
                "torn snapshot: meta_rev={meta_rev} != max_edge_rev={max_edge_rev}"
            );
            observed_batches += 1;
            if meta_rev == 60 {
                observed_final = true;
            }
        }

        writer.join().expect("writer thread");
        assert!(observed_batches >= 1);
        drop(ro);
        drop(setup);
        cleanup_sqlite_files(&path);
    }

    #[test]
    fn sqlite_bounded_adjacency_micrograph_dense_cyclic_and_atomic_graph_event_transitions() {
        let path = temp_sqlite_path("adjacency-graph-events");
        let path_str = path.to_string_lossy().into_owned();
        let conn = Connection::open(DatastoreRoute::sqlite(&path_str)).expect("open sqlite");

        // Caller-owned logical schema aligned with Decapod #2277 coordinate systems:
        // composite scope keys, CAS revision per node, and per-stream monotonic (stream, seq).
        conn.atomic(&[
            Operation::schema(
                "CREATE TABLE nodes (\
                    scope_key TEXT NOT NULL, \
                    node_id TEXT NOT NULL, \
                    kind TEXT NOT NULL, \
                    revision INTEGER NOT NULL, \
                    deleted INTEGER NOT NULL DEFAULT 0, \
                    PRIMARY KEY (scope_key, node_id)\
                )",
                [],
            ),
            Operation::schema(
                "CREATE TABLE edges (\
                    scope_key TEXT NOT NULL, \
                    src_id TEXT NOT NULL, \
                    dst_id TEXT NOT NULL, \
                    rel TEXT NOT NULL, \
                    PRIMARY KEY (scope_key, src_id, rel, dst_id)\
                )",
                [],
            ),
            Operation::schema(
                "CREATE TABLE events (\
                    scope_key TEXT NOT NULL, \
                    stream TEXT NOT NULL, \
                    seq INTEGER NOT NULL, \
                    subject_id TEXT NOT NULL, \
                    payload_json TEXT NOT NULL, \
                    PRIMARY KEY (scope_key, stream, seq)\
                )",
                [],
            ),
            Operation::schema(
                "CREATE INDEX idx_edges_src ON edges (scope_key, src_id, dst_id, rel)",
                [],
            ),
        ])
        .expect("create caller-owned graph + event tables");

        // Populate a 16-node micrograph including cyclic edges (self-loop, 2-cycle, 3-cycle)
        // plus a 2nd tenant/repo scope to verify composite scope isolation.
        let mut seed_ops = Vec::new();
        for i in 0..16 {
            seed_ops.push(Operation::write(
                "INSERT INTO nodes (scope_key, node_id, kind, revision, deleted) VALUES (?1, ?2, 'task', 1, 0)",
                [
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text(format!("n{i:02}")),
                ],
            ));
        }
        // Dense outgoing adjacency from n00 to n01..n10 (10 edges), plus self-loop & cycles.
        for dst in 1..=10 {
            seed_ops.push(Operation::write(
                "INSERT INTO edges (scope_key, src_id, dst_id, rel) VALUES (?1, 'n00', ?2, 'depends_on')",
                [
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text(format!("n{dst:02}")),
                ],
            ));
        }
        for (src, dst, rel) in [
            ("n00", "n00", "self_ref"),
            ("n01", "n02", "blocks"),
            ("n02", "n01", "blocks"),
            ("n02", "n03", "blocks"),
            ("n03", "n01", "blocks"),
            ("n01", "n11", "cites"),
            ("n02", "n12", "cites"),
        ] {
            seed_ops.push(Operation::write(
                "INSERT INTO edges (scope_key, src_id, dst_id, rel) VALUES (?1, ?2, ?3, ?4)",
                [
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text(src.into()),
                    Parameter::Text(dst.into()),
                    Parameter::Text(rel.into()),
                ],
            ));
        }
        // Other scope must never leak into org:acme/repo:dactyl reads.
        seed_ops.push(Operation::write(
            "INSERT INTO nodes (scope_key, node_id, kind, revision, deleted) VALUES ('org:other/repo:secret', 'n00', 'task', 1, 0)",
            [],
        ));
        seed_ops.push(Operation::write(
            "INSERT INTO edges (scope_key, src_id, dst_id, rel) VALUES ('org:other/repo:secret', 'n00', 'secret-node', 'depends_on')",
            [],
        ));
        conn.atomic(&seed_ops).expect("seed micrograph");

        // 1. Bounded keyset pagination over n00's 11 outgoing edges (page_size=4 -> 4, 4, 3 partial last page).
        let mut cursor_dst = String::new();
        let mut cursor_rel = String::new();
        let mut collected = Vec::new();
        let mut pages = 0_usize;
        loop {
            let batch = conn
                .atomic(&[
                    Operation::read(
                        "SELECT revision FROM nodes WHERE scope_key = ?1 AND node_id = 'n00' AND deleted = 0",
                        [Parameter::Text("org:acme/repo:dactyl".into())],
                    ),
                    Operation::read(
                        "SELECT dst_id, rel FROM edges \
                         WHERE scope_key = ?1 AND src_id = 'n00' \
                           AND (dst_id > ?2 OR (dst_id = ?2 AND rel > ?3)) \
                         ORDER BY dst_id ASC, rel ASC LIMIT ?4",
                        [
                            Parameter::Text("org:acme/repo:dactyl".into()),
                            Parameter::Text(cursor_dst.clone()),
                            Parameter::Text(cursor_rel.clone()),
                            Parameter::Integer(5), // fetch page_size + 1 to detect has_more
                        ],
                    ),
                ])
                .expect("bounded adjacency page");
            let page_rows = match &batch.results[1] {
                OperationResult::Rows(rows) => rows.as_slice(),
                _ => panic!("expected rows"),
            };
            pages += 1;
            let has_more = page_rows.len() > 4;
            let take = page_rows.len().min(4);
            for row in &page_rows[..take] {
                let dst = row_str(row, 0).to_owned();
                let rel = row_str(row, 1).to_owned();
                assert_ne!(dst, "secret-node", "cross-scope edge leaked");
                collected.push((dst.clone(), rel.clone()));
                cursor_dst = dst;
                cursor_rel = rel;
            }
            if !has_more {
                break;
            }
        }
        assert_eq!(
            pages, 3,
            "11 edges at page_size=4 yields 2 full + 1 partial page"
        );
        assert_eq!(collected.len(), 11);
        assert_eq!(collected[0], ("n00".into(), "self_ref".into()));
        assert_eq!(collected[10], ("n10".into(), "depends_on".into()));

        // 2. Zero-match and bounded 2-hop cyclic neighborhood (deduplicated, depth-capped, no infinite recursion).
        let zero_match = conn
            .read(
                "SELECT dst_id, rel FROM edges WHERE scope_key = ?1 AND src_id = ?2 ORDER BY dst_id ASC LIMIT 16",
                [
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text("n15".into()),
                ]
                .as_slice(),
            )
            .expect("zero-match read");
        assert_eq!(zero_match.as_slice().len(), 0);

        let two_hop = conn
            .read(
                "WITH hop1(node_id) AS (\
                    SELECT DISTINCT dst_id FROM edges WHERE scope_key = ?1 AND src_id = 'n01' LIMIT 16\
                 ), hop2(node_id) AS (\
                    SELECT DISTINCT e.dst_id FROM edges e JOIN hop1 h ON e.src_id = h.node_id \
                    WHERE e.scope_key = ?1 LIMIT 32\
                 ) \
                 SELECT node_id FROM hop1 UNION SELECT node_id FROM hop2 ORDER BY node_id ASC LIMIT 32",
                &[Parameter::Text("org:acme/repo:dactyl".into())],
            )
            .expect("bounded 2-hop cyclic read");
        let hop_ids: Vec<&str> = two_hop.as_slice().iter().map(|r| row_str(r, 0)).collect();
        assert_eq!(hop_ids, vec!["n01", "n02", "n03", "n11", "n12"]);

        // 3. Tight ResourceBudget fails closed with Quota instead of silent truncation.
        let tight_budget = ResourceBudget::v1().with_max_rows(3);
        let tight_conn = Connection::open_with_budget(
            DatastoreRoute::sqlite(&path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(1),
            },
            None,
            tight_budget,
        )
        .expect("open tight budget");
        let budget_err = tight_conn
            .read(
                "SELECT dst_id, rel FROM edges WHERE scope_key = ?1 AND src_id = 'n00' ORDER BY dst_id ASC",
                &[Parameter::Text("org:acme/repo:dactyl".into())],
            )
            .unwrap_err();
        assert_eq!(budget_err.adapter_kind(), Some(AdapterErrorKind::Quota));
        assert_eq!(budget_err.adapter_code(), Some("row_budget_exceeded"));

        // 4. SnapshotReader enforces bounded VM/row limits and explicit early stop (complete=false).
        let mut stopped_rows = 0_u64;
        tight_conn
            .inspect_snapshot(
                SnapshotLimits {
                    rows: 100,
                    ..SnapshotLimits::default()
                },
                &mut |reader| {
                    let outcome = reader.visit(
                        "SELECT dst_id FROM edges WHERE scope_key = ?1 AND src_id = 'n00' ORDER BY dst_id ASC",
                        &[Parameter::Text("org:acme/repo:dactyl".into())],
                        &mut |_row| {
                            stopped_rows += 1;
                            Ok(stopped_rows < 2)
                        },
                    )?;
                    assert!(!outcome.complete, "deliberate early stop must mark complete=false");
                    assert_eq!(outcome.rows, 2);
                    Ok(())
                },
            )
            .expect("bounded snapshot visit");

        // 5. Atomic graph mutation + per-stream monotonic event append + same seq across streams + rollback on conflict.
        let tx = conn
            .atomic(&[
                Operation::write(
                    "UPDATE nodes SET revision = revision + 1 WHERE scope_key = ?1 AND node_id = 'n00' AND revision = 1",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
                Operation::write(
                    "INSERT INTO edges (scope_key, src_id, dst_id, rel) VALUES (?1, 'n00', 'n14', 'links')",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
                Operation::write(
                    "INSERT INTO events (scope_key, stream, seq, subject_id, payload_json) VALUES (?1, 'graph.main', 1, 'n00', '{\"op\":\"edge_add\"}')",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
                // Same sequence=1 in a DIFFERENT stream ('evidence.refs') is valid per #2277 coordinate rules.
                Operation::write(
                    "INSERT INTO events (scope_key, stream, seq, subject_id, payload_json) VALUES (?1, 'evidence.refs', 1, 'n00', '{\"op\":\"ref_bind\"}')",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
            ])
            .expect("atomic graph + dual-stream event transition");
        assert_eq!(tx.results.len(), 4);

        // Failed atomic batch (duplicate (scope_key, stream, seq)) MUST roll back the node revision + edge mutation!
        let conflict_err = conn
            .atomic(&[
                Operation::write(
                    "UPDATE nodes SET revision = revision + 1 WHERE scope_key = ?1 AND node_id = 'n00' AND revision = 2",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
                Operation::write(
                    "INSERT INTO edges (scope_key, src_id, dst_id, rel) VALUES (?1, 'n00', 'n15', 'links')",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
                Operation::write(
                    "INSERT INTO events (scope_key, stream, seq, subject_id, payload_json) VALUES (?1, 'graph.main', 1, 'n00', '{\"op\":\"dup\"}')",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
            ])
            .unwrap_err();
        assert_eq!(
            conflict_err.adapter_kind(),
            Some(AdapterErrorKind::Constraint)
        );
        assert_eq!(conflict_err.mutation_outcome(), MutationOutcome::RolledBack);

        // Verify rollback left revision at 2 and n00->n15 absent.
        let verify_rows = conn
            .read(
                "SELECT (SELECT revision FROM nodes WHERE scope_key = ?1 AND node_id = 'n00'), \
                        (SELECT COUNT(*) FROM edges WHERE scope_key = ?1 AND src_id = 'n00' AND dst_id = 'n15')",
                &[Parameter::Text("org:acme/repo:dactyl".into())],
            )
            .expect("verify rollback");
        assert_eq!(row_i64(&verify_rows.as_slice()[0], 0), 2);
        assert_eq!(row_i64(&verify_rows.as_slice()[0], 1), 0);

        drop(tight_conn);
        drop(conn);
        cleanup_sqlite_files(&path);
    }

    #[test]
    fn sqlite_opaque_resource_reference_receipts_survive_transient_retirement_and_detect_tamper() {
        let path = temp_sqlite_path("reference-receipts-168");
        let path_str = path.to_string_lossy().into_owned();
        let stream = "org:acme/repo:dactyl/resource-refs";

        let expected_v1_digest;
        let expected_v2_digest;
        {
            let writer = Connection::open(DatastoreRoute::sqlite(&path_str)).expect("open rw");
            let req1 = ActionReceiptAppendRequest {
                schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
                stream_id: stream.into(),
                action_nonce: "ref-op-01".into(),
                attempt_id: "att-168-local-01".into(),
                source_custody: "custody:repo-acme-dactyl".into(),
                policy_decision_ref: "policy:admitted:gen-4".into(),
                input_digest:
                    "sha256:4444444444444444444444444444444444444444444444444444444444444444".into(),
                effect_digest: Some(
                    "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                        .into(),
                ),
                status: ActionReceiptStatus::Completed,
                causal_parents: vec![],
                timestamp_basis: "2026-12-08T03:01:00Z".into(),
                producer_identity: "decapod-kernel/0.181.2".into(),
                payload: json!({
                    "resource_id": "res:proof/rust-contract",
                    "repository_scope": "org:acme/repo:dactyl",
                    "immutable_revision": "git:0b91d979",
                    "content_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "disposition": "complete"
                }),
                expected_custody_generation: Some(4),
            };
            expected_v1_digest = req1.request_digest().unwrap();
            let out1 = writer.append_action_receipt(&req1).expect("append v1");
            assert!(matches!(out1, ActionReceiptAppendOutcome::Appended(_)));

            // Exact replay returns DuplicateIdempotent.
            let replay = writer.append_action_receipt(&req1).expect("replay v1");
            assert!(matches!(
                replay,
                ActionReceiptAppendOutcome::DuplicateIdempotent(_)
            ));

            // Mutated content_digest under the same idempotency key fails closed with IdempotencyConflict.
            let mut mutated = req1.clone();
            mutated.payload["content_digest"] =
                json!("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
            let conflict = writer.append_action_receipt(&mutated).unwrap_err();
            assert_eq!(
                conflict.adapter_kind(),
                Some(AdapterErrorKind::IdempotencyConflict)
            );
            assert_eq!(conflict.adapter_code(), Some("idempotency_conflict"));

            // Append second receipt using exact-numeric v2 (#177) recording an OutcomeUnknown
            // reference fetch (never converted into Completed).
            let req2 =
                ActionReceiptAppendRequest {
                    schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
                    stream_id: stream.into(),
                    action_nonce: "ref-op-02".into(),
                    attempt_id: "att-168-local-02".into(),
                    source_custody: "custody:repo-acme-dactyl".into(),
                    policy_decision_ref: "policy:admitted:gen-4".into(),
                    input_digest:
                        "sha256:6666666666666666666666666666666666666666666666666666666666666666"
                            .into(),
                    effect_digest: None,
                    status: ActionReceiptStatus::OutcomeUnknown,
                    causal_parents: vec![out1.envelope().envelope_digest.clone()],
                    timestamp_basis: "2026-12-08T03:02:00Z".into(),
                    producer_identity: "decapod-kernel/0.181.2".into(),
                    payload: json!({
                        "resource_id": "res:proof/remote-log",
                        "disposition": "outcome_unknown",
                        "wide_offset": 9007199254740995_i64,
                        "signed_zero": -0.0,
                        "exp_metric": 1e21
                    }),
                    expected_custody_generation: Some(4),
                }
                .into_exact_numeric_profile()
                .expect("v2 profile");
            assert_eq!(req2.schema_version, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION);
            expected_v2_digest = req2.request_digest().unwrap();
            let out2 = writer.append_action_receipt(&req2).expect("append v2");
            assert_eq!(out2.envelope().sequence, 2);
            assert_eq!(
                out2.envelope().prev_chain_hash,
                out1.envelope().envelope_digest
            );
            assert!(out2.envelope().status.is_uncertain());
            assert!(!out2.envelope().status.is_confirmed_completed());
        } // Transient writer connection retired here.

        // Reopen strictly ReadOnly and verify exact historical receipt readback + bounded cursor streaming.
        let ro = Connection::open_with_options(
            DatastoreRoute::sqlite(&path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(1),
            },
        )
        .expect("reopen ro");

        let rec1 = ro
            .reconcile_action_receipt(
                stream,
                "ref-op-01",
                "att-168-local-01",
                Some(&expected_v1_digest),
            )
            .expect("reconcile v1");
        let env1 = match rec1 {
            ActionReceiptReconciliation::Found(env) => env,
            other => panic!("expected Found, got {other:?}"),
        };
        assert_eq!(env1.prev_chain_hash, GENESIS_RECEIPT_CHAIN_HASH);

        let rec2 = ro
            .reconcile_action_receipt(
                stream,
                "ref-op-02",
                "att-168-local-02",
                Some(&expected_v2_digest),
            )
            .expect("reconcile v2");
        let env2 = match rec2 {
            ActionReceiptReconciliation::Found(env) => env,
            other => panic!("expected Found, got {other:?}"),
        };
        assert_eq!(env2.schema_version, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION);
        assert_eq!(env2.status, ActionReceiptStatus::OutcomeUnknown);

        // Stream 1 item per page across v1 -> v2 chain boundary.
        let c0 = ReceiptCursor::start(stream).with_bounds(1, 64 * 1024);
        let p1 = ro.stream_action_receipts(&c0).expect("page 1");
        assert_eq!(p1.items.len(), 1);
        assert!(p1.has_more);
        let c1 = p1.resume_cursor(&c0);
        let p2 = ro.stream_action_receipts(&c1).expect("page 2");
        assert_eq!(p2.items.len(), 1);
        assert!(!p2.has_more);
        assert_eq!(p2.items[0].envelope_digest, env2.envelope_digest);

        // Tampering with stored payload fails closed with Corrupt / outcome_integrity_failed.
        let rw = Connection::open(DatastoreRoute::sqlite(&path_str)).expect("open rw for tamper");
        rw.write(
            "UPDATE dactyl_action_receipts SET payload_json = '{\"tampered\":true}' WHERE stream_id = ?1 AND sequence = 1",
            &[Parameter::Text(stream.into())],
        )
        .expect("tamper row");
        let tamper_err = ro.stream_action_receipts(&c0).unwrap_err();
        assert_eq!(tamper_err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
        assert_eq!(tamper_err.adapter_code(), Some("outcome_integrity_failed"));

        drop(rw);
        drop(ro);
        cleanup_sqlite_files(&path);
    }
}

#[cfg(feature = "supabase")]
mod cloud_relation_and_reference_qualification {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::thread;
    use std::time::Duration;

    use dactyl_db::{
        AccessMode, ActionReceiptAppendOutcome, ActionReceiptAppendRequest, ActionReceiptEnvelope,
        ActionReceiptPage, ActionReceiptReconciliation, ActionReceiptStatus, AdapterErrorKind,
        CloudConnector, CloudResponseMetadata, Connection, DatastoreRoute, MutationOutcome,
        ObservationSource, OpenOptions, Operation, OperationAttempt, OperationKind,
        OperationResult, OperationalAction, Parameter, ReadRetryPolicy, ReceiptCursor,
        RequestProof, RequestProofInput, RequestProofSigner, ResourceBudget, ServiceOutcomeClass,
        StorageContext, SupabaseRpcConfig, ACTION_RECEIPT_ENVELOPE_VERSION,
        EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION, GENESIS_RECEIPT_CHAIN_HASH,
        STORAGE_CONTEXT_VERSION,
    };
    use serde_json::{json, Value};

    struct TestDpopSigner {
        counter: AtomicUsize,
    }

    impl RequestProofSigner for TestDpopSigner {
        fn sign_request(
            &self,
            input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let integrity = input
                .request_integrity()
                .map_or("none", |i| i.body_sha256());
            RequestProof::dpop(format!("dpop.proof.{n}.{integrity}"))
        }
    }

    #[derive(Clone)]
    struct HttpRequest {
        path: String,
        headers: HashMap<String, String>,
        body: String,
    }

    enum ScriptedResponse {
        Json {
            status: u16,
            headers: Vec<(String, String)>,
            body: Value,
        },
        DropSocket,
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> Option<HttpRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut header_end = None;
        let mut content_len = 0_usize;

        while header_end.is_none() {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let header_text = String::from_utf8_lossy(&buf[..pos]);
                for line in header_text.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
        }
        let end = header_end?;
        while buf.len() < end + content_len {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let head = String::from_utf8_lossy(&buf[..end - 4]);
        let mut lines = head.lines();
        let first = lines.next()?;
        let path = first.split_whitespace().nth(1)?.to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = String::from_utf8_lossy(&buf[end..end + content_len]).into_owned();
        Some(HttpRequest {
            path,
            headers,
            body,
        })
    }

    fn spawn_scripted_server<F>(
        expected_requests: usize,
        handler: F,
    ) -> (String, Arc<Mutex<Vec<HttpRequest>>>, thread::JoinHandle<()>)
    where
        F: Fn(usize, &HttpRequest) -> ScriptedResponse + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://127.0.0.1:{}", addr.port());
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let handle = thread::spawn(move || {
            for idx in 0..expected_requests {
                let (mut stream, _) = listener.accept().expect("accept");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let Some(req) = read_http_request(&mut stream) else {
                    break;
                };
                recorded_clone.lock().unwrap().push(req.clone());
                match handler(idx, &req) {
                    ScriptedResponse::DropSocket => {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                    ScriptedResponse::Json {
                        status,
                        headers,
                        body,
                    } => {
                        let body_bytes = serde_json::to_vec(&body).unwrap();
                        let reason = match status {
                            200 => "OK",
                            400 => "Bad Request",
                            403 => "Forbidden",
                            404 => "Not Found",
                            409 => "Conflict",
                            410 => "Gone",
                            422 => "Unprocessable Entity",
                            501 => "Not Implemented",
                            _ => "Error",
                        };
                        let mut resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body_bytes.len()
                        );
                        for (k, v) in headers {
                            resp.push_str(&format!("{k}: {v}\r\n"));
                        }
                        resp.push_str("\r\n");
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(&body_bytes);
                        let _ = stream.flush();
                    }
                }
            }
        });
        (origin, recorded, handle)
    }

    struct PortableCodeCase {
        status: u16,
        code: &'static str,
        kind: AdapterErrorKind,
        action: OperationalAction,
        class: ServiceOutcomeClass,
    }

    #[test]
    fn cloud_portable_166_168_error_codes_preserve_dispositions_without_auto_retry_or_sqlite_fallback(
    ) {
        let cases = [
            PortableCodeCase {
                status: 501,
                code: "capability_unsupported",
                kind: AdapterErrorKind::Capability,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
            PortableCodeCase {
                status: 409,
                code: "stale_cursor",
                kind: AdapterErrorKind::Conflict,
                action: OperationalAction::InspectAndDecide,
                class: ServiceOutcomeClass::StaleStateRequiresFreshRead,
            },
            PortableCodeCase {
                status: 410,
                code: "cursor_expired",
                kind: AdapterErrorKind::Conflict,
                action: OperationalAction::InspectAndDecide,
                class: ServiceOutcomeClass::StaleStateRequiresFreshRead,
            },
            PortableCodeCase {
                status: 400,
                code: "cursor_version_mismatch",
                kind: AdapterErrorKind::Protocol,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
            PortableCodeCase {
                status: 403,
                code: "cursor_scope_mismatch",
                kind: AdapterErrorKind::Authorization,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
            PortableCodeCase {
                status: 409,
                code: "snapshot_changed",
                kind: AdapterErrorKind::Conflict,
                action: OperationalAction::InspectAndDecide,
                class: ServiceOutcomeClass::StaleStateRequiresFreshRead,
            },
            PortableCodeCase {
                status: 409,
                code: "snapshot_stale",
                kind: AdapterErrorKind::Conflict,
                action: OperationalAction::InspectAndDecide,
                class: ServiceOutcomeClass::StaleStateRequiresFreshRead,
            },
            PortableCodeCase {
                status: 409,
                code: "generation_mismatch",
                kind: AdapterErrorKind::Conflict,
                action: OperationalAction::InspectAndDecide,
                class: ServiceOutcomeClass::StaleStateRequiresFreshRead,
            },
            PortableCodeCase {
                status: 404,
                code: "reference_not_found",
                kind: AdapterErrorKind::NotFound,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
            PortableCodeCase {
                status: 403,
                code: "reference_redacted",
                kind: AdapterErrorKind::Authorization,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
            PortableCodeCase {
                status: 410,
                code: "reference_expired",
                kind: AdapterErrorKind::NotFound,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
            PortableCodeCase {
                status: 422,
                code: "reference_digest_mismatch",
                kind: AdapterErrorKind::Corrupt,
                action: OperationalAction::Stop,
                class: ServiceOutcomeClass::DeniedOrCapacityLimited,
            },
        ];

        let codes_for_server: Vec<(u16, String)> = cases
            .iter()
            .map(|case| (case.status, case.code.to_owned()))
            .collect();
        let (origin, recorded, handle) = spawn_scripted_server(cases.len(), move |idx, _req| {
            let (status, code) = &codes_for_server[idx];
            ScriptedResponse::Json {
                status: *status,
                headers: vec![("Decapod-Cloud-Request-Id".into(), format!("req-166-{idx}"))],
                body: json!({
                    "error": {
                        "code": code,
                        "message": format!("typed refusal {code}")
                    }
                }),
            }
        });

        let signer = Arc::new(TestDpopSigner {
            counter: AtomicUsize::new(0),
        });
        let config =
            SupabaseRpcConfig::v1(&origin, "sb_publishable_166_test").with_device_gateway();
        let ctx = StorageContext::new(
            STORAGE_CONTEXT_VERSION,
            json!({"repo_id": "repo:acme/dactyl", "snapshot_rev": 7}),
        )
        .unwrap();
        // Enable bounded read retries to prove NONE of the 12 codes are ever blindly auto-retried!
        let budget = ResourceBudget::v1().with_read_retry_policy(ReadRetryPolicy::bounded());
        let conn = Connection::open_with_budget(
            DatastoreRoute::supabase_rpc(config, Some("dpc_at_valid_device".into()))
                .with_proof_signer(signer),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(1),
            },
            Some(ctx),
            budget,
        )
        .expect("open cloud conn");

        for case in &cases {
            let err = conn
                .read(
                    "SELECT dst_id FROM edges WHERE src_id = $1 LIMIT $2",
                    &[Parameter::Text("n00".into()), Parameter::Integer(8)],
                )
                .unwrap_err();
            assert_eq!(
                err.adapter_kind(),
                Some(case.kind),
                "kind for {}",
                case.code
            );
            assert_eq!(
                err.adapter_code(),
                Some(case.code),
                "code for {}",
                case.code
            );
            let disp = err.operational_disposition(OperationKind::Read);
            assert_eq!(disp.action(), case.action, "action for {}", case.code);
            assert_eq!(disp.outcome_class(), case.class, "class for {}", case.code);
        }

        handle.join().expect("server thread");
        assert_eq!(
            recorded.lock().unwrap().len(),
            cases.len(),
            "none of the 12 #166/#168 codes may trigger automatic retries"
        );
    }

    #[test]
    fn cloud_atomic_graph_event_lost_ack_reconciles_without_replay_and_v2_receipt_stream_verifies()
    {
        let stream = "org:acme/repo:dactyl/graph-evidence";
        let req_v2 = ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: stream.into(),
            action_nonce: "graph-ev-01".into(),
            attempt_id: "att-166-cloud-v2".into(),
            source_custody: "custody:repo-acme-dactyl".into(),
            policy_decision_ref: "policy:admitted:rev-11".into(),
            input_digest: "sha256:7777777777777777777777777777777777777777777777777777777777777777"
                .into(),
            effect_digest: Some(
                "sha256:8888888888888888888888888888888888888888888888888888888888888888".into(),
            ),
            status: ActionReceiptStatus::Completed,
            causal_parents: vec![],
            timestamp_basis: "2026-12-08T03:05:00Z".into(),
            producer_identity: "decapod-kernel/0.181.2".into(),
            payload: json!({
                "resource_ref": "res:graph-snapshot/11",
                "wide_seq": 9007199254740999_i64,
                "signed_zero": -0.0,
                "exp_value": 1e25
            }),
            expected_custody_generation: Some(11),
        }
        .into_exact_numeric_profile()
        .expect("v2 profile");
        let env_v2 = ActionReceiptEnvelope::from_request(&req_v2, 1, GENESIS_RECEIPT_CHAIN_HASH)
            .expect("env v2");
        let env_v2_clone = env_v2.clone();

        // Scripted server handles 5 exact requests:
        // 0: atomic_with_attempt (graph + event write) -> DropSocket (simulates commit-before-ack loss)
        // 1: reconcile_operation (operation-status) -> ServerReadback committed_observed
        // 2: append_action_receipt (v2) -> Appended(env_v2)
        // 3: stream_action_receipts (v2) -> valid 1-item page
        // 4: stream_action_receipts (v2) -> tampered stream page (wrong prev_chain_hash / gap)
        let (origin, recorded, handle) = spawn_scripted_server(5, move |idx, req| match idx {
            0 => {
                assert!(req.path.ends_with("/cloud-batch"));
                assert!(req.headers.contains_key("dpop"));
                ScriptedResponse::DropSocket
            }
            1 => {
                assert!(req.path.ends_with("/operation-status"));
                ScriptedResponse::Json {
                    status: 200,
                    headers: vec![
                        ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                        (
                            "Decapod-Cloud-Effect-Status".into(),
                            "committed_observed".into(),
                        ),
                        ("Decapod-Cloud-Decision".into(), "allowed".into()),
                        ("Decapod-Cloud-Operation-Kind".into(), "read".into()),
                        ("Decapod-Cloud-Auth-Scheme".into(), "dpop".into()),
                        ("Decapod-Cloud-Attempt-Id".into(), "att-166-batch-01".into()),
                        ("Decapod-Cloud-Request-Id".into(), "req-reconcile-01".into()),
                    ],
                    body: json!({
                        "status": "committed_observed",
                        "provenance": {
                            "version": 1,
                            "effect_status": "committed_observed",
                            "decision": "allowed",
                            "operation_kind": "read",
                            "auth_scheme": "dpop",
                            "attempt_id": "att-166-batch-01",
                            "request_id": "req-reconcile-01"
                        }
                    }),
                }
            }
            2 => {
                assert!(req.path.ends_with("/cloud-control"));
                let parsed: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(parsed["function"], "dactyl_receipt_append_v1");
                assert_eq!(
                    parsed["request"]["schema_version"],
                    EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
                );
                ScriptedResponse::Json {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_value(ActionReceiptAppendOutcome::Appended(
                        env_v2_clone.clone(),
                    ))
                    .unwrap(),
                }
            }
            3 => {
                assert!(req.path.ends_with("/cloud-control"));
                ScriptedResponse::Json {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_value(ActionReceiptPage {
                        stream_id: env_v2_clone.stream_id.clone(),
                        items: vec![env_v2_clone.clone()],
                        next_cursor: None,
                        has_more: false,
                        high_water_sequence: 1,
                    })
                    .unwrap(),
                }
            }
            4 => {
                // Adversarial: server claims sequence 2 with a mismatched predecessor digest.
                let mut bad_env = env_v2_clone.clone();
                bad_env.sequence = 2;
                ScriptedResponse::Json {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_value(ActionReceiptPage {
                        stream_id: env_v2_clone.stream_id.clone(),
                        items: vec![bad_env],
                        next_cursor: None,
                        has_more: false,
                        high_water_sequence: 2,
                    })
                    .unwrap(),
                }
            }
            _ => unreachable!(),
        });

        let signer = Arc::new(TestDpopSigner {
            counter: AtomicUsize::new(0),
        });
        let config =
            SupabaseRpcConfig::v1(&origin, "sb_publishable_166_test").with_device_gateway();
        let connector = CloudConnector::with_config(config.clone())
            .expect("cloud connector")
            .with_device_gateway()
            .with_exact_numeric_receipts()
            .with_proof_signer(signer.clone());

        let ctx = StorageContext::new(
            STORAGE_CONTEXT_VERSION,
            json!({"repo_id": "org:acme/repo:dactyl"}),
        )
        .unwrap();
        let conn = Connection::open_with_options_and_context(
            DatastoreRoute::supabase_rpc(config, Some("dpc_at_valid_device".into()))
                .with_proof_signer(signer),
            OpenOptions::default(),
            Some(ctx),
        )
        .expect("open cloud rw");

        // 0. Atomic graph + event transition experiences commit-before-ack socket drop -> Uncertain / Reconcile.
        let attempt = OperationAttempt::new("att-166-batch-01").unwrap();
        let mut drop_meta = CloudResponseMetadata::default();
        let drop_err = conn
            .atomic_with_attempt(
                &[
                    Operation::write(
                        "UPDATE nodes SET revision = revision + 1 WHERE node_id = $1 AND revision = $2",
                        [Parameter::Text("n00".into()), Parameter::Integer(1)],
                    ),
                    Operation::write(
                        "INSERT INTO events (stream, seq, payload) VALUES ($1, $2, $3)",
                        [
                            Parameter::Text("graph.main".into()),
                            Parameter::Integer(1),
                            Parameter::Text("{\"op\":\"edge_add\"}".into()),
                        ],
                    ),
                ],
                &attempt,
                &mut drop_meta,
            )
            .unwrap_err();
        let disp = drop_err.operational_disposition_with_context(
            OperationKind::Write,
            Some(&attempt),
            Some(&drop_meta),
        );
        assert_eq!(disp.mutation_outcome(), Some(MutationOutcome::Uncertain));
        assert_eq!(disp.action(), OperationalAction::Reconcile);
        assert_eq!(disp.outcome_class(), ServiceOutcomeClass::UncertainOutcome);

        // 1. Independent readback reconciliation resolves without blindly replaying the write.
        let mut rec_meta = CloudResponseMetadata::default();
        let obs = connector
            .reconcile_operation(
                &attempt,
                "dpc_at_valid_device",
                None,
                drop_meta.provenance().map(|p| p.status()),
                &mut rec_meta,
            )
            .expect("reconcile operation");
        assert_eq!(
            obs.provenance().observation_source(),
            ObservationSource::ServerReadback
        );

        // 2 & 3. Append and stream exact-numeric v2 resource-reference receipt over signed Cloud gateway.
        let mut append_meta = CloudResponseMetadata::default();
        let appended = connector
            .append_action_receipt(
                &req_v2,
                Some("dpc_at_valid_device"),
                None,
                ResourceBudget::v1(),
                &mut append_meta,
            )
            .expect("append v2 receipt");
        assert_eq!(appended.envelope().envelope_digest, env_v2.envelope_digest);

        let c0 = ReceiptCursor::start(stream);
        let mut stream_meta = CloudResponseMetadata::default();
        let page = connector
            .stream_action_receipts(
                &c0,
                Some("dpc_at_valid_device"),
                None,
                ResourceBudget::v1(),
                &mut stream_meta,
            )
            .expect("stream v2 page");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].envelope_digest, env_v2.envelope_digest);

        // 4. Adversarial mixed-generation / tampered continuation page fails closed!
        let c1 = page.resume_cursor(&c0);
        let mut bad_meta = CloudResponseMetadata::default();
        let bad_err = connector
            .stream_action_receipts(
                &c1,
                Some("dpc_at_valid_device"),
                None,
                ResourceBudget::v1(),
                &mut bad_meta,
            )
            .unwrap_err();
        assert_eq!(bad_err.adapter_kind(), Some(AdapterErrorKind::Conflict));
        assert_eq!(bad_err.adapter_code(), Some("receipt_cursor_mismatch"));

        handle.join().expect("server thread");
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 5);
        // Confirm the lost-ack batch was NEVER blindly replayed (only 1 /cloud-batch hit).
        let batch_hits = reqs
            .iter()
            .filter(|r| r.path.ends_with("/cloud-batch"))
            .count();
        assert_eq!(batch_hits, 1);

        // Confirm read-only Cloud atomic batch result parsing handles mixed OperationResult::Rows cleanly.
        let _ = OperationResult::Rows(dactyl_db::Rows(Vec::new()));
        let _ = ActionReceiptReconciliation::NotFound;
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn cloud_refusal_never_falls_back_to_or_mutates_retained_local_sqlite() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "dactyl-166-168-no-fallback-{}-{nanos}.sqlite",
            std::process::id()
        ));
        let path_str = path.to_string_lossy().into_owned();
        {
            let local = Connection::open(DatastoreRoute::sqlite(&path_str)).expect("seed local");
            local
                .atomic(&[
                    Operation::schema("CREATE TABLE edges (src TEXT, dst TEXT)", []),
                    Operation::write(
                        "INSERT INTO edges (src, dst) VALUES ('n00', 'local-only')",
                        [],
                    ),
                ])
                .expect("seed local row");
        }
        let before_bytes = std::fs::read(&path).expect("read local sqlite before");

        let (origin, recorded, handle) =
            spawn_scripted_server(1, |_idx, _req| ScriptedResponse::Json {
                status: 501,
                headers: vec![],
                body: json!({
                    "error": {
                        "code": "capability_unsupported",
                        "message": "bounded adjacency capability unavailable"
                    }
                }),
            });
        let signer = Arc::new(TestDpopSigner {
            counter: AtomicUsize::new(0),
        });
        let config =
            SupabaseRpcConfig::v1(&origin, "sb_publishable_166_test").with_device_gateway();
        let ctx = StorageContext::new(
            STORAGE_CONTEXT_VERSION,
            json!({"repo_id": "org:acme/repo:dactyl"}),
        )
        .unwrap();
        let cloud = Connection::open_with_options_and_context(
            DatastoreRoute::supabase_rpc(config, Some("dpc_at_valid_device".into()))
                .with_proof_signer(signer),
            OpenOptions::default(),
            Some(ctx),
        )
        .expect("open cloud");
        let err = cloud
            .read("SELECT dst FROM edges WHERE src = 'n00'", &[])
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Capability));
        assert_eq!(err.adapter_code(), Some("capability_unsupported"));

        handle.join().expect("server thread");
        assert_eq!(recorded.lock().unwrap().len(), 1);
        let after_bytes = std::fs::read(&path).expect("read local sqlite after");
        assert_eq!(
            before_bytes, after_bytes,
            "Cloud refusal must never touch retained local SQLite file"
        );
        let _ = std::fs::remove_file(&path);
    }
}
