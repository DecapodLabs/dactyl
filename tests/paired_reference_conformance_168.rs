//! Paired-reference transport conformance and bounded resource-reference
//! receipt integrity qualification for `DecapodLabs/dactyl#168`
//! (coordinated with `DecapodLabs/decapod#2394` and `#2239`).
//!
//! Qualifies Dactyl's existing read-only transport, receipt, and observation
//! envelopes without adding any public API or domain-policy layer:
//! 1. Interleaves bounded pages for two exact immutable references sharing the
//!    identical display label (`src/auth/policy.rs`) with distinct revisions.
//! 2. Delays one in-flight response, cancels the other, then advances the
//!    observation generation (pointing the shared display label at a newer
//!    revision) before resuming.
//! 3. Verifies exact identity, ordering, continuation, and partial/stale
//!    dispositions against serial baseline reads on both local SQLite and
//!    signed Cloud HTTP/RPC backends — zero mixing of results, zero implicit
//!    latest substitution, zero auto-retries on conflict/auth/stale codes,
//!    zero concurrency permit leaks on cancellation, and zero SQLite fallback.

use dactyl_db::{
    compute_observation_payload_digest, ActionReceiptAppendRequest, ActionReceiptEnvelope,
    ActionReceiptPage, ActionReceiptStatus, AdapterErrorKind, DactylError,
    ObservationPublishReceipt, ObservationPublishStatus, ObservationUnitRequest, OperationKind,
    OperationalAction, ReceiptCursor, ServiceOutcomeClass, StorageContext,
    ACTION_RECEIPT_ENVELOPE_VERSION, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION,
    GENESIS_RECEIPT_CHAIN_HASH, OBSERVATION_TRANSPORT_CONTRACT_VERSION, STORAGE_CONTEXT_VERSION,
};
use serde_json::json;

const SHARED_DISPLAY_LABEL: &str = "src/auth/policy.rs";
const REV_A: &str = "1111111111111111111111111111111111111111";
const REV_B: &str = "2222222222222222222222222222222222222222";
#[cfg(any(feature = "sqlite", feature = "supabase"))]
const REV_C: &str = "3333333333333333333333333333333333333333";
const TREE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn unconditional_paired_reference_envelope_identity_and_disposition_contract() {
    // 1. Opaque StorageContexts for two exact references with the same display
    //    label and different revisions stay distinct and preserve exact fields.
    let ctx_a = StorageContext::new(
        STORAGE_CONTEXT_VERSION,
        json!({
            "repository_scope": "org:acme/repo:dactyl",
            "display_label": SHARED_DISPLAY_LABEL,
            "immutable_revision": REV_A,
            "observation_generation": 1
        }),
    )
    .expect("ctx_a");
    let ctx_b = StorageContext::new(
        STORAGE_CONTEXT_VERSION,
        json!({
            "repository_scope": "org:acme/repo:dactyl",
            "display_label": SHARED_DISPLAY_LABEL,
            "immutable_revision": REV_B,
            "observation_generation": 1
        }),
    )
    .expect("ctx_b");
    assert_ne!(ctx_a.payload(), ctx_b.payload());
    assert_eq!(ctx_a.payload()["display_label"], SHARED_DISPLAY_LABEL);
    assert_eq!(ctx_b.payload()["display_label"], SHARED_DISPLAY_LABEL);
    assert_ne!(
        ctx_a.payload()["immutable_revision"],
        ctx_b.payload()["immutable_revision"]
    );

    // 2. Action receipts for two references sharing the same display label but
    //    different revisions produce distinct digests and fail closed if cursors
    //    or streams are mixed across references.
    let make_ref_receipt = |stream: &str, rev: &str, nonce: &str, digest_char: char| {
        let digest = format!(
            "sha256:{}",
            std::iter::repeat_n(digest_char, 64).collect::<String>()
        );
        ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: stream.to_owned(),
            action_nonce: nonce.to_owned(),
            attempt_id: format!("att-168-{nonce}"),
            source_custody: "custody:org-acme-dactyl".to_owned(),
            policy_decision_ref: "policy:admitted:gen-1".to_owned(),
            input_digest: digest.clone(),
            effect_digest: Some(digest),
            status: ActionReceiptStatus::Completed,
            causal_parents: vec![],
            timestamp_basis: "2026-12-14T00:00:00Z".to_owned(),
            producer_identity: "decapod-kernel/0.191.0".to_owned(),
            payload: json!({
                "display_label": SHARED_DISPLAY_LABEL,
                "immutable_revision": rev,
                "observation_generation": 1,
                "page_seq": 1,
                "byte_len": 4096
            }),
            expected_custody_generation: Some(1),
        }
        .into_exact_numeric_profile()
        .expect("v2 exact numeric profile")
    };

    let req_a = make_ref_receipt("org:acme/repo:dactyl/ref-a", REV_A, "paired-a-1", 'a');
    let req_b = make_ref_receipt("org:acme/repo:dactyl/ref-b", REV_B, "paired-b-1", 'b');
    assert_eq!(req_a.schema_version, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION);
    assert_ne!(
        req_a.request_digest().unwrap(),
        req_b.request_digest().unwrap()
    );

    let env_a = ActionReceiptEnvelope::from_request(&req_a, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    let env_b = ActionReceiptEnvelope::from_request(&req_b, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    assert_ne!(env_a.envelope_digest, env_b.envelope_digest);

    // Returning Ref B's envelope on Ref A's cursor fails closed with receipt_cursor_mismatch.
    let cursor_a = ReceiptCursor::start("org:acme/repo:dactyl/ref-a");
    let mixed_page = ActionReceiptPage {
        stream_id: "org:acme/repo:dactyl/ref-b".to_owned(),
        items: vec![env_b.clone()],
        next_cursor: None,
        has_more: false,
        high_water_sequence: 1,
    };
    let mix_err = mixed_page.validate_against_cursor(&cursor_a).unwrap_err();
    assert_eq!(mix_err.adapter_kind(), Some(AdapterErrorKind::Conflict));
    assert_eq!(mix_err.adapter_code(), Some("receipt_cursor_mismatch"));
    assert_eq!(
        mix_err
            .operational_disposition(OperationKind::Read)
            .action(),
        OperationalAction::InspectAndDecide
    );

    // Partial page claiming completeness fails closed with receipt_stream_truncated.
    let partial_claiming_complete = ActionReceiptPage {
        stream_id: "org:acme/repo:dactyl/ref-a".to_owned(),
        items: vec![env_a],
        next_cursor: None,
        has_more: false,
        high_water_sequence: 6,
    };
    let trunc_err = partial_claiming_complete
        .validate_against_cursor(&cursor_a)
        .unwrap_err();
    assert_eq!(trunc_err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(trunc_err.adapter_code(), Some("receipt_stream_truncated"));

    // 3. Observation receipts for two revisions with the same unit_key
    //    ("src/auth/policy.rs") fail closed on cross-revision substitution.
    let payload_a = json!({
        "display_label": SHARED_DISPLAY_LABEL,
        "revision": REV_A,
        "units": ["a-1", "a-2"]
    });
    let digest_a = compute_observation_payload_digest(&payload_a).unwrap();
    let obs_req_a = ObservationUnitRequest {
        version: OBSERVATION_TRANSPORT_CONTRACT_VERSION,
        project_id: "org-acme/repo-dactyl".to_owned(),
        organization_id: Some("org-acme".to_owned()),
        schema_version: "obs.v1".to_owned(),
        unit_kind: "reference_page".to_owned(),
        commit_sha: REV_A.to_owned(),
        tree_sha: TREE_A.to_owned(),
        predecessor_sha: None,
        unit_key: SHARED_DISPLAY_LABEL.to_owned(),
        producer_version: "decapod/0.191.0".to_owned(),
        layout_revision: "gen-1".to_owned(),
        content_digest: digest_a.clone(),
        payload: payload_a,
        completeness: Some(json!({"page": 1, "total_pages": 3, "complete": false})),
        attempt_id: "att-obs-168-a".to_owned(),
    };
    obs_req_a.validate().unwrap();

    // A receipt carrying REV_B for a request targeting REV_A must be rejected.
    let wrong_rev_receipt = ObservationPublishReceipt {
        version: OBSERVATION_TRANSPORT_CONTRACT_VERSION,
        status: ObservationPublishStatus::Published,
        project_id: "org-acme/repo-dactyl".to_owned(),
        schema_version: "obs.v1".to_owned(),
        unit_kind: "reference_page".to_owned(),
        commit_sha: REV_B.to_owned(),
        tree_sha: TREE_B.to_owned(),
        predecessor_sha: None,
        unit_key: SHARED_DISPLAY_LABEL.to_owned(),
        content_digest: digest_a,
        payload_bytes: 96,
        attempt_id: "att-obs-168-a".to_owned(),
        request_digest: obs_req_a.request_digest().unwrap(),
        receipt_id: Some("rcpt-wrong-rev".to_owned()),
        recorded_at: Some("2026-12-14T00:00:00Z".to_owned()),
    };
    let sub_err = wrong_rev_receipt
        .validate_against_request(&obs_req_a)
        .unwrap_err();
    assert_eq!(sub_err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(sub_err.adapter_code(), Some("outcome_integrity_failed"));

    // 4. Stale/generation/missing-base codes classify strictly as non-retryable
    //    InspectAndDecide / StaleStateRequiresFreshRead.
    for code in [
        "snapshot_changed",
        "generation_mismatch",
        "stale_cursor",
        "cursor_expired",
        "projection_generation_mismatch",
        "projection_base_missing",
    ] {
        let err = DactylError::Adapter {
            kind: AdapterErrorKind::Conflict,
            code: Some(code.to_owned()),
            message: format!("refused: {code}"),
        };
        assert!(!err.is_retryable(), "{code} must never auto-retry");
        let disp = err.operational_disposition(OperationKind::Read);
        assert_eq!(disp.action(), OperationalAction::InspectAndDecide);
        assert_eq!(
            disp.outcome_class(),
            ServiceOutcomeClass::StaleStateRequiresFreshRead
        );
    }
}

#[cfg(feature = "sqlite")]
mod sqlite_paired_reference_conformance {
    use super::{REV_A, REV_B, REV_C, SHARED_DISPLAY_LABEL};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use dactyl_db::{
        AccessMode, ActionReceiptAppendOutcome, ActionReceiptAppendRequest,
        ActionReceiptReconciliation, ActionReceiptStatus, Connection, DatastoreRoute, OpenOptions,
        Operation, OperationResult, Parameter, ReceiptCursor, ACTION_RECEIPT_ENVELOPE_VERSION,
        EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION, GENESIS_RECEIPT_CHAIN_HASH,
    };
    use serde_json::json;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ReferenceUnit {
        ref_id: String,
        display_label: String,
        revision: String,
        seq: i64,
        content_digest: String,
        payload: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum PageReadOutcome {
        Page {
            generation: i64,
            items: Vec<ReferenceUnit>,
            next_seq: Option<i64>,
            complete: bool,
            bytes: usize,
        },
        StaleGeneration {
            expected_generation: i64,
            observed_generation: i64,
        },
    }

    fn temp_sqlite_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dactyl-168-paired-{label}-{}-{nanos}.sqlite",
            std::process::id()
        ))
    }

    fn cleanup_sqlite_files(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(format!("{}-journal", path.display()));
    }

    fn read_bounded_reference_page(
        ro: &Connection,
        revision: &str,
        after_seq: i64,
        limit: i64,
        expected_generation: Option<i64>,
    ) -> PageReadOutcome {
        let batch = ro
            .atomic(&[
                Operation::read(
                    "SELECT generation FROM observation_meta WHERE repo_scope = ?1",
                    [Parameter::Text("org:acme/repo:dactyl".into())],
                ),
                Operation::read(
                    "SELECT ref_id, display_label, revision, seq, content_digest, payload \
                     FROM reference_units \
                     WHERE repo_scope = ?1 AND revision = ?2 AND seq > ?3 \
                     ORDER BY seq ASC LIMIT ?4",
                    [
                        Parameter::Text("org:acme/repo:dactyl".into()),
                        Parameter::Text(revision.into()),
                        Parameter::Integer(after_seq),
                        Parameter::Integer(limit + 1),
                    ],
                ),
            ])
            .expect("coherent read-only atomic page");

        let observed_generation = match &batch.results[0] {
            OperationResult::Rows(rows) => rows.as_slice()[0].values[0].as_i64().unwrap(),
            _ => panic!("expected generation row"),
        };
        if let Some(expected) = expected_generation {
            if observed_generation != expected {
                return PageReadOutcome::StaleGeneration {
                    expected_generation: expected,
                    observed_generation,
                };
            }
        }
        let raw_rows = match &batch.results[1] {
            OperationResult::Rows(rows) => rows.as_slice(),
            _ => panic!("expected reference rows"),
        };
        let has_more = (raw_rows.len() as i64) > limit;
        let take = raw_rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take);
        let mut bytes = 0_usize;
        for row in &raw_rows[..take] {
            let unit = ReferenceUnit {
                ref_id: row.values[0].as_str().unwrap().to_owned(),
                display_label: row.values[1].as_str().unwrap().to_owned(),
                revision: row.values[2].as_str().unwrap().to_owned(),
                seq: row.values[3].as_i64().unwrap(),
                content_digest: row.values[4].as_str().unwrap().to_owned(),
                payload: row.values[5].as_str().unwrap().to_owned(),
            };
            bytes += unit.ref_id.len()
                + unit.display_label.len()
                + unit.revision.len()
                + unit.content_digest.len()
                + unit.payload.len();
            items.push(unit);
        }
        let next_seq = if has_more {
            items.last().map(|u| u.seq)
        } else {
            None
        };
        PageReadOutcome::Page {
            generation: observed_generation,
            items,
            next_seq,
            complete: !has_more,
            bytes,
        }
    }

    fn read_serial_oracle(ro: &Connection, revision: &str) -> (Vec<ReferenceUnit>, usize, usize) {
        let mut all = Vec::new();
        let mut after_seq = 0_i64;
        let mut pinned_gen = None;
        let mut requests = 0_usize;
        let mut total_bytes = 0_usize;
        loop {
            requests += 1;
            match read_bounded_reference_page(ro, revision, after_seq, 2, pinned_gen) {
                PageReadOutcome::Page {
                    generation,
                    items,
                    next_seq,
                    complete,
                    bytes,
                } => {
                    pinned_gen = Some(generation);
                    total_bytes += bytes;
                    all.extend(items);
                    if complete {
                        assert!(next_seq.is_none());
                        break;
                    }
                    after_seq = next_seq.expect("continuation seq when incomplete");
                }
                PageReadOutcome::StaleGeneration { .. } => {
                    panic!("serial baseline should not observe generation change");
                }
            }
        }
        (all, requests, total_bytes)
    }

    #[test]
    fn sqlite_paired_reference_interleaved_delay_cancel_generation_change_matches_serial_oracle() {
        let path = temp_sqlite_path("sqlite-oracle");
        let path_str = path.to_string_lossy().into_owned();

        // Seed disposable fixture with two exact references sharing display_label
        // "src/auth/policy.rs" and different revisions (REV_A, REV_B), 6 units each
        // (3 bounded pages of 2), at observation generation 1.
        let rw = Connection::open(DatastoreRoute::sqlite(&path_str)).expect("open rw");
        rw.write("PRAGMA journal_mode = WAL", &[])
            .expect("enable WAL");
        rw.atomic(&[
            Operation::schema(
                "CREATE TABLE observation_meta (\
                    repo_scope TEXT PRIMARY KEY, \
                    generation INTEGER NOT NULL, \
                    latest_label_revision TEXT NOT NULL\
                )",
                [],
            ),
            Operation::schema(
                "CREATE TABLE reference_units (\
                    repo_scope TEXT NOT NULL, \
                    ref_id TEXT NOT NULL, \
                    display_label TEXT NOT NULL, \
                    revision TEXT NOT NULL, \
                    seq INTEGER NOT NULL, \
                    content_digest TEXT NOT NULL, \
                    payload TEXT NOT NULL, \
                    PRIMARY KEY (repo_scope, revision, seq)\
                )",
                [],
            ),
            Operation::write(
                "INSERT INTO observation_meta (repo_scope, generation, latest_label_revision) \
                 VALUES (?1, 1, ?2)",
                [
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text(REV_A.into()),
                ],
            ),
        ])
        .expect("init schema");

        for (tag, rev) in [("ref-a", REV_A), ("ref-b", REV_B)] {
            for seq in 1_i64..=6 {
                rw.write(
                    "INSERT INTO reference_units \
                     (repo_scope, ref_id, display_label, revision, seq, content_digest, payload) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    &[
                        Parameter::Text("org:acme/repo:dactyl".into()),
                        Parameter::Text(format!("{tag}#{seq}")),
                        Parameter::Text(SHARED_DISPLAY_LABEL.into()),
                        Parameter::Text(rev.into()),
                        Parameter::Integer(seq),
                        Parameter::Text(format!("sha256:{tag}-digest-{seq:02}")),
                        Parameter::Text(format!("{{\"ref\":\"{tag}\",\"seq\":{seq}}}")),
                    ],
                )
                .expect("seed unit");
            }
        }

        // Record historical action receipts for both references, then drop the
        // transient writer handle before readback checks.
        for (stream, nonce, rev) in [
            ("org:acme/repo:dactyl/ref-a", "hist-a-1", REV_A),
            ("org:acme/repo:dactyl/ref-b", "hist-b-1", REV_B),
        ] {
            let req = ActionReceiptAppendRequest {
                schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
                stream_id: stream.into(),
                action_nonce: nonce.into(),
                attempt_id: format!("att-sqlite-{nonce}"),
                source_custody: "custody:org-acme-dactyl".into(),
                policy_decision_ref: "policy:admitted:gen-1".into(),
                input_digest: format!(
                    "sha256:{}",
                    std::iter::repeat_n(if rev == REV_A { 'a' } else { 'b' }, 64)
                        .collect::<String>()
                ),
                effect_digest: Some(format!(
                    "sha256:{}",
                    std::iter::repeat_n(if rev == REV_A { 'c' } else { 'd' }, 64)
                        .collect::<String>()
                )),
                status: ActionReceiptStatus::Completed,
                causal_parents: vec![],
                timestamp_basis: "2026-12-14T00:01:00Z".into(),
                producer_identity: "decapod-kernel/0.191.0".into(),
                payload: json!({
                    "display_label": SHARED_DISPLAY_LABEL,
                    "immutable_revision": rev,
                    "generation": 1
                }),
                expected_custody_generation: Some(1),
            }
            .into_exact_numeric_profile()
            .unwrap();
            let appended = rw.append_action_receipt(&req).expect("append receipt");
            assert!(matches!(appended, ActionReceiptAppendOutcome::Appended(_)));
        }

        // Step 1: Serial baseline reads for Ref A and Ref B.
        let ro_serial = Connection::open_with_options(
            DatastoreRoute::sqlite(&path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(2),
            },
        )
        .expect("open ro serial");
        let serial_start = Instant::now();
        let (serial_a, serial_a_reqs, serial_a_bytes) = read_serial_oracle(&ro_serial, REV_A);
        let (serial_b, serial_b_reqs, serial_b_bytes) = read_serial_oracle(&ro_serial, REV_B);
        let serial_elapsed = serial_start.elapsed();
        assert_eq!(serial_a.len(), 6);
        assert_eq!(serial_b.len(), 6);
        assert_eq!(serial_a_reqs, 3);
        assert_eq!(serial_b_reqs, 3);
        assert!(serial_a_bytes > 0 && serial_b_bytes > 0);
        assert!(serial_a
            .iter()
            .all(|u| u.display_label == SHARED_DISPLAY_LABEL && u.revision == REV_A));
        assert!(serial_b
            .iter()
            .all(|u| u.display_label == SHARED_DISPLAY_LABEL && u.revision == REV_B));

        // Step 2: Interleave page 1 of Ref A and Ref B across separate read-only
        // connections; delay Ref A page 2 while cancelling Ref B mid-page 2.
        let ro_a = Connection::open_with_options(
            DatastoreRoute::sqlite(&path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(2),
            },
        )
        .expect("open ro_a");
        let ro_b = Connection::open_with_options(
            DatastoreRoute::sqlite(&path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                lock_timeout: Duration::from_secs(2),
            },
        )
        .expect("open ro_b");

        let (a_p1_items, a_p1_next, a_gen) =
            match read_bounded_reference_page(&ro_a, REV_A, 0, 2, None) {
                PageReadOutcome::Page {
                    generation,
                    items,
                    next_seq,
                    complete,
                    ..
                } => {
                    assert!(!complete);
                    assert_eq!(generation, 1);
                    (items, next_seq.unwrap(), generation)
                }
                other => panic!("unexpected a_p1: {other:?}"),
            };
        let (b_p1_items, b_p1_next) = match read_bounded_reference_page(&ro_b, REV_B, 0, 2, Some(1))
        {
            PageReadOutcome::Page {
                items,
                next_seq,
                complete,
                ..
            } => {
                assert!(!complete);
                (items, next_seq.unwrap())
            }
            other => panic!("unexpected b_p1: {other:?}"),
        };
        assert_eq!(a_p1_items, serial_a[0..2]);
        assert_eq!(b_p1_items, serial_b[0..2]);

        // Delay Ref A page 2 on a worker thread while Ref B cancels mid-page 2
        // via visit_rows early stop (complete == false, never treated as complete).
        let barrier = Arc::new(Barrier::new(2));
        let delayed_barrier = Arc::clone(&barrier);
        let delayed_path = path_str.clone();
        let delayed_a_handle = thread::spawn(move || {
            let conn = Connection::open_with_options(
                DatastoreRoute::sqlite(&delayed_path),
                OpenOptions {
                    access_mode: AccessMode::ReadOnly,
                    lock_timeout: Duration::from_secs(2),
                },
            )
            .expect("open delayed ro_a");
            delayed_barrier.wait();
            thread::sleep(Duration::from_millis(80));
            read_bounded_reference_page(&conn, REV_A, a_p1_next, 2, Some(a_gen))
        });

        barrier.wait();
        let mut cancelled_b_partial_seqs = Vec::new();
        let scan_outcome = ro_b
            .visit_rows(
                "SELECT seq, revision FROM reference_units \
                 WHERE repo_scope = ?1 AND revision = ?2 AND seq > ?3 \
                 ORDER BY seq ASC LIMIT 2",
                &[
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text(REV_B.into()),
                    Parameter::Integer(b_p1_next),
                ],
                |row| {
                    assert_eq!(row.values[1].as_str().unwrap(), REV_B);
                    cancelled_b_partial_seqs.push(row.values[0].as_i64().unwrap());
                    // Explicitly cancel after 1 row (partial read).
                    Ok(false)
                },
            )
            .expect("visit_rows cancellation");
        assert_eq!(scan_outcome.rows, 1);
        assert!(
            !scan_outcome.complete,
            "cancelled Ref B page must report complete == false"
        );
        assert_eq!(cancelled_b_partial_seqs, vec![3]);

        // Delayed Ref A page 2 finishes before generation change and matches serial oracle.
        let (a_p2_items, a_p2_next) = match delayed_a_handle.join().expect("join delayed a") {
            PageReadOutcome::Page {
                generation,
                items,
                next_seq,
                complete,
                ..
            } => {
                assert_eq!(generation, 1);
                assert!(!complete);
                (items, next_seq.unwrap())
            }
            other => panic!("unexpected delayed a_p2: {other:?}"),
        };
        assert_eq!(a_p2_items, serial_a[2..4]);

        // Step 3: Advance observation generation (1 -> 2) and point the shared
        // display label "src/auth/policy.rs" to a newer REV_C BEFORE resuming!
        rw.atomic(&[
            Operation::write(
                "UPDATE observation_meta \
                 SET generation = 2, latest_label_revision = ?1 \
                 WHERE repo_scope = ?2",
                [
                    Parameter::Text(REV_C.into()),
                    Parameter::Text("org:acme/repo:dactyl".into()),
                ],
            ),
            Operation::write(
                "INSERT INTO reference_units \
                 (repo_scope, ref_id, display_label, revision, seq, content_digest, payload) \
                 VALUES (?1, 'ref-c#1', ?2, ?3, 1, 'sha256:ref-c-digest-01', '{\"ref\":\"ref-c\",\"seq\":1}')",
                [
                    Parameter::Text("org:acme/repo:dactyl".into()),
                    Parameter::Text(SHARED_DISPLAY_LABEL.into()),
                    Parameter::Text(REV_C.into()),
                ],
            ),
        ])
        .expect("advance observation generation to 2");
        // Retire transient writer connection completely.
        drop(rw);

        // Resuming Ref A with its gen=1 cursor under gen=2 MUST fail closed as
        // StaleGeneration (no mixed-generation concatenation, no silent REV_C).
        let stale_resume = read_bounded_reference_page(&ro_a, REV_A, a_p2_next, 2, Some(a_gen));
        assert_eq!(
            stale_resume,
            PageReadOutcome::StaleGeneration {
                expected_generation: 1,
                observed_generation: 2,
            }
        );

        // Step 4: Fresh restart reads pinned to exact REV_A and REV_B under gen=2
        // match the serial oracle byte-for-byte with zero implicit latest
        // substitution to REV_C and zero cross-reference mixing.
        let (restarted_a, restarted_a_reqs, restarted_a_bytes) = read_serial_oracle(&ro_a, REV_A);
        let (restarted_b, restarted_b_reqs, restarted_b_bytes) = read_serial_oracle(&ro_b, REV_B);
        assert_eq!(restarted_a, serial_a);
        assert_eq!(restarted_b, serial_b);
        assert_eq!(restarted_a_reqs, serial_a_reqs);
        assert_eq!(restarted_b_reqs, serial_b_reqs);
        assert_eq!(restarted_a_bytes, serial_a_bytes);
        assert_eq!(restarted_b_bytes, serial_b_bytes);
        assert!(serial_elapsed < Duration::from_secs(10));

        // Step 5: Historical receipt readback survives transient writer retirement
        // on strictly ReadOnly connections without mixing Ref A and Ref B streams.
        let rec_a = ro_a
            .reconcile_action_receipt(
                "org:acme/repo:dactyl/ref-a",
                "hist-a-1",
                "att-sqlite-hist-a-1",
                None,
            )
            .expect("reconcile historical ref-a receipt");
        let env_a = match rec_a {
            ActionReceiptReconciliation::Found(env) => env,
            other => panic!("expected Found for ref-a, got {other:?}"),
        };
        assert_eq!(env_a.schema_version, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION);
        assert_eq!(env_a.prev_chain_hash, GENESIS_RECEIPT_CHAIN_HASH);
        let stream_b = ro_b
            .stream_action_receipts(&ReceiptCursor::start("org:acme/repo:dactyl/ref-b"))
            .expect("stream ref-b");
        assert_eq!(stream_b.items.len(), 1);
        assert_ne!(stream_b.items[0].envelope_digest, env_a.envelope_digest);

        drop(ro_a);
        drop(ro_b);
        drop(ro_serial);
        cleanup_sqlite_files(&path);
    }
}

#[cfg(feature = "supabase")]
mod cloud_paired_reference_conformance {
    use super::{REV_A, REV_B, REV_C, SHARED_DISPLAY_LABEL, TREE_A, TREE_B};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use dactyl_db::{
        compute_observation_payload_digest, ActionReceiptAppendOutcome, ActionReceiptAppendRequest,
        ActionReceiptEnvelope, ActionReceiptPage, ActionReceiptReconciliation, ActionReceiptStatus,
        AdapterErrorKind, CloudConnector, CloudResponseMetadata, ObservationPublishReceipt,
        ObservationPublishStatus, ObservationReadQuery, ObservationReadback, OperationAttempt,
        OperationKind, OperationalAction, ReadRetryPolicy, ReceiptCursor, RequestProof,
        RequestProofInput, RequestProofSigner, ResourceBudget, ServiceOutcomeClass,
        SupabaseRpcConfig, ACTION_RECEIPT_ENVELOPE_VERSION, EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION,
        GENESIS_RECEIPT_CHAIN_HASH, OBSERVATION_TRANSPORT_CONTRACT_VERSION,
    };
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    struct TestDpopSigner {
        counter: AtomicUsize,
    }

    impl RequestProofSigner for TestDpopSigner {
        fn sign_request(
            &self,
            input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let body_sha = input
                .request_integrity()
                .map_or("none", |i| i.body_sha256());
            RequestProof::dpop(format!("dpop.paired.{n}.{body_sha}"))
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct CloudRefItem {
        ref_id: String,
        display_label: String,
        revision: String,
        seq: u64,
        content_digest: String,
    }

    struct PairedServerState {
        generation: AtomicU64,
        revoked: AtomicBool,
        delay_ref_a_page_2_once: AtomicBool,
        hold_ref_b_page_2_for_cancel: AtomicBool,
        ref_b_page_2_arrived: Arc<Notify>,
        total_requests: AtomicUsize,
        total_response_bytes: AtomicUsize,
        stale_attempt_requests: AtomicUsize,
        receipt_env_a: ActionReceiptEnvelope,
        receipt_env_b: ActionReceiptEnvelope,
        reordered_stale_stream_once: AtomicBool,
        recorded_rpcs: Mutex<Vec<String>>,
    }

    async fn read_http_request_async(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, HashMap<String, String>, String)> {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut header_end = None;
        let mut content_len = 0_usize;

        while header_end.is_none() {
            let n = stream.read(&mut chunk).await.ok()?;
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
            let n = stream.read(&mut chunk).await.ok()?;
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
        Some((path, headers, body))
    }

    async fn write_json_response(
        stream: &mut tokio::net::TcpStream,
        status: u16,
        headers: &[(&str, String)],
        body: &Value,
        byte_counter: &AtomicUsize,
    ) {
        let body_bytes = serde_json::to_vec(body).unwrap();
        byte_counter.fetch_add(body_bytes.len(), Ordering::SeqCst);
        let reason = match status {
            200 => "OK",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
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
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(&body_bytes).await;
        let _ = stream.flush().await;
    }

    fn page_items_for_revision(revision: &str, page: u64) -> Vec<Value> {
        let tag = match revision {
            REV_A => "ref-a",
            REV_B => "ref-b",
            REV_C => "ref-c",
            _ => "unknown",
        };
        let start = (page - 1) * 2 + 1;
        let end = start + 1;
        (start..=end)
            .map(|seq| {
                json!({
                    "ref_id": format!("{tag}#{seq}"),
                    "display_label": SHARED_DISPLAY_LABEL,
                    "revision": revision,
                    "seq": seq,
                    "content_digest": format!("sha256:{tag}-digest-{seq:02}")
                })
            })
            .collect()
    }

    fn parse_items(val: &Value) -> Vec<CloudRefItem> {
        val["items"]
            .as_array()
            .expect("items array")
            .iter()
            .map(|item| CloudRefItem {
                ref_id: item["ref_id"].as_str().unwrap().to_owned(),
                display_label: item["display_label"].as_str().unwrap().to_owned(),
                revision: item["revision"].as_str().unwrap().to_owned(),
                seq: item["seq"].as_u64().unwrap(),
                content_digest: item["content_digest"].as_str().unwrap().to_owned(),
            })
            .collect()
    }

    fn make_receipt_envelope(
        stream: &str,
        nonce: &str,
        rev: &str,
        ch: char,
    ) -> ActionReceiptEnvelope {
        let digest = format!("sha256:{}", std::iter::repeat_n(ch, 64).collect::<String>());
        let req = ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: stream.to_owned(),
            action_nonce: nonce.to_owned(),
            attempt_id: format!("att-cloud-{nonce}"),
            source_custody: "custody:org-acme-dactyl".to_owned(),
            policy_decision_ref: "policy:admitted:gen-1".to_owned(),
            input_digest: digest.clone(),
            effect_digest: Some(digest),
            status: ActionReceiptStatus::Completed,
            causal_parents: vec![],
            timestamp_basis: "2026-12-14T00:05:00Z".to_owned(),
            producer_identity: "decapod-kernel/0.191.0".to_owned(),
            payload: json!({
                "display_label": SHARED_DISPLAY_LABEL,
                "immutable_revision": rev,
                "generation": 1
            }),
            expected_custody_generation: Some(1),
        }
        .into_exact_numeric_profile()
        .unwrap();
        ActionReceiptEnvelope::from_request(&req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap()
    }

    async fn read_cloud_serial_oracle(
        connector: &CloudConnector,
        revision: &str,
        budget: ResourceBudget,
    ) -> (Vec<CloudRefItem>, usize) {
        let mut all = Vec::new();
        let mut cursor_gen: Option<u64> = None;
        let mut page = 1_u64;
        let mut requests = 0_usize;
        loop {
            requests += 1;
            let mut meta = CloudResponseMetadata::default();
            let attempt = OperationAttempt::new(format!("att-serial-{revision}-p{page}")).unwrap();
            let resp = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:acme/repo:dactyl",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": revision,
                        "page": page,
                        "expected_generation": cursor_gen
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &attempt,
                    &mut meta,
                )
                .await
                .expect("serial page read");
            assert_eq!(resp["immutable_revision"], revision);
            cursor_gen = Some(resp["observation_generation"].as_u64().unwrap());
            all.extend(parse_items(&resp));
            if !resp["has_more"].as_bool().unwrap() {
                break;
            }
            page = resp["next_page"].as_u64().unwrap();
        }
        (all, requests)
    }

    #[test]
    fn cloud_paired_reference_async_interleaved_delay_cancel_generation_change_conforms_to_serial_oracle(
    ) {
        #[cfg(feature = "sqlite")]
        let sqlite_guard_path = {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!(
                "dactyl-168-cloud-no-fallback-{}-{nanos}.sqlite",
                std::process::id()
            ));
            let conn =
                dactyl_db::Connection::open(dactyl_db::DatastoreRoute::sqlite(p.to_string_lossy()))
                    .expect("seed retained sqlite");
            conn.write("CREATE TABLE sentinel (k TEXT)", &[])
                .expect("sentinel table");
            drop(conn);
            let before = std::fs::read(&p).expect("read sentinel before");
            (p, before)
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        rt.block_on(async {
            let receipt_env_a = make_receipt_envelope(
                "org:acme/repo:dactyl/ref-a",
                "cloud-hist-a-1",
                REV_A,
                'a',
            );
            let receipt_env_b = make_receipt_envelope(
                "org:acme/repo:dactyl/ref-b",
                "cloud-hist-b-1",
                REV_B,
                'b',
            );
            assert_eq!(
                receipt_env_a.schema_version,
                EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
            );
            assert_eq!(
                receipt_env_b.schema_version,
                EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
            );
            let state = Arc::new(PairedServerState {
                generation: AtomicU64::new(1),
                revoked: AtomicBool::new(false),
                delay_ref_a_page_2_once: AtomicBool::new(false),
                hold_ref_b_page_2_for_cancel: AtomicBool::new(false),
                ref_b_page_2_arrived: Arc::new(Notify::new()),
                total_requests: AtomicUsize::new(0),
                total_response_bytes: AtomicUsize::new(0),
                stale_attempt_requests: AtomicUsize::new(0),
                receipt_env_a: receipt_env_a.clone(),
                receipt_env_b: receipt_env_b.clone(),
                reordered_stale_stream_once: AtomicBool::new(true),
                recorded_rpcs: Mutex::new(Vec::new()),
            });

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().unwrap();
            let origin = format!("http://127.0.0.1:{}", addr.port());

            let server_state = Arc::clone(&state);
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let st = Arc::clone(&server_state);
                    tokio::spawn(async move {
                        let Some((_path, headers, body)) =
                            read_http_request_async(&mut stream).await
                        else {
                            return;
                        };
                        assert!(
                            headers.contains_key("dpop"),
                            "every protected request must carry DPoP"
                        );
                        let req_idx = st.total_requests.fetch_add(1, Ordering::SeqCst);
                        let req_id = format!("req-paired-{req_idx}");
                        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                        let function = parsed["function"].as_str().unwrap_or("").to_owned();
                        st.recorded_rpcs.lock().unwrap().push(function.clone());

                        if st.revoked.load(Ordering::Acquire) {
                            write_json_response(
                                &mut stream,
                                403,
                                &[("Decapod-Cloud-Request-Id", req_id)],
                                &json!({
                                    "error": {
                                        "code": "grant_revoked",
                                        "message": "repository grant revoked"
                                    }
                                }),
                                &st.total_response_bytes,
                            )
                            .await;
                            return;
                        }

                        match function.as_str() {
                            "dactyl_ref_page_read_v1" => {
                                let params = &parsed["params"];
                                let scope = params["repo_scope"].as_str().unwrap_or("");
                                if scope != "org:acme/repo:dactyl" {
                                    write_json_response(
                                        &mut stream,
                                        403,
                                        &[("Decapod-Cloud-Request-Id", req_id)],
                                        &json!({
                                            "error": {
                                                "code": "cursor_scope_mismatch",
                                                "message": "cross-scope cursor rejected"
                                            }
                                        }),
                                        &st.total_response_bytes,
                                    )
                                    .await;
                                    return;
                                }
                                let rev = params["immutable_revision"].as_str().unwrap_or("");
                                let page = params["page"].as_u64().unwrap_or(1);
                                let expected_gen = params["expected_generation"].as_u64();

                                if rev == "0000000000000000000000000000000000000000" {
                                    write_json_response(
                                        &mut stream,
                                        409,
                                        &[("Decapod-Cloud-Request-Id", req_id)],
                                        &json!({
                                            "error": {
                                                "code": "projection_base_missing",
                                                "message": "requested base revision is absent"
                                            }
                                        }),
                                        &st.total_response_bytes,
                                    )
                                    .await;
                                    return;
                                }

                                // Delay Ref A page 2 when armed.
                                if rev == REV_A
                                    && page == 2
                                    && st.delay_ref_a_page_2_once.swap(false, Ordering::AcqRel)
                                {
                                    tokio::time::sleep(Duration::from_millis(140)).await;
                                }

                                // Hold Ref B page 2 long enough for caller cancellation when armed.
                                if rev == REV_B
                                    && page == 2
                                    && st.hold_ref_b_page_2_for_cancel.swap(false, Ordering::AcqRel)
                                {
                                    st.ref_b_page_2_arrived.notify_one();
                                    tokio::time::sleep(Duration::from_secs(5)).await;
                                    return;
                                }

                                let current_gen = st.generation.load(Ordering::Acquire);
                                if let Some(exp) = expected_gen {
                                    if exp != current_gen {
                                        st.stale_attempt_requests.fetch_add(1, Ordering::SeqCst);
                                        write_json_response(
                                            &mut stream,
                                            409,
                                            &[("Decapod-Cloud-Request-Id", req_id)],
                                            &json!({
                                                "error": {
                                                    "code": "generation_mismatch",
                                                    "message": "observation generation changed before resume"
                                                }
                                            }),
                                            &st.total_response_bytes,
                                        )
                                        .await;
                                        return;
                                    }
                                }

                                let items = page_items_for_revision(rev, page);
                                let has_more = page < 3;
                                write_json_response(
                                    &mut stream,
                                    200,
                                    &[("Decapod-Cloud-Request-Id", req_id)],
                                    &json!({
                                        "display_label": SHARED_DISPLAY_LABEL,
                                        "immutable_revision": rev,
                                        "observation_generation": current_gen,
                                        "items": items,
                                        "has_more": has_more,
                                        "next_page": if has_more { json!(page + 1) } else { Value::Null }
                                    }),
                                    &st.total_response_bytes,
                                )
                                .await;
                            }
                            "dactyl_receipt_reconcile_v1" => {
                                let stream_id = parsed["stream_id"].as_str().unwrap_or("");
                                let out = if stream_id.ends_with("/ref-a") {
                                    ActionReceiptReconciliation::Found(st.receipt_env_a.clone())
                                } else if stream_id.ends_with("/ref-b") {
                                    ActionReceiptReconciliation::Found(st.receipt_env_b.clone())
                                } else {
                                    ActionReceiptReconciliation::NotFound
                                };
                                write_json_response(
                                    &mut stream,
                                    200,
                                    &[("Decapod-Cloud-Request-Id", req_id)],
                                    &serde_json::to_value(out).unwrap(),
                                    &st.total_response_bytes,
                                )
                                .await;
                            }
                            "dactyl_receipt_stream_v1" => {
                                let stream_id = parsed["stream_id"].as_str().unwrap_or("");
                                if st.reordered_stale_stream_once.swap(false, Ordering::AcqRel) {
                                    // Adversarial delayed/reordered page belonging to Ref B returned for Ref A!
                                    let mixed = ActionReceiptPage {
                                        stream_id: st.receipt_env_b.stream_id.clone(),
                                        items: vec![st.receipt_env_b.clone()],
                                        next_cursor: None,
                                        has_more: false,
                                        high_water_sequence: 1,
                                    };
                                    write_json_response(
                                        &mut stream,
                                        200,
                                        &[("Decapod-Cloud-Request-Id", req_id)],
                                        &serde_json::to_value(mixed).unwrap(),
                                        &st.total_response_bytes,
                                    )
                                    .await;
                                    return;
                                }
                                let env = if stream_id.ends_with("/ref-a") {
                                    st.receipt_env_a.clone()
                                } else {
                                    st.receipt_env_b.clone()
                                };
                                let page = ActionReceiptPage {
                                    stream_id: env.stream_id.clone(),
                                    items: vec![env],
                                    next_cursor: None,
                                    has_more: false,
                                    high_water_sequence: 1,
                                };
                                write_json_response(
                                    &mut stream,
                                    200,
                                    &[("Decapod-Cloud-Request-Id", req_id)],
                                    &serde_json::to_value(page).unwrap(),
                                    &st.total_response_bytes,
                                )
                                .await;
                            }
                            "dactyl_observation_read_v1" => {
                                let commit_sha = parsed["params"]["commit_sha"].as_str().unwrap_or("");
                                let (tree, label_tag) = if commit_sha == REV_A {
                                    (TREE_A, "ref-a")
                                } else {
                                    (TREE_B, "ref-b")
                                };
                                let payload = json!({
                                    "display_label": SHARED_DISPLAY_LABEL,
                                    "revision": commit_sha,
                                    "tag": label_tag
                                });
                                let digest = compute_observation_payload_digest(&payload).unwrap();
                                write_json_response(
                                    &mut stream,
                                    200,
                                    &[("Decapod-Cloud-Request-Id", req_id)],
                                    &json!({
                                        "version": OBSERVATION_TRANSPORT_CONTRACT_VERSION,
                                        "mode": "unit",
                                        "project_id": "org-acme/repo-dactyl",
                                        "organization_id": "org-acme",
                                        "schema_version": "obs.v1",
                                        "unit_kind": "reference_page",
                                        "commit_sha": commit_sha,
                                        "tree_sha": tree,
                                        "unit_key": SHARED_DISPLAY_LABEL,
                                        "content_digest": digest,
                                        "payload_bytes": 64,
                                        "payload": payload,
                                        "completeness": {"complete": true}
                                    }),
                                    &st.total_response_bytes,
                                )
                                .await;
                            }
                            _ => {
                                write_json_response(
                                    &mut stream,
                                    404,
                                    &[("Decapod-Cloud-Request-Id", req_id)],
                                    &json!({"error": {"code": "not_found", "message": "unknown rpc"}}),
                                    &st.total_response_bytes,
                                )
                                .await;
                            }
                        }
                    });
                }
            });

            let signer = Arc::new(TestDpopSigner {
                counter: AtomicUsize::new(0),
            });
            let config =
                SupabaseRpcConfig::v1(&origin, "sb_publishable_168_paired").with_device_gateway();
            let connector = CloudConnector::with_config(config)
                .expect("cloud connector")
                .with_device_gateway()
                .with_exact_numeric_receipts()
                .with_proof_signer(signer);
            // Tight concurrency budget (max 2 in-flight) + bounded read retries enabled
            // to prove cancellation releases permits and stale/conflict codes never auto-retry.
            let budget = ResourceBudget::v1()
                .with_http_pool_limits(2, 0, Duration::from_secs(5))
                .with_read_retry_policy(ReadRetryPolicy::bounded());

            // Step 1: Serial baseline reads on Cloud for Ref A and Ref B.
            let serial_start = Instant::now();
            let (serial_a, serial_a_reqs) =
                read_cloud_serial_oracle(&connector, REV_A, budget).await;
            let (serial_b, serial_b_reqs) =
                read_cloud_serial_oracle(&connector, REV_B, budget).await;
            let serial_elapsed = serial_start.elapsed();
            let serial_bytes = state.total_response_bytes.load(Ordering::Acquire);
            assert_eq!(serial_a.len(), 6);
            assert_eq!(serial_b.len(), 6);
            assert_eq!(serial_a_reqs, 3);
            assert_eq!(serial_b_reqs, 3);
            assert!(serial_bytes > 0);
            assert!(serial_a
                .iter()
                .all(|i| i.display_label == SHARED_DISPLAY_LABEL && i.revision == REV_A));
            assert!(serial_b
                .iter()
                .all(|i| i.display_label == SHARED_DISPLAY_LABEL && i.revision == REV_B));

            // Step 2: Interleave page 1 of Ref A and Ref B at generation 1.
            let mut meta_a1 = CloudResponseMetadata::default();
            let att_a1 = OperationAttempt::new("att-int-a-p1").unwrap();
            let p_a1 = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:acme/repo:dactyl",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": REV_A,
                        "page": 1,
                        "expected_generation": 1
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &att_a1,
                    &mut meta_a1,
                )
                .await
                .expect("interleaved ref A page 1");
            assert_eq!(parse_items(&p_a1), serial_a[0..2]);

            let mut meta_b1 = CloudResponseMetadata::default();
            let att_b1 = OperationAttempt::new("att-int-b-p1").unwrap();
            let p_b1 = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:acme/repo:dactyl",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": REV_B,
                        "page": 1,
                        "expected_generation": 1
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &att_b1,
                    &mut meta_b1,
                )
                .await
                .expect("interleaved ref B page 1");
            assert_eq!(parse_items(&p_b1), serial_b[0..2]);

            // Arm delay on Ref A page 2 and hold on Ref B page 2, dispatch concurrently,
            // cancel Ref B mid-flight, and verify Ref A completes cleanly with exact REV_A items.
            state.delay_ref_a_page_2_once.store(true, Ordering::Release);
            state
                .hold_ref_b_page_2_for_cancel
                .store(true, Ordering::Release);

            let mut meta_a2 = CloudResponseMetadata::default();
            let att_a2 = OperationAttempt::new("att-int-a-p2-delayed").unwrap();
            let fut_a2 = connector.control_request_with_attempt_async(
                "dactyl_ref_page_read_v1",
                &json!({
                    "repo_scope": "org:acme/repo:dactyl",
                    "display_label": SHARED_DISPLAY_LABEL,
                    "immutable_revision": REV_A,
                    "page": 2,
                    "expected_generation": 1
                }),
                Some("dpc_at_paired_168"),
                None,
                OperationKind::Read,
                budget,
                &att_a2,
                &mut meta_a2,
            );

            let mut meta_b2 = CloudResponseMetadata::default();
            let att_b2 = OperationAttempt::new("att-int-b-p2-cancel").unwrap();
            let fut_b2 = connector.control_request_with_attempt_async(
                "dactyl_ref_page_read_v1",
                &json!({
                    "repo_scope": "org:acme/repo:dactyl",
                    "display_label": SHARED_DISPLAY_LABEL,
                    "immutable_revision": REV_B,
                    "page": 2,
                    "expected_generation": 1
                }),
                Some("dpc_at_paired_168"),
                None,
                OperationKind::Read,
                budget,
                &att_b2,
                &mut meta_b2,
            );

            let arrived_notify = Arc::clone(&state.ref_b_page_2_arrived);
            let cancel_b2 = async move {
                tokio::pin!(fut_b2);
                // Cancel Ref B once the request is confirmed in-flight on the server (or after 40ms).
                tokio::select! {
                    res = &mut fut_b2 => panic!("held Ref B page 2 should have been cancelled, got {res:?}"),
                    _ = async {
                        let _ = tokio::time::timeout(Duration::from_millis(60), arrived_notify.notified()).await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    } => {
                        // Dropping fut_b2 cancels the in-flight request and releases its HTTP pool permit.
                        "cancelled_partial"
                    }
                }
            };

            let (a2_res, b2_state) = tokio::join!(fut_a2, cancel_b2);
            assert_eq!(b2_state, "cancelled_partial");
            let p_a2 = a2_res.expect("delayed Ref A page 2 should succeed");
            assert_eq!(parse_items(&p_a2), serial_a[2..4]);

            // Step 3: Change observation generation (1 -> 2) BEFORE resuming!
            state.generation.store(2, Ordering::Release);

            // Resuming Ref A with its gen=1 cursor under gen=2 MUST fail closed
            // with generation_mismatch, zero auto-retry, and InspectAndDecide.
            let stale_before = state.stale_attempt_requests.load(Ordering::Acquire);
            let mut meta_a3 = CloudResponseMetadata::default();
            let att_a3 = OperationAttempt::new("att-int-a-p3-stale").unwrap();
            let stale_err = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:acme/repo:dactyl",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": REV_A,
                        "page": 3,
                        "expected_generation": 1
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &att_a3,
                    &mut meta_a3,
                )
                .await
                .unwrap_err();
            assert_eq!(stale_err.adapter_kind(), Some(AdapterErrorKind::Conflict));
            assert_eq!(stale_err.adapter_code(), Some("generation_mismatch"));
            let stale_disp = stale_err.operational_disposition_with_context(
                OperationKind::Read,
                Some(&att_a3),
                Some(&meta_a3),
            );
            assert_eq!(stale_disp.action(), OperationalAction::InspectAndDecide);
            assert_eq!(
                stale_disp.outcome_class(),
                ServiceOutcomeClass::StaleStateRequiresFreshRead
            );
            assert_eq!(
                state.stale_attempt_requests.load(Ordering::Acquire) - stale_before,
                1,
                "generation_mismatch must never auto-retry under ReadRetryPolicy::bounded()"
            );

            // Negative controls: cross-scope cursor, missing base, and delayed/reordered
            // wrong-stream receipt page all fail closed with exact typed errors.
            let mut meta_scope = CloudResponseMetadata::default();
            let att_scope = OperationAttempt::new("att-cross-scope").unwrap();
            let scope_err = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:other/repo:foreign",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": REV_A,
                        "page": 1,
                        "expected_generation": 2
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &att_scope,
                    &mut meta_scope,
                )
                .await
                .unwrap_err();
            assert_eq!(
                scope_err.adapter_kind(),
                Some(AdapterErrorKind::Authorization)
            );
            assert_eq!(scope_err.adapter_code(), Some("cursor_scope_mismatch"));

            let mut meta_base = CloudResponseMetadata::default();
            let att_base = OperationAttempt::new("att-missing-base").unwrap();
            let base_err = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:acme/repo:dactyl",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": "0000000000000000000000000000000000000000",
                        "page": 1,
                        "expected_generation": 2
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &att_base,
                    &mut meta_base,
                )
                .await
                .unwrap_err();
            assert_eq!(base_err.adapter_kind(), Some(AdapterErrorKind::Conflict));
            assert_eq!(base_err.adapter_code(), Some("projection_base_missing"));

            // Delayed/reordered receipt page from Ref B returned on Ref A cursor fails closed.
            let cursor_a = ReceiptCursor::start("org:acme/repo:dactyl/ref-a");
            let mut meta_reordered = CloudResponseMetadata::default();
            let reordered_err = connector
                .stream_action_receipts_async(
                    &cursor_a,
                    Some("dpc_at_paired_168"),
                    None,
                    budget,
                    &mut meta_reordered,
                )
                .await
                .unwrap_err();
            assert_eq!(
                reordered_err.adapter_kind(),
                Some(AdapterErrorKind::Conflict)
            );
            assert_eq!(
                reordered_err.adapter_code(),
                Some("receipt_cursor_mismatch")
            );

            // Step 4: Fresh restart reads pinned to REV_A and REV_B under gen=2 match
            // serial baseline identically (also proving Ref B's cancellation did NOT leak
            // any HTTP pool permit under max_in_flight == 2).
            let (restarted_a, restarted_b) = tokio::join!(
                read_cloud_serial_oracle(&connector, REV_A, budget),
                read_cloud_serial_oracle(&connector, REV_B, budget),
            );
            assert_eq!(restarted_a.0, serial_a);
            assert_eq!(restarted_b.0, serial_b);
            assert_eq!(restarted_a.1, serial_a_reqs);
            assert_eq!(restarted_b.1, serial_b_reqs);

            // Step 5: Exact historical receipt readback + observation unit readback
            // preserve distinct REV_A vs REV_B identity despite shared display_label.
            let mut meta_rec = CloudResponseMetadata::default();
            let rec_a = connector
                .reconcile_action_receipt_async(
                    "org:acme/repo:dactyl/ref-a",
                    "cloud-hist-a-1",
                    "att-cloud-cloud-hist-a-1",
                    Some(&receipt_env_a.request_digest),
                    Some("dpc_at_paired_168"),
                    None,
                    budget,
                    &mut meta_rec,
                )
                .await
                .expect("reconcile historical ref-a");
            assert!(matches!(
                rec_a,
                ActionReceiptReconciliation::Found(ref env)
                    if env.envelope_digest == receipt_env_a.envelope_digest
            ));

            let mut meta_stream_ok = CloudResponseMetadata::default();
            let stream_ok = connector
                .stream_action_receipts_async(
                    &cursor_a,
                    Some("dpc_at_paired_168"),
                    None,
                    budget,
                    &mut meta_stream_ok,
                )
                .await
                .expect("valid ref-a stream after reordered refusal");
            assert_eq!(stream_ok.items.len(), 1);
            assert_eq!(
                stream_ok.items[0].envelope_digest,
                receipt_env_a.envelope_digest
            );

            let mut meta_obs_a = CloudResponseMetadata::default();
            let obs_a = connector
                .read_observation_async(
                    "dactyl_observation_read_v1",
                    &ObservationReadQuery::Unit {
                        project_id: "org-acme/repo-dactyl".to_owned(),
                        organization_id: Some("org-acme".to_owned()),
                        schema_version: "obs.v1".to_owned(),
                        unit_kind: "reference_page".to_owned(),
                        commit_sha: REV_A.to_owned(),
                        unit_key: SHARED_DISPLAY_LABEL.to_owned(),
                    },
                    Some("dpc_at_paired_168"),
                    None,
                    budget,
                    &mut meta_obs_a,
                )
                .await
                .expect("read observation rev_a");
            let mut meta_obs_b = CloudResponseMetadata::default();
            let obs_b = connector
                .read_observation_async(
                    "dactyl_observation_read_v1",
                    &ObservationReadQuery::Unit {
                        project_id: "org-acme/repo-dactyl".to_owned(),
                        organization_id: Some("org-acme".to_owned()),
                        schema_version: "obs.v1".to_owned(),
                        unit_kind: "reference_page".to_owned(),
                        commit_sha: REV_B.to_owned(),
                        unit_key: SHARED_DISPLAY_LABEL.to_owned(),
                    },
                    Some("dpc_at_paired_168"),
                    None,
                    budget,
                    &mut meta_obs_b,
                )
                .await
                .expect("read observation rev_b");
            match (&obs_a, &obs_b) {
                (ObservationReadback::Unit(ua), ObservationReadback::Unit(ub)) => {
                    assert_eq!(ua.commit_sha, REV_A);
                    assert_eq!(ub.commit_sha, REV_B);
                    assert_eq!(ua.unit_key, SHARED_DISPLAY_LABEL);
                    assert_eq!(ub.unit_key, SHARED_DISPLAY_LABEL);
                    assert_ne!(ua.content_digest, ub.content_digest);
                }
                other => panic!("expected distinct Unit readbacks, got {other:?}"),
            }

            // Step 6: Revoked grant fails closed with Authorization / Stop / zero retries.
            state.revoked.store(true, Ordering::Release);
            let reqs_before_revoked = state.total_requests.load(Ordering::Acquire);
            let mut meta_revoked = CloudResponseMetadata::default();
            let att_revoked = OperationAttempt::new("att-revoked-168").unwrap();
            let rev_err = connector
                .control_request_with_attempt_async(
                    "dactyl_ref_page_read_v1",
                    &json!({
                        "repo_scope": "org:acme/repo:dactyl",
                        "display_label": SHARED_DISPLAY_LABEL,
                        "immutable_revision": REV_A,
                        "page": 1,
                        "expected_generation": 2
                    }),
                    Some("dpc_at_paired_168"),
                    None,
                    OperationKind::Read,
                    budget,
                    &att_revoked,
                    &mut meta_revoked,
                )
                .await
                .unwrap_err();
            assert_eq!(
                rev_err.adapter_kind(),
                Some(AdapterErrorKind::Authorization)
            );
            assert_eq!(rev_err.adapter_code(), Some("grant_revoked"));
            assert_eq!(
                rev_err.operational_disposition(OperationKind::Read).action(),
                OperationalAction::Stop
            );
            assert_eq!(
                state.total_requests.load(Ordering::Acquire) - reqs_before_revoked,
                1,
                "grant_revoked must never auto-retry"
            );
            assert!(serial_elapsed < Duration::from_secs(10));

            let _ = ActionReceiptAppendOutcome::Appended(receipt_env_a);
            let _ = ObservationPublishReceipt {
                version: OBSERVATION_TRANSPORT_CONTRACT_VERSION,
                status: ObservationPublishStatus::Published,
                project_id: "org-acme/repo-dactyl".to_owned(),
                schema_version: "obs.v1".to_owned(),
                unit_kind: "reference_page".to_owned(),
                commit_sha: REV_A.to_owned(),
                tree_sha: TREE_A.to_owned(),
                predecessor_sha: None,
                unit_key: SHARED_DISPLAY_LABEL.to_owned(),
                content_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
                payload_bytes: 2,
                attempt_id: "att-unused".to_owned(),
                request_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
                receipt_id: None,
                recorded_at: None,
            };
            server_task.abort();
        });

        #[cfg(feature = "sqlite")]
        {
            let (p, before) = sqlite_guard_path;
            let after = std::fs::read(&p).expect("read sentinel after");
            assert_eq!(
                before, after,
                "Cloud paired-reference refusals and cancellations must never touch local SQLite"
            );
            let _ = std::fs::remove_file(&p);
        }
    }
}
