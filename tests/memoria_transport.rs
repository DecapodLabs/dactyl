//! Unconditional unit tests and loopback wire qualification suite for
//! DecapodLabs/dactyl#210 (Memoria S3-style object, append-only ledger,
//! sealed archive, CAS-ref, and indexed-record transport).

use dactyl_db::{
    classify_memoria_commit_error, compute_memoria_ledger_entry_sha256, memoria_base64_decode,
    memoria_base64_encode, memoria_sha256_hex, validate_hex64, validate_memoria_archive_id,
    validate_memoria_ledger_name, validate_memoria_object_key, validate_memoria_ref_name,
    AdapterErrorKind, CloudResponseMetadata, DactylError, LogicalConnector, MemoriaArchiveFormat,
    MemoriaArchiveRecord, MemoriaArchiveSealRequest, MemoriaCommitDisposition,
    MemoriaCommitReconciliation, MemoriaCommitRequest, MemoriaCommitResponse, MemoriaEdgeQuery,
    MemoriaEdgeRecord, MemoriaLedgerAppendRequest, MemoriaLedgerEntry, MemoriaLedgerPage,
    MemoriaLedgerReadQuery, MemoriaObject, MemoriaObjectHead, MemoriaObjectKind,
    MemoriaObjectListQuery, MemoriaReadRequest, MemoriaReadResponse, MemoriaRecordIndexRow,
    MemoriaRecordQuery, MemoriaRefCasOp, MemoriaRefState, MemoriaTransportConfig, MutationOutcome,
    OperationAttempt, ResourceBudget, DEFAULT_MEMORIA_READ_RPC, DEFAULT_MEMORIA_WRITE_RPC,
    MAX_MEMORIA_ARCHIVE_CHUNKS, MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT,
    MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT, MAX_MEMORIA_LEDGER_PAYLOAD_BYTES,
    MAX_MEMORIA_LIST_LIMIT, MAX_MEMORIA_METADATA_BYTES, MAX_MEMORIA_OBJECTS_PER_COMMIT,
    MAX_MEMORIA_OBJECT_BYTES, MAX_MEMORIA_REF_OPS_PER_COMMIT, MEMORIA_LEDGER_GENESIS_SHA256,
    MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION, MEMORIA_OBJECT_STORE_CONTRACT_VERSION,
};
use serde_json::{json, Value};

#[test]
fn wire_220_archive_bounds_are_canonical_in_both_directions() {
    let canonical = json!({
        "archive_id": "sealed", "archive_format": "mmba0002",
        "manifest_object_key": "sealed/manifest", "chunk_keys": ["sealed/0"],
        "archive_sha256": MEMORIA_LEDGER_GENESIS_SHA256, "record_count": 1,
        "total_bytes": 7, "min_record_id": "00000000000000000000000000000001",
        "max_record_id": "ffffffffffffffffffffffffffffffff"
    });
    let verify = |value: Value, valid| {
        let seal: MemoriaArchiveSealRequest = serde_json::from_value(value.clone()).unwrap();
        let record: MemoriaArchiveRecord = serde_json::from_value(value).unwrap();
        assert_eq!(seal.validate().is_ok(), valid, "request {seal:?}");
        assert_eq!(record.validate().is_ok(), valid, "response {record:?}");
    };
    verify(canonical.clone(), true);
    for (key, value) in [
        ("chunk_keys", json!([])),
        ("chunk_keys", json!(["sealed/0", "sealed/0"])),
        ("min_record_id", json!("1")),
        ("max_record_id", json!("F".repeat(32))),
        ("max_record_id", json!("0".repeat(32))),
        ("min_record_id", json!("g".repeat(32))),
    ] {
        let mut broken = canonical.clone();
        broken[key] = value;
        verify(broken, false);
    }
}

#[test]
fn pure_rust_sha256_and_strict_rfc4648_base64_vectors_and_negative_controls() {
    // NIST FIPS 180-4 SHA-256 vectors.
    assert_eq!(
        memoria_sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        memoria_sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        memoria_sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // RFC 4648 section 10 test vectors.
    for (raw, encoded) in [
        (&b""[..], ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(memoria_base64_encode(raw), encoded);
        assert_eq!(memoria_base64_decode(encoded).unwrap(), raw);
    }

    // All 256 byte values round-trip faithfully.
    let all_bytes: Vec<u8> = (0u8..=255u8).collect();
    let encoded_all = memoria_base64_encode(&all_bytes);
    assert_eq!(memoria_base64_decode(&encoded_all).unwrap(), all_bytes);

    // Strict rejection of whitespace, URL-safe chars, invalid lengths, bad padding,
    // and non-canonical trailing pad bits.
    for invalid in [
        "Zg=",         // bad length
        "Zg",          // unpadded
        "Zm9v\n",      // newline
        " Zm9v",       // leading space
        "Zm9v ",       // trailing space
        "Zm-v",        // url-safe dash
        "Zm_v",        // url-safe underscore
        "====",        // all pad
        "Z===",        // invalid pad count
        "Zg==AAAA",    // padding before final block
        "Zm8=AAAA",    // padding before final block
        "Zh==",        // non-canonical trailing 4 bits (0x01)
        "Zm9=",        // non-canonical trailing 2 bits (0x01)
        "Zm9v\x00",    // NUL byte
        "Zm9\u{00e9}", // non-ASCII
    ] {
        assert!(
            memoria_base64_decode(invalid).is_err(),
            "expected strict base64 rejection for {invalid:?}"
        );
    }
}

#[test]
fn object_integrity_tamper_detection_and_redacted_debug() {
    let payload = b"glacier-v2-segment-binary-bytes\x00\xff\xfe";
    let obj = MemoriaObject::from_bytes(
        "glacier/v2/seg-0001.bin",
        MemoriaObjectKind::GlacierV2Segment,
        payload,
    )
    .unwrap()
    .with_metadata(json!({ "segment": 1 }));
    obj.validate().unwrap();
    assert_eq!(obj.decode_verified_bytes().unwrap(), payload);

    // Debug must redact raw payload bytes.
    let dbg = format!("{obj:?}");
    assert!(!dbg.contains(&obj.data_b64));
    assert!(dbg.contains("[redacted]"));

    // Mutated base64 byte triggers fail-closed Corrupt/content_digest_mismatch.
    let mut tampered = obj.clone();
    let mut bad_bytes = payload.to_vec();
    bad_bytes[0] ^= 0x01;
    tampered.data_b64 = memoria_base64_encode(&bad_bytes);
    let err = tampered.decode_verified_bytes().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("content_digest_mismatch"));

    // Declared byte_len mismatch fails closed with Corrupt/content_digest_mismatch.
    let mut wrong_len = obj.clone();
    wrong_len.byte_len += 1;
    let err = wrong_len.decode_verified_bytes().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("content_digest_mismatch"));

    // Declared SHA-256 mismatch fails closed with Corrupt/content_digest_mismatch.
    let mut wrong_sha = obj.clone();
    wrong_sha.content_sha256 = MEMORIA_LEDGER_GENESIS_SHA256.to_owned();
    let err = wrong_sha.decode_verified_bytes().unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("content_digest_mismatch"));

    // Exceeding MAX_MEMORIA_OBJECT_BYTES fails closed locally with Quota/object_too_large.
    let too_big = vec![0xABu8; MAX_MEMORIA_OBJECT_BYTES + 1];
    let err = MemoriaObject::from_bytes("blobs/oversized.bin", MemoriaObjectKind::Raw, &too_big)
        .unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Quota));
    assert_eq!(err.adapter_code(), Some("object_too_large"));
}

#[test]
fn deterministic_ledger_hash_vectors_and_page_chain_verification() {
    let payload1 = br#"{"op":"append","note":1}"#;
    let payload2 = br#"{"op":"append","note":2}"#;
    let sha1 = memoria_sha256_hex(payload1);
    let sha2 = memoria_sha256_hex(payload2);

    // Deterministic formula pin:
    // sha256("memoria.ledger.v1\n{ledger_name}\n{seq}\n{prev}\n{kind}\n{payload_sha}")
    let expected_e1 = memoria_sha256_hex(
        format!(
            "memoria.ledger.v1\nmain/audit\n1\n{MEMORIA_LEDGER_GENESIS_SHA256}\nnote_commit\n{sha1}"
        )
        .as_bytes(),
    );
    let entry1_hash = compute_memoria_ledger_entry_sha256(
        "main/audit",
        1,
        MEMORIA_LEDGER_GENESIS_SHA256,
        "note_commit",
        &sha1,
    );
    assert_eq!(entry1_hash, expected_e1);
    assert_eq!(
        entry1_hash,
        "b6459bfc923fd003e85dc85724ff1c1ac02a624376f74204cbc0f18af39b7d4e"
    );

    let entry2_hash =
        compute_memoria_ledger_entry_sha256("main/audit", 2, &entry1_hash, "note_commit", &sha2);

    let entry1 = MemoriaLedgerEntry {
        ledger_name: "main/audit".to_owned(),
        seq: 1,
        idempotency_key: "idem-1".to_owned(),
        entry_kind: "note_commit".to_owned(),
        prev_entry_sha256: MEMORIA_LEDGER_GENESIS_SHA256.to_owned(),
        entry_sha256: entry1_hash.clone(),
        payload_sha256: sha1.clone(),
        byte_len: payload1.len(),
        payload_b64: Some(memoria_base64_encode(payload1)),
        payload_meta: Some(json!({ "seq_hint": 1 })),
        actor: Some("agent-1".to_owned()),
        created_at: Some("2026-12-25T10:00:00Z".to_owned()),
        outcome: Some("appended".to_owned()),
    };
    let entry2 = MemoriaLedgerEntry {
        ledger_name: "main/audit".to_owned(),
        seq: 2,
        idempotency_key: "idem-2".to_owned(),
        entry_kind: "note_commit".to_owned(),
        prev_entry_sha256: entry1_hash.clone(),
        entry_sha256: entry2_hash.clone(),
        payload_sha256: sha2.clone(),
        byte_len: payload2.len(),
        payload_b64: Some(memoria_base64_encode(payload2)),
        payload_meta: None,
        actor: Some("agent-1".to_owned()),
        created_at: Some("2026-12-25T10:00:01Z".to_owned()),
        outcome: Some("appended".to_owned()),
    };

    // Valid page verifies cleanly.
    let query = MemoriaLedgerReadQuery {
        ledger_name: "main/audit".to_owned(),
        after_seq: 0,
        expected_prev_sha256: Some(MEMORIA_LEDGER_GENESIS_SHA256.to_owned()),
        max_items: Some(10),
        max_bytes: Some(4096),
        include_payload: true,
    };
    query.validate().unwrap();

    let page = MemoriaLedgerPage {
        ledger_name: "main/audit".to_owned(),
        entries: vec![entry1.clone(), entry2.clone()],
        next_after_seq: 2,
        last_entry_sha256: Some(entry2_hash.clone()),
        truncated: false,
    };
    page.verify_against_query(&query).unwrap();

    // Gap rejection: seq 1 -> seq 3.
    let mut gapped = page.clone();
    gapped.entries[1].seq = 3;
    gapped.next_after_seq = 3;
    assert_eq!(
        gapped
            .verify_against_query(&query)
            .unwrap_err()
            .adapter_code(),
        Some("ledger_chain_mismatch")
    );

    // Tampered predecessor link rejection.
    let mut broken_chain = page.clone();
    broken_chain.entries[1].prev_entry_sha256 = MEMORIA_LEDGER_GENESIS_SHA256.to_owned();
    assert_eq!(
        broken_chain
            .verify_against_query(&query)
            .unwrap_err()
            .adapter_code(),
        Some("ledger_chain_mismatch")
    );

    // Tampered payload byte rejection.
    let mut tampered_payload = page.clone();
    tampered_payload.entries[0].payload_b64 =
        Some(memoria_base64_encode(br#"{"op":"tamper","note":9}"#));
    let err = tampered_payload.verify_against_query(&query).unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("content_digest_mismatch"));

    // Omitted payload when include_payload=true fails closed.
    let mut missing_payload = page.clone();
    missing_payload.entries[0].payload_b64 = None;
    assert_eq!(
        missing_payload
            .verify_against_query(&query)
            .unwrap_err()
            .adapter_code(),
        Some("ledger_chain_mismatch")
    );

    // Tampered last_entry_sha256 anchor fails closed.
    let mut bad_anchor = page;
    bad_anchor.last_entry_sha256 = Some(entry1_hash);
    assert_eq!(
        bad_anchor
            .verify_against_query(&query)
            .unwrap_err()
            .adapter_code(),
        Some("ledger_chain_mismatch")
    );
}

#[test]
fn validators_commit_bounds_config_and_error_classification() {
    // Config defaults and validation.
    let cfg = MemoriaTransportConfig::default();
    assert_eq!(cfg.write_rpc, DEFAULT_MEMORIA_WRITE_RPC);
    assert_eq!(cfg.read_rpc, DEFAULT_MEMORIA_READ_RPC);
    assert_eq!(cfg.schema_version, MEMORIA_OBJECT_STORE_CONTRACT_VERSION);
    cfg.validate().unwrap();
    assert!(cfg
        .clone()
        .with_schema_version(MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION)
        .validate()
        .is_ok());
    assert!(cfg
        .clone()
        .with_schema_version("memoria.unknown.v99")
        .validate()
        .is_err());
    assert!(cfg.with_write_rpc("Bad-RPC!").validate().is_err());

    // Key/ref/ledger/archive/hex64 validators.
    validate_memoria_object_key("glacier/v2/seg_01.bin").unwrap();
    for bad in [
        "",
        "/leading",
        "trailing/",
        "a/../b",
        "a//b",
        "a\\b",
        "has space",
    ] {
        assert!(validate_memoria_object_key(bad).is_err(), "key {bad:?}");
    }
    validate_memoria_ref_name("refs/memoria/heads/main").unwrap();
    for bad in [
        "main",
        "refs/",
        "refs/a/",
        "refs/a..b",
        "refs/a@{1}",
        "refs/a.",
    ] {
        assert!(validate_memoria_ref_name(bad).is_err(), "ref {bad:?}");
    }
    validate_memoria_ledger_name("audit/main_v1:0").unwrap();
    for bad in ["", "/a", "a/", "a..b", "a//b", "a b"] {
        assert!(validate_memoria_ledger_name(bad).is_err(), "ledger {bad:?}");
    }
    validate_memoria_archive_id("arch-2026-12-25:001").unwrap();
    for bad in ["", "a/b", "a..b", "a b"] {
        assert!(validate_memoria_archive_id(bad).is_err(), "archive {bad:?}");
    }
    validate_hex64(MEMORIA_LEDGER_GENESIS_SHA256, "test").unwrap();
    assert!(validate_hex64(&"A".repeat(64), "test").is_err());
    assert!(validate_hex64(&"0".repeat(63), "test").is_err());

    // Empty commit fails local validation.
    let empty = MemoriaCommitRequest::new("org/repo", "att-empty");
    assert!(empty.validate().is_err());

    // Object count bound > MAX_MEMORIA_OBJECTS_PER_COMMIT fails with Quota/memoria_quota_exceeded.
    let mut too_many_objs = MemoriaCommitRequest::new("org/repo", "att-objs");
    for i in 0..=MAX_MEMORIA_OBJECTS_PER_COMMIT {
        too_many_objs.objects.push(
            MemoriaObject::from_bytes(format!("obj/{i}"), MemoriaObjectKind::Raw, b"x").unwrap(),
        );
    }
    assert_eq!(
        too_many_objs.validate().unwrap_err().adapter_code(),
        Some("memoria_quota_exceeded")
    );

    // Ref count bound > MAX_MEMORIA_REF_OPS_PER_COMMIT fails.
    let mut too_many_refs = MemoriaCommitRequest::new("org/repo", "att-refs");
    for i in 0..=MAX_MEMORIA_REF_OPS_PER_COMMIT {
        too_many_refs.ref_ops.push(MemoriaRefCasOp::update(
            format!("refs/heads/b{i}"),
            None,
            None,
            "oid-1",
        ));
    }
    assert_eq!(
        too_many_refs.validate().unwrap_err().adapter_code(),
        Some("memoria_quota_exceeded")
    );

    // Ledger append count bound > MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT fails.
    let mut too_many_ledgers = MemoriaCommitRequest::new("org/repo", "att-ledgers");
    for i in 0..=MAX_MEMORIA_LEDGER_APPENDS_PER_COMMIT {
        too_many_ledgers.ledger_appends.push(
            MemoriaLedgerAppendRequest::from_bytes(
                "audit",
                format!("k-{i}"),
                "evt",
                None,
                b"ok",
                None,
            )
            .unwrap(),
        );
    }
    assert_eq!(
        too_many_ledgers.validate().unwrap_err().adapter_code(),
        Some("memoria_quota_exceeded")
    );

    // Ledger payload > MAX_MEMORIA_LEDGER_PAYLOAD_BYTES fails with Quota/object_too_large.
    let big_ledger = vec![0x11u8; MAX_MEMORIA_LEDGER_PAYLOAD_BYTES + 1];
    assert_eq!(
        MemoriaLedgerAppendRequest::from_bytes("audit", "k-big", "evt", None, &big_ledger, None)
            .unwrap_err()
            .adapter_code(),
        Some("object_too_large")
    );

    // Archive seal count > MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT and chunk count > MAX_MEMORIA_ARCHIVE_CHUNKS fail.
    let mut too_many_archives = MemoriaCommitRequest::new("org/repo", "att-arch");
    for i in 0..=MAX_MEMORIA_ARCHIVE_SEALS_PER_COMMIT {
        too_many_archives
            .archive_seals
            .push(MemoriaArchiveSealRequest {
                archive_id: format!("arch-{i}"),
                archive_format: MemoriaArchiveFormat::Mmba0002,
                manifest_object_key: format!("archives/arch-{i}/manifest.json"),
                ledger_object_key: None,
                chunk_keys: vec![format!("archives/arch-{i}/chunk")],
                archive_sha256: MEMORIA_LEDGER_GENESIS_SHA256.to_owned(),
                ledger_sha256: None,
                record_count: 1,
                total_bytes: 10,
                min_record_id: None,
                max_record_id: None,
                metadata: None,
            });
    }
    assert_eq!(
        too_many_archives.validate().unwrap_err().adapter_code(),
        Some("memoria_quota_exceeded")
    );

    let too_many_chunks = MemoriaArchiveSealRequest {
        archive_id: "arch-chunks".to_owned(),
        archive_format: MemoriaArchiveFormat::TarGz,
        manifest_object_key: "archives/manifest.json".to_owned(),
        ledger_object_key: None,
        chunk_keys: (0..=MAX_MEMORIA_ARCHIVE_CHUNKS)
            .map(|i| format!("archives/chunk-{i}.bin"))
            .collect(),
        archive_sha256: MEMORIA_LEDGER_GENESIS_SHA256.to_owned(),
        ledger_sha256: None,
        record_count: 1,
        total_bytes: 10,
        min_record_id: None,
        max_record_id: None,
        metadata: None,
    };
    assert_eq!(
        too_many_chunks.validate().unwrap_err().adapter_code(),
        Some("object_too_large")
    );

    // Metadata > MAX_MEMORIA_METADATA_BYTES fails.
    let big_meta_obj = MemoriaObject::from_bytes("obj/meta", MemoriaObjectKind::Raw, b"hi")
        .unwrap()
        .with_metadata(json!({ "pad": "x".repeat(MAX_MEMORIA_METADATA_BYTES + 8) }));
    assert_eq!(
        big_meta_obj.validate().unwrap_err().adapter_code(),
        Some("object_too_large")
    );

    // List limit > MAX_MEMORIA_LIST_LIMIT fails.
    let bad_list = MemoriaObjectListQuery {
        limit: Some(MAX_MEMORIA_LIST_LIMIT + 1),
        ..MemoriaObjectListQuery::default()
    };
    assert!(bad_list.validate().is_err());

    // Request digest determinism and control body native compatibility aliases.
    let mut commit = MemoriaCommitRequest::new("org/repo", "att-det-1");
    commit.actor = Some("agent-a".to_owned());
    commit.objects.push(
        MemoriaObject::from_bytes("blobs/a", MemoriaObjectKind::OverflowBlob, b"hello").unwrap(),
    );
    commit.ref_ops.push(MemoriaRefCasOp::update(
        "refs/memoria/main",
        Some("oid-0".to_owned()),
        Some(1),
        "oid-1",
    ));
    let digest1 = commit.request_digest().unwrap();
    let digest2 = commit.request_digest().unwrap();
    assert_eq!(digest1, digest2);
    assert!(digest1.starts_with("sha256:"));
    let body = commit.to_control_body();
    assert_eq!(body["project_id"], "org/repo");
    assert_eq!(body["repository_scope"], "org/repo");
    assert_eq!(body["ref_ops"][0]["expected_target_oid"], "oid-0");
    assert_eq!(body["ref_ops"][0]["new_target_oid"], "oid-1");
    // Canonical control body deserializes cleanly back into MemoriaCommitRequest.
    let roundtrip: MemoriaCommitRequest = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(roundtrip.ref_ops, commit.ref_ops);

    // Native compat schema emits expected_oid/new_oid and also round-trips cleanly.
    let mut native_commit = commit.clone();
    native_commit.schema_version = MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION.to_owned();
    let native_body: Value = native_commit.to_control_body();
    assert_eq!(native_body["ref_ops"][0]["expected_oid"], "oid-0");
    assert_eq!(native_body["ref_ops"][0]["new_oid"], "oid-1");
    let native_rt: MemoriaCommitRequest = serde_json::from_value(native_body).unwrap();
    assert_eq!(native_rt.ref_ops, commit.ref_ops);

    // Exercise unconditional validation on archive record, index row/query, and edge record/query.
    let archive_rec = MemoriaArchiveRecord {
        archive_id: "arch-val-1".to_owned(),
        archive_format: MemoriaArchiveFormat::SnapshotV1,
        manifest_object_key: "archives/v1/manifest.json".to_owned(),
        ledger_object_key: None,
        chunk_keys: vec!["archives/v1/chunk-0.bin".to_owned()],
        archive_sha256: MEMORIA_LEDGER_GENESIS_SHA256.to_owned(),
        ledger_sha256: None,
        record_count: 1,
        total_bytes: 16,
        min_record_id: None,
        max_record_id: None,
        metadata: None,
        sealed_by: None,
        sealed_at: None,
        outcome: None,
    };
    archive_rec.validate().unwrap();
    let idx_row = MemoriaRecordIndexRow {
        record_id: "000000000000000000000000000000aa".to_owned(),
        plane: "control_plane".to_owned(),
        sensitivity: Some(2),
        metadata_bits: 0,
        metadata_present: 0,
        status: "active".to_owned(),
        valid_from_unix: None,
        valid_until_unix: None,
        recorded_at_unix: 1,
        redacted: false,
        writer_id: "writer-1".to_owned(),
        entry_id: None,
        scope: None,
        merge_key: None,
        supersedes_id: None,
        object_key: "glacier/v2/seg.bin".to_owned(),
        block_idx: 0,
        overflow_sha256: None,
        title: "t".to_owned(),
        search_terms: vec![],
        labels: vec![],
    };
    idx_row.validate().unwrap();
    let rec_q = MemoriaRecordQuery {
        required_plane: Some("control_plane".to_owned()),
        max_sensitivity: Some(3),
        limit: Some(10),
        ..MemoriaRecordQuery::default()
    };
    rec_q.validate().unwrap();
    let edge = MemoriaEdgeRecord {
        src: 1,
        dst: 2,
        kind: "cites".to_owned(),
        version: 1,
        active: true,
        source_revision: String::new(),
        asserted_by: String::new(),
        evidence_ref: String::new(),
    };
    edge.validate().unwrap();
    let edge_q = MemoriaEdgeQuery {
        active_only: Some(true),
        src: Some(1),
        dst: None,
        kind: Some("cites".to_owned()),
        limit: Some(10),
    };
    edge_q.validate().unwrap();

    // Error classification covers Conflict, Denied, Unavailable, and Unknown cleanly.
    let attempt = OperationAttempt::new("att-cls")
        .unwrap()
        .with_request_digest(&digest1)
        .unwrap();
    for code in [
        "ref_cas_conflict",
        "object_already_exists",
        "archive_conflict",
        "ledger_idempotency_conflict",
    ] {
        let kind = if code == "ledger_idempotency_conflict" {
            AdapterErrorKind::IdempotencyConflict
        } else {
            AdapterErrorKind::Conflict
        };
        let err = DactylError::Adapter {
            kind,
            code: Some(code.to_owned()),
            message: "conflict".to_owned(),
        };
        assert!(matches!(
            classify_memoria_commit_error(&err, &attempt, None),
            MemoriaCommitDisposition::Conflict { code: ref c, .. } if c == code
        ));
    }
    for (kind, code) in [
        (AdapterErrorKind::Authorization, "authorization_denied"),
        (AdapterErrorKind::Quota, "object_too_large"),
        (AdapterErrorKind::Quota, "memoria_quota_exceeded"),
    ] {
        let err = DactylError::Adapter {
            kind,
            code: Some(code.to_owned()),
            message: "denied".to_owned(),
        };
        assert!(matches!(
            classify_memoria_commit_error(&err, &attempt, None),
            MemoriaCommitDisposition::Denied { code: ref c, .. } if c == code
        ));
    }
    let unavail = DactylError::Adapter {
        kind: AdapterErrorKind::Unavailable,
        code: Some("memoria_backend_unavailable".to_owned()),
        message: "local preflight: unavailable before dispatch".to_owned(),
    };
    assert!(matches!(
        classify_memoria_commit_error(&unavail, &attempt, None),
        MemoriaCommitDisposition::Unavailable { code: ref c, .. } if c == "memoria_backend_unavailable"
    ));
    let uncertain = DactylError::Adapter {
        kind: AdapterErrorKind::Timeout,
        code: Some("outcome_unknown".to_owned()),
        message: "remote post-send failure (commit outcome uncertain)".to_owned(),
    };
    assert!(matches!(
        classify_memoria_commit_error(&uncertain, &attempt, None),
        MemoriaCommitDisposition::Unknown { ref attempt_id, ref request_digest, .. }
            if attempt_id == "att-cls" && request_digest == &digest1
    ));

    // Read response rejects tampered objects automatically.
    let mut read_req = MemoriaReadRequest::new("org/repo");
    read_req.object_keys = vec!["blobs/a".to_owned()];
    read_req.validate().unwrap();
    let bad_read_raw = json!({
        "ok": true,
        "schema_version": MEMORIA_OBJECT_STORE_CONTRACT_VERSION,
        "objects": [{
            "object_key": "blobs/a",
            "content_sha256": memoria_sha256_hex(b"hello"),
            "object_kind": "overflow_blob",
            "byte_len": 5,
            "data_b64": memoria_base64_encode(b"hellX"),
        }]
    });
    let err = MemoriaReadResponse::from_control_response(&bad_read_raw, &read_req).unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("content_digest_mismatch"));

    // Commit response detects native cas_conflict=true cleanly.
    let cas_raw = json!({
        "ok": false,
        "schema_version": MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION,
        "cas_conflict": true,
        "detail": "MEMORIA_CAS_CONFLICT"
    });
    let cas_err = MemoriaCommitResponse::from_control_response(&cas_raw).unwrap_err();
    assert_eq!(cas_err.adapter_kind(), Some(AdapterErrorKind::Conflict));
    assert_eq!(cas_err.adapter_code(), Some("ref_cas_conflict"));
}

#[test]
fn logical_connector_local_refuses_memoria_cloud_ops_fail_closed_zero_egress() {
    let local = LogicalConnector::local("/tmp/dactyl_memoria_local_unused_210.sqlite").unwrap();
    let mut commit = MemoriaCommitRequest::new("org/repo", "att-local-1");
    commit
        .objects
        .push(MemoriaObject::from_bytes("blobs/x", MemoriaObjectKind::Raw, b"abc").unwrap());
    let attempt = OperationAttempt::new("att-local-1").unwrap();
    let mut read = MemoriaReadRequest::new("org/repo");
    read.object_keys = vec!["blobs/x".to_owned()];
    let mut meta = CloudResponseMetadata::default();

    let c_err = local
        .memoria_commit(
            DEFAULT_MEMORIA_WRITE_RPC,
            &commit,
            Some("tok"),
            None,
            &attempt,
            ResourceBudget::v1(),
            &mut meta,
        )
        .unwrap_err();
    assert_eq!(c_err.adapter_kind(), Some(AdapterErrorKind::Capability));
    assert_eq!(c_err.adapter_code(), Some("cloud_connector_required"));
    assert_eq!(c_err.mutation_outcome(), MutationOutcome::NotAttempted);

    let r_err = local
        .memoria_read(
            DEFAULT_MEMORIA_READ_RPC,
            &read,
            Some("tok"),
            None,
            ResourceBudget::v1(),
            &mut meta,
        )
        .unwrap_err();
    assert_eq!(r_err.adapter_kind(), Some(AdapterErrorKind::Capability));
    assert_eq!(r_err.adapter_code(), Some("cloud_connector_required"));

    let rec_err = local
        .memoria_reconcile_commit(
            DEFAULT_MEMORIA_READ_RPC,
            &commit,
            Some("tok"),
            None,
            ResourceBudget::v1(),
            &mut meta,
        )
        .unwrap_err();
    assert_eq!(rec_err.adapter_kind(), Some(AdapterErrorKind::Capability));
    assert_eq!(rec_err.adapter_code(), Some("cloud_connector_required"));
}

#[tokio::test]
async fn logical_connector_local_async_refuses_memoria_cloud_ops_fail_closed() {
    let local = LogicalConnector::local("/tmp/dactyl_memoria_local_async_210.sqlite").unwrap();
    let mut commit = MemoriaCommitRequest::new("org/repo", "att-local-async");
    commit
        .objects
        .push(MemoriaObject::from_bytes("blobs/x", MemoriaObjectKind::Raw, b"abc").unwrap());
    let attempt = OperationAttempt::new("att-local-async").unwrap();
    let mut read = MemoriaReadRequest::new("org/repo");
    read.object_keys = vec!["blobs/x".to_owned()];
    let mut meta = CloudResponseMetadata::default();

    assert_eq!(
        local
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &commit,
                Some("tok"),
                None,
                &attempt,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap_err()
            .adapter_code(),
        Some("cloud_connector_required")
    );
    assert_eq!(
        local
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &read,
                Some("tok"),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap_err()
            .adapter_code(),
        Some("cloud_connector_required")
    );
    assert_eq!(
        local
            .memoria_reconcile_commit_async(
                DEFAULT_MEMORIA_READ_RPC,
                &commit,
                Some("tok"),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap_err()
            .adapter_code(),
        Some("cloud_connector_required")
    );
}

#[test]
fn reconciliation_verification_distinguishes_committed_not_applied_diverged_and_uncertain() {
    let obj =
        MemoriaObject::from_bytes("blobs/r1", MemoriaObjectKind::OverflowBlob, b"data").unwrap();
    let mut commit = MemoriaCommitRequest::new("org/repo", "att-rec-1");
    commit.objects.push(obj.clone());
    commit.ref_ops.push(MemoriaRefCasOp::update(
        "refs/memoria/main",
        Some("oid-0".to_owned()),
        Some(1),
        "oid-1",
    ));

    let committed_read = MemoriaReadResponse {
        schema_version: MEMORIA_OBJECT_STORE_CONTRACT_VERSION.to_owned(),
        objects: vec![],
        heads: vec![MemoriaObjectHead {
            object_key: obj.object_key.clone(),
            content_sha256: obj.content_sha256.clone(),
            etag: Some(format!("\"{}\"", obj.content_sha256)),
            object_kind: obj.object_kind,
            byte_len: obj.byte_len as u64,
            content_type: obj.content_type.clone(),
            metadata: None,
            created_by: Some("agent".to_owned()),
            created_at: None,
        }],
        next_object_cursor: None,
        objects_truncated: false,
        refs: vec![MemoriaRefState {
            ref_name: "refs/memoria/main".to_owned(),
            target_oid: "oid-1".to_owned(),
            generation: 2,
        }],
        ledger_page: None,
        archives: vec![],
        next_archive_cursor: None,
        archives_truncated: false,
        records: vec![],
        edges: vec![],
    };
    assert!(matches!(
        MemoriaCommitReconciliation::verify_readback(&commit, committed_read),
        MemoriaCommitReconciliation::Committed(_)
    ));

    let not_applied_read = MemoriaReadResponse {
        schema_version: MEMORIA_OBJECT_STORE_CONTRACT_VERSION.to_owned(),
        objects: vec![],
        heads: vec![],
        next_object_cursor: None,
        objects_truncated: false,
        refs: vec![MemoriaRefState {
            ref_name: "refs/memoria/main".to_owned(),
            target_oid: "oid-0".to_owned(),
            generation: 1,
        }],
        ledger_page: None,
        archives: vec![],
        next_archive_cursor: None,
        archives_truncated: false,
        records: vec![],
        edges: vec![],
    };
    assert!(matches!(
        MemoriaCommitReconciliation::verify_readback(&commit, not_applied_read),
        MemoriaCommitReconciliation::NotApplied(_)
    ));

    let diverged_read = MemoriaReadResponse {
        schema_version: MEMORIA_OBJECT_STORE_CONTRACT_VERSION.to_owned(),
        objects: vec![],
        heads: vec![],
        next_object_cursor: None,
        objects_truncated: false,
        refs: vec![MemoriaRefState {
            ref_name: "refs/memoria/main".to_owned(),
            target_oid: "oid-other-writer".to_owned(),
            generation: 2,
        }],
        ledger_page: None,
        archives: vec![],
        next_archive_cursor: None,
        archives_truncated: false,
        records: vec![],
        edges: vec![],
    };
    assert!(matches!(
        MemoriaCommitReconciliation::verify_readback(&commit, diverged_read),
        MemoriaCommitReconciliation::Diverged { .. }
    ));
}

#[cfg(feature = "supabase")]
mod supabase_wire_qualification {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use dactyl_db::{
        CloudConnector, ReadRetryPolicy, RequestProof, RequestProofInput, RequestProofSigner,
        SupabaseRpcConfig,
    };
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const PUB_KEY: &str = "sb_publishable_memoria_210_fixture";
    const BEARER: &str = "dpc_at_memoria_210_session_token";

    #[derive(Clone)]
    struct StoredObject {
        object: MemoriaObject,
        etag: String,
        created_by: String,
    }

    #[derive(Default)]
    struct MockMemoriaState {
        commit_revision: u64,
        objects: BTreeMap<String, StoredObject>,
        refs: BTreeMap<String, MemoriaRefState>,
        ledgers: BTreeMap<String, Vec<MemoriaLedgerEntry>>,
        archives: BTreeMap<String, MemoriaArchiveRecord>,
        records: BTreeMap<String, MemoriaRecordIndexRow>,
        edges: BTreeMap<(i64, i64, String), MemoriaEdgeRecord>,
        commit_history: BTreeMap<String, (String, Value)>,
        // Fault injection switches.
        tamper_next_read_object: bool,
        tamper_next_read_ledger: bool,
        drop_after_commit_once: bool,
        drop_before_commit_once: bool,
        fail_reads_with_503: usize,
        fail_writes_with_503: usize,
        use_native_cas_200_envelope: bool,
        require_dpop_nonce: Option<String>,
        verified_dpop_proofs: Vec<Value>,
        write_calls: usize,
        read_calls: usize,
    }

    struct MockMemoriaServer {
        origin: String,
        state: Arc<Mutex<MockMemoriaState>>,
        stop: Arc<AtomicBool>,
    }

    impl Drop for MockMemoriaServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    struct WireBindingDpopSigner {
        counter: AtomicUsize,
        observed_nonces: Mutex<Vec<String>>,
    }

    impl WireBindingDpopSigner {
        fn new() -> Self {
            Self {
                counter: AtomicUsize::new(0),
                observed_nonces: Mutex::new(Vec::new()),
            }
        }
    }

    impl RequestProofSigner for WireBindingDpopSigner {
        fn sign_request(&self, input: &RequestProofInput<'_>) -> Result<RequestProof, DactylError> {
            let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let header = URL_SAFE_NO_PAD.encode(
                json!({ "typ": "dpop+jwt", "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "memoria-210-jwk" } })
                    .to_string(),
            );
            let mut claims = serde_json::Map::new();
            claims.insert("htm".to_owned(), Value::from(input.method()));
            claims.insert("htu".to_owned(), Value::from(input.canonical_url()));
            claims.insert("jti".to_owned(), Value::from(format!("jti-210-{n}")));
            if let Some(ath) = input.access_token_sha256() {
                claims.insert("ath".to_owned(), Value::from(ath));
            }
            if let Some(nonce) = input.nonce() {
                claims.insert("nonce".to_owned(), Value::from(nonce));
            }
            if let Some(integrity) = input.request_integrity() {
                claims.insert(
                    "decapod_req".to_owned(),
                    json!({
                        "version": integrity.version(),
                        "target_sha256": integrity.target_sha256(),
                        "body_sha256": integrity.body_sha256(),
                    }),
                );
            }
            let payload = URL_SAFE_NO_PAD.encode(Value::Object(claims).to_string());
            let sig = URL_SAFE_NO_PAD.encode(format!("sig-{n}"));
            RequestProof::dpop(format!("{header}.{payload}.{sig}"))
        }

        fn observe_nonce(&self, _canonical_url: &str, nonce: &str) {
            self.observed_nonces.lock().unwrap().push(nonce.to_owned());
        }
    }

    async fn read_http(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let (head, head_end, content_len) = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = String::from_utf8_lossy(&buf[..pos]).into_owned();
                let cl = h
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                break (h, pos + 4, cl);
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        while buf.len() < head_end + content_len {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let mut lines = head.lines();
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        let mut headers = HashMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        Some((
            method,
            path,
            headers,
            buf[head_end..head_end + content_len].to_vec(),
        ))
    }

    async fn write_http_json(
        stream: &mut tokio::net::TcpStream,
        status: u16,
        extra_headers: &str,
        body: &Value,
    ) {
        let bytes = serde_json::to_vec(body).unwrap();
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            413 => "Payload Too Large",
            422 => "Unprocessable Entity",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
    }

    fn verify_dpop_header(
        origin: &str,
        method: &str,
        path: &str,
        headers: &HashMap<String, String>,
        raw_body: &[u8],
        required_nonce: Option<&str>,
    ) -> Result<Option<Value>, (u16, String, Value)> {
        let Some(dpop_jwt) = headers.get("dpop") else {
            if required_nonce.is_some() {
                return Err((
                    401,
                    String::new(),
                    json!({ "error": { "code": "device_proof_required" } }),
                ));
            }
            return Ok(None);
        };
        let mut parts = dpop_jwt.split('.');
        let _h = parts.next().unwrap_or("");
        let p = parts.next().unwrap_or("");
        let claims_bytes = URL_SAFE_NO_PAD.decode(p).map_err(|_| {
            (
                401,
                String::new(),
                json!({ "error": { "code": "invalid_dpop_proof" } }),
            )
        })?;
        let claims: Value = serde_json::from_slice(&claims_bytes).map_err(|_| {
            (
                401,
                String::new(),
                json!({ "error": { "code": "invalid_dpop_proof" } }),
            )
        })?;

        let expected_url = format!("{origin}{path}");
        let expected_target_sha = URL_SAFE_NO_PAD.encode(Sha256::digest(expected_url.as_bytes()));
        let expected_body_sha = URL_SAFE_NO_PAD.encode(Sha256::digest(raw_body));
        let auth = headers.get("authorization").cloned().unwrap_or_default();
        let tok = auth
            .strip_prefix("DPoP ")
            .or_else(|| auth.strip_prefix("Bearer "))
            .unwrap_or("");
        let expected_ath = URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));

        if claims["htm"].as_str() != Some(method)
            || claims["htu"].as_str() != Some(expected_url.as_str())
            || claims["ath"].as_str() != Some(expected_ath.as_str())
            || claims["decapod_req"]["version"].as_u64() != Some(1)
            || claims["decapod_req"]["target_sha256"].as_str() != Some(expected_target_sha.as_str())
            || claims["decapod_req"]["body_sha256"].as_str() != Some(expected_body_sha.as_str())
        {
            return Err((
                401,
                String::new(),
                json!({ "error": { "code": "invalid_request_binding" } }),
            ));
        }

        if let Some(expected_nonce) = required_nonce {
            if claims["nonce"].as_str() != Some(expected_nonce) {
                let extra = format!(
                    "WWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\nDPoP-Nonce: {expected_nonce}\r\n"
                );
                return Err((401, extra, json!({ "error": { "code": "use_dpop_nonce" } })));
            }
        }
        Ok(Some(claims))
    }

    fn apply_write(
        st: &mut MockMemoriaState,
        req_val: &Value,
    ) -> Result<(u16, Value), (u16, Value)> {
        let req: MemoriaCommitRequest = serde_json::from_value(req_val.clone())
            .map_err(|_| (400, json!({ "error": { "code": "invalid_request" } })))?;
        let req_digest = req
            .request_digest()
            .map_err(|_| (400, json!({ "error": { "code": "invalid_request" } })))?;

        // Top-level idempotency check.
        if let Some((prev_digest, prev_resp)) = st.commit_history.get(&req.idempotency_key) {
            if prev_digest == &req_digest {
                let mut replay = prev_resp.clone();
                if let Some(obj) = replay.as_object_mut() {
                    obj.insert("outcome".to_owned(), Value::from("duplicate_idempotent"));
                    obj.insert("duplicate_idempotent".to_owned(), Value::from(true));
                }
                return Ok((200, replay));
            }
            return Err((
                409,
                json!({ "error": { "code": "ledger_idempotency_conflict" } }),
            ));
        }

        // Phase 1: Validate all CAS preconditions atomically before mutating.
        for op in &req.ref_ops {
            let cur = st.refs.get(&op.ref_name);
            let conflict = match op.op.as_str() {
                "update" => {
                    let oid_mismatch = match (&op.expected_target_oid, cur) {
                        (None, Some(_)) => true,
                        (Some(exp), None) => !exp.is_empty(),
                        (Some(exp), Some(state)) => state.target_oid != *exp,
                        (None, None) => false,
                    };
                    oid_mismatch
                        || op
                            .expected_generation
                            .is_some_and(|g| cur.is_none_or(|state| state.generation != g))
                }
                "delete" => match cur {
                    None => true,
                    Some(state) => {
                        op.expected_target_oid
                            .as_deref()
                            .is_some_and(|exp| state.target_oid != exp)
                            || op
                                .expected_generation
                                .is_some_and(|g| state.generation != g)
                    }
                },
                _ => return Err((400, json!({ "error": { "code": "invalid_request" } }))),
            };
            if conflict {
                if st.use_native_cas_200_envelope {
                    return Ok((
                        200,
                        json!({
                            "ok": false,
                            "schema_version": MEMORIA_NATIVE_COMPAT_SCHEMA_VERSION,
                            "cas_conflict": true,
                            "detail": "MEMORIA_CAS_CONFLICT"
                        }),
                    ));
                }
                return Err((409, json!({ "error": { "code": "ref_cas_conflict" } })));
            }
        }

        // Check if_none_match object preconditions.
        for obj in &req.objects {
            if obj.if_none_match.as_deref() == Some("*") && st.objects.contains_key(&obj.object_key)
            {
                return Err((409, json!({ "error": { "code": "object_already_exists" } })));
            }
        }

        // Check ledger preconditions (idempotency conflict or chain mismatch).
        for append in &req.ledger_appends {
            let entries = st.ledgers.get(&append.ledger_name);
            if let Some(list) = entries {
                if let Some(existing) = list
                    .iter()
                    .find(|e| e.idempotency_key == append.idempotency_key)
                {
                    if existing.payload_sha256 != append.payload_sha256
                        || existing.entry_kind != append.entry_kind
                    {
                        return Err((
                            409,
                            json!({ "error": { "code": "ledger_idempotency_conflict" } }),
                        ));
                    }
                    continue;
                }
            }
            let tip_sha = entries
                .and_then(|l| l.last())
                .map(|e| e.entry_sha256.as_str())
                .unwrap_or(MEMORIA_LEDGER_GENESIS_SHA256);
            if let Some(exp_prev) = append.expected_prev_sha256.as_deref() {
                if exp_prev != tip_sha {
                    return Err((409, json!({ "error": { "code": "ledger_chain_mismatch" } })));
                }
            }
        }

        // Check archive seal preconditions.
        for seal in &req.archive_seals {
            if let Some(existing) = st.archives.get(&seal.archive_id) {
                if existing.archive_sha256 != seal.archive_sha256
                    || existing.manifest_object_key != seal.manifest_object_key
                {
                    return Err((409, json!({ "error": { "code": "archive_conflict" } })));
                }
            }
        }

        // Phase 2: Apply mutations atomically.
        st.commit_revision += 1;
        let actor = req
            .actor
            .clone()
            .unwrap_or_else(|| "mock-principal".to_owned());

        let mut objects_written = 0u64;
        for obj in &req.objects {
            let _ = obj.decode_verified_bytes().map_err(|_| {
                (
                    422,
                    json!({ "error": { "code": "content_digest_mismatch" } }),
                )
            })?;
            let etag = format!("\"{}\"", obj.content_sha256);
            st.objects.insert(
                obj.object_key.clone(),
                StoredObject {
                    object: obj.clone(),
                    etag,
                    created_by: actor.clone(),
                },
            );
            objects_written += 1;
        }

        let mut out_refs = Vec::new();
        for op in &req.ref_ops {
            if op.op == "update" {
                let next_gen = st
                    .refs
                    .get(&op.ref_name)
                    .map(|r| r.generation + 1)
                    .unwrap_or(1);
                let state = MemoriaRefState {
                    ref_name: op.ref_name.clone(),
                    target_oid: op.new_target_oid.clone().unwrap(),
                    generation: next_gen,
                };
                st.refs.insert(op.ref_name.clone(), state.clone());
                out_refs.push(state);
            } else {
                st.refs.remove(&op.ref_name);
            }
        }

        let mut out_ledger = Vec::new();
        let mut all_ledger_duplicate = !req.ledger_appends.is_empty();
        for append in &req.ledger_appends {
            let list = st.ledgers.entry(append.ledger_name.clone()).or_default();
            if let Some(existing) = list
                .iter()
                .find(|e| e.idempotency_key == append.idempotency_key)
                .cloned()
            {
                let mut dup = existing;
                dup.outcome = Some("duplicate_idempotent".to_owned());
                out_ledger.push(dup);
                continue;
            }
            all_ledger_duplicate = false;
            let seq = (list.len() as u64) + 1;
            let prev_sha = list
                .last()
                .map(|e| e.entry_sha256.clone())
                .unwrap_or_else(|| MEMORIA_LEDGER_GENESIS_SHA256.to_owned());
            let entry_sha = compute_memoria_ledger_entry_sha256(
                &append.ledger_name,
                seq,
                &prev_sha,
                &append.entry_kind,
                &append.payload_sha256,
            );
            let entry = MemoriaLedgerEntry {
                ledger_name: append.ledger_name.clone(),
                seq,
                idempotency_key: append.idempotency_key.clone(),
                entry_kind: append.entry_kind.clone(),
                prev_entry_sha256: prev_sha,
                entry_sha256: entry_sha,
                payload_sha256: append.payload_sha256.clone(),
                byte_len: append.byte_len,
                payload_b64: Some(append.payload_b64.clone()),
                payload_meta: append.payload_meta.clone(),
                actor: Some(actor.clone()),
                created_at: Some("2026-12-25T10:12:00Z".to_owned()),
                outcome: Some("appended".to_owned()),
            };
            list.push(entry.clone());
            out_ledger.push(entry);
        }

        let mut out_archives = Vec::new();
        for seal in &req.archive_seals {
            if let Some(existing) = st.archives.get(&seal.archive_id).cloned() {
                out_archives.push(existing);
                continue;
            }
            let rec = MemoriaArchiveRecord {
                archive_id: seal.archive_id.clone(),
                archive_format: seal.archive_format,
                manifest_object_key: seal.manifest_object_key.clone(),
                ledger_object_key: seal.ledger_object_key.clone(),
                chunk_keys: seal.chunk_keys.clone(),
                archive_sha256: seal.archive_sha256.clone(),
                ledger_sha256: seal.ledger_sha256.clone(),
                record_count: seal.record_count,
                total_bytes: seal.total_bytes,
                min_record_id: seal.min_record_id.clone(),
                max_record_id: seal.max_record_id.clone(),
                metadata: seal.metadata.clone(),
                sealed_by: Some(actor.clone()),
                sealed_at: Some("2026-12-25T10:12:00Z".to_owned()),
                outcome: Some("sealed".to_owned()),
            };
            st.archives.insert(seal.archive_id.clone(), rec.clone());
            out_archives.push(rec);
        }

        let mut rows_upserted = 0u64;
        for row in &req.index_rows {
            st.records.insert(row.record_id.clone(), row.clone());
            rows_upserted += 1;
        }
        let mut edges_upserted = 0u64;
        for edge in &req.edges {
            st.edges
                .insert((edge.src, edge.dst, edge.kind.clone()), edge.clone());
            edges_upserted += 1;
        }

        let outcome_str =
            if all_ledger_duplicate && req.objects.is_empty() && req.ref_ops.is_empty() {
                "duplicate_idempotent"
            } else {
                "committed"
            };
        let resp = json!({
            "ok": true,
            "outcome": outcome_str,
            "schema_version": req.schema_version,
            "commit_revision": st.commit_revision,
            "objects_written": objects_written,
            "refs": out_refs,
            "ledger_entries": out_ledger,
            "archives_sealed": out_archives,
            "index_rows_upserted": rows_upserted,
            "edges_upserted": edges_upserted,
        });
        st.commit_history
            .insert(req.idempotency_key.clone(), (req_digest, resp.clone()));
        Ok((200, resp))
    }

    fn apply_read(st: &mut MockMemoriaState, req_val: &Value) -> (u16, Value) {
        let req: MemoriaReadRequest = match serde_json::from_value(req_val.clone()) {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": { "code": "invalid_request" } })),
        };

        let mut objects: Vec<MemoriaObject> = Vec::new();
        let mut heads: Vec<MemoriaObjectHead> = Vec::new();
        let mut next_object_cursor: Option<String> = None;
        let mut objects_truncated = false;

        for key in &req.object_keys {
            if let Some(stored) = st.objects.get(key) {
                objects.push(stored.object.clone());
            }
        }
        for sha in &req.object_sha256s {
            for stored in st.objects.values() {
                if &stored.object.content_sha256 == sha
                    && !objects
                        .iter()
                        .any(|o| o.object_key == stored.object.object_key)
                {
                    objects.push(stored.object.clone());
                }
            }
        }
        for key in &req.head_keys {
            if let Some(stored) = st.objects.get(key) {
                heads.push(MemoriaObjectHead {
                    object_key: stored.object.object_key.clone(),
                    content_sha256: stored.object.content_sha256.clone(),
                    etag: Some(stored.etag.clone()),
                    object_kind: stored.object.object_kind,
                    byte_len: stored.object.byte_len as u64,
                    content_type: stored.object.content_type.clone(),
                    metadata: stored.object.metadata.clone(),
                    created_by: Some(stored.created_by.clone()),
                    created_at: Some("2026-12-25T10:12:00Z".to_owned()),
                });
            }
        }
        if let Some(list) = &req.list_objects {
            let limit = list.limit.unwrap_or(100) as usize;
            let matched: Vec<&StoredObject> = st
                .objects
                .values()
                .filter(|s| {
                    list.prefix
                        .as_deref()
                        .is_none_or(|p| s.object.object_key.starts_with(p))
                        && list.object_kind.is_none_or(|k| s.object.object_kind == k)
                        && list
                            .cursor
                            .as_deref()
                            .is_none_or(|c| s.object.object_key.as_str() > c)
                })
                .collect();
            if matched.len() > limit {
                objects_truncated = true;
                next_object_cursor = Some(matched[limit - 1].object.object_key.clone());
            }
            for stored in matched.into_iter().take(limit) {
                heads.push(MemoriaObjectHead {
                    object_key: stored.object.object_key.clone(),
                    content_sha256: stored.object.content_sha256.clone(),
                    etag: Some(stored.etag.clone()),
                    object_kind: stored.object.object_kind,
                    byte_len: stored.object.byte_len as u64,
                    content_type: stored.object.content_type.clone(),
                    metadata: stored.object.metadata.clone(),
                    created_by: Some(stored.created_by.clone()),
                    created_at: Some("2026-12-25T10:12:00Z".to_owned()),
                });
                if list.include_data {
                    objects.push(stored.object.clone());
                }
            }
        }

        if st.tamper_next_read_object {
            st.tamper_next_read_object = false;
            if let Some(first) = objects.first_mut() {
                let mut raw = first.decode_verified_bytes().unwrap();
                if let Some(b) = raw.first_mut() {
                    *b ^= 0xFF;
                }
                first.data_b64 = memoria_base64_encode(&raw);
            }
        }

        let mut refs = Vec::new();
        for r in st.refs.values() {
            let exact = req.ref_names.iter().any(|n| n == &r.ref_name);
            let pfx = req.ref_prefixes.iter().any(|p| r.ref_name.starts_with(p));
            if exact || pfx {
                refs.push(r.clone());
            }
        }

        let ledger_page = req.ledger_query.as_ref().map(|q| {
            let all = st.ledgers.get(&q.ledger_name).cloned().unwrap_or_default();
            let filtered: Vec<MemoriaLedgerEntry> =
                all.into_iter().filter(|e| e.seq > q.after_seq).collect();
            let limit = q.max_items.unwrap_or(MAX_MEMORIA_LIST_LIMIT) as usize;
            let truncated = filtered.len() > limit;
            let mut entries: Vec<MemoriaLedgerEntry> = filtered
                .into_iter()
                .take(limit)
                .map(|mut e| {
                    if !q.include_payload {
                        e.payload_b64 = None;
                    }
                    e
                })
                .collect();
            if st.tamper_next_read_ledger {
                st.tamper_next_read_ledger = false;
                if let Some(e) = entries.first_mut() {
                    e.entry_sha256 = "f".repeat(64);
                }
            }
            let next_after_seq = entries.last().map(|e| e.seq).unwrap_or(q.after_seq);
            let last_entry_sha256 = entries
                .last()
                .map(|e| e.entry_sha256.clone())
                .or_else(|| q.expected_prev_sha256.clone());
            MemoriaLedgerPage {
                ledger_name: q.ledger_name.clone(),
                entries,
                next_after_seq,
                last_entry_sha256,
                truncated,
            }
        });

        let mut archives = Vec::new();
        let mut next_archive_cursor: Option<String> = None;
        let mut archives_truncated = false;
        for id in &req.archive_ids {
            if let Some(rec) = st.archives.get(id) {
                archives.push(rec.clone());
            }
        }
        if let Some(la) = &req.list_archives {
            let limit = la.limit.unwrap_or(100) as usize;
            let matched: Vec<&MemoriaArchiveRecord> = st
                .archives
                .values()
                .filter(|a| {
                    la.prefix
                        .as_deref()
                        .is_none_or(|p| a.archive_id.starts_with(p))
                        && la.archive_format.is_none_or(|f| a.archive_format == f)
                        && la
                            .cursor
                            .as_deref()
                            .is_none_or(|c| a.archive_id.as_str() > c)
                })
                .collect();
            if matched.len() > limit {
                archives_truncated = true;
                next_archive_cursor = Some(matched[limit - 1].archive_id.clone());
            }
            for rec in matched.into_iter().take(limit) {
                archives.push(rec.clone());
            }
        }

        let mut records = Vec::new();
        if let Some(rq) = &req.record_query {
            for rec in st.records.values() {
                if (!rq.record_ids.is_empty() && !rq.record_ids.contains(&rec.record_id))
                    || rq.required_plane.as_deref().is_some_and(|p| rec.plane != p)
                    || rq
                        .max_sensitivity
                        .is_some_and(|m| rec.sensitivity.is_none_or(|s| s > m))
                {
                    continue;
                }
                records.push(rec.clone());
            }
        }

        let mut edges = Vec::new();
        if let Some(eq) = &req.edge_query {
            for e in st.edges.values() {
                if eq.src.is_some_and(|s| e.src != s)
                    || eq.dst.is_some_and(|d| e.dst != d)
                    || eq.kind.as_deref().is_some_and(|k| e.kind != k)
                    || (eq.active_only.unwrap_or(true) && !e.active)
                {
                    continue;
                }
                edges.push(e.clone());
            }
        }

        (
            200,
            json!({
                "ok": true,
                "schema_version": req.schema_version,
                "objects": objects,
                "heads": heads,
                "next_object_cursor": next_object_cursor,
                "objects_truncated": objects_truncated,
                "refs": refs,
                "ledger_page": ledger_page,
                "archives": archives,
                "next_archive_cursor": next_archive_cursor,
                "archives_truncated": archives_truncated,
                "records": records,
                "edges": edges,
            }),
        )
    }

    async fn start_mock_server() -> MockMemoriaServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(MockMemoriaState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let origin_bg = origin.clone();
        let state_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);

        tokio::spawn(async move {
            while !stop_bg.load(Ordering::SeqCst) {
                let accepted =
                    tokio::time::timeout(Duration::from_millis(25), listener.accept()).await;
                let Ok(Ok((mut stream, _))) = accepted else {
                    continue;
                };
                let origin_h = origin_bg.clone();
                let state_h = Arc::clone(&state_bg);
                tokio::spawn(async move {
                    let Some((method, path, headers, raw_body)) = read_http(&mut stream).await
                    else {
                        return;
                    };
                    let required_nonce = state_h.lock().unwrap().require_dpop_nonce.clone();
                    match verify_dpop_header(
                        &origin_h,
                        &method,
                        &path,
                        &headers,
                        &raw_body,
                        required_nonce.as_deref(),
                    ) {
                        Ok(Some(claims)) => {
                            state_h.lock().unwrap().verified_dpop_proofs.push(claims);
                        }
                        Ok(None) => {}
                        Err((status, extra, body)) => {
                            write_http_json(&mut stream, status, &extra, &body).await;
                            return;
                        }
                    }

                    let outer: Value = match serde_json::from_slice(&raw_body) {
                        Ok(v) => v,
                        Err(_) => {
                            write_http_json(
                                &mut stream,
                                400,
                                "",
                                &json!({ "error": { "code": "invalid_request" } }),
                            )
                            .await;
                            return;
                        }
                    };
                    let req = outer.get("request").cloned().unwrap_or(outer);

                    if path.ends_with(&format!("/rpc/{DEFAULT_MEMORIA_WRITE_RPC}")) {
                        let response_opt = {
                            let mut st = state_h.lock().unwrap();
                            st.write_calls += 1;
                            if st.fail_writes_with_503 > 0 {
                                st.fail_writes_with_503 -= 1;
                                Some((
                                    503,
                                    String::new(),
                                    json!({
                                        "error": {
                                            "code": "memoria_backend_unavailable",
                                            "recovery": {
                                                "version": 1,
                                                "classification": "recoverable_within_authority",
                                                "dispatch_phase": "pre_dispatch"
                                            }
                                        }
                                    }),
                                ))
                            } else if st.drop_before_commit_once {
                                st.drop_before_commit_once = false;
                                None
                            } else {
                                let res = apply_write(&mut st, &req);
                                if st.drop_after_commit_once {
                                    st.drop_after_commit_once = false;
                                    None
                                } else {
                                    match res {
                                        Ok((status, body)) | Err((status, body)) => {
                                            Some((status, String::new(), body))
                                        }
                                    }
                                }
                            }
                        };
                        if let Some((status, extra, body)) = response_opt {
                            write_http_json(&mut stream, status, &extra, &body).await;
                        }
                    } else if path.ends_with(&format!("/rpc/{DEFAULT_MEMORIA_READ_RPC}")) {
                        let (status, body) = {
                            let mut st = state_h.lock().unwrap();
                            st.read_calls += 1;
                            if st.fail_reads_with_503 > 0 {
                                st.fail_reads_with_503 -= 1;
                                (
                                    503,
                                    json!({ "error": { "code": "memoria_backend_unavailable" } }),
                                )
                            } else {
                                apply_read(&mut st, &req)
                            }
                        };
                        write_http_json(&mut stream, status, "", &body).await;
                    } else {
                        write_http_json(
                            &mut stream,
                            404,
                            "",
                            &json!({ "error": { "code": "unsupported_rpc" } }),
                        )
                        .await;
                    }
                });
            }
        });

        MockMemoriaServer {
            origin,
            state,
            stop,
        }
    }

    fn connector_for(origin: &str) -> LogicalConnector {
        LogicalConnector::cloud_with_config(SupabaseRpcConfig::v1(origin, PUB_KEY)).unwrap()
    }

    #[tokio::test]
    async fn wire_220_two_max_objects_stop_before_signing_or_network() {
        let srv = start_mock_server().await;
        let signer = Arc::new(WireBindingDpopSigner::new());
        let mut req = MemoriaCommitRequest::new("acme/repo", "att-220");
        for key in ["git/a", "git/b"] {
            req.objects.push(
                MemoriaObject::from_bytes(
                    key,
                    MemoriaObjectKind::Raw,
                    &vec![1; MAX_MEMORIA_OBJECT_BYTES],
                )
                .unwrap(),
            );
        }
        req.validate().unwrap();
        for gateway in [false, true] {
            let cloud = CloudConnector::with_config(
                SupabaseRpcConfig::v1(&srv.origin, PUB_KEY).with_strict_request_proof(),
            )
            .unwrap()
            .with_proof_signer(signer.clone());
            let cloud = if gateway {
                cloud.with_device_gateway()
            } else {
                cloud
            };
            let mut meta = CloudResponseMetadata::default();
            let outcome = cloud
                .memoria_commit_async(
                    DEFAULT_MEMORIA_WRITE_RPC,
                    &req,
                    Some(BEARER),
                    None,
                    &OperationAttempt::new("att-220").unwrap(),
                    ResourceBudget::v1(),
                    &mut meta,
                )
                .await
                .unwrap();
            assert_eq!(signer.counter.load(Ordering::SeqCst), 0);
            assert_eq!(srv.state.lock().unwrap().write_calls, 0);
            assert!(
                matches!(outcome, MemoriaCommitDisposition::Denied { ref code, .. } if code == "payload_too_large")
            );
            assert!(meta.provenance().is_some());
        }
    }

    #[tokio::test]
    async fn wire_220_serialized_envelope_obeys_the_tightest_budget() {
        let srv = start_mock_server().await;
        let signer = Arc::new(WireBindingDpopSigner::new());
        let mut read = MemoriaReadRequest::new("acme/repo");
        read.object_keys.push("git/absent".into());
        for gateway in [false, true] {
            let cloud = CloudConnector::with_config(
                SupabaseRpcConfig::v1(&srv.origin, PUB_KEY).with_strict_request_proof(),
            )
            .unwrap()
            .with_proof_signer(signer.clone());
            let cloud = if gateway {
                cloud.with_device_gateway()
            } else {
                cloud
            };
            let mut envelope = json!({"request": read.to_control_body()});
            if gateway {
                envelope["version"] = json!(dactyl_db::SUPABASE_RPC_CONTRACT_VERSION);
                envelope["function"] = json!(DEFAULT_MEMORIA_READ_RPC);
            }
            let size = serde_json::to_vec(&envelope).unwrap().len() as u64;
            for budget in [
                ResourceBudget::v1().with_max_control_request_bytes(size - 1),
                ResourceBudget::v1()
                    .with_max_control_request_bytes(size)
                    .with_max_wire_bytes(size - 1),
            ] {
                let mut meta = CloudResponseMetadata::default();
                let err = cloud
                    .memoria_read_async(
                        DEFAULT_MEMORIA_READ_RPC,
                        &read,
                        Some(BEARER),
                        None,
                        budget,
                        &mut meta,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err.adapter_code(), Some("payload_too_large"));
                assert_eq!(signer.counter.load(Ordering::SeqCst), 0);
                assert_eq!(srv.state.lock().unwrap().read_calls, 0);
            }
        }
        let cloud = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&srv.origin, PUB_KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer.clone());
        let size = serde_json::to_vec(&json!({"request": read.to_control_body()}))
            .unwrap()
            .len() as u64;
        let budget = ResourceBudget::v1().with_max_control_request_bytes(size);
        assert_eq!(
            budget.max_wire_bytes(),
            ResourceBudget::v1().max_wire_bytes()
        );
        let mut meta = CloudResponseMetadata::default();
        let response = cloud
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &read,
                Some(BEARER),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(response.objects.is_empty());
        assert_eq!(signer.counter.load(Ordering::SeqCst), 1);
        assert_eq!(srv.state.lock().unwrap().read_calls, 1);
    }

    #[tokio::test]
    async fn full_s3_put_head_list_get_tamper_rejection_and_if_none_match_conflict() {
        let srv = start_mock_server().await;
        let conn = connector_for(&srv.origin);
        let mut meta = CloudResponseMetadata::default();

        let seg1_bytes = b"glacier-segment-001-binary-payload";
        let seg2_bytes = b"glacier-segment-002-binary-payload";
        let mut commit = MemoriaCommitRequest::new("acme/memoria-repo", "att-s3-1");
        commit.actor = Some("agent-s3".to_owned());
        commit.objects.push(
            MemoriaObject::from_bytes(
                "glacier/v2/seg-001.bin",
                MemoriaObjectKind::GlacierV2Segment,
                seg1_bytes,
            )
            .unwrap()
            .with_if_none_match("*"),
        );
        commit.objects.push(
            MemoriaObject::from_bytes(
                "glacier/v2/seg-002.bin",
                MemoriaObjectKind::GlacierV2Segment,
                seg2_bytes,
            )
            .unwrap(),
        );
        let attempt = OperationAttempt::new("att-s3-1").unwrap();
        let disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &commit,
                Some(BEARER),
                None,
                &attempt,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        match disp {
            MemoriaCommitDisposition::Committed(resp) => {
                assert_eq!(resp.objects_written, 2);
                assert_eq!(resp.commit_revision, 1);
            }
            other => panic!("expected Committed, got {other:?}"),
        }

        // Duplicate key with if_none_match="*" under a new idempotency key triggers Conflict.
        let mut collide = MemoriaCommitRequest::new("acme/memoria-repo", "att-s3-collide");
        collide.objects.push(
            MemoriaObject::from_bytes(
                "glacier/v2/seg-001.bin",
                MemoriaObjectKind::GlacierV2Segment,
                b"replacement",
            )
            .unwrap()
            .with_if_none_match("*"),
        );
        let collide_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &collide,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-s3-collide").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            collide_disp,
            MemoriaCommitDisposition::Conflict { ref code, .. } if code == "object_already_exists"
        ));

        // HEAD + LIST with cursor pagination (limit 1 -> page 1 then page 2).
        let mut list_req = MemoriaReadRequest::new("acme/memoria-repo");
        list_req.list_objects = Some(MemoriaObjectListQuery {
            prefix: Some("glacier/v2/".to_owned()),
            object_kind: Some(MemoriaObjectKind::GlacierV2Segment),
            cursor: None,
            limit: Some(1),
            include_data: false,
        });
        let page1 = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &list_req,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert_eq!(page1.heads.len(), 1);
        assert_eq!(page1.heads[0].object_key, "glacier/v2/seg-001.bin");
        assert!(page1.objects_truncated);
        assert_eq!(
            page1.next_object_cursor.as_deref(),
            Some("glacier/v2/seg-001.bin")
        );

        list_req.list_objects.as_mut().unwrap().cursor = page1.next_object_cursor.clone();
        let page2 = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &list_req,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert_eq!(page2.heads.len(), 1);
        assert_eq!(page2.heads[0].object_key, "glacier/v2/seg-002.bin");
        assert!(!page2.objects_truncated);

        // GET by key + SHA-256 verifies exact bytes.
        let mut get_req = MemoriaReadRequest::new("acme/memoria-repo");
        get_req.object_keys = vec!["glacier/v2/seg-001.bin".to_owned()];
        get_req.object_sha256s = vec![memoria_sha256_hex(seg2_bytes)];
        let got = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &get_req,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert_eq!(got.objects.len(), 2);
        assert_eq!(got.objects[0].decode_verified_bytes().unwrap(), seg1_bytes);
        assert_eq!(got.objects[1].decode_verified_bytes().unwrap(), seg2_bytes);

        // Server tampers 1 byte in object response -> fail-closed Corrupt/content_digest_mismatch.
        srv.state.lock().unwrap().tamper_next_read_object = true;
        let err = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &get_req,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
        assert_eq!(err.adapter_code(), Some("content_digest_mismatch"));
    }

    #[tokio::test]
    async fn atomic_cas_refs_ledger_idempotency_chain_tamper_and_sealed_chunked_archive() {
        let srv = start_mock_server().await;
        let conn = connector_for(&srv.origin);
        let mut meta = CloudResponseMetadata::default();

        // 1. Atomic CAS ref creation + update + conflict (both 409 and native 200 cas_conflict).
        let mut create_ref = MemoriaCommitRequest::new("acme/memoria-repo", "att-ref-1");
        create_ref.ref_ops.push(MemoriaRefCasOp::update(
            "refs/memoria/heads/main",
            None,
            None,
            "oid-v1",
        ));
        let disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &create_ref,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ref-1").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        let resp = disp.response().expect("committed ref");
        assert_eq!(resp.refs[0].generation, 1);
        assert_eq!(resp.refs[0].target_oid, "oid-v1");

        // Stale CAS fails with Conflict (HTTP 409 ref_cas_conflict).
        let mut stale_cas = MemoriaCommitRequest::new("acme/memoria-repo", "att-ref-stale-1");
        stale_cas.ref_ops.push(MemoriaRefCasOp::update(
            "refs/memoria/heads/main",
            Some("oid-wrong".to_owned()),
            Some(1),
            "oid-v2",
        ));
        let stale_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &stale_cas,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ref-stale-1").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            stale_disp,
            MemoriaCommitDisposition::Conflict { ref code, .. } if code == "ref_cas_conflict"
        ));

        // Native 200 cas_conflict=true also classifies as Conflict.
        srv.state.lock().unwrap().use_native_cas_200_envelope = true;
        let mut stale_cas2 = MemoriaCommitRequest::new("acme/memoria-repo", "att-ref-stale-2");
        stale_cas2.ref_ops.push(MemoriaRefCasOp::update(
            "refs/memoria/heads/main",
            Some("oid-wrong".to_owned()),
            Some(1),
            "oid-v2",
        ));
        let stale_disp2 = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &stale_cas2,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ref-stale-2").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            stale_disp2,
            MemoriaCommitDisposition::Conflict { ref code, .. } if code == "ref_cas_conflict"
        ));
        srv.state.lock().unwrap().use_native_cas_200_envelope = false;

        // 2. Hash-chained ledger append + idempotent replay + conflict + chain tamper detection.
        let mut l1 = MemoriaCommitRequest::new("acme/memoria-repo", "att-ledger-1");
        l1.ledger_appends.push(
            MemoriaLedgerAppendRequest::from_bytes(
                "glacier/audit",
                "led-key-1",
                "seal",
                Some(MEMORIA_LEDGER_GENESIS_SHA256.to_owned()),
                b"entry-one-bytes",
                Some(json!({ "epoch": 1 })),
            )
            .unwrap(),
        );
        let l1_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &l1,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ledger-1").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        let l1_entry = match l1_disp {
            MemoriaCommitDisposition::Committed(r) => r.ledger_entries[0].clone(),
            other => panic!("expected Committed ledger 1, got {other:?}"),
        };
        assert_eq!(l1_entry.seq, 1);

        // Exact replay returns DuplicateIdempotent.
        let replay_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &l1,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ledger-1").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            replay_disp,
            MemoriaCommitDisposition::DuplicateIdempotent(_)
        ));

        // Mutated payload under same ledger idempotency key fails closed with Conflict.
        let mut l1_conflict = MemoriaCommitRequest::new("acme/memoria-repo", "att-ledger-1-bad");
        l1_conflict.ledger_appends.push(
            MemoriaLedgerAppendRequest::from_bytes(
                "glacier/audit",
                "led-key-1",
                "seal",
                None,
                b"DIFFERENT-PAYLOAD",
                None,
            )
            .unwrap(),
        );
        let conflict_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &l1_conflict,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ledger-1-bad").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            conflict_disp,
            MemoriaCommitDisposition::Conflict { ref code, .. }
                if code == "ledger_idempotency_conflict"
        ));

        // Append seq 2 chained to entry 1.
        let mut l2 = MemoriaCommitRequest::new("acme/memoria-repo", "att-ledger-2");
        l2.ledger_appends.push(
            MemoriaLedgerAppendRequest::from_bytes(
                "glacier/audit",
                "led-key-2",
                "seal",
                Some(l1_entry.entry_sha256.clone()),
                b"entry-two-bytes",
                None,
            )
            .unwrap(),
        );
        let l2_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &l2,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-ledger-2").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(l2_disp.is_confirmed());

        // Read back full ledger and verify chain integrity.
        let mut lread = MemoriaReadRequest::new("acme/memoria-repo");
        lread.ledger_query = Some(MemoriaLedgerReadQuery {
            ledger_name: "glacier/audit".to_owned(),
            after_seq: 0,
            expected_prev_sha256: Some(MEMORIA_LEDGER_GENESIS_SHA256.to_owned()),
            max_items: Some(10),
            max_bytes: Some(8192),
            include_payload: true,
        });
        let lread_resp = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &lread,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        let page = lread_resp.ledger_page.unwrap();
        assert_eq!(page.entries.len(), 2);
        assert_eq!(
            page.entries[0].decode_verified_payload().unwrap().unwrap(),
            b"entry-one-bytes"
        );
        assert_eq!(
            page.entries[1].decode_verified_payload().unwrap().unwrap(),
            b"entry-two-bytes"
        );

        // Server tampers ledger chain hash -> read fails closed with Corrupt/ledger_chain_mismatch.
        srv.state.lock().unwrap().tamper_next_read_ledger = true;
        let tamper_err = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &lread,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap_err();
        assert_eq!(tamper_err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
        assert_eq!(tamper_err.adapter_code(), Some("ledger_chain_mismatch"));

        // 3. Sealed chunked archive + reassembly + indexed records + edges.
        let chunk0 = b"MMBA0002-chunk-0-header-";
        let chunk1 = b"chunk-1-body-records-";
        let chunk2 = b"chunk-2-trailer";
        let mut full_archive = Vec::new();
        full_archive.extend_from_slice(chunk0);
        full_archive.extend_from_slice(chunk1);
        full_archive.extend_from_slice(chunk2);
        let archive_sha = memoria_sha256_hex(&full_archive);

        let mut arch_commit = MemoriaCommitRequest::new("acme/memoria-repo", "att-archive-1");
        arch_commit.objects.push(
            MemoriaObject::from_bytes(
                "archives/a001/manifest.json",
                MemoriaObjectKind::ArchiveManifest,
                br#"{"format":"mmba0002","chunks":3}"#,
            )
            .unwrap(),
        );
        arch_commit.objects.push(
            MemoriaObject::from_bytes(
                "archives/a001/chunk-0.bin",
                MemoriaObjectKind::ArchiveChunk,
                chunk0,
            )
            .unwrap(),
        );
        arch_commit.objects.push(
            MemoriaObject::from_bytes(
                "archives/a001/chunk-1.bin",
                MemoriaObjectKind::ArchiveChunk,
                chunk1,
            )
            .unwrap(),
        );
        arch_commit.objects.push(
            MemoriaObject::from_bytes(
                "archives/a001/chunk-2.bin",
                MemoriaObjectKind::ArchiveChunk,
                chunk2,
            )
            .unwrap(),
        );
        arch_commit.archive_seals.push(MemoriaArchiveSealRequest {
            archive_id: "arch-2026-001".to_owned(),
            archive_format: MemoriaArchiveFormat::Mmba0002,
            manifest_object_key: "archives/a001/manifest.json".to_owned(),
            ledger_object_key: None,
            chunk_keys: vec![
                "archives/a001/chunk-0.bin".to_owned(),
                "archives/a001/chunk-1.bin".to_owned(),
                "archives/a001/chunk-2.bin".to_owned(),
            ],
            archive_sha256: archive_sha.clone(),
            ledger_sha256: None,
            record_count: 12,
            total_bytes: full_archive.len() as u64,
            min_record_id: Some("00000000000000000000000000000001".to_owned()),
            max_record_id: Some("0000000000000000000000000000000c".to_owned()),
            metadata: Some(json!({ "tier": "glacier" })),
        });
        arch_commit.index_rows.push(MemoriaRecordIndexRow {
            record_id: "00000000000000000000000000000001".to_owned(),
            plane: "advisory_memory".to_owned(),
            sensitivity: Some(1),
            metadata_bits: 0,
            metadata_present: 0,
            status: "active".to_owned(),
            valid_from_unix: None,
            valid_until_unix: None,
            recorded_at_unix: 1_798_000_000,
            redacted: false,
            writer_id: "agent-1".to_owned(),
            entry_id: Some("entry-1".to_owned()),
            scope: Some("src/".to_owned()),
            merge_key: None,
            supersedes_id: None,
            object_key: "archives/a001/chunk-0.bin".to_owned(),
            block_idx: 0,
            overflow_sha256: None,
            title: "Archive note".to_owned(),
            search_terms: vec!["glacier".to_owned()],
            labels: vec![7],
        });
        arch_commit.edges.push(MemoriaEdgeRecord {
            src: 1,
            dst: 2,
            kind: "supports".to_owned(),
            version: 1,
            active: true,
            source_revision: "rev-1".to_owned(),
            asserted_by: "agent-1".to_owned(),
            evidence_ref: "arch-2026-001".to_owned(),
        });

        let arch_disp = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &arch_commit,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-archive-1").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(arch_disp.is_confirmed());

        // Read back archive metadata + chunks + index rows + edges and reassemble.
        let mut aread = MemoriaReadRequest::new("acme/memoria-repo");
        aread.archive_ids = vec!["arch-2026-001".to_owned()];
        aread.object_keys = vec![
            "archives/a001/chunk-0.bin".to_owned(),
            "archives/a001/chunk-1.bin".to_owned(),
            "archives/a001/chunk-2.bin".to_owned(),
        ];
        aread.record_query = Some(MemoriaRecordQuery {
            required_plane: Some("advisory_memory".to_owned()),
            max_sensitivity: Some(2),
            ..MemoriaRecordQuery::default()
        });
        aread.edge_query = Some(MemoriaEdgeQuery {
            src: Some(1),
            ..MemoriaEdgeQuery::default()
        });
        let aresp = conn
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &aread,
                Some(BEARER),
                None,
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert_eq!(aresp.archives.len(), 1);
        assert_eq!(
            aresp.archives[0].archive_format,
            MemoriaArchiveFormat::Mmba0002
        );
        let mut reassembled = Vec::new();
        for key in &aresp.archives[0].chunk_keys {
            let chunk_obj = aresp
                .objects
                .iter()
                .find(|o| &o.object_key == key)
                .expect("chunk present");
            reassembled.extend_from_slice(&chunk_obj.decode_verified_bytes().unwrap());
        }
        assert_eq!(memoria_sha256_hex(&reassembled), archive_sha);
        assert_eq!(aresp.records.len(), 1);
        assert_eq!(aresp.edges.len(), 1);
        assert_eq!(aresp.edges[0].dst, 2);

        // Conflicting archive seal under different digest returns Conflict/archive_conflict.
        let mut arch_conflict = MemoriaCommitRequest::new("acme/memoria-repo", "att-archive-bad");
        let mut conflicting = arch_commit.archive_seals[0].clone();
        conflicting.archive_sha256 = MEMORIA_LEDGER_GENESIS_SHA256.to_owned();
        arch_conflict.archive_seals.push(conflicting);
        let conf = conn
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &arch_conflict,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-archive-bad").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            conf,
            MemoriaCommitDisposition::Conflict { ref code, .. } if code == "archive_conflict"
        ));
    }

    #[tokio::test]
    async fn payload_bound_dpop_nonce_retry_socket_drop_reconcile_and_read_only_retry_policy() {
        let srv = start_mock_server().await;
        let signer = Arc::new(WireBindingDpopSigner::new());
        let cloud = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&srv.origin, PUB_KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer.clone());
        let mut meta = CloudResponseMetadata::default();

        // 1. Strict DPoP without a signer fails locally with zero network egress.
        let unsigned_cloud = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&srv.origin, PUB_KEY).with_strict_request_proof(),
        )
        .unwrap();
        let mut req_unsigned = MemoriaCommitRequest::new("acme/repo", "att-unsigned");
        req_unsigned
            .objects
            .push(MemoriaObject::from_bytes("k/u", MemoriaObjectKind::Raw, b"u").unwrap());
        let disp_unsigned = unsigned_cloud
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &req_unsigned,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-unsigned").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp_unsigned,
            MemoriaCommitDisposition::Denied { ref code, .. } if code == "device_proof_required"
        ));
        assert_eq!(srv.state.lock().unwrap().write_calls, 0);

        // 2. Payload-bound DPoP (`decapod_req` v1) + `401 use_dpop_nonce` retry.
        srv.state.lock().unwrap().require_dpop_nonce = Some("nonce-210-alpha".to_owned());
        let mut dpop_commit = MemoriaCommitRequest::new("acme/repo", "att-dpop-1");
        dpop_commit.objects.push(
            MemoriaObject::from_bytes("k/dpop", MemoriaObjectKind::Manifest, b"bound-payload")
                .unwrap(),
        );
        dpop_commit.ref_ops.push(MemoriaRefCasOp::update(
            "refs/memoria/dpop",
            None,
            None,
            "oid-dpop-1",
        ));
        let disp = cloud
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &dpop_commit,
                Some(BEARER),
                None,
                &OperationAttempt::new("att-dpop-1").unwrap(),
                ResourceBudget::v1(),
                &mut meta,
            )
            .await
            .unwrap();
        assert!(disp.is_confirmed());
        assert_eq!(
            signer.observed_nonces.lock().unwrap().as_slice(),
            &["nonce-210-alpha"]
        );
        assert_eq!(srv.state.lock().unwrap().verified_dpop_proofs.len(), 1);
        assert_eq!(
            srv.state.lock().unwrap().verified_dpop_proofs[0]["nonce"],
            "nonce-210-alpha"
        );

        // 3. Post-send socket drop AFTER commit -> Unknown (ZERO write replay) -> reconcile Committed.
        srv.state.lock().unwrap().drop_after_commit_once = true;
        let writes_before = srv.state.lock().unwrap().write_calls;
        let mut drop_commit = MemoriaCommitRequest::new("acme/repo", "att-drop-committed");
        drop_commit.objects.push(
            MemoriaObject::from_bytes("k/dropped", MemoriaObjectKind::Raw, b"committed-payload")
                .unwrap(),
        );
        drop_commit.ref_ops.push(MemoriaRefCasOp::update(
            "refs/memoria/dpop",
            Some("oid-dpop-1".to_owned()),
            Some(1),
            "oid-dpop-2",
        ));
        let retry_budget = ResourceBudget::v1().with_read_retry_policy(
            ReadRetryPolicy::bounded()
                .with_max_retries(2)
                .with_backoff(Duration::from_millis(5), Duration::from_millis(20)),
        );
        let drop_disp = cloud
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &drop_commit,
                Some(BEARER),
                Some("nonce-210-alpha"),
                &OperationAttempt::new("att-drop-committed").unwrap(),
                retry_budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(drop_disp.requires_readback_reconciliation());
        assert!(matches!(
            drop_disp,
            MemoriaCommitDisposition::Unknown { .. }
        ));
        // Even with ReadRetryPolicy::bounded(), write MUST NOT be replayed!
        assert_eq!(srv.state.lock().unwrap().write_calls, writes_before + 1);

        let reconciled = cloud
            .memoria_reconcile_commit_async(
                DEFAULT_MEMORIA_READ_RPC,
                &drop_commit,
                Some(BEARER),
                Some("nonce-210-alpha"),
                retry_budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            reconciled,
            MemoriaCommitReconciliation::Committed(_)
        ));

        // 4. Post-send socket drop BEFORE commit -> Unknown -> reconcile NotApplied.
        srv.state.lock().unwrap().drop_before_commit_once = true;
        let mut unapplied_commit = MemoriaCommitRequest::new("acme/repo", "att-drop-unapplied");
        unapplied_commit.objects.push(
            MemoriaObject::from_bytes("k/never", MemoriaObjectKind::Raw, b"never-stored").unwrap(),
        );
        unapplied_commit.ref_ops.push(MemoriaRefCasOp::update(
            "refs/memoria/dpop",
            Some("oid-dpop-2".to_owned()),
            Some(2),
            "oid-dpop-3",
        ));
        let drop2_disp = cloud
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &unapplied_commit,
                Some(BEARER),
                Some("nonce-210-alpha"),
                &OperationAttempt::new("att-drop-unapplied").unwrap(),
                retry_budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            drop2_disp,
            MemoriaCommitDisposition::Unknown { .. }
        ));
        let rec2 = cloud
            .memoria_reconcile_commit_async(
                DEFAULT_MEMORIA_READ_RPC,
                &unapplied_commit,
                Some(BEARER),
                Some("nonce-210-alpha"),
                retry_budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(rec2, MemoriaCommitReconciliation::NotApplied(_)));

        // 5. ReadRetryPolicy retries transient 503 on reads (2 failures -> 3rd succeeds),
        //    but NEVER auto-retries writes!
        srv.state.lock().unwrap().fail_reads_with_503 = 2;
        let reads_before = srv.state.lock().unwrap().read_calls;
        let mut rreq = MemoriaReadRequest::new("acme/repo");
        rreq.head_keys = vec!["k/dpop".to_owned()];
        let rresp = cloud
            .memoria_read_async(
                DEFAULT_MEMORIA_READ_RPC,
                &rreq,
                Some(BEARER),
                Some("nonce-210-alpha"),
                retry_budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert_eq!(rresp.heads.len(), 1);
        assert_eq!(srv.state.lock().unwrap().read_calls, reads_before + 3);

        srv.state.lock().unwrap().fail_writes_with_503 = 2;
        let writes_before_503 = srv.state.lock().unwrap().write_calls;
        let mut wreq = MemoriaCommitRequest::new("acme/repo", "att-write-503");
        wreq.objects
            .push(MemoriaObject::from_bytes("k/503", MemoriaObjectKind::Raw, b"503").unwrap());
        let wdisp = cloud
            .memoria_commit_async(
                DEFAULT_MEMORIA_WRITE_RPC,
                &wreq,
                Some(BEARER),
                Some("nonce-210-alpha"),
                &OperationAttempt::new("att-write-503").unwrap(),
                retry_budget,
                &mut meta,
            )
            .await
            .unwrap();
        // Server received exactly 1 write call (zero write auto-replay!).
        assert_eq!(srv.state.lock().unwrap().write_calls, writes_before_503 + 1);
        assert!(matches!(
            wdisp,
            MemoriaCommitDisposition::Unavailable { ref code, .. }
                if code == "memoria_backend_unavailable"
        ));

        // Clear leftover 503 injection before exercising synchronous LogicalConnector parity.
        srv.state.lock().unwrap().fail_writes_with_503 = 0;

        // 6. Synchronous LogicalConnector::memoria_commit / memoria_read / memoria_reconcile_commit
        //    (executed on a blocking thread so the single-threaded tokio test runtime can
        //    continue serving the loopback server without starving).
        let sync_origin = srv.origin.clone();
        let sync_signer = signer.clone();
        tokio::task::spawn_blocking(move || {
            let sync_conn = LogicalConnector::cloud_with_config(
                SupabaseRpcConfig::v1(&sync_origin, PUB_KEY).with_strict_request_proof(),
            )
            .unwrap()
            .with_proof_signer(sync_signer);
            let mut sync_meta = CloudResponseMetadata::default();
            let mut sync_commit = MemoriaCommitRequest::new("acme/repo", "att-sync-1");
            sync_commit.objects.push(
                MemoriaObject::from_bytes(
                    "k/sync",
                    MemoriaObjectKind::FrontierState,
                    b"sync-bytes",
                )
                .unwrap(),
            );
            let sync_disp = sync_conn
                .memoria_commit(
                    DEFAULT_MEMORIA_WRITE_RPC,
                    &sync_commit,
                    Some(BEARER),
                    Some("nonce-210-alpha"),
                    &OperationAttempt::new("att-sync-1").unwrap(),
                    ResourceBudget::v1(),
                    &mut sync_meta,
                )
                .unwrap();
            assert!(
                sync_disp.is_confirmed(),
                "expected confirmed sync commit, got {sync_disp:?}"
            );

            let mut sync_read = MemoriaReadRequest::new("acme/repo");
            sync_read.object_keys = vec!["k/sync".to_owned()];
            let sync_read_resp = sync_conn
                .memoria_read(
                    DEFAULT_MEMORIA_READ_RPC,
                    &sync_read,
                    Some(BEARER),
                    Some("nonce-210-alpha"),
                    ResourceBudget::v1(),
                    &mut sync_meta,
                )
                .unwrap();
            assert_eq!(
                sync_read_resp.objects[0].decode_verified_bytes().unwrap(),
                b"sync-bytes"
            );

            let sync_rec = sync_conn
                .memoria_reconcile_commit(
                    DEFAULT_MEMORIA_READ_RPC,
                    &sync_commit,
                    Some(BEARER),
                    Some("nonce-210-alpha"),
                    ResourceBudget::v1(),
                    &mut sync_meta,
                )
                .unwrap();
            assert!(matches!(
                sync_rec,
                MemoriaCommitReconciliation::Committed(_)
            ));
        })
        .await
        .unwrap();
    }
}

#[test]
fn wire_220_cross_implementation_fixture_round_trips() {
    let v: Value =
        serde_json::from_str(include_str!("../contracts/memoria-v1/examples.json")).unwrap();
    let request: MemoriaCommitRequest = serde_json::from_value(v["commit"].clone()).unwrap();
    request.validate().unwrap();
    assert_eq!(request.to_control_body(), v["commit"]);
    let result = MemoriaCommitResponse::from_control_response(&v["receipt"]).unwrap();
    result.validate_against_request(&request).unwrap();
    assert_eq!(serde_json::to_value(&result).unwrap(), v["receipt"]);
    let read: MemoriaReadRequest = serde_json::from_value(v["read"].clone()).unwrap();
    read.validate().unwrap();
    assert_eq!(read.to_control_body(), v["read"]);
    let response = MemoriaReadResponse::from_control_response(&v["readback"], &read).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), v["readback"]);
    assert_eq!(result.refs, response.refs);
    assert_eq!(result.archives_sealed, response.archives);
    assert_eq!(request.objects.len(), response.objects.len());
    for (put, get) in request.objects.iter().zip(&response.objects) {
        let mut stored = put.clone();
        stored.if_none_match = None;
        assert_eq!(stored, *get);
        let bytes = get.decode_verified_bytes().unwrap();
        if let Some(meta) = &get.metadata {
            assert_eq!(meta["schema_version"], "memoria.git-object-store.v1");
            let oid = meta["git_oid"].as_str().unwrap();
            assert_eq!(
                get.object_key,
                format!("git/objects/{}/{}", &oid[..2], &oid[2..])
            );
            let header = format!(
                "{} {}\0",
                meta["git_type"].as_str().unwrap(),
                meta["git_size"]
            );
            assert!(bytes.starts_with(header.as_bytes()));
            assert_eq!(
                bytes.len() - header.len(),
                meta["git_size"].as_u64().unwrap() as usize
            );
        }
    }
}

#[test]
fn wire_220_receipt_preserves_exact_mutation_identity() {
    let v: Value =
        serde_json::from_str(include_str!("../contracts/memoria-v1/examples.json")).unwrap();
    let mut req: MemoriaCommitRequest = serde_json::from_value(v["commit"].clone()).unwrap();
    let receipt = MemoriaCommitResponse::from_control_response(&v["receipt"]).unwrap();
    let mut duplicate = receipt.clone();
    duplicate.refs.push(duplicate.refs[0].clone());
    assert!(duplicate.validate_against_request(&req).is_err());
    let mut extra = receipt.clone();
    extra.refs.push(MemoriaRefState {
        ref_name: "refs/heads/unrequested".into(),
        ..extra.refs[0].clone()
    });
    assert!(extra.validate_against_request(&req).is_err());
    let mut wrong = receipt.clone();
    wrong.archives_sealed[0].chunk_keys[0] = "archives/sample/different".into();
    assert!(wrong.validate_against_request(&req).is_err());
    wrong = receipt.clone();
    wrong.archives_sealed[0].min_record_id = Some("0".repeat(32));
    assert!(wrong.validate_against_request(&req).is_err());
    req.ref_ops[0].expected_generation = Some(7);
    for generation in [7, 8, 9] {
        let mut actual = receipt.clone();
        actual.refs[0].generation = generation;
        assert_eq!(
            actual.validate_against_request(&req).is_ok(),
            generation == 8
        );
    }
    req.ref_ops[0].expected_generation = Some(u64::MAX);
    wrong = receipt;
    wrong.refs[0].generation = u64::MAX;
    assert!(wrong.validate_against_request(&req).is_err());
}
