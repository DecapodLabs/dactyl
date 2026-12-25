//! Cryptographic reference-vector conformance and tamper-sensitivity qualification.
//!
//! Independently verifies Dactyl's unconditional pure-Rust SHA-256 and RFC 4648
//! base64 implementations, append-only action-receipt hash chains, exact-numeric
//! receipt v2 encoding/decoding, and (`supabase`) `decapod_req` v1 request-binding
//! digests against published NIST FIPS 180-4 and RFC 4648 test vectors plus
//! single-field mutation negative controls.

use dactyl_db::{
    decode_receipt_numeric_payload_v2, encode_receipt_numeric_payload_v2, memoria_base64_decode,
    memoria_base64_encode, memoria_sha256_hex, ActionReceiptAppendRequest, ActionReceiptEnvelope,
    ActionReceiptStatus, AdapterErrorKind, ACTION_RECEIPT_ENVELOPE_VERSION,
    EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION, GENESIS_RECEIPT_CHAIN_HASH,
};
use serde_json::{json, Value};

#[test]
fn nist_fips_180_4_sha256_reference_vectors_match_pure_rust_implementation() {
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];

    for (input, expected) in vectors {
        assert_eq!(
            memoria_sha256_hex(input),
            *expected,
            "FIPS 180-4 SHA-256 mismatch for input len {}",
            input.len()
        );
    }

    // NIST FIPS 180-4 long message vector: 1,000,000 repetitions of 'a'.
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        memoria_sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    // 1-bit flip sensitivity across block boundary.
    let mut flipped = million_a;
    flipped[500_000] ^= 0x01;
    assert_ne!(
        memoria_sha256_hex(&flipped),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn rfc_4648_section_10_base64_vectors_and_non_canonical_rejections() {
    let vectors: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];

    for (raw, encoded) in vectors {
        assert_eq!(memoria_base64_encode(raw), *encoded);
        assert_eq!(memoria_base64_decode(encoded).unwrap(), *raw);
    }

    // Strict canonical rejection: whitespace, bad length, URL-safe alphabet, non-zero trailing pad bits.
    for invalid in [
        "Zm9v ", "Zm9v\n", "Zg=", "Z===", "Zh==", // non-zero trailing bits for 1-byte output
        "Zm9=", // non-zero trailing bits for 2-byte output
        "ab-d", "ab_d",
    ] {
        assert!(
            memoria_base64_decode(invalid).is_err(),
            "non-canonical base64 input {invalid:?} must be rejected"
        );
    }
}

fn sample_receipt_request(nonce: &str, status: ActionReceiptStatus) -> ActionReceiptAppendRequest {
    ActionReceiptAppendRequest {
        schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
        stream_id: "stream:crypto-qual-v1".into(),
        action_nonce: nonce.into(),
        attempt_id: format!("attempt-{nonce}"),
        source_custody: "custody:synthetic-local".into(),
        policy_decision_ref: "policy:synthetic-allow".into(),
        input_digest: format!("sha256:{}", memoria_sha256_hex(nonce.as_bytes())),
        effect_digest: Some(format!(
            "sha256:{}",
            memoria_sha256_hex(format!("effect:{nonce}").as_bytes())
        )),
        status,
        causal_parents: vec![],
        timestamp_basis: "2026-12-25T00:00:00Z".into(),
        producer_identity: "agent:crypto-vector-test".into(),
        payload: json!({
            "b_field": 42,
            "a_field": "canonical-check",
            "nested": { "z": true, "a": [1, 2, 3] }
        }),
        expected_custody_generation: Some(1),
    }
}

#[test]
fn action_receipt_hash_chain_determinism_mutation_rejection_and_uncertainty() {
    // 1. Canonical JSON key-order independence on request_digest().
    let req1 = sample_receipt_request("nonce-1", ActionReceiptStatus::Admitted);
    let mut req1_reordered = req1.clone();
    req1_reordered.payload = json!({
        "nested": { "a": [1, 2, 3], "z": true },
        "a_field": "canonical-check",
        "b_field": 42
    });
    assert_eq!(
        req1.request_digest().unwrap(),
        req1_reordered.request_digest().unwrap()
    );

    // 2. Construct verified 3-link hash chain anchored at GENESIS_RECEIPT_CHAIN_HASH.
    let env1 = ActionReceiptEnvelope::from_request(&req1, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    env1.verify_integrity(GENESIS_RECEIPT_CHAIN_HASH).unwrap();

    let req2 = sample_receipt_request("nonce-2", ActionReceiptStatus::OutcomeUnknown);
    assert!(req2.status.is_uncertain());
    assert!(!req2.status.is_confirmed_completed());
    assert!(!req2.status.is_terminal());
    let env2 = ActionReceiptEnvelope::from_request(&req2, 2, &env1.envelope_digest).unwrap();
    env2.verify_integrity(&env1.envelope_digest).unwrap();
    assert!(env2.status.is_uncertain());
    assert!(!env2.status.is_confirmed_completed());

    let req3 = sample_receipt_request("nonce-3", ActionReceiptStatus::Completed);
    let env3 = ActionReceiptEnvelope::from_request(&req3, 3, &env2.envelope_digest).unwrap();
    env3.verify_integrity(&env2.envelope_digest).unwrap();

    // 3. Single-field tamper sensitivity: any mutated field must fail verify_integrity.
    let mut tampered_payload = env2.clone();
    tampered_payload.payload = json!({"a_field": "tampered", "b_field": 42});
    assert!(tampered_payload
        .verify_integrity(&env1.envelope_digest)
        .is_err());

    let mut tampered_status = env2.clone();
    tampered_status.status = ActionReceiptStatus::Completed;
    assert!(tampered_status
        .verify_integrity(&env1.envelope_digest)
        .is_err());

    let mut tampered_producer = env2.clone();
    tampered_producer.producer_identity = "agent:spoofed".into();
    assert!(tampered_producer
        .verify_integrity(&env1.envelope_digest)
        .is_err());

    let mut tampered_seq = env2.clone();
    tampered_seq.sequence = 3;
    assert!(tampered_seq
        .verify_integrity(&env1.envelope_digest)
        .is_err());

    // Wrong predecessor hash fails linkage check.
    assert!(env2.verify_integrity(GENESIS_RECEIPT_CHAIN_HASH).is_err());
    assert!(env3.verify_integrity(&env1.envelope_digest).is_err());

    // Sequence 1 with non-genesis predecessor fails closed.
    assert!(ActionReceiptEnvelope::from_request(&req1, 1, &env1.envelope_digest).is_err());
}

#[test]
fn exact_numeric_receipt_payload_v2_round_trip_and_tamper_rejection() {
    let original = json!({
        "zero": 0,
        "neg_one": -1,
        "i64_min": i64::MIN,
        "i64_max": i64::MAX,
        "u64_max": u64::MAX,
        "half": 0.5,
        "quarter": 1.25,
        "nested": [0, -42, { "b": 99, "a": 1.5 }],
        "label": "exact-numeric"
    });

    let encoded = encode_receipt_numeric_payload_v2(&original).unwrap();
    assert_eq!(
        encoded["version"],
        Value::from(EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION)
    );
    let decoded = decode_receipt_numeric_payload_v2(&encoded).unwrap();
    assert_eq!(decoded, original);

    // Profile request conversion sets schema_version == 2 and passes digest verification.
    let v1_req = sample_receipt_request("nonce-v2", ActionReceiptStatus::Completed);
    let v2_req = v1_req.into_exact_numeric_profile().unwrap();
    assert_eq!(
        v2_req.schema_version,
        EXACT_NUMERIC_RECEIPT_ENVELOPE_VERSION
    );
    let v2_env =
        ActionReceiptEnvelope::from_request(&v2_req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    v2_env.verify_integrity(GENESIS_RECEIPT_CHAIN_HASH).unwrap();

    // Tamper controls: version downgrade, non-zero placeholder, dropped word, extra top-level key.
    let mut wrong_version = encoded.clone();
    wrong_version["version"] = json!(1);
    let err = decode_receipt_numeric_payload_v2(&wrong_version).unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Protocol));
    assert_eq!(
        err.adapter_code(),
        Some("receipt_numeric_version_unsupported")
    );

    let mut bad_placeholder = encoded.clone();
    bad_placeholder["json"]["zero"] = json!(1);
    assert!(decode_receipt_numeric_payload_v2(&bad_placeholder).is_err());

    let mut dropped_word = encoded.clone();
    dropped_word["numbers"].as_array_mut().unwrap().pop();
    assert!(decode_receipt_numeric_payload_v2(&dropped_word).is_err());

    let mut extra_field = encoded;
    extra_field
        .as_object_mut()
        .unwrap()
        .insert("smuggled".into(), json!(true));
    assert!(decode_receipt_numeric_payload_v2(&extra_field).is_err());
}

#[cfg(feature = "supabase")]
mod supabase_cross_implementation_vectors {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use dactyl_db::{
        memoria_sha256_hex, CloudConnector, OperationKind, RequestProof, RequestProofInput,
        RequestProofSigner, ResourceBudget, SupabaseRpcConfig,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn pure_rust_sha256_matches_rustcrypto_sha2_across_block_boundaries() {
        for len in [
            0usize, 1, 3, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 4096,
        ] {
            let input: Vec<u8> = (0..len).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
            let pure_rust = memoria_sha256_hex(&input);
            let rustcrypto: String = Sha256::digest(&input)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                pure_rust, rustcrypto,
                "pure-Rust SHA-256 diverged from sha2 crate at length {len}"
            );
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedIntegrity {
        method: String,
        canonical_url: String,
        ath: Option<String>,
        version: u8,
        target_sha256: String,
        body_sha256: String,
    }

    struct RecordingSigner {
        recorded: Mutex<Vec<RecordedIntegrity>>,
    }

    impl RequestProofSigner for RecordingSigner {
        fn sign_request(
            &self,
            input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            let integrity = input.request_integrity().expect("integrity present");
            self.recorded.lock().unwrap().push(RecordedIntegrity {
                method: input.method().to_owned(),
                canonical_url: input.canonical_url().to_owned(),
                ath: input.access_token_sha256().map(ToOwned::to_owned),
                version: integrity.version(),
                target_sha256: integrity.target_sha256().to_owned(),
                body_sha256: integrity.body_sha256().to_owned(),
            });
            RequestProof::dpop("eyJhbGciOiJFZERTQSIsInR5cCI6ImRwb3Arand0In0.e30.c2ln")
        }
    }

    #[test]
    fn decapod_req_v1_target_and_body_hashes_match_independent_sha256_and_detect_1byte_diff() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());

        let server = thread::spawn(move || {
            let mut captured_bodies = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = std::str::from_utf8(&raw[..pos]).unwrap();
                            for line in hdr.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if raw.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let end = header_end.unwrap();
                captured_bodies.push(raw[end..end + content_len].to_vec());
                let resp_body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            captured_bodies
        });

        let signer = Arc::new(RecordingSigner {
            recorded: Mutex::new(Vec::new()),
        });
        let connector = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&origin, "sb_publishable_crypto_vec_key")
                .with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer.clone());

        let bearer = "synthetic-dpop-vector-token";
        connector
            .control_request(
                "crypto_vector_rpc",
                &json!({"payload": "alpha-0"}),
                Some(bearer),
                OperationKind::Read,
                ResourceBudget::v1(),
            )
            .unwrap();
        connector
            .control_request(
                "crypto_vector_rpc",
                &json!({"payload": "alpha-1"}),
                Some(bearer),
                OperationKind::Read,
                ResourceBudget::v1(),
            )
            .unwrap();

        let bodies = server.join().unwrap();
        let records = signer.recorded.lock().unwrap().clone();
        assert_eq!(records.len(), 2);
        assert_eq!(bodies.len(), 2);

        let expected_ath = URL_SAFE_NO_PAD.encode(Sha256::digest(bearer.as_bytes()));
        let expected_url = format!("{origin}/rest/v1/rpc/crypto_vector_rpc");
        let expected_target_sha = URL_SAFE_NO_PAD.encode(Sha256::digest(expected_url.as_bytes()));

        for (record, body) in records.iter().zip(bodies.iter()) {
            assert_eq!(record.method, "POST");
            assert_eq!(record.canonical_url, expected_url);
            assert_eq!(record.ath.as_deref(), Some(expected_ath.as_str()));
            assert_eq!(record.version, 1);
            assert_eq!(record.target_sha256, expected_target_sha);
            let independent_body_sha = URL_SAFE_NO_PAD.encode(Sha256::digest(body));
            assert_eq!(record.body_sha256, independent_body_sha);
        }

        // 1-byte difference ("alpha-0" vs "alpha-1") must yield distinct body_sha256.
        assert_ne!(records[0].body_sha256, records[1].body_sha256);
    }
}
