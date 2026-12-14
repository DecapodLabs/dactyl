//! First-party payload-bound DPoP fail-closed enforcement and wire verification (`#167`).
//!
//! Verifies:
//! 1. Automatic fail-closed DPoP enforcement on [`FIRST_PARTY_CLOUD_ORIGIN`]
//!    (`https://api.decapodlabs.ai`) and explicit `.with_strict_request_proof()`
//!    across data, control, reconciliation, action-receipt, account, and logout routes.
//! 2. Zero Bearer downgrade during bounded read retries (`re_sign_auth_for_retry`)
//!    and `401 use_dpop_nonce` challenge retries (sync + async).
//! 3. Independent wire-level verification of `decapod_req` (`version: 1`,
//!    `target_sha256` including exact query bytes, `body_sha256` over finalized wire
//!    bytes), `ath`, `htm`, `htu`, `jti`, and `nonce`.
//! 4. Remote refusal preservation for `device_proof_required`,
//!    `unsupported_request_proof`, `invalid_request_binding`, and DPoP mismatch codes.
//! 5. Unauthenticated bootstrap/discovery/auth flows and local SQLite routes remain
//!    compatible without requiring a DPoP signer.

use dactyl_db::{
    LogicalConnector, SupabaseRpcConfig, DEFAULT_CLOUD_ORIGIN, FIRST_PARTY_CLOUD_ORIGIN,
};

const KEY: &str = "sb_publishable_dpop_167_fixture";

#[test]
fn first_party_origin_enables_strict_request_proof_automatically() {
    for first_party in [
        FIRST_PARTY_CLOUD_ORIGIN,
        DEFAULT_CLOUD_ORIGIN,
        "https://api.decapodlabs.ai/",
        "HTTPS://API.DECAPODLABS.AI",
        "https://api.decapodlabs.ai:443",
        "https://api.decapodlabs.ai:443/",
    ] {
        let cfg = SupabaseRpcConfig::v1(first_party, KEY);
        assert!(
            cfg.requires_request_proof(),
            "expected first-party origin {first_party:?} to require request proof"
        );
        let debug = format!("{cfg:?}");
        assert!(debug.contains("strict_request_proof: true"));
        assert!(!debug.contains("api.decapodlabs.ai"));
        assert!(!debug.contains(KEY));
    }

    for non_first_party in [
        "https://goyxpcmxetztjlrrcwew.supabase.co",
        "http://api.decapodlabs.ai",
        "https://api.decapodlabs.ai:8443",
        "https://api.decapodlabs.ai.attacker.example",
        "https://user@api.decapodlabs.ai",
        "https://staging.decapodlabs.ai",
        "http://127.0.0.1:54321",
    ] {
        let cfg = SupabaseRpcConfig::v1(non_first_party, KEY);
        assert!(
            !cfg.requires_request_proof(),
            "unexpected strict request proof on {non_first_party:?}"
        );
        let strict = cfg.with_strict_request_proof();
        assert!(strict.requires_request_proof());
    }
}

#[test]
fn local_connector_never_requires_network_request_proof() {
    let local = LogicalConnector::local("/tmp/dactyl_local_167_unused.sqlite")
        .unwrap()
        .with_strict_request_proof();
    assert!(!local.requires_request_proof());
    assert!(!local.uses_device_gateway());
}

#[cfg(feature = "supabase")]
mod supabase_wire_qualification {
    use super::{FIRST_PARTY_CLOUD_ORIGIN, KEY};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use dactyl_db::{
        AccountOperation, ActionReceiptAppendRequest, ActionReceiptStatus, AdapterErrorKind,
        AuthenticationSecrets, CloudConnector, CloudResponseMetadata, Connection, DatastoreRoute,
        LogicalConnector, MutationOutcome, OpenOptions, Operation, OperationAttempt, OperationKind,
        OperationalAction, ReceiptCursor, RequestProof, RequestProofInput, RequestProofSigner,
        ResourceBudget, StorageContext, SupabaseRpcConfig, ACTION_RECEIPT_ENVELOPE_VERSION,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    const HUMAN_BEARER: &str = "human-167-session-token";
    const DEVICE_BEARER: &str = "dpc_at_167_device_session_token";
    const SYNTHETIC_MODEL_CANARY: &str = "synthetic-model-canary-must-not-egress-167";

    #[derive(Clone, Debug)]
    struct CapturedHttpRequest {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl CapturedHttpRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> CapturedHttpRequest {
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let n = stream.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let header_str = std::str::from_utf8(&raw[..pos]).unwrap();
                    for line in header_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if raw.len() >= end + content_length {
                    break;
                }
            }
        }
        let end = header_end.expect("HTTP header terminator");
        let header_str = std::str::from_utf8(&raw[..end - 4]).unwrap();
        let mut lines = header_str.lines();
        let request_line = lines.next().expect("request line");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap().to_owned();
        let target = parts.next().unwrap().to_owned();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        let body = raw[end..end + content_length].to_vec();
        CapturedHttpRequest {
            method,
            target,
            headers,
            body,
        }
    }

    fn spawn_scripted_server(
        responses: Vec<(u16, String, Value)>,
    ) -> (
        String,
        mpsc::Receiver<CapturedHttpRequest>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let origin_clone = origin.clone();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            for (status, extra_headers, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let req = read_http_request(&mut stream);
                tx.send(req).unwrap();
                let payload = body.to_string().replace("ORIGIN", &origin_clone);
                let headers = extra_headers.replace("ORIGIN", &origin_clone);
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                let _ = stream.flush();
            }
        });
        (origin, rx, handle)
    }

    /// Signer that encodes RFC 9449 DPoP + `decapod_req` v1 claims into a compact
    /// JWS so the loopback fixture can independently verify exact wire bytes.
    struct WireBindingDpopSigner {
        jti_counter: AtomicUsize,
        downgrade_after: Option<usize>,
        recorded_jtis: Mutex<Vec<String>>,
    }

    impl WireBindingDpopSigner {
        fn new() -> Self {
            Self {
                jti_counter: AtomicUsize::new(0),
                downgrade_after: None,
                recorded_jtis: Mutex::new(Vec::new()),
            }
        }

        fn downgrading_after(first_dpop_calls: usize) -> Self {
            Self {
                jti_counter: AtomicUsize::new(0),
                downgrade_after: Some(first_dpop_calls),
                recorded_jtis: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> usize {
            self.jti_counter.load(Ordering::SeqCst)
        }
    }

    impl RequestProofSigner for WireBindingDpopSigner {
        fn sign_request(
            &self,
            input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            let call_index = self.jti_counter.fetch_add(1, Ordering::SeqCst);
            if self
                .downgrade_after
                .is_some_and(|limit| call_index >= limit)
            {
                return Ok(RequestProof::bearer());
            }
            let integrity = input
                .request_integrity()
                .expect("request integrity must be provided to signer");
            assert_eq!(integrity.version(), 1);
            let jti = format!("jti-167-{}", call_index + 1);
            self.recorded_jtis.lock().unwrap().push(jti.clone());

            let header = json!({
                "typ": "dpop+jwt",
                "alg": "EdDSA",
                "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "synthetic-public-jwk" }
            });
            let mut claims = json!({
                "jti": jti,
                "htm": input.method(),
                "htu": input.canonical_url(),
                "iat": 1_796_922_000_i64,
                "decapod_req": {
                    "version": integrity.version(),
                    "target_sha256": integrity.target_sha256(),
                    "body_sha256": integrity.body_sha256(),
                }
            });
            if let Some(ath) = input.access_token_sha256() {
                claims["ath"] = Value::String(ath.to_owned());
            }
            if let Some(nonce) = input.nonce() {
                claims["nonce"] = Value::String(nonce.to_owned());
            }
            let encoded_header = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
            let encoded_payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
            let jws = format!("{encoded_header}.{encoded_payload}.synthetic_ed25519_sig");
            RequestProof::dpop(jws)
        }
    }

    struct BearerOnlySigner;

    impl RequestProofSigner for BearerOnlySigner {
        fn sign_request(
            &self,
            _input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            Ok(RequestProof::bearer())
        }
    }

    /// Independent cross-verifier of the captured HTTP request against the
    /// `DPoP` JWS header and `decapod_req` v1 integrity profile.
    fn verify_captured_dpop_request(
        origin: &str,
        req: &CapturedHttpRequest,
        expected_auth_prefix: &str,
        expected_token: &str,
        expected_nonce: Option<&str>,
    ) -> Value {
        assert_eq!(
            req.header("authorization"),
            Some(format!("{expected_auth_prefix} {expected_token}").as_str()),
            "unexpected Authorization header on {} {}",
            req.method,
            req.target
        );
        let dpop = req
            .header("dpop")
            .expect("DPoP header must be present on protected request");
        let mut parts = dpop.split('.');
        let hdr_b64 = parts.next().expect("JWS header");
        let payload_b64 = parts.next().expect("JWS payload");
        let sig_b64 = parts.next().expect("JWS signature");
        assert!(parts.next().is_none(), "compact JWS must have 3 segments");
        assert!(!sig_b64.is_empty());

        let hdr: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(hdr_b64).unwrap()).unwrap();
        assert_eq!(hdr["typ"], "dpop+jwt");
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();

        let (path_only, query_opt) = match req.target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.target.as_str(), None),
        };
        let expected_htu = format!("{origin}{path_only}");
        assert_eq!(claims["htm"], req.method);
        assert_eq!(claims["htu"], expected_htu);

        let expected_ath = URL_SAFE_NO_PAD.encode(Sha256::digest(expected_token.as_bytes()));
        assert_eq!(claims["ath"], expected_ath);

        match expected_nonce {
            Some(nonce) => assert_eq!(claims["nonce"], nonce),
            None => assert!(claims.get("nonce").is_none()),
        }

        // Independently recompute decapod_req v1 target_sha256 and body_sha256
        // from the exact wire target and finalized transmitted body bytes.
        let mut target_hasher = Sha256::new();
        target_hasher.update(expected_htu.as_bytes());
        if let Some(q) = query_opt.filter(|q| !q.is_empty()) {
            target_hasher.update(b"?");
            target_hasher.update(q.as_bytes());
        }
        let expected_target_sha256 = URL_SAFE_NO_PAD.encode(target_hasher.finalize());
        let expected_body_sha256 = URL_SAFE_NO_PAD.encode(Sha256::digest(&req.body));

        let decapod_req = &claims["decapod_req"];
        assert_eq!(decapod_req["version"], 1);
        assert_eq!(decapod_req["target_sha256"], expected_target_sha256);
        assert_eq!(decapod_req["body_sha256"], expected_body_sha256);

        // Synthetic model-provider canary must never appear anywhere on the wire.
        for (k, v) in &req.headers {
            assert!(!k.contains(SYNTHETIC_MODEL_CANARY));
            assert!(!v.contains(SYNTHETIC_MODEL_CANARY));
        }
        assert!(
            !String::from_utf8_lossy(&req.body).contains(SYNTHETIC_MODEL_CANARY),
            "model-provider canary leaked into request body"
        );

        claims
    }

    fn sample_context() -> StorageContext {
        StorageContext::new(
            1,
            json!({"repository": "DecapodLabs/dactyl", "scope": "test"}),
        )
        .unwrap()
    }

    fn sample_receipt_append() -> ActionReceiptAppendRequest {
        ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: "stream:dpop-167".into(),
            action_nonce: "nonce-167-1".into(),
            attempt_id: "attempt-167-1".into(),
            source_custody: "custody:local-167".into(),
            policy_decision_ref: "policy:allow-167".into(),
            input_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000167"
                .into(),
            effect_digest: None,
            status: ActionReceiptStatus::Admitted,
            causal_parents: vec![],
            timestamp_basis: "2026-12-10T00:00:00Z".into(),
            producer_identity: "agent:test-167".into(),
            payload: json!({"action": "verify_dpop"}),
            expected_custody_generation: None,
        }
    }

    fn all_account_operations() -> Vec<AccountOperation> {
        vec![
            AccountOperation::Register,
            AccountOperation::Status,
            AccountOperation::Quote,
            AccountOperation::Checkout,
            AccountOperation::Manage,
            AccountOperation::Portal,
            AccountOperation::BillingOveragePolicy,
            AccountOperation::DeviceChallenge,
            AccountOperation::DeviceEnroll,
            AccountOperation::DeviceKeys,
            AccountOperation::DeviceSessions,
            AccountOperation::DeviceSession,
            AccountOperation::DeviceRefresh,
            AccountOperation::DeviceStepUp,
            AccountOperation::DeviceRevoke,
            AccountOperation::RepositoryEnroll,
            AccountOperation::ResourceLimits,
            AccountOperation::OrgAdmins,
            AccountOperation::OrgRecovery,
            AccountOperation::PolicyTemplates,
            AccountOperation::OrgUpgrades,
        ]
    }

    fn assert_device_proof_required(
        err: &dactyl_db::DactylError,
        kind: OperationKind,
        secret_tokens: &[&str],
    ) {
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Authentication));
        assert_eq!(err.adapter_code(), Some("device_proof_required"));
        assert_eq!(err.mutation_outcome(), MutationOutcome::NotAttempted);
        let disp = err.operational_disposition(kind);
        assert_eq!(disp.action(), OperationalAction::Stop);
        assert_eq!(disp.code(), Some("device_proof_required"));
        let rendered = format!("{err} {err:?}");
        for secret in secret_tokens {
            assert!(
                !rendered.contains(secret),
                "secret leaked in diagnostic: {rendered}"
            );
        }
    }

    #[tokio::test]
    async fn first_party_origin_fails_closed_locally_across_all_protected_surfaces() {
        // Test BOTH without `.with_device_gateway()` and with `.with_device_gateway()`
        // and BOTH missing signer and Bearer-only signer against FIRST_PARTY_CLOUD_ORIGIN.
        let bearer_signer: Arc<dyn RequestProofSigner> = Arc::new(BearerOnlySigner);
        let configs = [
            SupabaseRpcConfig::v1(FIRST_PARTY_CLOUD_ORIGIN, KEY),
            SupabaseRpcConfig::v1(FIRST_PARTY_CLOUD_ORIGIN, KEY).with_device_gateway(),
        ];

        for cfg in configs {
            assert!(cfg.requires_request_proof());
            let connectors = [
                CloudConnector::with_config(cfg.clone()).unwrap(),
                CloudConnector::with_config(cfg.clone())
                    .unwrap()
                    .with_proof_signer(bearer_signer.clone()),
            ];

            for connector in &connectors {
                assert!(connector.requires_request_proof());

                // 1. Data-plane SupabaseRpc route (`read`, `write`, `atomic`)
                let db = Connection::open_with_context(
                    connector.route(Some(DEVICE_BEARER.into())),
                    Some(sample_context()),
                )
                .unwrap();
                assert_device_proof_required(
                    &db.read("SELECT 1", &[]).unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );
                assert_device_proof_required(
                    &db.write("INSERT INTO t VALUES ($1)", &["a".into()])
                        .unwrap_err(),
                    OperationKind::Write,
                    &[DEVICE_BEARER, KEY],
                );
                assert_device_proof_required(
                    &db.atomic(&[Operation::read("SELECT 1", vec![])])
                        .unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );

                // 2. Control RPC (sync + async)
                assert_device_proof_required(
                    &connector
                        .control_request(
                            "propodus_repository_access_v1",
                            &json!({"version": 1}),
                            Some(DEVICE_BEARER),
                            OperationKind::Read,
                            ResourceBudget::v1(),
                        )
                        .unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );
                assert_device_proof_required(
                    &connector
                        .control_request_async(
                            "propodus_repository_access_v1",
                            &json!({"version": 1}),
                            Some(DEVICE_BEARER),
                            OperationKind::Write,
                            ResourceBudget::v1(),
                        )
                        .await
                        .unwrap_err(),
                    OperationKind::Write,
                    &[DEVICE_BEARER, KEY],
                );

                // 3. Operation reconciliation (sync + async)
                let attempt = OperationAttempt::new("att-167-first-party").unwrap();
                let mut meta = CloudResponseMetadata::default();
                assert_device_proof_required(
                    &connector
                        .reconcile_operation(&attempt, DEVICE_BEARER, None, None, &mut meta)
                        .unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );
                assert_device_proof_required(
                    &connector
                        .reconcile_operation_async(&attempt, DEVICE_BEARER, None, None, &mut meta)
                        .await
                        .unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );

                // 4. Action receipts (append, reconcile, stream)
                let append_req = sample_receipt_append();
                assert_device_proof_required(
                    &connector
                        .append_action_receipt(
                            &append_req,
                            Some(DEVICE_BEARER),
                            None,
                            ResourceBudget::v1(),
                            &mut meta,
                        )
                        .unwrap_err(),
                    OperationKind::Write,
                    &[DEVICE_BEARER, KEY],
                );
                assert_device_proof_required(
                    &connector
                        .reconcile_action_receipt(
                            "stream:dpop-167",
                            "nonce-167-1",
                            "attempt-167-1",
                            None,
                            Some(DEVICE_BEARER),
                            None,
                            ResourceBudget::v1(),
                            &mut meta,
                        )
                        .unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );
                let cursor = ReceiptCursor::start("stream:dpop-167");
                assert_device_proof_required(
                    &connector
                        .stream_action_receipts(
                            &cursor,
                            Some(DEVICE_BEARER),
                            None,
                            ResourceBudget::v1(),
                            &mut meta,
                        )
                        .unwrap_err(),
                    OperationKind::Read,
                    &[DEVICE_BEARER, KEY],
                );

                // 5. All 21 AccountOperations (sync + async spot-check)
                for op in all_account_operations() {
                    let bearer = if op.requires_human_bearer() {
                        HUMAN_BEARER
                    } else {
                        DEVICE_BEARER
                    };
                    assert_device_proof_required(
                        &connector
                            .account_request(op, &json!({"version": 1}), bearer, None)
                            .unwrap_err(),
                        OperationKind::Write,
                        &[HUMAN_BEARER, DEVICE_BEARER, KEY],
                    );
                }
                assert_device_proof_required(
                    &connector
                        .account_request_async(
                            AccountOperation::Status,
                            &json!({"version": 1}),
                            HUMAN_BEARER,
                            None,
                        )
                        .await
                        .unwrap_err(),
                    OperationKind::Write,
                    &[HUMAN_BEARER, KEY],
                );

                // 6. Session revocation (sync + async)
                assert_device_proof_required(
                    &connector.revoke_session(HUMAN_BEARER).unwrap_err(),
                    OperationKind::Write,
                    &[HUMAN_BEARER, KEY],
                );
                assert_device_proof_required(
                    &connector
                        .revoke_session_async(HUMAN_BEARER)
                        .await
                        .unwrap_err(),
                    OperationKind::Write,
                    &[HUMAN_BEARER, KEY],
                );
            }
        }

        // 7. Raw DatastoreRoute::supabase(FIRST_PARTY_CLOUD_ORIGIN, ...) also fails closed!
        let raw_unsigned = Connection::open_with_context(
            DatastoreRoute::supabase(FIRST_PARTY_CLOUD_ORIGIN, Some(DEVICE_BEARER.into())),
            Some(sample_context()),
        )
        .unwrap();
        assert_device_proof_required(
            &raw_unsigned.read("SELECT 1", &[]).unwrap_err(),
            OperationKind::Read,
            &[DEVICE_BEARER],
        );

        let raw_bearer = Connection::open_with_context(
            DatastoreRoute::supabase(FIRST_PARTY_CLOUD_ORIGIN, Some(DEVICE_BEARER.into()))
                .with_proof_signer(bearer_signer),
            Some(sample_context()),
        )
        .unwrap();
        assert_device_proof_required(
            &raw_bearer.write("DELETE FROM t", &[]).unwrap_err(),
            OperationKind::Write,
            &[DEVICE_BEARER],
        );

        // 8. Absent user session fails closed with authentication_required (not silent bypass).
        let no_session_err = match Connection::open_with_context(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(FIRST_PARTY_CLOUD_ORIGIN, KEY),
                None,
            ),
            Some(sample_context()),
        ) {
            Ok(_) => panic!("expected authentication_required without bearer"),
            Err(err) => err,
        };
        assert_eq!(
            no_session_err.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(
            no_session_err.adapter_code(),
            Some("authentication_required")
        );
    }

    #[tokio::test]
    async fn strict_loopback_sends_zero_traffic_when_unsigned_or_bearer_only() {
        let sink = TcpListener::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", sink.local_addr().unwrap());

        let bearer_signer: Arc<dyn RequestProofSigner> = Arc::new(BearerOnlySigner);
        let unsigned = LogicalConnector::cloud_with_config(
            SupabaseRpcConfig::v1(&origin, KEY).with_strict_request_proof(),
        )
        .unwrap();
        let bearer_only = unsigned.clone().with_proof_signer(bearer_signer);

        for conn in [&unsigned, &bearer_only] {
            assert!(conn.requires_request_proof());
            let db = conn
                .open(
                    OpenOptions::default(),
                    Some(sample_context()),
                    Some(DEVICE_BEARER.into()),
                )
                .unwrap();
            assert_device_proof_required(
                &db.read("SELECT 1", &[]).unwrap_err(),
                OperationKind::Read,
                &[DEVICE_BEARER, KEY],
            );
            assert_device_proof_required(
                &conn
                    .control_request(
                        "propodus_repository_access_v1",
                        &json!({"version": 1}),
                        Some(DEVICE_BEARER),
                        OperationKind::Read,
                        ResourceBudget::v1(),
                    )
                    .unwrap_err(),
                OperationKind::Read,
                &[DEVICE_BEARER, KEY],
            );
            let attempt = OperationAttempt::new("att-sink-167").unwrap();
            let mut meta = CloudResponseMetadata::default();
            assert_device_proof_required(
                &conn
                    .reconcile_operation(&attempt, DEVICE_BEARER, None, None, &mut meta)
                    .unwrap_err(),
                OperationKind::Read,
                &[DEVICE_BEARER, KEY],
            );
            assert_device_proof_required(
                &conn
                    .account_request(
                        AccountOperation::RepositoryEnroll,
                        &json!({"version": 1}),
                        HUMAN_BEARER,
                        None,
                    )
                    .unwrap_err(),
                OperationKind::Write,
                &[HUMAN_BEARER, KEY],
            );
            assert_device_proof_required(
                &conn
                    .cloud_connector()
                    .unwrap()
                    .revoke_session(HUMAN_BEARER)
                    .unwrap_err(),
                OperationKind::Write,
                &[HUMAN_BEARER, KEY],
            );
        }

        // Verify literally zero TCP connections touched the loopback sink.
        assert!(
            sink.accept().is_err(),
            "fail-closed preflight must emit zero network connections"
        );
    }

    #[tokio::test]
    async fn strict_wire_fixture_verifies_payload_and_query_bound_dpop_across_routes() {
        let prov_headers = "Decapod-Cloud-Provenance-Version: 1\r\n\
            Decapod-Cloud-Request-Id: req-167-rec\r\n\
            Decapod-Cloud-Effect-Status: committed_observed\r\n\
            Decapod-Cloud-Decision: allowed\r\n\
            Decapod-Cloud-Operation-Kind: read\r\n\
            Decapod-Cloud-Origin: ORIGIN\r\n\
            Decapod-Cloud-Auth-Scheme: dpop\r\n\
            Decapod-Cloud-Attempt-Id: att-167-rec\r\n"
            .to_owned();

        let (origin, rx, handle) = spawn_scripted_server(vec![
            // 0: data read via direct SupabaseRpc + strict_request_proof
            (
                200,
                String::new(),
                json!({"columns": ["x"], "rows": [{"x": 7}], "affected_rows": 0, "generated_keys": []}),
            ),
            // 1: control_request
            (200, String::new(), json!({"authorized": true})),
            // 2: reconcile_operation
            (200, prov_headers, json!({"status": "committed"})),
            // 3: human-bearer AccountOperation::Status (Authorization: Bearer + DPoP)
            (200, String::new(), json!({"enrolled": true})),
            // 4: device-bearer AccountOperation::DeviceRevoke (Authorization: DPoP + DPoP)
            (200, String::new(), json!({"revoked": true})),
            // 5: revoke_session (/auth/v1/logout?scope=local) — verifies query-bound target_sha256
            (200, String::new(), json!({})),
            // 6: 401 use_dpop_nonce challenge on control_request ->
            (
                401,
                "DPoP-Nonce: fresh-nonce-167\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\n"
                    .into(),
                json!({"error": {"code": "use_dpop_nonce"}}),
            ),
            // 7: re-signed control_request retry with fresh jti and nonce
            (200, String::new(), json!({"authorized": true, "retried": true})),
        ]);

        let signer = Arc::new(WireBindingDpopSigner::new());
        let connector = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&origin, KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer.clone());

        // 0. Data read
        let db = Connection::open_with_context(
            connector.route(Some(DEVICE_BEARER.into())),
            Some(sample_context()),
        )
        .unwrap();
        let rows = db.read("SELECT 7 AS x", &[]).unwrap();
        assert_eq!(rows.len(), 1);
        let req0 = rx.recv().unwrap();
        verify_captured_dpop_request(&origin, &req0, "DPoP", DEVICE_BEARER, None);

        // 1. Control request
        let ctrl = connector
            .control_request(
                "propodus_repository_access_v1",
                &json!({"version": 1, "op": "check"}),
                Some(DEVICE_BEARER),
                OperationKind::Read,
                ResourceBudget::v1(),
            )
            .unwrap();
        assert_eq!(ctrl["authorized"], json!(true));
        let req1 = rx.recv().unwrap();
        verify_captured_dpop_request(&origin, &req1, "DPoP", DEVICE_BEARER, None);

        // 2. Reconcile operation
        let attempt = OperationAttempt::new("att-167-rec").unwrap();
        let mut meta = CloudResponseMetadata::default();
        let obs = connector
            .reconcile_operation(&attempt, DEVICE_BEARER, None, None, &mut meta)
            .unwrap();
        assert_eq!(obs.attempt_id(), "att-167-rec");
        let req2 = rx.recv().unwrap();
        verify_captured_dpop_request(&origin, &req2, "DPoP", DEVICE_BEARER, None);

        // 3. Human-bearer account operation carries Bearer auth + payload-bound DPoP proof
        let acct = connector
            .account_request(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
            )
            .unwrap();
        assert_eq!(acct["enrolled"], json!(true));
        let req3 = rx.recv().unwrap();
        verify_captured_dpop_request(&origin, &req3, "Bearer", HUMAN_BEARER, None);

        // 4. DeviceRevoke carries DPoP auth + payload-bound DPoP proof
        let rev = connector
            .account_request(
                AccountOperation::DeviceRevoke,
                &json!({"version": 1, "device_id": "dev-1"}),
                DEVICE_BEARER,
                None,
            )
            .unwrap();
        assert_eq!(rev["revoked"], json!(true));
        let req4 = rx.recv().unwrap();
        verify_captured_dpop_request(&origin, &req4, "DPoP", DEVICE_BEARER, None);

        // 5. Logout (/auth/v1/logout?scope=local) binds exact query string in target_sha256
        //    while keeping RFC 9449 htu free of query string
        connector.revoke_session(HUMAN_BEARER).unwrap();
        let req5 = rx.recv().unwrap();
        assert_eq!(req5.target, "/auth/v1/logout?scope=local");
        let claims5 = verify_captured_dpop_request(&origin, &req5, "DPoP", HUMAN_BEARER, None);
        assert_eq!(claims5["htu"], format!("{origin}/auth/v1/logout"));

        // 6 & 7. Nonce challenge re-signs with a fresh jti while preserving exact
        //        decapod_req digests and logical Decapod-Cloud-Attempt-Id
        let retry_attempt = OperationAttempt::new("att-167-nonce-retry").unwrap();
        let mut retry_meta = CloudResponseMetadata::default();
        let retried = connector
            .control_request_with_attempt(
                "propodus_repository_access_v1",
                &json!({"version": 1, "idempotent": true}),
                Some(DEVICE_BEARER),
                None,
                OperationKind::Read,
                ResourceBudget::v1(),
                &retry_attempt,
                &mut retry_meta,
            )
            .unwrap();
        assert_eq!(retried["retried"], json!(true));
        let req6 = rx.recv().unwrap();
        let req7 = rx.recv().unwrap();
        let claims6 = verify_captured_dpop_request(&origin, &req6, "DPoP", DEVICE_BEARER, None);
        let claims7 = verify_captured_dpop_request(
            &origin,
            &req7,
            "DPoP",
            DEVICE_BEARER,
            Some("fresh-nonce-167"),
        );
        assert_ne!(
            claims6["jti"], claims7["jti"],
            "nonce retry must use a fresh jti"
        );
        assert_eq!(
            claims6["decapod_req"], claims7["decapod_req"],
            "nonce retry must preserve exact request integrity binding"
        );
        assert_eq!(
            req6.header("decapod-cloud-attempt-id"),
            Some("att-167-nonce-retry")
        );
        assert_eq!(
            req7.header("decapod-cloud-attempt-id"),
            Some("att-167-nonce-retry")
        );
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn dpop_retries_never_downgrade_to_bearer_on_nonce_or_transient_read_retry() {
        // 1. Sync nonce-challenge retry where signer downgrades to Bearer on call 2
        let (origin_sync, rx_sync, handle_sync) = spawn_scripted_server(vec![(
            401,
            "DPoP-Nonce: nonce-downgrade-sync\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\n"
                .into(),
            json!({"error": {"code": "use_dpop_nonce"}}),
        )]);
        let signer_sync = Arc::new(WireBindingDpopSigner::downgrading_after(1));
        let conn_sync = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&origin_sync, KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer_sync.clone());
        let err_sync = conn_sync
            .control_request(
                "propodus_repository_access_v1",
                &json!({"version": 1}),
                Some(DEVICE_BEARER),
                OperationKind::Read,
                ResourceBudget::v1(),
            )
            .unwrap_err();
        assert_eq!(
            err_sync.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(err_sync.adapter_code(), Some("use_dpop_nonce"));
        assert_eq!(signer_sync.calls(), 2);
        let first_req = rx_sync.recv().unwrap();
        verify_captured_dpop_request(&origin_sync, &first_req, "DPoP", DEVICE_BEARER, None);
        assert!(rx_sync.try_recv().is_err(), "no Bearer retry may be sent");
        handle_sync.join().unwrap();

        // 2. Async nonce-challenge retry where signer downgrades to Bearer on call 2
        let (origin_async, rx_async, handle_async) = spawn_scripted_server(vec![(
            401,
            "DPoP-Nonce: nonce-downgrade-async\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\n"
                .into(),
            json!({"error": {"code": "use_dpop_nonce"}}),
        )]);
        let signer_async = Arc::new(WireBindingDpopSigner::downgrading_after(1));
        let conn_async = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&origin_async, KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer_async.clone());
        let err_async = conn_async
            .control_request_async(
                "propodus_repository_access_v1",
                &json!({"version": 1}),
                Some(DEVICE_BEARER),
                OperationKind::Read,
                ResourceBudget::v1(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err_async.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(err_async.adapter_code(), Some("use_dpop_nonce"));
        assert_eq!(signer_async.calls(), 2);
        let first_async_req = rx_async.recv().unwrap();
        verify_captured_dpop_request(&origin_async, &first_async_req, "DPoP", DEVICE_BEARER, None);
        assert!(
            rx_async.try_recv().is_err(),
            "no async Bearer retry may be sent"
        );
        handle_async.join().unwrap();

        // 3. Transient 503 read retry (`re_sign_auth_for_retry`) where signer downgrades to Bearer
        let (origin_read, rx_read, handle_read) = spawn_scripted_server(vec![(
            503,
            String::new(),
            json!({"error": {"code": "service_unavailable"}}),
        )]);
        let signer_read = Arc::new(WireBindingDpopSigner::downgrading_after(1));
        let retry_budget = ResourceBudget::v1()
            .with_read_retry_policy(dactyl_db::ReadRetryPolicy::bounded())
            .with_request_timeout(Duration::from_secs(5));
        let conn_read = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&origin_read, KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_http_budget(retry_budget)
        .unwrap()
        .with_proof_signer(signer_read.clone());
        let db_read = Connection::open_with_budget(
            conn_read.route(Some(DEVICE_BEARER.into())),
            OpenOptions::default(),
            Some(sample_context()),
            retry_budget,
        )
        .unwrap();
        let err_read = db_read.read("SELECT 1", &[]).unwrap_err();
        assert_eq!(
            err_read.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(err_read.adapter_code(), Some("device_proof_required"));
        assert_eq!(signer_read.calls(), 2);
        let first_read_req = rx_read.recv().unwrap();
        verify_captured_dpop_request(&origin_read, &first_read_req, "DPoP", DEVICE_BEARER, None);
        assert!(
            rx_read.try_recv().is_err(),
            "bounded read retry must fail closed rather than downgrade to Bearer"
        );
        handle_read.join().unwrap();
    }

    #[test]
    fn remote_request_proof_refusal_codes_survive_redaction_without_downgrade() {
        let cases = [
            (
                401,
                "device_proof_required",
                AdapterErrorKind::Authentication,
            ),
            (
                401,
                "unsupported_request_proof",
                AdapterErrorKind::Capability,
            ),
            (401, "invalid_request_binding", AdapterErrorKind::Protocol),
            (401, "dpop_htu_mismatch", AdapterErrorKind::Authentication),
            (401, "dpop_ath_mismatch", AdapterErrorKind::Authentication),
            (401, "dpop_replay", AdapterErrorKind::Authentication),
        ];

        let responses: Vec<_> = cases
            .iter()
            .map(|(status, code, _)| {
                (
                    *status,
                    String::new(),
                    json!({
                        "error": {
                            "code": code,
                            "message": format!("private-detail-{SYNTHETIC_MODEL_CANARY}")
                        }
                    }),
                )
            })
            .collect();
        let (origin, rx, handle) = spawn_scripted_server(responses);
        let signer = Arc::new(WireBindingDpopSigner::new());
        let connector = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&origin, KEY).with_strict_request_proof(),
        )
        .unwrap()
        .with_proof_signer(signer);

        for (_, code, expected_kind) in cases {
            let err = connector
                .control_request(
                    "propodus_repository_access_v1",
                    &json!({"version": 1}),
                    Some(DEVICE_BEARER),
                    OperationKind::Read,
                    ResourceBudget::v1(),
                )
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(expected_kind), "code={code}");
            assert_eq!(err.adapter_code(), Some(code), "code={code}");
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains("private-detail"));
            assert!(!rendered.contains(SYNTHETIC_MODEL_CANARY));
            assert!(!rendered.contains(DEVICE_BEARER));
            let captured = rx.recv().unwrap();
            verify_captured_dpop_request(&origin, &captured, "DPoP", DEVICE_BEARER, None);
        }
        handle.join().unwrap();
    }

    #[test]
    fn credentialless_bootstrap_discovery_and_auth_stay_compatible_without_signer() {
        let (origin, rx, handle) = spawn_scripted_server(vec![
            // 0: GET /functions/v1/decapod-onboarding/config
            (
                200,
                String::new(),
                json!({
                    "version": 1,
                    "project_origin": "ORIGIN",
                    "publishable_key": KEY,
                    "schema": "dactyl_api"
                }),
            ),
            // 1: POST /functions/v1/decapod-onboarding/start
            (
                200,
                String::new(),
                json!({
                    "flow_id": "11111111-2222-3333-4444-555555555555",
                    "browser_url": "ORIGIN/functions/v1/decapod-onboarding/begin?flow_id=11111111-2222-3333-4444-555555555555&ticket=t1",
                    "expires_at": "2099-01-01T00:00:00Z"
                }),
            ),
            // 2: POST /functions/v1/decapod-onboarding/status
            (200, String::new(), json!({"status": "pending"})),
            // 3: POST /auth/v1/token?grant_type=refresh_token
            (
                200,
                String::new(),
                json!({
                    "access_token": HUMAN_BEARER,
                    "refresh_token": "refresh-167-next",
                    "token_type": "bearer",
                    "expires_in": 3600,
                    "user": {"id": "user-167"}
                }),
            ),
        ]);

        // Discovery succeeds with no signer and no bearer.
        let discovered = CloudConnector::discover(&origin)
            .unwrap()
            .with_strict_request_proof();
        assert!(discovered.requires_request_proof());

        let secrets = AuthenticationSecrets::generate().unwrap();
        let started = discovered
            .start_authentication("DecapodLabs/dactyl", &secrets)
            .unwrap();
        discovered.validate_start(&started).unwrap();
        let status = discovered
            .authentication_status(&started.flow_id, &secrets)
            .unwrap();
        assert_eq!(status, "pending");
        let refreshed = discovered.refresh_session("refresh-167-old").unwrap();
        assert_eq!(refreshed.access_token, HUMAN_BEARER);

        for _ in 0..4 {
            let req = rx.recv().unwrap();
            assert_eq!(
                req.header("dpop"),
                None,
                "unauthenticated bootstrap/auth route {} {} must not require DPoP",
                req.method,
                req.target
            );
        }
        handle.join().unwrap();
    }
}
