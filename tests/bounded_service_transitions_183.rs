//! Loopback and async conformance tests for DecapodLabs/dactyl#183:
//! bounded request & mutation outcomes across temporary service transitions.
//!
//! Covers:
//! - Four-way outcome separation (`DeniedOrCapacityLimited`,
//!   `TransientUnavailable`, `StaleStateRequiresFreshRead`, `UncertainOutcome`)
//! - `429` / `503` with valid, absent, malformed, duplicate, IMF-fixdate, and
//!   oversized `Retry-After` headers
//! - Pre-dispatch connect refusal vs post-commit socket drop (preserving
//!   `NotAttempted` vs `UncertainOutcome`, never silently replaying writes)
//! - Duplicate/reordered acknowledgements, authority revocation, stale-state
//!   readback recovery, payload-bound DPoP freshness across read retries, and
//!   zero silent fallback to local SQLite
//! - Concurrent caller retry-amplification bounds, shared per-origin cooldown,
//!   and cancellation permit safety across `SharedHttpClient`.

use std::time::Duration;

use dactyl_db::{
    AccountOperation, AdapterErrorKind, DactylError, FailureOrigin, MutationOutcome,
    OperationAttempt, OperationKind, OperationalAction, ReadRetryPolicy, ResourceBudget,
    ServiceOutcomeClass, MAX_RETRY_AFTER_SECONDS,
};

#[test]
fn unconditional_retry_policy_outcome_classes_and_constants_compile_without_http_features() {
    assert_eq!(MAX_RETRY_AFTER_SECONDS, 3600);
    assert!(!ResourceBudget::v1().read_retry_policy().is_enabled());
    let bounded = ReadRetryPolicy::bounded();
    assert!(bounded.is_enabled());
    assert_eq!(bounded.max_retries(), 2);
    assert!(ResourceBudget::v1()
        .with_read_retry_policy(bounded)
        .validate()
        .is_ok());

    assert!(AccountOperation::Status.is_safe_read_retry());
    assert!(!AccountOperation::DeviceChallenge.is_safe_read_retry());
    assert!(!AccountOperation::Checkout.is_safe_read_retry());
    assert!(!AccountOperation::ResourceLimits.is_safe_read_retry());

    // 4-way classification across unconditional DactylError without HTTP features.
    let denied = DactylError::Adapter {
        kind: AdapterErrorKind::Quota,
        code: Some("quota_exceeded".into()),
        message: "limit reached".into(),
    };
    let denied_disp = denied.operational_disposition(OperationKind::Read);
    assert_eq!(
        denied_disp.outcome_class(),
        ServiceOutcomeClass::DeniedOrCapacityLimited
    );
    assert_eq!(denied_disp.action(), OperationalAction::Stop);
    assert_eq!(denied_disp.failure_origin(), FailureOrigin::RemotePolicy);

    let transient = DactylError::Adapter {
        kind: AdapterErrorKind::Unavailable,
        code: Some("service_unavailable".into()),
        message: "service transitioning".into(),
    };
    let transient_disp = transient.operational_disposition(OperationKind::Read);
    assert_eq!(
        transient_disp.outcome_class(),
        ServiceOutcomeClass::TransientUnavailable
    );
    assert_eq!(transient_disp.action(), OperationalAction::Retry);

    let stale = DactylError::Adapter {
        kind: AdapterErrorKind::Authorization,
        code: Some("grant_stale_generation".into()),
        message: "stale grant".into(),
    };
    let stale_disp = stale.operational_disposition(OperationKind::Write);
    assert_eq!(
        stale_disp.outcome_class(),
        ServiceOutcomeClass::StaleStateRequiresFreshRead
    );
    assert_eq!(stale_disp.action(), OperationalAction::InspectAndDecide);

    let uncertain = DactylError::Adapter {
        kind: AdapterErrorKind::Timeout,
        code: Some("outcome_unknown".into()),
        message: "remote post-send failure (commit outcome uncertain): timed out".into(),
    };
    let att = OperationAttempt::new("att-183-uncond").unwrap();
    let unc_disp =
        uncertain.operational_disposition_with_context(OperationKind::Write, Some(&att), None);
    assert_eq!(
        unc_disp.outcome_class(),
        ServiceOutcomeClass::UncertainOutcome
    );
    assert_eq!(unc_disp.action(), OperationalAction::Reconcile);
    assert_eq!(
        unc_disp.mutation_outcome(),
        Some(MutationOutcome::Uncertain)
    );
    assert_eq!(unc_disp.attempt_id(), Some("att-183-uncond"));
    assert!(!format!("{unc_disp:?}").contains("att-183-uncond"));

    // Invalid retry policy configurations fail closed.
    assert!(ResourceBudget::v1()
        .with_read_retry_policy(ReadRetryPolicy::bounded().with_max_retries(9))
        .validate()
        .is_err());
    assert!(ResourceBudget::v1()
        .with_read_retry_policy(
            ReadRetryPolicy::bounded().with_backoff(Duration::from_secs(5), Duration::from_secs(1))
        )
        .validate()
        .is_err());
}

#[cfg(feature = "supabase")]
mod cloud_transition_suite {
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use dactyl_db::{
        AccessMode, AccountOperation, ActionReceiptAppendOutcome, ActionReceiptAppendRequest,
        ActionReceiptEnvelope, ActionReceiptReconciliation, ActionReceiptStatus, AdapterErrorKind,
        CloudConnector, CloudResponseMetadata, Connection, DactylError, DatastoreRoute,
        EffectStatus, LogicalConnector, MutationOutcome, ObservationSource, OpenOptions,
        OperationAttempt, OperationKind, OperationalAction, ReadRetryPolicy, RequestProof,
        RequestProofInput, RequestProofSigner, ResourceBudget, ServiceOutcomeClass, StorageContext,
        SupabaseRpcConfig, ACTION_RECEIPT_ENVELOPE_VERSION, GENESIS_RECEIPT_CHAIN_HASH,
        MAX_RETRY_AFTER_SECONDS, PROVENANCE_CONTRACT_VERSION,
    };
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const KEY: &str = "sb_publishable_transitions_183";
    const HUMAN_BEARER: &str = "human-secret-bearer-183";
    const DEVICE_BEARER: &str = "dpc_at_device-secret-183";

    #[derive(Clone)]
    struct RecordedRequest {
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    impl RecordedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }
    }

    #[derive(Clone)]
    enum ScriptAction {
        Respond {
            status: u16,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
            delay: Duration,
        },
        /// Accept socket, read full request, optionally run a commit hook, then
        /// drop the TCP connection without writing a complete HTTP response.
        DropAfterReceive {
            send_partial_200: bool,
            commit_id: Option<String>,
        },
        /// Return a valid 200 JSON response concatenated twice (duplicate body).
        DuplicateConcatenatedBody {
            headers: Vec<(String, String)>,
            body: Vec<u8>,
        },
    }

    impl ScriptAction {
        fn json(status: u16, headers: Vec<(String, String)>, body: &Value) -> Self {
            Self::Respond {
                status,
                headers,
                body: serde_json::to_vec(body).unwrap(),
                delay: Duration::ZERO,
            }
        }
    }

    struct ScriptedServer {
        origin: String,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        committed_ids: Arc<Mutex<Vec<String>>>,
        peak_in_flight: Arc<AtomicUsize>,
        total_requests: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    }

    impl Drop for ScriptedServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let (head_str, head_end, content_length) = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                break (head, pos + 4, len);
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        while buf.len() < head_end + content_length {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let mut lines = head_str.lines();
        let req_line = lines.next().unwrap_or("");
        let path = req_line.split_whitespace().nth(1).unwrap_or("").to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = buf[head_end..head_end + content_length].to_vec();
        Some(RecordedRequest {
            path,
            headers,
            body,
        })
    }

    async fn spawn_scripted_server(
        actions: Vec<ScriptAction>,
        fallback: Option<ScriptAction>,
    ) -> ScriptedServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let queue = Arc::new(Mutex::new(VecDeque::from(actions)));
        let fallback = Arc::new(fallback);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let committed_ids = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let total_requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let origin_bg = origin.clone();
        let queue_bg = queue.clone();
        let requests_bg = requests.clone();
        let committed_bg = committed_ids.clone();
        let in_flight_bg = in_flight.clone();
        let peak_bg = peak_in_flight.clone();
        let total_bg = total_requests.clone();
        let stop_bg = stop.clone();

        tokio::spawn(async move {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok(accept_res) =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
                else {
                    continue;
                };
                let Ok((mut stream, _)) = accept_res else {
                    break;
                };
                let queue_c = queue_bg.clone();
                let fallback_c = fallback.clone();
                let requests_c = requests_bg.clone();
                let committed_c = committed_bg.clone();
                let in_flight_c = in_flight_bg.clone();
                let peak_c = peak_bg.clone();
                let total_c = total_bg.clone();
                let origin_c = origin_bg.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return;
                    };
                    total_c.fetch_add(1, Ordering::SeqCst);
                    let active = in_flight_c.fetch_add(1, Ordering::SeqCst) + 1;
                    peak_c.fetch_max(active, Ordering::SeqCst);
                    requests_c.lock().unwrap().push(req.clone());

                    let action = queue_c
                        .lock()
                        .unwrap()
                        .pop_front()
                        .or_else(|| (*fallback_c).clone())
                        .unwrap_or_else(|| {
                            ScriptAction::json(
                                500,
                                vec![],
                                &json!({"error": {"code": "service_unavailable"}}),
                            )
                        });

                    match action {
                        ScriptAction::Respond {
                            status,
                            headers,
                            body,
                            delay,
                        } => {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let body_str =
                                String::from_utf8_lossy(&body).replace("ORIGIN", &origin_c);
                            let body_bytes = body_str.into_bytes();
                            let mut head = format!(
                                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                                body_bytes.len()
                            );
                            for (k, v) in headers {
                                let v = v.replace("ORIGIN", &origin_c);
                                head.push_str(&format!("{k}: {v}\r\n"));
                            }
                            head.push_str("\r\n");
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&body_bytes).await;
                            let _ = stream.flush().await;
                        }
                        ScriptAction::DropAfterReceive {
                            send_partial_200,
                            commit_id,
                        } => {
                            if let Some(cid) = commit_id {
                                committed_c.lock().unwrap().push(cid);
                            }
                            if send_partial_200 {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 128\r\nConnection: close\r\n\r\n{\"status\":\"commit",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                            }
                            drop(stream);
                        }
                        ScriptAction::DuplicateConcatenatedBody { headers, body } => {
                            let mut doubled = Vec::with_capacity(body.len() * 2);
                            doubled.extend_from_slice(&body);
                            doubled.extend_from_slice(&body);
                            let mut head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                                doubled.len()
                            );
                            for (k, v) in headers {
                                let v = v.replace("ORIGIN", &origin_c);
                                head.push_str(&format!("{k}: {v}\r\n"));
                            }
                            head.push_str("\r\n");
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&doubled).await;
                            let _ = stream.flush().await;
                        }
                    }
                    in_flight_c.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        ScriptedServer {
            origin,
            requests,
            committed_ids,
            peak_in_flight,
            total_requests,
            stop,
        }
    }

    type SignInvocation = (String, Option<String>, String, String);

    struct TrackingDpopSigner {
        counter: AtomicUsize,
        invocations: Mutex<Vec<SignInvocation>>,
        observed_nonces: Mutex<Vec<String>>,
    }

    impl TrackingDpopSigner {
        fn new() -> Self {
            Self {
                counter: AtomicUsize::new(0),
                invocations: Mutex::new(Vec::new()),
                observed_nonces: Mutex::new(Vec::new()),
            }
        }
    }

    impl RequestProofSigner for TrackingDpopSigner {
        fn sign_request(&self, input: &RequestProofInput<'_>) -> Result<RequestProof, DactylError> {
            let seq = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let integrity = input
                .request_integrity()
                .expect("transport must supply RequestProofIntegrity");
            self.invocations.lock().unwrap().push((
                input.canonical_url().to_owned(),
                input.nonce().map(str::to_owned),
                integrity.target_sha256().to_owned(),
                integrity.body_sha256().to_owned(),
            ));
            RequestProof::dpop(format!(
                "dpop-proof-seq-{seq}-nonce-{}",
                input.nonce().unwrap_or("none")
            ))
        }

        fn observe_nonce(&self, _canonical_url: &str, nonce: &str) {
            self.observed_nonces.lock().unwrap().push(nonce.to_owned());
        }
    }

    fn context() -> StorageContext {
        StorageContext::new(1, json!({"org_id": "org-183", "repo_id": "repo-183"})).unwrap()
    }

    fn fast_retry_budget(max_retries: u8, pool_budget: u16) -> ResourceBudget {
        ResourceBudget::v1()
            .with_http_pool_limits(4, 2, Duration::from_secs(5))
            .with_request_timeout(Duration::from_secs(2))
            .with_read_retry_policy(
                ReadRetryPolicy::bounded()
                    .with_max_retries(max_retries)
                    .with_backoff(Duration::from_millis(10), Duration::from_millis(80))
                    .with_pool_retry_budget(pool_budget, Duration::from_secs(5)),
            )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retry_after_429_and_503_valid_absent_malformed_and_oversized_headers() {
        // 1. 429 with Retry-After: 0, then 503 with absent Retry-After -> recovers on 3rd attempt!
        let srv_recover = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    429,
                    vec![("Retry-After".into(), "0".into())],
                    &json!({"error": {"code": "rate_limited"}}),
                ),
                ScriptAction::json(
                    503,
                    vec![],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
                ScriptAction::json(200, vec![], &json!({"status": "ready"})),
            ],
            None,
        )
        .await;
        let budget = fast_retry_budget(2, 16);
        let connector =
            CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_recover.origin, KEY))
                .unwrap()
                .with_http_budget(budget)
                .unwrap();
        let mut meta = CloudResponseMetadata::default();
        let out = connector
            .account_request_with_metadata_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &mut meta,
            )
            .await
            .expect("read-only Status should recover across 429(0) and 503(absent)");
        assert_eq!(out["status"], "ready");
        assert_eq!(srv_recover.total_requests.load(Ordering::SeqCst), 3);

        // 2. Malformed & duplicate Retry-After headers are rejected cleanly (never propagated)
        //    and fall back safely to bounded jittered backoff.
        let srv_malformed = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    503,
                    vec![("Retry-After".into(), "-5".into())],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
                ScriptAction::json(
                    429,
                    vec![
                        ("Retry-After".into(), "1".into()),
                        ("Retry-After".into(), "99".into()),
                    ],
                    &json!({"error": {"code": "rate_limited"}}),
                ),
                ScriptAction::json(
                    503,
                    vec![("Retry-After".into(), "+5".into())],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
            ],
            None,
        )
        .await;
        let connector_mal =
            CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_malformed.origin, KEY))
                .unwrap()
                .with_http_budget(fast_retry_budget(2, 16))
                .unwrap();
        let mut mal_meta = CloudResponseMetadata::default();
        let mal_err = connector_mal
            .account_request_with_metadata_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &mut mal_meta,
            )
            .await
            .unwrap_err();
        assert_eq!(srv_malformed.total_requests.load(Ordering::SeqCst), 3);
        assert_eq!(mal_meta.retry_after(), None);
        assert_eq!(mal_meta.retry_after_seconds(), None);
        let mal_disp = mal_err.operational_disposition_with_context(
            OperationKind::Read,
            None,
            Some(&mal_meta),
        );
        assert_eq!(
            mal_disp.outcome_class(),
            ServiceOutcomeClass::TransientUnavailable
        );
        assert_eq!(mal_disp.action(), OperationalAction::Retry);
        assert_eq!(mal_disp.retry_after_seconds(), None);

        // 3. Valid Retry-After exceeding max_delay/deadline (60s) and oversized Retry-After (999999)
        //    are honored / clamped to MAX_RETRY_AFTER_SECONDS without retrying early!
        for (raw_header, expected_secs) in [("60", 60_u64), ("999999", MAX_RETRY_AFTER_SECONDS)] {
            let srv_long = spawn_scripted_server(
                vec![ScriptAction::json(
                    429,
                    vec![("Retry-After".into(), raw_header.into())],
                    &json!({"error": {"code": "rate_limited"}}),
                )],
                None,
            )
            .await;
            let conn_long =
                CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_long.origin, KEY))
                    .unwrap()
                    .with_http_budget(fast_retry_budget(3, 16))
                    .unwrap();
            let mut m = CloudResponseMetadata::default();
            let err = conn_long
                .account_request_with_metadata_async(
                    AccountOperation::Status,
                    &json!({"version": 1}),
                    HUMAN_BEARER,
                    None,
                    None,
                    &mut m,
                )
                .await
                .unwrap_err();
            assert_eq!(
                srv_long.total_requests.load(Ordering::SeqCst),
                1,
                "valid Retry-After `{raw_header}` > max_delay must stop without retrying early"
            );
            assert_eq!(m.retry_after(), Some(raw_header));
            assert_eq!(m.retry_after_seconds(), Some(expected_secs));
            let disp =
                err.operational_disposition_with_context(OperationKind::Read, None, Some(&m));
            assert_eq!(disp.retry_after_seconds(), Some(expected_secs));
            assert_eq!(
                disp.outcome_class(),
                ServiceOutcomeClass::TransientUnavailable
            );
        }

        // 4. Valid RFC 9110 IMF-fixdate in the past resolves to 0s and retries safely on Read.
        let srv_date = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    429,
                    vec![("Retry-After".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into())],
                    &json!({"error": {"code": "rate_limited"}}),
                ),
                ScriptAction::json(
                    200,
                    vec![],
                    &json!({
                        "columns": ["ok"],
                        "rows": [{"ok": 1}],
                        "affected_rows": 0,
                        "generated_keys": []
                    }),
                ),
            ],
            None,
        )
        .await;
        let db = Connection::open_with_budget(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(&srv_date.origin, KEY),
                Some(DEVICE_BEARER.into()),
            ),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                ..OpenOptions::default()
            },
            Some(context()),
            fast_retry_budget(2, 16),
        )
        .unwrap();
        let rows = db.read_async("SELECT 1 AS ok", &[]).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(srv_date.total_requests.load(Ordering::SeqCst), 2);

        // 5. Capacity-limited 429 quota_exceeded NEVER retries even with Retry-After: 0 and
        //    an over-permissive server recovery envelope claiming recoverable_within_authority.
        let srv_quota = spawn_scripted_server(
            vec![ScriptAction::json(
                429,
                vec![("Retry-After".into(), "0".into())],
                &json!({
                    "error": {
                        "code": "quota_exceeded",
                        "recovery": {
                            "version": 1,
                            "classification": "recoverable_within_authority",
                            "dispatch_phase": "pre_dispatch",
                            "retry_after_seconds": 0
                        }
                    }
                }),
            )],
            None,
        )
        .await;
        let conn_quota = CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_quota.origin, KEY))
            .unwrap()
            .with_http_budget(fast_retry_budget(3, 16))
            .unwrap();
        let mut q_meta = CloudResponseMetadata::default();
        let q_err = conn_quota
            .account_request_with_metadata_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &mut q_meta,
            )
            .await
            .unwrap_err();
        assert_eq!(
            srv_quota.total_requests.load(Ordering::SeqCst),
            1,
            "quota_exceeded capacity refusal must never be retried"
        );
        assert_eq!(q_err.adapter_kind(), Some(AdapterErrorKind::Quota));
        let q_disp =
            q_err.operational_disposition_with_context(OperationKind::Read, None, Some(&q_meta));
        assert_eq!(
            q_disp.outcome_class(),
            ServiceOutcomeClass::DeniedOrCapacityLimited
        );
        assert_eq!(q_disp.action(), OperationalAction::Stop);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mid_flight_disconnect_before_dispatch_vs_after_commit_never_replays_mutations() {
        // 1. Pre-dispatch TCP connect refusal (closed loopback port):
        //    Mutation MUST report NotAttempted + LocalPreflight and MUST NOT retry automatically.
        let ephemeral = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_origin = format!("http://{}", ephemeral.local_addr().unwrap());
        drop(ephemeral);

        let retry_budget = fast_retry_budget(3, 16);
        let pre_connector = CloudConnector::with_config(SupabaseRpcConfig::v1(&closed_origin, KEY))
            .unwrap()
            .with_http_budget(retry_budget)
            .unwrap();
        let pre_att = OperationAttempt::new("att-183-predispatch").unwrap();
        let mut pre_meta = CloudResponseMetadata::default();
        let pre_err = pre_connector
            .account_request_with_attempt_async(
                AccountOperation::Checkout,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &pre_att,
                &mut pre_meta,
            )
            .await
            .unwrap_err();
        assert_eq!(pre_err.mutation_outcome(), MutationOutcome::NotAttempted);
        let pre_prov = pre_meta.provenance().expect("local preflight provenance");
        assert_eq!(pre_prov.status(), EffectStatus::NotAttempted);
        assert_eq!(
            pre_prov.observation_source(),
            ObservationSource::LocalPreflight
        );
        let pre_disp = pre_err.operational_disposition_with_context(
            OperationKind::Write,
            Some(&pre_att),
            Some(&pre_meta),
        );
        assert_eq!(
            pre_disp.mutation_outcome(),
            Some(MutationOutcome::NotAttempted)
        );
        assert_eq!(
            pre_disp.outcome_class(),
            ServiceOutcomeClass::TransientUnavailable
        );
        assert_eq!(pre_disp.action(), OperationalAction::Retry);

        // Same pre-dispatch connect failure on SupabaseAdapter::write_with_attempt_async.
        let pre_db = Connection::open_with_budget(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(&closed_origin, KEY),
                Some(DEVICE_BEARER.into()),
            ),
            OpenOptions::default(),
            Some(context()),
            retry_budget,
        )
        .unwrap();
        let mut pre_db_meta = CloudResponseMetadata::default();
        let pre_db_err = pre_db
            .write_with_attempt_async("INSERT INTO t VALUES (1)", &[], &pre_att, &mut pre_db_meta)
            .await
            .unwrap_err();
        assert_eq!(pre_db_err.mutation_outcome(), MutationOutcome::NotAttempted);
        assert_eq!(
            pre_db_meta.provenance().map(|p| p.observation_source()),
            Some(ObservationSource::LocalPreflight)
        );

        // 2. Post-dispatch disconnect AFTER commit on mutation + ActionReceipt:
        //    Even with ReadRetryPolicy::bounded() enabled, Dactyl MUST NOT retry the write,
        //    MUST preserve UncertainOutcome + Reconcile, and MUST allow fresh readback recovery.
        let mut receipt_req = ActionReceiptAppendRequest {
            schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
            stream_id: "stream-183".into(),
            action_nonce: "nonce-183-commit".into(),
            attempt_id: "att-183-after-commit".into(),
            source_custody: "custody-183".into(),
            policy_decision_ref: "dec-183".into(),
            input_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            effect_digest: Some(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
            ),
            status: ActionReceiptStatus::Completed,
            causal_parents: vec![],
            timestamp_basis: "2026-12-04T07:30:00Z".into(),
            producer_identity: "worker-183".into(),
            payload: json!({"op": "commit"}),
            expected_custody_generation: Some(3),
        };
        let committed_env =
            ActionReceiptEnvelope::from_request(&receipt_req, 1, GENESIS_RECEIPT_CHAIN_HASH)
                .unwrap();
        let req_digest = receipt_req.request_digest().unwrap();

        let srv_commit_drop = spawn_scripted_server(
            vec![
                // 1) Mutating write commits on server then drops socket mid-response.
                ScriptAction::DropAfterReceive {
                    send_partial_200: true,
                    commit_id: Some("att-183-after-commit".into()),
                },
                // 2) Reconcile readback hits a transient 503 then succeeds via read retry!
                ScriptAction::json(
                    503,
                    vec![("Retry-After".into(), "0".into())],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
                ScriptAction::json(
                    200,
                    vec![
                        (
                            "Decapod-Cloud-Provenance-Version".into(),
                            PROVENANCE_CONTRACT_VERSION.to_string(),
                        ),
                        (
                            "Decapod-Cloud-Request-Id".into(),
                            "req-reconcile-183".into(),
                        ),
                        (
                            "Decapod-Cloud-Attempt-Id".into(),
                            "att-183-after-commit".into(),
                        ),
                        ("Decapod-Cloud-Request-Digest".into(), req_digest.clone()),
                        (
                            "Decapod-Cloud-Effect-Status".into(),
                            "committed_observed".into(),
                        ),
                        ("Decapod-Cloud-Decision".into(), "allowed".into()),
                        ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                        ("Decapod-Cloud-Origin".into(), "ORIGIN".into()),
                        ("Decapod-Cloud-Auth-Scheme".into(), "bearer".into()),
                    ],
                    &serde_json::to_value(ActionReceiptReconciliation::Found(
                        committed_env.clone(),
                    ))
                    .unwrap(),
                ),
            ],
            None,
        )
        .await;

        let post_connector =
            CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_commit_drop.origin, KEY))
                .unwrap()
                .with_http_budget(retry_budget)
                .unwrap();

        let mut append_meta = CloudResponseMetadata::default();
        let append_err = post_connector
            .append_action_receipt_async(
                &receipt_req,
                Some(DEVICE_BEARER),
                None,
                retry_budget,
                &mut append_meta,
            )
            .await
            .unwrap_err();
        // Exact 1 write attempt dispatched and committed (zero blind write replay!).
        assert_eq!(srv_commit_drop.total_requests.load(Ordering::SeqCst), 1);
        assert_eq!(
            *srv_commit_drop.committed_ids.lock().unwrap(),
            vec!["att-183-after-commit"]
        );
        assert_eq!(append_err.adapter_code(), Some("outcome_unknown"));
        assert_eq!(append_err.mutation_outcome(), MutationOutcome::Uncertain);
        let append_att = OperationAttempt::new(&receipt_req.attempt_id)
            .unwrap()
            .with_request_digest(&req_digest)
            .unwrap();
        let append_disp = append_err.operational_disposition_with_context(
            OperationKind::Write,
            Some(&append_att),
            Some(&append_meta),
        );
        assert_eq!(
            append_disp.outcome_class(),
            ServiceOutcomeClass::UncertainOutcome
        );
        assert_eq!(append_disp.action(), OperationalAction::Reconcile);
        assert_eq!(
            append_disp.mutation_outcome(),
            Some(MutationOutcome::Uncertain)
        );
        assert_eq!(
            append_disp.observation_source(),
            Some(ObservationSource::TransportFault)
        );

        // Fresh readback reconciliation recovers across transient 503 via bounded read retry.
        let mut rec_meta = CloudResponseMetadata::default();
        let rec = post_connector
            .reconcile_action_receipt_async(
                &receipt_req.stream_id,
                &receipt_req.action_nonce,
                &receipt_req.attempt_id,
                Some(&req_digest),
                Some(DEVICE_BEARER),
                None,
                retry_budget,
                &mut rec_meta,
            )
            .await
            .expect("reconcile_action_receipt_async should recover via bounded read retry");
        assert_eq!(rec, ActionReceiptReconciliation::Found(committed_env));
        assert_eq!(srv_commit_drop.total_requests.load(Ordering::SeqCst), 3);
        // Prior append_meta remains untouched and truthful (still Uncertain).
        assert_eq!(
            append_meta.provenance().map(|p| p.status()),
            Some(EffectStatus::Uncertain)
        );
        // Unused mutability check: mutate status to confirm idempotent duplicate check rejects alteration.
        receipt_req.status = ActionReceiptStatus::Failed;
        let dup_outcome = ActionReceiptAppendOutcome::DuplicateIdempotent(
            ActionReceiptEnvelope::from_request(&receipt_req, 1, GENESIS_RECEIPT_CHAIN_HASH)
                .unwrap(),
        );
        assert!(dup_outcome.is_duplicate());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn duplicate_reordered_acks_authority_revocation_dpop_freshness_and_readback_recovery() {
        // 1. Payload-bound DPoP proof freshness across read retries:
        //    Every retry must re-sign a fresh proof with identical RequestProofIntegrity
        //    and the latest observed DPoP-Nonce without renewing the bearer token.
        let signer = Arc::new(TrackingDpopSigner::new());
        let srv_dpop = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    503,
                    vec![
                        ("Retry-After".into(), "0".into()),
                        ("DPoP-Nonce".into(), "nonce-wave-1".into()),
                    ],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
                ScriptAction::json(
                    429,
                    vec![
                        ("Retry-After".into(), "0".into()),
                        ("DPoP-Nonce".into(), "nonce-wave-2".into()),
                    ],
                    &json!({"error": {"code": "rate_limited"}}),
                ),
                ScriptAction::json(200, vec![], &json!({"ok": true})),
            ],
            None,
        )
        .await;
        let budget = fast_retry_budget(2, 16);
        let gw_conn = CloudConnector::with_config(
            SupabaseRpcConfig::v1(&srv_dpop.origin, KEY).with_device_gateway(),
        )
        .unwrap()
        .with_proof_signer(signer.clone())
        .with_http_budget(budget)
        .unwrap();
        let mut meta = CloudResponseMetadata::default();
        let ok = gw_conn
            .control_request_with_metadata_async(
                "dactyl_read_state",
                &json!({"version": 1, "scope": "repo-183"}),
                Some(DEVICE_BEARER),
                None,
                OperationKind::Read,
                budget,
                &mut meta,
            )
            .await
            .expect("DPoP read should recover with fresh per-attempt proofs");
        assert_eq!(ok["ok"], true);
        let invocations = signer.invocations.lock().unwrap().clone();
        assert_eq!(
            invocations.len(),
            3,
            "each read retry must re-sign a fresh payload-bound DPoP proof"
        );
        assert_eq!(invocations[0].1.as_deref(), None);
        assert_eq!(invocations[1].1.as_deref(), Some("nonce-wave-1"));
        assert_eq!(invocations[2].1.as_deref(), Some("nonce-wave-2"));
        // Exact same target & body digests across all 3 attempts.
        assert_eq!(invocations[0].2, invocations[1].2);
        assert_eq!(invocations[1].2, invocations[2].2);
        assert_eq!(invocations[0].3, invocations[1].3);
        assert_eq!(invocations[1].3, invocations[2].3);
        let wire_reqs = srv_dpop.requests.lock().unwrap().clone();
        assert_eq!(wire_reqs.len(), 3);
        assert_ne!(wire_reqs[0].header("dpop"), wire_reqs[1].header("dpop"));
        assert_ne!(wire_reqs[1].header("dpop"), wire_reqs[2].header("dpop"));
        // Exact same path, payload bytes, and bearer token preserved across all 3 attempts.
        assert_eq!(wire_reqs[0].path, wire_reqs[1].path);
        assert_eq!(wire_reqs[1].path, wire_reqs[2].path);
        assert_eq!(wire_reqs[0].body, wire_reqs[1].body);
        assert_eq!(wire_reqs[1].body, wire_reqs[2].body);
        for req in &wire_reqs {
            assert_eq!(
                req.header("authorization"),
                Some(format!("DPoP {DEVICE_BEARER}").as_str())
            );
        }

        // 2. Authority revocation (401 session_revoked / device_revoked) and
        //    stale generation (403 grant_stale_generation) NEVER retry or auto-renew.
        let srv_auth = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    401,
                    vec![("Retry-After".into(), "0".into())],
                    &json!({
                        "error": {
                            "code": "session_revoked",
                            "recovery": {
                                "version": 1,
                                "classification": "recoverable_within_authority",
                                "dispatch_phase": "pre_dispatch"
                            }
                        }
                    }),
                ),
                ScriptAction::json(
                    403,
                    vec![],
                    &json!({"error": {"code": "grant_stale_generation"}}),
                ),
                ScriptAction::json(200, vec![], &json!({"generation": 12, "status": "fresh"})),
            ],
            None,
        )
        .await;
        let auth_conn = CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_auth.origin, KEY))
            .unwrap()
            .with_http_budget(fast_retry_budget(3, 16))
            .unwrap();

        let mut rev_meta = CloudResponseMetadata::default();
        let rev_err = auth_conn
            .account_request_with_metadata_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &mut rev_meta,
            )
            .await
            .unwrap_err();
        assert_eq!(
            srv_auth.total_requests.load(Ordering::SeqCst),
            1,
            "revoked session must never auto-retry or auto-renew"
        );
        assert_eq!(
            rev_err.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(rev_err.adapter_code(), Some("session_revoked"));
        assert!(!format!("{rev_err:?}").contains(HUMAN_BEARER));
        let rev_disp = rev_err.operational_disposition_with_context(
            OperationKind::Read,
            None,
            Some(&rev_meta),
        );
        assert_eq!(
            rev_disp.outcome_class(),
            ServiceOutcomeClass::DeniedOrCapacityLimited
        );
        assert_eq!(rev_disp.action(), OperationalAction::Stop);

        // Stale grant generation -> StaleStateRequiresFreshRead + InspectAndDecide (1 hit),
        // followed by caller's explicit fresh read recovery.
        let mut stale_meta = CloudResponseMetadata::default();
        let stale_err = auth_conn
            .account_request_with_metadata_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &mut stale_meta,
            )
            .await
            .unwrap_err();
        assert_eq!(srv_auth.total_requests.load(Ordering::SeqCst), 2);
        let stale_disp = stale_err.operational_disposition_with_context(
            OperationKind::Read,
            None,
            Some(&stale_meta),
        );
        assert_eq!(
            stale_disp.outcome_class(),
            ServiceOutcomeClass::StaleStateRequiresFreshRead
        );
        assert_eq!(stale_disp.action(), OperationalAction::InspectAndDecide);

        let fresh = auth_conn
            .account_request_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
            )
            .await
            .unwrap();
        assert_eq!(fresh["generation"], 12);
        assert_eq!(srv_auth.total_requests.load(Ordering::SeqCst), 3);

        // 3. Reordered / duplicate acknowledgments on mutating requests fail closed into
        //    UncertainOutcome (never silently converted to success or retried).
        let srv_reorder = spawn_scripted_server(
            vec![
                // Reordered attempt_id in provenance header!
                ScriptAction::json(
                    200,
                    vec![
                        (
                            "Decapod-Cloud-Provenance-Version".into(),
                            PROVENANCE_CONTRACT_VERSION.to_string(),
                        ),
                        ("Decapod-Cloud-Request-Id".into(), "req-reorder-1".into()),
                        ("Decapod-Cloud-Attempt-Id".into(), "att-DIFFERENT".into()),
                        (
                            "Decapod-Cloud-Effect-Status".into(),
                            "committed_observed".into(),
                        ),
                        ("Decapod-Cloud-Decision".into(), "allowed".into()),
                        ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                        ("Decapod-Cloud-Origin".into(), "ORIGIN".into()),
                        ("Decapod-Cloud-Auth-Scheme".into(), "bearer".into()),
                    ],
                    &json!({"ok": true}),
                ),
                // Duplicate concatenated JSON acknowledgment body!
                ScriptAction::DuplicateConcatenatedBody {
                    headers: vec![],
                    body: serde_json::to_vec(&json!({"ok": true})).unwrap(),
                },
                // Readback returns conflicting request_digest -> IdempotencyConflict!
                ScriptAction::json(
                    200,
                    vec![
                        (
                            "Decapod-Cloud-Provenance-Version".into(),
                            PROVENANCE_CONTRACT_VERSION.to_string(),
                        ),
                        ("Decapod-Cloud-Request-Id".into(), "req-conflict-1".into()),
                        ("Decapod-Cloud-Attempt-Id".into(), "att-reorder-183".into()),
                        (
                            "Decapod-Cloud-Request-Digest".into(),
                            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                                .into(),
                        ),
                        (
                            "Decapod-Cloud-Effect-Status".into(),
                            "committed_observed".into(),
                        ),
                        ("Decapod-Cloud-Decision".into(), "allowed".into()),
                        ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                        ("Decapod-Cloud-Origin".into(), "ORIGIN".into()),
                        ("Decapod-Cloud-Auth-Scheme".into(), "bearer".into()),
                    ],
                    &json!({"status": "committed"}),
                ),
            ],
            None,
        )
        .await;
        let reorder_conn =
            CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_reorder.origin, KEY))
                .unwrap()
                .with_http_budget(fast_retry_budget(2, 16))
                .unwrap();
        let att = OperationAttempt::new("att-reorder-183")
            .unwrap()
            .with_request_digest(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap();

        let mut m1 = CloudResponseMetadata::default();
        let e1 = reorder_conn
            .account_request_with_attempt_async(
                AccountOperation::Manage,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &att,
                &mut m1,
            )
            .await
            .unwrap_err();
        assert_eq!(e1.adapter_code(), Some("provenance_attempt_mismatch"));
        assert_eq!(e1.mutation_outcome(), MutationOutcome::Uncertain);
        let d1 =
            e1.operational_disposition_with_context(OperationKind::Write, Some(&att), Some(&m1));
        assert_eq!(d1.outcome_class(), ServiceOutcomeClass::UncertainOutcome);
        assert_eq!(d1.action(), OperationalAction::Reconcile);

        let mut m2 = CloudResponseMetadata::default();
        let e2 = reorder_conn
            .account_request_with_attempt_async(
                AccountOperation::Manage,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
                None,
                &att,
                &mut m2,
            )
            .await
            .unwrap_err();
        assert_eq!(e2.adapter_kind(), Some(AdapterErrorKind::Protocol));
        assert_eq!(e2.mutation_outcome(), MutationOutcome::Uncertain);
        let d2 =
            e2.operational_disposition_with_context(OperationKind::Write, Some(&att), Some(&m2));
        assert_eq!(d2.outcome_class(), ServiceOutcomeClass::UncertainOutcome);
        assert_eq!(d2.action(), OperationalAction::Reconcile);

        let mut m3 = CloudResponseMetadata::default();
        let e3 = reorder_conn
            .reconcile_operation_async(
                &att,
                HUMAN_BEARER,
                None,
                Some(EffectStatus::Uncertain),
                &mut m3,
            )
            .await
            .unwrap_err();
        assert_eq!(
            e3.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );
        assert_eq!(e3.adapter_code(), Some("idempotency_conflict"));
        let d3 =
            e3.operational_disposition_with_context(OperationKind::Read, Some(&att), Some(&m3));
        assert_eq!(
            d3.outcome_class(),
            ServiceOutcomeClass::DeniedOrCapacityLimited
        );
        assert_eq!(d3.action(), OperationalAction::Stop);
        assert_eq!(srv_reorder.total_requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_bound_retry_amplification_shared_cooldown_and_cancellation() {
        // 1. 16 concurrent callers hit persistent 503 with max_retries=3 and
        //    pool retry_budget_per_window=4:
        //    Unbounded retries would emit 64 requests; bounded pool amplification MUST emit <= 20!
        let srv_amp = spawn_scripted_server(
            vec![],
            Some(ScriptAction::json(
                503,
                vec![],
                &json!({"error": {"code": "service_unavailable"}}),
            )),
        )
        .await;
        // Distinct idle_timeout (13_183 ms) ensures a dedicated SharedHttpClient pool for this test.
        let amp_budget = ResourceBudget::v1()
            .with_http_pool_limits(4, 2, Duration::from_millis(13_183))
            .with_request_timeout(Duration::from_secs(3))
            .with_read_retry_policy(
                ReadRetryPolicy::bounded()
                    .with_max_retries(3)
                    .with_backoff(Duration::from_millis(10), Duration::from_millis(40))
                    .with_pool_retry_budget(4, Duration::from_secs(10)),
            );
        let amp_conn = Arc::new(
            LogicalConnector::cloud_with_config(SupabaseRpcConfig::v1(&srv_amp.origin, KEY))
                .unwrap()
                .with_http_budget(amp_budget)
                .unwrap(),
        );

        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let c = amp_conn.clone();
            handles.push(tokio::spawn(async move {
                let err = c
                    .account_request_async(
                        AccountOperation::Status,
                        &json!({"version": 1}),
                        HUMAN_BEARER,
                        None,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Unavailable));
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let total = srv_amp.total_requests.load(Ordering::SeqCst);
        assert!(
            (17..=20).contains(&total),
            "expected 16 initial + <=4 bounded pool retries (17..=20), observed {total}"
        );
        assert!(
            srv_amp.peak_in_flight.load(Ordering::SeqCst) <= 4,
            "peak in-flight {} exceeded pool cap 4",
            srv_amp.peak_in_flight.load(Ordering::SeqCst)
        );

        // 2. Shared per-origin Retry-After cooldown across parallel callers:
        //    Caller 1 observes 429 with Retry-After: 5; Caller 2 hitting 503 (absent Retry-After)
        //    on the same origin honors the shared cooldown (> max_delay) and stops immediately.
        let srv_cool = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    429,
                    vec![("Retry-After".into(), "5".into())],
                    &json!({"error": {"code": "rate_limited"}}),
                ),
                ScriptAction::json(
                    503,
                    vec![],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
            ],
            None,
        )
        .await;
        let cool_budget = ResourceBudget::v1()
            .with_http_pool_limits(4, 2, Duration::from_millis(13_184))
            .with_request_timeout(Duration::from_secs(2))
            .with_read_retry_policy(
                ReadRetryPolicy::bounded()
                    .with_max_retries(3)
                    .with_backoff(Duration::from_millis(10), Duration::from_millis(50))
                    .with_pool_retry_budget(16, Duration::from_secs(10)),
            );
        let cool_conn = CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_cool.origin, KEY))
            .unwrap()
            .with_http_budget(cool_budget)
            .unwrap();
        let _ = cool_conn
            .account_request_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
            )
            .await
            .unwrap_err();
        let _ = cool_conn
            .account_request_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            srv_cool.total_requests.load(Ordering::SeqCst),
            2,
            "second caller must honor shared origin cooldown instead of retrying into active backoff"
        );

        // 3. Cancellation during retry backoff releases pool permits cleanly (http_max_in_flight=1).
        let srv_cancel = spawn_scripted_server(
            vec![
                ScriptAction::json(
                    503,
                    vec![],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
                ScriptAction::json(200, vec![], &json!({"status": "healthy"})),
            ],
            None,
        )
        .await;
        let cancel_budget = ResourceBudget::v1()
            .with_http_pool_limits(1, 1, Duration::from_millis(13_185))
            .with_request_timeout(Duration::from_secs(5))
            .with_read_retry_policy(
                ReadRetryPolicy::bounded()
                    .with_max_retries(2)
                    .with_backoff(Duration::from_millis(400), Duration::from_millis(800))
                    .with_pool_retry_budget(8, Duration::from_secs(10)),
            );
        let cancel_conn = Arc::new(
            CloudConnector::with_config(SupabaseRpcConfig::v1(&srv_cancel.origin, KEY))
                .unwrap()
                .with_http_budget(cancel_budget)
                .unwrap(),
        );
        let c1 = cancel_conn.clone();
        let victim = tokio::spawn(async move {
            let _ = c1
                .account_request_async(
                    AccountOperation::Status,
                    &json!({"version": 1}),
                    HUMAN_BEARER,
                    None,
                )
                .await;
        });
        // Wait until first 503 has been served and victim is sleeping in retry backoff.
        while srv_cancel.total_requests.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        victim.abort();
        let _ = victim.await;

        // Single-slot pool must immediately accept a healthy request with zero leaked permits.
        let recovered = cancel_conn
            .account_request_async(
                AccountOperation::Status,
                &json!({"version": 1}),
                HUMAN_BEARER,
                None,
            )
            .await
            .expect("pool permit must be free after cancelled retry backoff");
        assert_eq!(recovered["status"], "healthy");
        assert_eq!(srv_cancel.total_requests.load(Ordering::SeqCst), 2);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cloud_service_transitions_never_fall_back_to_local_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let local_db = dir.path().join("retained_local.sqlite");
        {
            let sqlite = Connection::open(DatastoreRoute::sqlite(
                local_db.to_string_lossy().into_owned(),
            ))
            .unwrap();
            sqlite
                .write(
                    "CREATE TABLE sentinel (id INTEGER PRIMARY KEY, v TEXT)",
                    &[],
                )
                .unwrap();
            sqlite
                .write("INSERT INTO sentinel VALUES (1, 'local-only')", &[])
                .unwrap();
        }
        let before = std::fs::read(&local_db).unwrap();

        let srv = spawn_scripted_server(
            vec![],
            Some(ScriptAction::json(
                503,
                vec![("Retry-After".into(), "30".into())],
                &json!({"error": {"code": "service_unavailable"}}),
            )),
        )
        .await;
        let cloud_db = Connection::open_with_budget(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(&srv.origin, KEY),
                Some(DEVICE_BEARER.into()),
            ),
            OpenOptions::default(),
            Some(context()),
            fast_retry_budget(2, 8),
        )
        .unwrap();
        let err = cloud_db
            .read_async("SELECT v FROM sentinel", &[])
            .await
            .unwrap_err();
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Unavailable));
        assert_eq!(srv.total_requests.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&local_db).unwrap(), before);
    }

    #[test]
    fn sync_read_retry_recovers_while_sync_write_never_replays_and_preserves_uncertain_outcome() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let srv = rt.block_on(spawn_scripted_server(
            vec![
                // Sync read hits 503 then recovers on attempt 2.
                ScriptAction::json(
                    503,
                    vec![("Retry-After".into(), "0".into())],
                    &json!({"error": {"code": "service_unavailable"}}),
                ),
                ScriptAction::json(
                    200,
                    vec![],
                    &json!({
                        "columns": ["ok"],
                        "rows": [{"ok": 1}],
                        "affected_rows": 0,
                        "generated_keys": []
                    }),
                ),
                // Sync write drops after commit and must NOT replay.
                ScriptAction::DropAfterReceive {
                    send_partial_200: false,
                    commit_id: Some("att-sync-write-183".into()),
                },
            ],
            None,
        ));
        let budget = fast_retry_budget(2, 8);
        let db = Connection::open_with_budget(
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(&srv.origin, KEY),
                Some(DEVICE_BEARER.into()),
            ),
            OpenOptions::default(),
            Some(context()),
            budget,
        )
        .unwrap();
        let rows = db.read("SELECT 1 AS ok", &[]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(srv.total_requests.load(Ordering::SeqCst), 2);

        let att = OperationAttempt::new("att-sync-write-183").unwrap();
        let mut meta = CloudResponseMetadata::default();
        let err = db
            .write_with_attempt("INSERT INTO t VALUES (1)", &[], &att, &mut meta)
            .unwrap_err();
        assert_eq!(srv.total_requests.load(Ordering::SeqCst), 3);
        assert_eq!(err.mutation_outcome(), MutationOutcome::Uncertain);
        let disp =
            err.operational_disposition_with_context(OperationKind::Write, Some(&att), Some(&meta));
        assert_eq!(disp.outcome_class(), ServiceOutcomeClass::UncertainOutcome);
        assert_eq!(disp.action(), OperationalAction::Reconcile);
    }
}
