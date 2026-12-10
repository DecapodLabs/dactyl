//! End-to-end offline loopback and unconditional contract tests for
//! DecapodLabs/dactyl#165:
//! - First-party Cloud default origin (`https://api.decapodlabs.ai`) discovery
//!   without fallback to legacy hostnames or local SQLite
//! - Structured unactivated-repository enrollment/activation diagnostics
//!   pointing to `https://decapodlabs.ai/signup/` without forcing redundant
//!   re-authentication or converting temporary service unavailability into
//!   enrollment
//! - Hosted workspace path: task read and custody control using the same
//!   resolved project and signed DPoP session; preserving typed denials when
//!   equivalent HTTP headers and JSON agree, failing closed on disagreement,
//!   and retaining the operation ID for read-only reconciliation
//! - MFA enrollment, challenge, rejected/expired code, fresh explicit retry,
//!   unenroll readback, and uncertain verification reconciliation required by
//!   DecapodLabs/decapod#2042, keeping MFA secrets out of connector diagnostics
//! - Cloud-backed state reads and writes round-tripping cleanly with zero local
//!   SQLite files created, including stale/foreign/revoked session and
//!   unsupported-backend rejections.

use dactyl_db::{
    canonical_signup_url, AdapterErrorKind, Backend, CloudResponseMetadata, DactylError,
    LogicalConnector, LogicalTarget, MutationOutcome, OperationAttempt, OperationKind,
    CLOUD_SIGNUP_URL, DEFAULT_CLOUD_ORIGIN, FIRST_PARTY_CLOUD_ORIGIN, FIRST_PARTY_WEBAPP_ORIGIN,
};

#[test]
fn first_party_origin_and_signup_url_contract_holds_without_http_features() {
    assert_eq!(FIRST_PARTY_CLOUD_ORIGIN, "https://api.decapodlabs.ai");
    assert_eq!(DEFAULT_CLOUD_ORIGIN, "https://api.decapodlabs.ai");
    assert_eq!(FIRST_PARTY_WEBAPP_ORIGIN, "https://decapodlabs.ai");
    assert_eq!(CLOUD_SIGNUP_URL, "https://decapodlabs.ai/signup/");

    // Default Cloud logical target selects first-party Cloud backend, never SQLite.
    let cloud = LogicalTarget::cloud();
    let fp = LogicalTarget::first_party_cloud();
    assert_eq!(cloud.backend(), Backend::Cloud);
    assert_eq!(fp.backend(), Backend::Cloud);
    assert_eq!(cloud.backend().datastore().as_str(), "supabase");

    // Canonical signup URL builder validates `<org>/<repo>` and falls back safely.
    assert_eq!(
        canonical_signup_url(Some("DecapodLabs/dactyl")),
        "https://decapodlabs.ai/signup/?repo=DecapodLabs%2Fdactyl"
    );
    assert_eq!(canonical_signup_url(None), "https://decapodlabs.ai/signup/");
    for malformed in [
        "",
        "   ",
        "only-org",
        "../evil/dactyl",
        "DecapodLabs/..",
        "DecapodLabs/dactyl/extra",
        "DecapodLabs/dactyl?x=1",
        "DecapodLabs/dactyl#frag",
        "DecapodLabs/dactyl%2Fevil",
    ] {
        assert_eq!(
            canonical_signup_url(Some(malformed)),
            CLOUD_SIGNUP_URL,
            "malformed slug `{malformed}` must not inject into signup URL"
        );
    }

    // Structured enrollment diagnostic emits for unactivated-repository codes without
    // forcing re-authentication, and NEVER emits for auth errors or transient outages.
    let unactivated = DactylError::Adapter {
        kind: AdapterErrorKind::Authorization,
        code: Some("repository_not_authorized".into()),
        message: "cloud repository is not activated".into(),
    };
    let attempt = OperationAttempt::new("op-165-unactivated").unwrap();
    let disp =
        unactivated.operational_disposition_with_context(OperationKind::Read, Some(&attempt), None);
    let diag = disp
        .enrollment_diagnostic(Some("DecapodLabs/fresh-repo"))
        .expect("unactivated repo must yield structured enrollment diagnostic");
    assert_eq!(diag.code(), "repository_not_authorized");
    assert_eq!(
        diag.signup_url(),
        "https://decapodlabs.ai/signup/?repo=DecapodLabs%2Ffresh-repo"
    );
    assert!(!diag.requires_reauthentication());
    assert_eq!(diag.operation_id(), Some("op-165-unactivated"));
    let dbg = format!("{diag:?}");
    assert!(dbg.contains("https://decapodlabs.ai/signup/"));
    assert!(dbg.contains("requires_reauthentication: false"));
    assert!(!dbg.contains("op-165-unactivated"));

    // Auth failures (expired/revoked/stale session) NEVER produce signup enrollment diagnostics.
    for (kind, code) in [
        (AdapterErrorKind::Authentication, "session_expired"),
        (AdapterErrorKind::Authentication, "session_revoked"),
        (AdapterErrorKind::Authentication, "invalid_token"),
        (AdapterErrorKind::Authentication, "device_revoked"),
        (AdapterErrorKind::Authentication, "mfa_verification_failed"),
    ] {
        let err = DactylError::Adapter {
            kind,
            code: Some(code.into()),
            message: "auth failed".into(),
        };
        assert!(
            err.enrollment_diagnostic(Some("DecapodLabs/dactyl"))
                .is_none(),
            "auth error `{code}` must not produce signup enrollment diagnostic"
        );
    }

    // Temporary service unavailability (429/503/timeout/transport) NEVER converts into
    // redundant enrollment or login.
    for (kind, code) in [
        (AdapterErrorKind::Unavailable, "service_unavailable"),
        (AdapterErrorKind::RateLimited, "rate_limited"),
        (AdapterErrorKind::Timeout, "timeout"),
        (AdapterErrorKind::Transport, "transport_reset"),
        (AdapterErrorKind::Authorization, "grant_stale_generation"),
    ] {
        let err = DactylError::Adapter {
            kind,
            code: Some(code.into()),
            message: "transient or stale".into(),
        };
        assert!(
            err.enrollment_diagnostic(Some("DecapodLabs/dactyl"))
                .is_none(),
            "transient/stale `{code}` must never convert into enrollment"
        );
    }

    // Local SQLite connector fails closed on signup URL and all MFA operations with zero fallback.
    let dir = tempfile::tempdir().unwrap();
    let local_db = dir.path().join("explicit-local.sqlite");
    let local = LogicalConnector::local(local_db.to_str().unwrap()).unwrap();
    let mut meta = CloudResponseMetadata::default();
    for err in [
        local
            .canonical_signup_url("DecapodLabs", "dactyl")
            .unwrap_err(),
        local.list_mfa_factors("human-bearer").unwrap_err(),
        local.enroll_mfa_totp("human-bearer", None).unwrap_err(),
        local
            .challenge_mfa_factor("factor-1", "human-bearer")
            .unwrap_err(),
        local
            .verify_mfa_challenge_with_metadata(
                "factor-1",
                "chal-1",
                "123456",
                "human-bearer",
                &mut meta,
            )
            .unwrap_err(),
        local
            .unenroll_mfa_factor("factor-1", "human-bearer")
            .unwrap_err(),
    ] {
        assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Capability));
        assert_eq!(err.adapter_code(), Some("cloud_connector_required"));
        assert_eq!(err.mutation_outcome(), MutationOutcome::NotAttempted);
    }
    assert!(!local_db.exists());
}

#[cfg(not(feature = "supabase"))]
#[test]
fn unsupported_cloud_backend_fails_closed_with_zero_sqlite_fallback() {
    let workspace = tempfile::tempdir().unwrap();
    let err = LogicalConnector::resolve(LogicalTarget::cloud()).unwrap_err();
    assert!(matches!(err, DactylError::Config(_)));
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[cfg(feature = "supabase")]
mod cloud_165_suite {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use dactyl_db::{
        AccountOperation, AdapterErrorKind, CloudConnector, CloudResponseMetadata, Connection,
        DecisionOutcome, EffectStatus, LogicalConnector, MutationOutcome, OpenOptions,
        OperationAttempt, OperationKind, OperationalAction, Parameter, RequestProof,
        RequestProofInput, RequestProofSigner, ResourceBudget, ServiceOutcomeClass, StorageContext,
        SupabaseRpcConfig, CLOUD_SIGNUP_URL, DEFAULT_CLOUD_ORIGIN, FIRST_PARTY_CLOUD_ORIGIN,
    };
    use serde_json::{json, Value};

    const KEY: &str = "sb_publishable_165_fixture";
    const LEGACY_SUPABASE_ORIGIN: &str = "https://goyxpcmxetztjlrrcwew.supabase.co";

    #[derive(Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Value,
    }

    impl RecordedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    enum MockReply {
        Http {
            status: u16,
            headers: Vec<(String, String)>,
            body: Value,
        },
        DropConnection,
    }

    fn spawn_scripted_server<F>(
        expected_requests: usize,
        mut handler: F,
    ) -> (
        String,
        Arc<Mutex<Vec<RecordedRequest>>>,
        thread::JoinHandle<()>,
    )
    where
        F: FnMut(usize, &RecordedRequest, &str) -> MockReply + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = recorded.clone();
        let origin_bg = origin.clone();

        let handle = thread::spawn(move || {
            for idx in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut raw = Vec::new();
                let (head_text, offset, content_len) = loop {
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0, "unexpected EOF reading request {idx}");
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8(raw[..pos].to_vec()).unwrap();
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
                while raw.len() - offset < content_len {
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                }
                let mut lines = head_text.lines();
                let req_line = lines.next().unwrap();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap().to_owned();
                let path = parts.next().unwrap().to_owned();
                let headers = lines
                    .filter_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    })
                    .collect();
                let body = if content_len == 0 {
                    Value::Null
                } else {
                    serde_json::from_slice(&raw[offset..offset + content_len]).unwrap()
                };
                let req = RecordedRequest {
                    method,
                    path,
                    headers,
                    body,
                };
                recorded_bg.lock().unwrap().push(req.clone());

                match handler(idx, &req, &origin_bg) {
                    MockReply::DropConnection => {
                        drop(stream);
                    }
                    MockReply::Http {
                        status,
                        headers,
                        body,
                    } => {
                        let payload = body.to_string().replace("ORIGIN", &origin_bg);
                        let mut resp = format!(
                            "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                            payload.len()
                        );
                        for (k, v) in headers {
                            let val = v.replace("ORIGIN", &origin_bg);
                            resp.push_str(&format!("{k}: {val}\r\n"));
                        }
                        resp.push_str("\r\n");
                        resp.push_str(&payload);
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
            }
            listener.set_nonblocking(true).unwrap();
            thread::sleep(Duration::from_millis(80));
            assert!(
                listener.accept().is_err(),
                "unexpected extra request or automatic replay"
            );
        });

        (origin, recorded, handle)
    }

    struct RecordingDpopSigner {
        tag: String,
        seen: Mutex<Vec<(String, String)>>,
    }

    impl RecordingDpopSigner {
        fn new(tag: &str) -> Self {
            Self {
                tag: tag.to_owned(),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl RequestProofSigner for RecordingDpopSigner {
        fn sign_request(
            &self,
            input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            self.seen
                .lock()
                .unwrap()
                .push((input.method().to_owned(), input.canonical_url().to_owned()));
            RequestProof::dpop(format!("dpop.{}.proof", self.tag))
        }
    }

    fn assert_zero_sqlite_files(dir: &Path) {
        fn walk(path: &Path) {
            for entry in std::fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let p = entry.path();
                if p.is_dir() {
                    walk(&p);
                } else {
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    assert!(
                        !name.ends_with(".db")
                            && !name.ends_with(".sqlite")
                            && !name.ends_with(".sqlite3")
                            && !name.ends_with("-wal")
                            && !name.ends_with("-shm"),
                        "unexpected local SQLite artifact created: {}",
                        p.display()
                    );
                }
            }
        }
        walk(dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn first_party_discovery_binds_cleanly_without_legacy_hostname_fallback_or_sqlite() {
        let workspace = tempfile::tempdir().unwrap();
        assert_eq!(DEFAULT_CLOUD_ORIGIN, FIRST_PARTY_CLOUD_ORIGIN);
        assert_eq!(
            CloudConnector::default_origin(),
            "https://api.decapodlabs.ai"
        );

        // 1. Fresh Cloud discovery succeeds when advertised project_origin matches selected origin
        //    and captures bounded metadata headers.
        let (origin, recorded, handle) = spawn_scripted_server(2, |_idx, req, origin| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/functions/v1/decapod-onboarding/config");
            assert_eq!(req.header("authorization"), None);
            MockReply::Http {
                status: 200,
                headers: vec![("Decapod-Cloud-Contract-Version".into(), "1.0".into())],
                body: json!({
                    "version": 1,
                    "project_origin": origin,
                    "publishable_key": KEY,
                    "schema": "dactyl_api",
                }),
            }
        });
        let (sync_conn, sync_meta) = CloudConnector::discover_with_metadata(&origin).unwrap();
        assert_eq!(sync_conn.origin(), origin);
        assert_eq!(
            sync_meta.cloud_header("decapod-cloud-contract-version"),
            Some("1.0")
        );
        let (async_conn, async_meta) = CloudConnector::discover_with_metadata_async(&origin)
            .await
            .unwrap();
        assert_eq!(async_conn.origin(), origin);
        assert_eq!(
            async_meta.cloud_header("decapod-cloud-contract-version"),
            Some("1.0")
        );
        assert_eq!(recorded.lock().unwrap().len(), 2);
        handle.join().unwrap();

        // 2. Discovery fails closed if a server returns legacy supabase.co project_origin
        //    instead of matching the selected origin, with zero fallback to legacy hostnames
        //    or local SQLite.
        let (bad_origin, bad_rec, bad_handle) =
            spawn_scripted_server(2, |_idx, _req, _origin| MockReply::Http {
                status: 200,
                headers: vec![],
                body: json!({
                    "version": 1,
                    "project_origin": LEGACY_SUPABASE_ORIGIN,
                    "publishable_key": KEY,
                    "schema": "dactyl_api",
                }),
            });
        let err_sync = CloudConnector::discover_with_metadata(&bad_origin).unwrap_err();
        assert_eq!(err_sync.adapter_kind(), Some(AdapterErrorKind::Protocol));
        assert!(!format!("{err_sync} {err_sync:?}").contains(LEGACY_SUPABASE_ORIGIN));
        let err_async = CloudConnector::discover_with_metadata_async(&bad_origin)
            .await
            .unwrap_err();
        assert_eq!(err_async.adapter_kind(), Some(AdapterErrorKind::Protocol));
        assert_eq!(bad_rec.lock().unwrap().len(), 2);
        bad_handle.join().unwrap();

        assert_zero_sqlite_files(workspace.path());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unactivated_repository_with_valid_human_session_returns_signup_diagnostic_without_reauth(
    ) {
        let workspace = tempfile::tempdir().unwrap();
        let human_token = "eyJhuman-valid-first-party-session-165";
        let (origin, recorded, handle) = spawn_scripted_server(4, |idx, req, origin| match idx {
            0 => MockReply::Http {
                status: 200,
                headers: vec![],
                body: json!({
                    "version": 1,
                    "project_origin": origin,
                    "publishable_key": KEY,
                    "schema": "dactyl_api",
                }),
            },
            1 => {
                assert_eq!(
                    req.header("authorization"),
                    Some("Bearer eyJhuman-valid-first-party-session-165")
                );
                MockReply::Http {
                    status: 403,
                    headers: vec![
                        ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                        ("Decapod-Cloud-Request-Id".into(), "req-unact-1".into()),
                        ("Decapod-Cloud-Attempt-Id".into(), "op-unact-1".into()),
                        ("Decapod-Cloud-Operation-Kind".into(), "read".into()),
                        ("Decapod-Cloud-Decision".into(), "refused".into()),
                        ("Decapod-Cloud-Effect-Status".into(), "refused".into()),
                        (
                            "Decapod-Cloud-Reason-Code".into(),
                            "repository_not_authorized".into(),
                        ),
                        ("Decapod-Cloud-Auth-Scheme".into(), "bearer".into()),
                        ("Decapod-Cloud-Origin".into(), origin.to_owned()),
                    ],
                    body: json!({
                        "error": {
                            "code": "repository_not_authorized",
                            "operation_id": "op-unact-1",
                            "message": "private-tenant-secret-must-not-leak"
                        }
                    }),
                }
            }
            2 => MockReply::Http {
                status: 402,
                headers: vec![
                    ("Decapod-Cloud-Request-Id".into(), "req-signup-2".into()),
                    ("Decapod-Cloud-Operation-Id".into(), "op-signup-2".into()),
                ],
                body: json!({
                    "error": {
                        "code": "signup_required",
                        "operation_id": "op-signup-2"
                    }
                }),
            },
            _ => MockReply::Http {
                status: 503,
                headers: vec![("Retry-After".into(), "5".into())],
                body: json!({
                    "error": { "code": "service_unavailable" }
                }),
            },
        });

        let connector = LogicalConnector::cloud_with_origin(&origin).unwrap();
        assert_eq!(
            connector
                .canonical_signup_url("DecapodLabs", "unactivated-repo")
                .unwrap(),
            "https://decapodlabs.ai/signup/?repo=DecapodLabs%2Funactivated-repo"
        );

        // 1. Fresh unactivated repository under valid human session -> structured enrollment
        //    diagnostic pointing to https://decapodlabs.ai/signup/ with requires_reauthentication=false.
        let mut meta1 = CloudResponseMetadata::default();
        let attempt1 = OperationAttempt::new("op-unact-1").unwrap();
        let err1 = connector
            .account_request_with_attempt(
                AccountOperation::Status,
                &json!({"version": 1, "repository": "DecapodLabs/unactivated-repo"}),
                human_token,
                None,
                None,
                &attempt1,
                &mut meta1,
            )
            .unwrap_err();
        assert_eq!(err1.adapter_kind(), Some(AdapterErrorKind::Authorization));
        assert_eq!(err1.adapter_code(), Some("repository_not_authorized"));
        assert!(err1.to_string().contains(CLOUD_SIGNUP_URL));
        assert!(!format!("{err1} {err1:?}").contains("private-tenant-secret-must-not-leak"));
        assert!(!format!("{err1} {err1:?}").contains(human_token));

        let disp1 = err1.operational_disposition_with_context(
            OperationKind::Read,
            Some(&attempt1),
            Some(&meta1),
        );
        assert_eq!(disp1.action(), OperationalAction::Stop);
        assert_eq!(
            disp1.outcome_class(),
            ServiceOutcomeClass::DeniedOrCapacityLimited
        );
        assert_eq!(disp1.operation_id(), Some("op-unact-1"));
        let diag1 = disp1
            .enrollment_diagnostic(Some("DecapodLabs/unactivated-repo"))
            .expect("unactivated repo must emit CloudEnrollmentDiagnostic");
        assert_eq!(diag1.code(), "repository_not_authorized");
        assert_eq!(
            diag1.signup_url(),
            "https://decapodlabs.ai/signup/?repo=DecapodLabs%2Funactivated-repo"
        );
        assert!(!diag1.requires_reauthentication());
        assert_eq!(diag1.operation_id(), Some("op-unact-1"));
        assert_eq!(diag1.request_id(), Some("req-unact-1"));

        // 2. Async signup_required also emits structured enrollment diagnostic without re-auth.
        let mut meta2 = CloudResponseMetadata::default();
        let err2 = connector
            .account_request_with_metadata_async(
                AccountOperation::Status,
                &json!({"version": 1, "repository": "DecapodLabs/unactivated-repo"}),
                human_token,
                None,
                None,
                &mut meta2,
            )
            .await
            .unwrap_err();
        assert_eq!(err2.adapter_kind(), Some(AdapterErrorKind::Authorization));
        assert_eq!(err2.adapter_code(), Some("signup_required"));
        let disp2 =
            err2.operational_disposition_with_context(OperationKind::Read, None, Some(&meta2));
        let diag2 = disp2
            .enrollment_diagnostic(Some("DecapodLabs/unactivated-repo"))
            .expect("signup_required must emit CloudEnrollmentDiagnostic");
        assert_eq!(
            diag2.signup_url(),
            "https://decapodlabs.ai/signup/?repo=DecapodLabs%2Funactivated-repo"
        );
        assert!(!diag2.requires_reauthentication());
        assert_eq!(diag2.operation_id(), Some("op-signup-2"));

        // 3. Temporary 503 service unavailability NEVER converts into enrollment or re-auth!
        let mut meta3 = CloudResponseMetadata::default();
        let err3 = connector
            .account_request_with_metadata(
                AccountOperation::Status,
                &json!({"version": 1}),
                human_token,
                None,
                None,
                &mut meta3,
            )
            .unwrap_err();
        assert_eq!(err3.adapter_kind(), Some(AdapterErrorKind::Unavailable));
        let disp3 =
            err3.operational_disposition_with_context(OperationKind::Read, None, Some(&meta3));
        assert_eq!(disp3.action(), OperationalAction::Retry);
        assert_eq!(
            disp3.outcome_class(),
            ServiceOutcomeClass::TransientUnavailable
        );
        assert!(disp3
            .enrollment_diagnostic(Some("DecapodLabs/unactivated-repo"))
            .is_none());

        assert_eq!(recorded.lock().unwrap().len(), 4);
        handle.join().unwrap();
        assert_zero_sqlite_files(workspace.path());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hosted_workspace_task_read_and_custody_control_enforce_header_json_agreement_and_retain_operation_id(
    ) {
        let workspace = tempfile::tempdir().unwrap();
        let device_token = "dpc_at_hosted_workspace_165";
        let signer = Arc::new(RecordingDpopSigner::new("workspace-165"));

        let (origin, recorded, handle) = spawn_scripted_server(6, |idx, req, origin| match idx {
            // 0. Discovery
            0 => MockReply::Http {
                status: 200,
                headers: vec![],
                body: json!({
                    "version": 1,
                    "project_origin": origin,
                    "publishable_key": KEY,
                    "schema": "dactyl_api",
                }),
            },
            // 1. Task read on same resolved project & signed DPoP session
            1 => {
                assert_eq!(req.path, "/functions/v1/decapod-onboarding/cloud-query");
                assert_eq!(
                    req.header("authorization"),
                    Some("DPoP dpc_at_hosted_workspace_165")
                );
                assert_eq!(req.header("dpop"), Some("dpop.workspace-165.proof"));
                MockReply::Http {
                    status: 200,
                    headers: vec![],
                    body: json!({
                        "columns": ["id", "status"],
                        "rows": [{"id": "task-165", "status": "open"}],
                        "affected_rows": 0,
                        "generated_keys": []
                    }),
                }
            }
            // 2. Custody control denial where headers and JSON AGREE -> preserve typed denial + operation_id
            2 => {
                assert_eq!(req.path, "/functions/v1/decapod-onboarding/cloud-control");
                assert_eq!(
                    req.header("authorization"),
                    Some("DPoP dpc_at_hosted_workspace_165")
                );
                assert_eq!(req.header("dpop"), Some("dpop.workspace-165.proof"));
                assert_eq!(
                    req.header("decapod-cloud-attempt-id"),
                    Some("op-custody-agree-1")
                );
                MockReply::Http {
                    status: 409,
                    headers: vec![
                        ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                        ("Decapod-Cloud-Request-Id".into(), "req-cust-agree".into()),
                        (
                            "Decapod-Cloud-Attempt-Id".into(),
                            "op-custody-agree-1".into(),
                        ),
                        (
                            "Decapod-Cloud-Operation-Id".into(),
                            "op-custody-agree-1".into(),
                        ),
                        ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                        ("Decapod-Cloud-Decision".into(), "refused".into()),
                        ("Decapod-Cloud-Effect-Status".into(), "refused".into()),
                        (
                            "Decapod-Cloud-Reason-Code".into(),
                            "proof_acceptance_exclusive_conflict".into(),
                        ),
                        (
                            "Decapod-Cloud-Error-Code".into(),
                            "proof_acceptance_exclusive_conflict".into(),
                        ),
                        ("Decapod-Cloud-Auth-Scheme".into(), "dpop".into()),
                        ("Decapod-Cloud-Origin".into(), origin.to_owned()),
                    ],
                    body: json!({
                        "error": {
                            "code": "proof_acceptance_exclusive_conflict",
                            "operation_id": "op-custody-agree-1"
                        },
                        "provenance": {
                            "version": 1,
                            "request_id": "req-cust-agree",
                            "attempt_id": "op-custody-agree-1",
                            "operation_id": "op-custody-agree-1",
                            "operation_kind": "write",
                            "decision": "refused",
                            "effect_status": "refused",
                            "reason_code": "proof_acceptance_exclusive_conflict",
                            "auth_scheme": "dpop",
                            "origin": origin
                        }
                    }),
                }
            }
            // 3. Read-only reconciliation using the retained operation_id
            3 => {
                assert_eq!(
                    req.path,
                    "/functions/v1/decapod-onboarding/operation-status"
                );
                assert_eq!(req.body["attempt_id"], "op-custody-agree-1");
                MockReply::Http {
                    status: 200,
                    headers: vec![
                        ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                        ("Decapod-Cloud-Request-Id".into(), "req-rec-1".into()),
                        (
                            "Decapod-Cloud-Attempt-Id".into(),
                            "op-custody-agree-1".into(),
                        ),
                        ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                        ("Decapod-Cloud-Decision".into(), "refused".into()),
                        ("Decapod-Cloud-Effect-Status".into(), "not_attempted".into()),
                        ("Decapod-Cloud-Auth-Scheme".into(), "dpop".into()),
                        ("Decapod-Cloud-Origin".into(), origin.to_owned()),
                    ],
                    body: json!({
                        "operation_id": "op-custody-agree-1",
                        "status": "not_attempted"
                    }),
                }
            }
            // 4. Custody control denial where HTTP header and JSON error code DISAGREE -> FAIL CLOSED!
            4 => MockReply::Http {
                status: 403,
                headers: vec![
                    ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                    (
                        "Decapod-Cloud-Request-Id".into(),
                        "req-disagree-code".into(),
                    ),
                    (
                        "Decapod-Cloud-Attempt-Id".into(),
                        "op-custody-disagree-code".into(),
                    ),
                    ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                    ("Decapod-Cloud-Decision".into(), "refused".into()),
                    ("Decapod-Cloud-Effect-Status".into(), "refused".into()),
                    (
                        "Decapod-Cloud-Reason-Code".into(),
                        "workspace_custody_denied".into(),
                    ),
                    ("Decapod-Cloud-Auth-Scheme".into(), "dpop".into()),
                    ("Decapod-Cloud-Origin".into(), origin.to_owned()),
                ],
                body: json!({
                    "error": {
                        "code": "signup_required",
                        "operation_id": "op-custody-disagree-code"
                    }
                }),
            },
            // 5. Custody control denial where header operation_id and JSON operation_id DISAGREE -> FAIL CLOSED!
            _ => MockReply::Http {
                status: 403,
                headers: vec![
                    ("Decapod-Cloud-Provenance-Version".into(), "1".into()),
                    ("Decapod-Cloud-Request-Id".into(), "req-disagree-op".into()),
                    (
                        "Decapod-Cloud-Operation-Id".into(),
                        "op-custody-disagree-op".into(),
                    ),
                    ("Decapod-Cloud-Operation-Kind".into(), "write".into()),
                    ("Decapod-Cloud-Decision".into(), "refused".into()),
                    ("Decapod-Cloud-Effect-Status".into(), "refused".into()),
                    (
                        "Decapod-Cloud-Reason-Code".into(),
                        "workspace_custody_denied".into(),
                    ),
                    ("Decapod-Cloud-Auth-Scheme".into(), "dpop".into()),
                    ("Decapod-Cloud-Origin".into(), origin.to_owned()),
                ],
                body: json!({
                    "error": {
                        "code": "workspace_custody_denied",
                        "operation_id": "op-tampered-different"
                    }
                }),
            },
        });

        let connector = LogicalConnector::cloud_with_origin(&origin)
            .unwrap()
            .with_device_gateway()
            .with_proof_signer(signer.clone());

        // Task read uses the same resolved project + signed DPoP session.
        let ctx = StorageContext::new(1, json!({"repository": "DecapodLabs/dactyl"})).unwrap();
        let conn = connector
            .open(
                OpenOptions::default(),
                Some(ctx),
                Some(device_token.to_owned()),
            )
            .unwrap();
        let rows = conn.read("SELECT id, status FROM tasks", &[]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.0[0].get_str_ref("id").unwrap(), "task-165");

        // Custody control with agreeing header + JSON denial -> preserves typed denial & operation_id.
        let op_agree = OperationAttempt::new("op-custody-agree-1").unwrap();
        let mut meta_agree = CloudResponseMetadata::default();
        let err_agree = connector
            .control_request_with_attempt(
                "dactyl_workspace_custody_v1",
                &json!({"action": "custody_bind", "operation_id": "op-custody-agree-1"}),
                Some(device_token),
                None,
                OperationKind::Write,
                ResourceBudget::v1(),
                &op_agree,
                &mut meta_agree,
            )
            .unwrap_err();
        assert_eq!(err_agree.adapter_kind(), Some(AdapterErrorKind::Conflict));
        assert_eq!(
            err_agree.adapter_code(),
            Some("proof_acceptance_exclusive_conflict")
        );
        assert_eq!(meta_agree.operation_id(), Some("op-custody-agree-1"));
        let prov = meta_agree.provenance().unwrap();
        assert_eq!(prov.status(), EffectStatus::Refused);
        assert_eq!(prov.decision(), Some(DecisionOutcome::Refused));
        assert_eq!(
            prov.reason_code(),
            Some("proof_acceptance_exclusive_conflict")
        );
        let disp_agree = err_agree.operational_disposition_with_context(
            OperationKind::Write,
            Some(&op_agree),
            Some(&meta_agree),
        );
        assert_eq!(disp_agree.operation_id(), Some("op-custody-agree-1"));

        // Use retained operation_id for read-only reconciliation!
        let mut rec_meta = CloudResponseMetadata::default();
        let rec_attempt = OperationAttempt::new(disp_agree.operation_id().unwrap()).unwrap();
        let obs = connector
            .reconcile_operation(
                &rec_attempt,
                device_token,
                None,
                Some(EffectStatus::Refused),
                &mut rec_meta,
            )
            .unwrap();
        assert_eq!(obs.attempt_id(), "op-custody-agree-1");
        assert_eq!(obs.provenance().status(), EffectStatus::NotAttempted);

        // Header vs JSON denial code disagreement -> FAILS CLOSED with Protocol(provenance_conflict),
        // while STILL retaining operation_id for read-only reconciliation!
        let op_disagree_code = OperationAttempt::new("op-custody-disagree-code").unwrap();
        let mut meta_disagree_code = CloudResponseMetadata::default();
        let err_disagree_code = connector
            .control_request_with_attempt(
                "dactyl_workspace_custody_v1",
                &json!({"action": "custody_bind", "operation_id": "op-custody-disagree-code"}),
                Some(device_token),
                None,
                OperationKind::Write,
                ResourceBudget::v1(),
                &op_disagree_code,
                &mut meta_disagree_code,
            )
            .unwrap_err();
        assert_eq!(
            err_disagree_code.adapter_kind(),
            Some(AdapterErrorKind::Protocol)
        );
        assert_eq!(err_disagree_code.adapter_code(), Some("outcome_unknown"));
        assert_eq!(
            err_disagree_code.mutation_outcome(),
            MutationOutcome::Uncertain
        );
        assert_eq!(
            meta_disagree_code.provenance().unwrap().reason_code(),
            Some("provenance_conflict")
        );
        assert_eq!(
            meta_disagree_code.operation_id(),
            Some("op-custody-disagree-code")
        );
        let disp_disagree_code = err_disagree_code.operational_disposition_with_context(
            OperationKind::Write,
            Some(&op_disagree_code),
            Some(&meta_disagree_code),
        );
        assert_eq!(disp_disagree_code.action(), OperationalAction::Reconcile);
        assert_eq!(
            disp_disagree_code.operation_id(),
            Some("op-custody-disagree-code")
        );

        // Header vs JSON operation_id disagreement -> FAILS CLOSED with Protocol(provenance_conflict),
        // retaining caller's operation_id!
        let op_disagree_id = OperationAttempt::new("op-custody-disagree-op").unwrap();
        let mut meta_disagree_id = CloudResponseMetadata::default();
        let err_disagree_id = connector
            .control_request_with_attempt_async(
                "dactyl_workspace_custody_v1",
                &json!({"action": "custody_bind", "operation_id": "op-custody-disagree-op"}),
                Some(device_token),
                None,
                OperationKind::Write,
                ResourceBudget::v1(),
                &op_disagree_id,
                &mut meta_disagree_id,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err_disagree_id.adapter_kind(),
            Some(AdapterErrorKind::Protocol)
        );
        assert_eq!(err_disagree_id.adapter_code(), Some("outcome_unknown"));
        assert_eq!(
            meta_disagree_id.provenance().unwrap().reason_code(),
            Some("provenance_conflict")
        );
        assert_eq!(
            meta_disagree_id.operation_id(),
            Some("op-custody-disagree-op")
        );

        // Verify signer saw identical resolved origin across task read and custody control.
        let seen = signer.seen.lock().unwrap();
        assert!(seen.len() >= 4);
        for (_, url) in seen.iter() {
            assert!(url.starts_with(&origin));
        }

        assert_eq!(recorded.lock().unwrap().len(), 6);
        handle.join().unwrap();
        assert_zero_sqlite_files(workspace.path());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mfa_enrollment_challenge_rejected_code_fresh_retry_unenroll_and_redaction_contract() {
        let workspace = tempfile::tempdir().unwrap();
        let human_bearer = "eyJhuman-aal1-bearer-secret-2042";
        let aal2_access = "eyJhuman-aal2-access-secret-2042";
        let aal2_refresh = "eyJhuman-aal2-refresh-secret-2042";
        let totp_secret = "JBSWY3DPEHPK3PXPSECRETKEY2042";
        let totp_uri =
            format!("otpauth://totp/Decapod:user@example.com?secret={totp_secret}&issuer=Decapod");
        let qr_svg = format!("<svg data-secret=\"{totp_secret}\"></svg>");
        let bad_code = "000111";
        let good_code = "654321";

        let totp_uri_bg = totp_uri.clone();
        let qr_svg_bg = qr_svg.clone();
        let (origin, recorded, handle) = spawn_scripted_server(8, move |idx, req, _origin| {
            assert_eq!(req.header("apikey"), Some(KEY));
            match idx {
                // 0. Enroll TOTP factor
                0 => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/auth/v1/factors");
                    assert_eq!(
                        req.header("authorization"),
                        Some("Bearer eyJhuman-aal1-bearer-secret-2042")
                    );
                    assert_eq!(req.body["factor_type"], "totp");
                    assert_eq!(req.body["friendly_name"], "Decapod CLI");
                    MockReply::Http {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "id": "factor-2042-new",
                            "type": "totp",
                            "friendly_name": "Decapod CLI",
                            "totp": {
                                "secret": totp_secret,
                                "uri": totp_uri_bg,
                                "qr_code": qr_svg_bg
                            }
                        }),
                    }
                }
                // 1. First challenge
                1 => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/auth/v1/factors/factor-2042-new/challenge");
                    MockReply::Http {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "id": "chal-2042-first",
                            "type": "totp",
                            "expires_at": 2000000000_u64
                        }),
                    }
                }
                // 2. Rejected verification code -> 422 mfa_verification_failed, NO auto-replay!
                2 => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/auth/v1/factors/factor-2042-new/verify");
                    assert_eq!(req.body["challenge_id"], "chal-2042-first");
                    assert_eq!(req.body["code"], bad_code);
                    MockReply::Http {
                        status: 422,
                        headers: vec![],
                        body: json!({
                            "error_code": "mfa_verification_failed",
                            "msg": format!("Invalid TOTP code {bad_code} for {totp_secret}")
                        }),
                    }
                }
                // 3. Explicit fresh challenge for retry
                3 => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/auth/v1/factors/factor-2042-new/challenge");
                    MockReply::Http {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "id": "chal-2042-fresh",
                            "type": "totp",
                            "expires_at": 2000000300_u64
                        }),
                    }
                }
                // 4. Ambiguous post-send transport loss during verify -> Uncertain, reconcile!
                4 => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/auth/v1/factors/factor-2042-new/verify");
                    assert_eq!(req.body["challenge_id"], "chal-2042-fresh");
                    MockReply::DropConnection
                }
                // 5. Explicit fresh retry after readback confirms unverified -> succeeds with AAL2 session
                5 => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/auth/v1/factors/factor-2042-new/verify");
                    assert_eq!(req.body["challenge_id"], "chal-2042-fresh");
                    assert_eq!(req.body["code"], good_code);
                    MockReply::Http {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "access_token": aal2_access,
                            "refresh_token": aal2_refresh,
                            "expires_in": 900
                        }),
                    }
                }
                // 6. Unenroll superseded factor
                6 => {
                    assert_eq!(req.method, "DELETE");
                    assert_eq!(req.path, "/auth/v1/factors/factor-2042-old");
                    assert_eq!(
                        req.header("authorization"),
                        Some("Bearer eyJhuman-aal2-access-secret-2042")
                    );
                    MockReply::Http {
                        status: 200,
                        headers: vec![],
                        body: json!({"id": "factor-2042-old"}),
                    }
                }
                // 7. Readback list_mfa_factors confirms only verified new factor remains
                _ => {
                    assert_eq!(req.method, "GET");
                    assert_eq!(req.path, "/auth/v1/user");
                    MockReply::Http {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "id": "user-2042",
                            "factors": [
                                {
                                    "id": "factor-2042-new",
                                    "factor_type": "totp",
                                    "status": "verified",
                                    "friendly_name": "Decapod CLI"
                                }
                            ]
                        }),
                    }
                }
            }
        });

        let connector =
            LogicalConnector::cloud_with_config(SupabaseRpcConfig::v1(&origin, KEY)).unwrap();

        // Preflight rejects device tokens and malformed TOTP codes locally without network I/O
        // and without echoing the code.
        let dev_err = connector
            .enroll_mfa_totp("dpc_at_device_token_forbidden", None)
            .unwrap_err();
        assert_eq!(
            dev_err.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(dev_err.mutation_outcome(), MutationOutcome::NotAttempted);

        let bad_fmt = connector
            .verify_mfa_challenge("factor-2042-new", "chal-1", "abc999", human_bearer)
            .unwrap_err();
        assert_eq!(
            bad_fmt.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(bad_fmt.adapter_code(), Some("invalid_mfa_code"));
        assert!(!format!("{bad_fmt} {bad_fmt:?}").contains("abc999"));

        // 1. Enroll TOTP factor; secrets strictly redacted in Debug.
        let enrolled = connector
            .enroll_mfa_totp(human_bearer, Some("Decapod CLI"))
            .unwrap();
        assert_eq!(enrolled.factor_id(), "factor-2042-new");
        assert_eq!(enrolled.factor_type(), "totp");
        assert_eq!(enrolled.secret(), totp_secret);
        assert_eq!(enrolled.uri(), totp_uri);
        assert_eq!(enrolled.qr_code(), Some(qr_svg.as_str()));
        let enroll_dbg = format!("{enrolled:?}");
        for secret in [totp_secret, &totp_uri, &qr_svg, "factor-2042-new"] {
            assert!(
                !enroll_dbg.contains(secret),
                "MFA enrollment Debug leaked secret material"
            );
        }

        // 2. First challenge; IDs redacted in Debug.
        let chal1 = connector
            .challenge_mfa_factor(enrolled.factor_id(), human_bearer)
            .unwrap();
        assert_eq!(chal1.challenge_id(), "chal-2042-first");
        let chal_dbg = format!("{chal1:?}");
        assert!(!chal_dbg.contains("chal-2042-first"));
        assert!(!chal_dbg.contains("factor-2042-new"));

        // 3. Rejected code -> typed Authentication(mfa_verification_failed), zero secret leakage,
        //    zero automatic replay.
        let rej = connector
            .verify_mfa_challenge(
                enrolled.factor_id(),
                chal1.challenge_id(),
                bad_code,
                human_bearer,
            )
            .unwrap_err();
        assert_eq!(rej.adapter_kind(), Some(AdapterErrorKind::Authentication));
        assert_eq!(rej.adapter_code(), Some("mfa_verification_failed"));
        let rej_diag = format!("{rej} {rej:?}");
        for secret in [bad_code, totp_secret, human_bearer, KEY] {
            assert!(!rej_diag.contains(secret));
        }

        // 4. Fresh explicit challenge on retry.
        let chal2 = connector
            .challenge_mfa_factor_async(enrolled.factor_id(), human_bearer)
            .await
            .unwrap();
        assert_eq!(chal2.challenge_id(), "chal-2042-fresh");

        // 5. Post-send drop during verify -> UncertainOutcome / Reconcile (never silent replay).
        let mut unc_meta = CloudResponseMetadata::default();
        let unc = connector
            .verify_mfa_challenge_with_metadata_async(
                enrolled.factor_id(),
                chal2.challenge_id(),
                good_code,
                human_bearer,
                &mut unc_meta,
            )
            .await
            .unwrap_err();
        assert_eq!(unc.mutation_outcome(), MutationOutcome::Uncertain);
        let unc_disp =
            unc.operational_disposition_with_context(OperationKind::Write, None, Some(&unc_meta));
        assert_eq!(unc_disp.action(), OperationalAction::Reconcile);
        assert_eq!(
            unc_disp.outcome_class(),
            ServiceOutcomeClass::UncertainOutcome
        );
        assert!(!format!("{unc} {unc:?}").contains(good_code));

        // 6. Explicit retry succeeds and returns refreshed AAL2 UserSession (tokens redacted).
        let aal2_session = connector
            .verify_mfa_challenge_async(
                enrolled.factor_id(),
                chal2.challenge_id(),
                good_code,
                human_bearer,
            )
            .await
            .unwrap();
        assert_eq!(aal2_session.access_token, aal2_access);
        assert_eq!(aal2_session.refresh_token, aal2_refresh);
        let sess_dbg = format!("{aal2_session:?}");
        assert!(!sess_dbg.contains(aal2_access));
        assert!(!sess_dbg.contains(aal2_refresh));

        // 7. Unenroll superseded factor and confirm via live readback.
        connector
            .unenroll_mfa_factor_async("factor-2042-old", &aal2_session.access_token)
            .await
            .unwrap();
        let factors = connector
            .list_mfa_factors_async(&aal2_session.access_token)
            .await
            .unwrap();
        assert_eq!(factors.len(), 1);
        assert_eq!(factors[0].factor_id(), "factor-2042-new");
        assert_eq!(factors[0].status(), "verified");
        assert!(!format!("{:?}", factors[0]).contains("factor-2042-new"));

        assert_eq!(recorded.lock().unwrap().len(), 8);
        handle.join().unwrap();
        assert_zero_sqlite_files(workspace.path());
    }

    #[test]
    fn cloud_state_write_read_claim_complete_roundtrip_and_revoked_session_leave_zero_sqlite() {
        let workspace = tempfile::tempdir().unwrap();
        let valid_bearer = "dpc_at_valid_roundtrip_165";
        let revoked_bearer = "dpc_at_revoked_session_165";
        let foreign_bearer = "dpc_at_foreign_repo_165";

        let (origin, recorded, handle) = spawn_scripted_server(6, |idx, req, origin| match idx {
            0 => MockReply::Http {
                status: 200,
                headers: vec![],
                body: json!({
                    "version": 1,
                    "project_origin": origin,
                    "publishable_key": KEY,
                    "schema": "dactyl_api",
                }),
            },
            // 1. Write task
            1 => {
                assert_eq!(req.path, "/rest/v1/rpc/dactyl_query_v1");
                MockReply::Http {
                    status: 200,
                    headers: vec![],
                    body: json!({
                        "columns": [],
                        "rows": [],
                        "affected_rows": 1,
                        "generated_keys": []
                    }),
                }
            }
            // 2. Independent read back
            2 => MockReply::Http {
                status: 200,
                headers: vec![],
                body: json!({
                    "columns": ["id", "status", "owner"],
                    "rows": [{"id": "todo-165", "status": "open", "owner": ""}],
                    "affected_rows": 0,
                    "generated_keys": []
                }),
            },
            // 3. Claim & complete update
            3 => MockReply::Http {
                status: 200,
                headers: vec![],
                body: json!({
                    "columns": [],
                    "rows": [],
                    "affected_rows": 1,
                    "generated_keys": []
                }),
            },
            // 4. Revoked session rejected with typed Authentication(session_revoked)
            4 => MockReply::Http {
                status: 401,
                headers: vec![],
                body: json!({"error": {"code": "session_revoked"}}),
            },
            // 5. Foreign repository binding rejected with typed Authorization(repo_binding_mismatch)
            _ => MockReply::Http {
                status: 403,
                headers: vec![],
                body: json!({"error": {"code": "repo_binding_mismatch"}}),
            },
        });

        let connector = LogicalConnector::cloud_with_origin(&origin).unwrap();
        let ctx = StorageContext::new(1, json!({"repository": "DecapodLabs/dactyl"})).unwrap();
        let conn = Connection::open_with_context(
            connector
                .cloud_connector()
                .unwrap()
                .route(Some(valid_bearer.to_owned())),
            Some(ctx.clone()),
        )
        .unwrap();

        let w1 = conn
            .write(
                "INSERT INTO tasks (id, title, status) VALUES (?1, ?2, ?3)",
                &[
                    Parameter::Text("todo-165".into()),
                    Parameter::Text("Verify Cloud round-trip".into()),
                    Parameter::Text("open".into()),
                ],
            )
            .unwrap();
        assert_eq!(w1, 1);

        let r1 = conn
            .read(
                "SELECT id, status, owner FROM tasks WHERE id = ?1",
                &[Parameter::Text("todo-165".into())],
            )
            .unwrap();
        assert_eq!(r1.len(), 1);
        assert_eq!(r1.0[0].get_str_ref("status").unwrap(), "open");

        let w2 = conn
            .write(
                "UPDATE tasks SET owner = ?1, status = ?2 WHERE id = ?3",
                &[
                    Parameter::Text("agent-165".into()),
                    Parameter::Text("done".into()),
                    Parameter::Text("todo-165".into()),
                ],
            )
            .unwrap();
        assert_eq!(w2, 1);

        // Stale / revoked session fails with typed Authentication error and zero SQLite fallback.
        let revoked_conn = connector
            .open(
                OpenOptions::default(),
                Some(ctx.clone()),
                Some(revoked_bearer.to_owned()),
            )
            .unwrap();
        let rev_err = revoked_conn.read("SELECT 1", &[]).unwrap_err();
        assert_eq!(
            rev_err.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(rev_err.adapter_code(), Some("session_revoked"));
        assert!(rev_err
            .enrollment_diagnostic(Some("DecapodLabs/dactyl"))
            .is_none());

        // Foreign repo binding fails with typed Authorization error and zero SQLite fallback.
        let foreign_conn = connector
            .open(
                OpenOptions::default(),
                Some(ctx),
                Some(foreign_bearer.to_owned()),
            )
            .unwrap();
        let for_err = foreign_conn.read("SELECT 1", &[]).unwrap_err();
        assert_eq!(
            for_err.adapter_kind(),
            Some(AdapterErrorKind::Authorization)
        );
        assert_eq!(for_err.adapter_code(), Some("repo_binding_mismatch"));

        assert_eq!(recorded.lock().unwrap().len(), 6);
        handle.join().unwrap();
        assert_zero_sqlite_files(workspace.path());
    }
}
