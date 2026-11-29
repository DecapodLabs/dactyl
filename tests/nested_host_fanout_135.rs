//! Nested-host fan-out and host-neutral Cloud transport acceptance suite for
//! Dactyl #135 (2026-11-28 extensions).
//!
//! Proves that current released `dactyl-db` (`v0.22.0`) satisfies both
//! 2026-11-28 #135 transport extensions with zero runtime changes to `src/`:
//! - Authorized engineer A runs a parent agent that delegates independent
//!   child tasks while engineer B resumes on a separate authenticated host.
//! - Dactyl forwards only opaque versioned `StorageContext` and per-request
//!   `OperationAttempt` / `EffectProvenance` metadata without introducing
//!   provider-name authentication, prompt interpretation, or child-graph
//!   scheduling.
//! - Distinct principals, explicit repository authorization, stable
//!   idempotency identities, interleaved reads, concurrent atomic CAS claims,
//!   commit-before-ack loss (`MutationOutcome::Uncertain` +
//!   `OperationalAction::Reconcile`), host restart readback reconciliation
//!   (`ObservationSource::ServerReadback`), revocation, replayed cross-tenant
//!   reviewer receipt refusal, secret redaction, and zero implicit local
//!   SQLite fallback hold cleanly.
//!
//! Evidence classes:
//! - `synthetic_http` (`#[cfg(feature = "supabase")]`): loopback raw TCP/HTTP
//!   authoritative Cloud fixture with DPoP and fault injection.
//! - `local_sqlite` (`#[cfg(all(feature = "sqlite", feature = "supabase"))]`)
//!   retained local SQLite zero-fallback verification.
//! - `local_postgres`, `hosted_supabase`, `live_propodus`: unavailable offline.

use dactyl_db::{
    AuthScheme, EffectStatus, LogicalTarget, ObservationSource, OperationAttempt,
    OperationalAction, StorageContext, PROVENANCE_CONTRACT_VERSION,
};
use serde_json::json;

#[test]
fn nested_host_opaque_context_and_redaction_work_across_all_features() {
    assert_eq!(PROVENANCE_CONTRACT_VERSION, 1);

    let ctx = StorageContext::new(
        1,
        json!({
            "org_id": "decapodlabs",
            "repo_id": "dactyl",
            "task_id": "task-parent-1",
            "parent_task_id": "root",
            "operation": "delegate"
        }),
    )
    .expect("opaque nested-host storage context must validate");
    assert_eq!(ctx.version(), 1);
    assert_eq!(ctx.payload()["org_id"], "decapodlabs");
    assert_eq!(ctx.payload()["repo_id"], "dactyl");
    assert_eq!(ctx.payload()["task_id"], "task-parent-1");

    let attempt = OperationAttempt::new("att-nested-child-secret-01")
        .unwrap()
        .with_request_digest("sha256-opaque-digest-secret-01")
        .unwrap()
        .with_scope_ref("decapodlabs/dactyl/child-1")
        .unwrap();

    let dbg_attempt = format!("{attempt:?}");
    assert!(!dbg_attempt.contains("att-nested-child-secret-01"));
    assert!(!dbg_attempt.contains("sha256-opaque-digest-secret-01"));
    assert!(!dbg_attempt.contains("decapodlabs/dactyl/child-1"));

    let target = LogicalTarget::first_party_cloud();
    let dbg_target = format!("{target:?}");
    assert!(!dbg_target.contains("api.decapodlabs.ai"));

    assert_ne!(AuthScheme::Bearer, AuthScheme::DPoP);
    assert_ne!(EffectStatus::Uncertain, EffectStatus::CommittedObserved);
    assert_ne!(
        ObservationSource::TransportFault,
        ObservationSource::ServerReadback
    );
    assert_ne!(OperationalAction::Reconcile, OperationalAction::Retry);
}

#[cfg(feature = "supabase")]
mod nested_host_fanout_transport_135 {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;
    use std::time::Duration;

    use dactyl_db::{
        AccessMode, AdapterErrorKind, AuthScheme, CloudResponseMetadata, Connection,
        DatastoreRoute, DecisionOutcome, EffectStatus, FailureOrigin, LogicalConnector,
        MutationOutcome, ObservationSource, OpenOptions, Operation, OperationAttempt,
        OperationKind, OperationalAction, Parameter, RequestProof, RequestProofInput,
        RequestProofSigner, ResourceBudget, StorageContext, SupabaseRpcConfig,
        PROVENANCE_CONTRACT_VERSION,
    };
    use serde_json::{json, Value};

    const PUBLISHABLE_KEY: &str = "sb_publishable_nested_fanout_135";
    const TOKEN_ENG_A: &str = "dpc_at_eng_a_secret_991";
    const TOKEN_ENG_B: &str = "dpc_at_eng_b_secret_772";
    const DEVICE_JKT_A: &str = "jkt-device-host-a-991";
    const DEVICE_JKT_B: &str = "jkt-device-host-b-772";
    const SPOOFED_CHILD_TOKEN: &str = "claude-child-session-42";
    const SPOOFED_PROVIDER_TOKEN: &str = "grok-build-agent-7";

    struct DeviceDpopSigner {
        jkt: String,
        host_label: String,
        signed_count: AtomicUsize,
    }

    impl DeviceDpopSigner {
        fn new(jkt: &str, host_label: &str) -> Arc<Self> {
            Arc::new(Self {
                jkt: jkt.to_owned(),
                host_label: host_label.to_owned(),
                signed_count: AtomicUsize::new(0),
            })
        }
    }

    impl RequestProofSigner for DeviceDpopSigner {
        fn sign_request(
            &self,
            input: &RequestProofInput<'_>,
        ) -> Result<RequestProof, dactyl_db::DactylError> {
            let seq = self.signed_count.fetch_add(1, Ordering::SeqCst) + 1;
            let proof = format!(
                "dpop.jkt={}.host={}.htm={}.htu={}.seq={}",
                self.jkt,
                self.host_label,
                input.method(),
                input.canonical_url(),
                seq
            );
            RequestProof::dpop(proof)
        }
    }

    #[derive(Clone, Debug)]
    struct TaskRecord {
        id: String,
        parent_id: Option<String>,
        owner: Option<String>,
        status: String,
        version: i64,
    }

    #[derive(Clone, Debug)]
    struct RecordedAttempt {
        principal: String,
        request_digest: String,
        scope_ref: Option<String>,
        commit_seq: usize,
    }

    #[derive(Default)]
    struct CloudServerState {
        tasks: BTreeMap<String, TaskRecord>,
        attempts: HashMap<String, RecordedAttempt>,
        grants: HashMap<String, HashSet<String>>,
        revoked_sessions: HashSet<String>,
        drop_after_commit_attempts: HashSet<String>,
        commit_counter: usize,
        mutation_dispatches: HashMap<String, usize>,
        observed_contexts: Vec<Value>,
        observed_principals: Vec<String>,
    }

    impl CloudServerState {
        fn seeded() -> Self {
            let mut grants = HashMap::new();
            let mut repo_set_a = HashSet::new();
            repo_set_a.insert("decapodlabs/dactyl".to_owned());
            let mut repo_set_b = HashSet::new();
            repo_set_b.insert("decapodlabs/dactyl".to_owned());
            grants.insert("eng-a".to_owned(), repo_set_a);
            grants.insert("eng-b".to_owned(), repo_set_b);
            Self {
                grants,
                ..Self::default()
            }
        }
    }

    struct RawRequest {
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    impl RawRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }
    }

    enum ServerAction {
        Http {
            status: u16,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
        },
        DropBeforeResponse,
    }

    struct PilotCloudServer {
        origin: String,
        addr: std::net::SocketAddr,
        state: Arc<Mutex<CloudServerState>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl PilotCloudServer {
        fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let origin = format!("http://{addr}");
            let state = Arc::new(Mutex::new(CloudServerState::seeded()));
            let stop = Arc::new(AtomicBool::new(false));

            let origin_bg = origin.clone();
            let state_bg = state.clone();
            let stop_bg = stop.clone();

            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_bg.load(Ordering::SeqCst) {
                                break;
                            }
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let req = match read_raw_request(&mut stream) {
                                Some(r) => r,
                                None => continue,
                            };
                            let action = handle_pilot_request(&state_bg, &origin_bg, &req);
                            write_server_action(stream, action);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                origin,
                addr,
                state,
                stop,
                handle: Some(handle),
            }
        }

        fn origin(&self) -> &str {
            &self.origin
        }

        fn state(&self) -> &Arc<Mutex<CloudServerState>> {
            &self.state
        }
    }

    impl Drop for PilotCloudServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn read_raw_request(stream: &mut TcpStream) -> Option<RawRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head_str.lines();
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let _method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("").to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_length = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < head_end + content_length {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = buf[head_end..head_end + content_length].to_vec();
        Some(RawRequest {
            path,
            headers,
            body,
        })
    }

    fn write_server_action(mut stream: TcpStream, action: ServerAction) {
        match action {
            ServerAction::DropBeforeResponse => {
                let _ = stream.shutdown(Shutdown::Both);
                drop(stream);
            }
            ServerAction::Http {
                status,
                headers,
                body,
            } => {
                let mut raw = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str("\r\n");
                let _ = stream.write_all(raw.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_provenance_headers(
        origin: &str,
        req: &RawRequest,
        request_id: &str,
        effect_status: &str,
        decision: &str,
        operation_kind: &str,
        reason_code: Option<&str>,
        decision_ref: Option<&str>,
        auth_scheme: &str,
        override_digest: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut hdrs = vec![
            (
                "Decapod-Cloud-Provenance-Version".into(),
                PROVENANCE_CONTRACT_VERSION.to_string(),
            ),
            ("Decapod-Cloud-Request-Id".into(), request_id.into()),
            ("Decapod-Cloud-Effect-Status".into(), effect_status.into()),
            ("Decapod-Cloud-Decision".into(), decision.into()),
            ("Decapod-Cloud-Operation-Kind".into(), operation_kind.into()),
            ("Decapod-Cloud-Auth-Scheme".into(), auth_scheme.into()),
            ("Decapod-Cloud-Origin".into(), origin.into()),
        ];
        if let Some(att) = req.header("decapod-cloud-attempt-id") {
            hdrs.push(("Decapod-Cloud-Attempt-Id".into(), att.to_owned()));
        }
        if let Some(dig) = override_digest.or_else(|| req.header("decapod-cloud-request-digest")) {
            hdrs.push(("Decapod-Cloud-Request-Digest".into(), dig.to_owned()));
        }
        if let Some(scope) = req.header("decapod-cloud-scope-ref") {
            hdrs.push(("Decapod-Cloud-Scope-Ref".into(), scope.to_owned()));
        }
        if let Some(code) = reason_code {
            hdrs.push(("Decapod-Cloud-Reason-Code".into(), code.into()));
        }
        if let Some(dref) = decision_ref {
            hdrs.push(("Decapod-Cloud-Decision-Ref".into(), dref.into()));
        }
        hdrs
    }

    fn authenticate(
        state: &CloudServerState,
        req: &RawRequest,
    ) -> Result<(String, &'static str), (u16, &'static str, &'static str)> {
        let auth = req
            .header("authorization")
            .ok_or((401, "authentication_required", "bearer"))?;
        let (scheme, token) = if let Some(tok) = auth.strip_prefix("DPoP ") {
            ("dpop", tok)
        } else if let Some(tok) = auth.strip_prefix("Bearer ") {
            ("bearer", tok)
        } else {
            return Err((401, "invalid_token", "bearer"));
        };

        if token == SPOOFED_CHILD_TOKEN || token == SPOOFED_PROVIDER_TOKEN {
            return Err((401, "invalid_token", scheme));
        }

        let (principal, expected_jkt) = match token {
            TOKEN_ENG_A => ("eng-a", DEVICE_JKT_A),
            TOKEN_ENG_B => ("eng-b", DEVICE_JKT_B),
            _ => return Err((401, "invalid_token", scheme)),
        };

        if state.revoked_sessions.contains(principal) {
            return Err((401, "session_revoked", scheme));
        }

        if scheme == "dpop" {
            let proof = req
                .header("dpop")
                .ok_or((401, "dpop_proof_required", scheme))?;
            if !proof.contains(&format!("jkt={expected_jkt}")) {
                return Err((401, "dpop_jkt_mismatch", scheme));
            }
        }

        Ok((principal.to_owned(), scheme))
    }

    fn error_response(
        origin: &str,
        req: &RawRequest,
        status: u16,
        code: &str,
        operation_kind: &str,
        auth_scheme: &str,
    ) -> ServerAction {
        let hdrs = build_provenance_headers(
            origin,
            req,
            "req-refused",
            "refused",
            "refused",
            operation_kind,
            Some(code),
            Some("dec-refused"),
            auth_scheme,
            None,
        );
        ServerAction::Http {
            status,
            headers: hdrs,
            body: serde_json::to_vec(&json!({
                "error": { "code": code }
            }))
            .unwrap(),
        }
    }

    fn verify_opaque_context_and_grant(
        state: &mut CloudServerState,
        principal: &str,
        body_json: &Value,
    ) -> Result<String, &'static str> {
        let ctx = body_json.get("context").ok_or("invalid_context")?;
        let payload = ctx.get("payload").ok_or("invalid_context")?;

        // Hard boundary check: Dactyl must never inject provider prompts or
        // child-graph scheduling fields into StorageContext.
        assert!(payload.get("prompt").is_none());
        assert!(payload.get("provider_model").is_none());
        assert!(payload.get("child_scheduler").is_none());

        state.observed_contexts.push(ctx.clone());
        let org = payload
            .get("org_id")
            .and_then(Value::as_str)
            .ok_or("scope_denied")?;
        let repo = payload
            .get("repo_id")
            .and_then(Value::as_str)
            .ok_or("scope_denied")?;
        let full_repo = format!("{org}/{repo}");

        let allowed = state
            .grants
            .get(principal)
            .map(|set| set.contains(&full_repo))
            .unwrap_or(false);
        if !allowed {
            let had_any_grant = state
                .grants
                .get(principal)
                .map(|set| !set.is_empty())
                .unwrap_or(false);
            if !had_any_grant {
                return Err("grant_revoked");
            }
            return Err("scope_denied");
        }
        Ok(full_repo)
    }

    fn check_idempotency_conflict(
        state: &CloudServerState,
        principal: &str,
        req: &RawRequest,
    ) -> Result<(), &'static str> {
        if let Some(att_id) = req.header("decapod-cloud-attempt-id") {
            let req_digest = req.header("decapod-cloud-request-digest").unwrap_or("");
            if let Some(existing) = state.attempts.get(att_id) {
                if existing.principal != principal || existing.request_digest != req_digest {
                    return Err("idempotency_conflict");
                }
            }
        }
        Ok(())
    }

    fn execute_sql_op(
        state: &mut CloudServerState,
        principal: &str,
        sql: &str,
        params: &[Value],
    ) -> Result<Value, (u16, &'static str)> {
        if sql.starts_with("INSERT INTO tasks") {
            let id = params[0].as_str().unwrap().to_owned();
            let parent_id = params[1].as_str().map(str::to_owned);
            let status = params[2].as_str().unwrap().to_owned();
            state.tasks.insert(
                id.clone(),
                TaskRecord {
                    id,
                    parent_id,
                    owner: None,
                    status,
                    version: 1,
                },
            );
            Ok(json!({
                "columns": [],
                "rows": [],
                "affected_rows": 1,
                "generated_keys": []
            }))
        } else if sql.starts_with("UPDATE tasks SET owner") {
            let task_id = params[0].as_str().unwrap();
            let expected_version = params[1].as_i64().unwrap();
            let claimed_by = params[2].as_str().unwrap();
            // Hard boundary: claimed owner must match authenticated principal.
            if claimed_by != principal {
                return Err((403, "scope_denied"));
            }
            if let Some(row) = state.tasks.get_mut(task_id) {
                if row.owner.is_none() && row.version == expected_version {
                    row.owner = Some(principal.to_owned());
                    row.status = "claimed".to_owned();
                    row.version += 1;
                    return Ok(json!({
                        "columns": [],
                        "rows": [],
                        "affected_rows": 1,
                        "generated_keys": []
                    }));
                }
            }
            // CAS loser observes deterministic zero affected rows.
            Ok(json!({
                "columns": [],
                "rows": [],
                "affected_rows": 0,
                "generated_keys": []
            }))
        } else if sql.starts_with("UPDATE tasks SET status = 'done'") {
            let task_id = params[0].as_str().unwrap();
            if let Some(row) = state.tasks.get_mut(task_id) {
                row.status = "done".to_owned();
                row.version += 1;
                return Ok(json!({
                    "columns": [],
                    "rows": [],
                    "affected_rows": 1,
                    "generated_keys": []
                }));
            }
            Ok(json!({
                "columns": [],
                "rows": [],
                "affected_rows": 0,
                "generated_keys": []
            }))
        } else if sql.starts_with("SELECT id, parent_id, owner, status, version FROM tasks") {
            let rows: Vec<Value> = state
                .tasks
                .values()
                .map(|t| {
                    json!({
                        "id": t.id,
                        "parent_id": t.parent_id,
                        "owner": t.owner,
                        "status": t.status,
                        "version": t.version
                    })
                })
                .collect();
            Ok(json!({
                "columns": ["id", "parent_id", "owner", "status", "version"],
                "rows": rows,
                "affected_rows": 0,
                "generated_keys": []
            }))
        } else {
            Err((400, "invalid_query"))
        }
    }

    fn handle_pilot_request(
        state_arc: &Arc<Mutex<CloudServerState>>,
        origin: &str,
        req: &RawRequest,
    ) -> ServerAction {
        let mut state = state_arc.lock().unwrap();
        let body_json: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));

        let default_kind = req.header("decapod-cloud-operation-kind").unwrap_or("read");

        let (principal, auth_scheme) = match authenticate(&state, req) {
            Ok(ok) => ok,
            Err((status, code, scheme)) => {
                return error_response(origin, req, status, code, default_kind, scheme);
            }
        };
        state.observed_principals.push(principal.clone());

        if req.path.ends_with("/operation-status") {
            let att_id = body_json
                .get("attempt_id")
                .and_then(Value::as_str)
                .or_else(|| req.header("decapod-cloud-attempt-id"))
                .unwrap_or("");
            if let Some(rec) = state.attempts.get(att_id).cloned() {
                if let Some(req_dig) = body_json
                    .get("request_digest")
                    .and_then(Value::as_str)
                    .or_else(|| req.header("decapod-cloud-request-digest"))
                {
                    if req_dig != rec.request_digest {
                        return error_response(
                            origin,
                            req,
                            409,
                            "idempotency_conflict",
                            "read",
                            auth_scheme,
                        );
                    }
                }
                let hdrs = build_provenance_headers(
                    origin,
                    req,
                    "req-reconcile-op",
                    "committed_observed",
                    "allowed",
                    "read",
                    None,
                    Some("dec-reconciled-commit"),
                    auth_scheme,
                    Some(&rec.request_digest),
                );
                return ServerAction::Http {
                    status: 200,
                    headers: hdrs,
                    body: serde_json::to_vec(&json!({
                        "recorded": true,
                        "commit_seq": rec.commit_seq,
                        "scope_ref": rec.scope_ref
                    }))
                    .unwrap(),
                };
            }
            let hdrs = build_provenance_headers(
                origin,
                req,
                "req-reconcile-none",
                "not_attempted",
                "allowed",
                "read",
                Some("effect_not_observed"),
                Some("dec-reconciled-none"),
                auth_scheme,
                None,
            );
            return ServerAction::Http {
                status: 200,
                headers: hdrs,
                body: serde_json::to_vec(&json!({"recorded": false})).unwrap(),
            };
        }

        if req.path.ends_with("/cloud-control") {
            let func = body_json
                .get("function")
                .and_then(Value::as_str)
                .unwrap_or("");
            let payload = body_json
                .get("request")
                .cloned()
                .unwrap_or_else(|| json!({}));

            if func == "dactyl_ctrl_status" {
                let att_id = payload
                    .get("attempt_id")
                    .and_then(Value::as_str)
                    .or_else(|| req.header("decapod-cloud-attempt-id"))
                    .unwrap_or("");
                if let Some(rec) = state.attempts.get(att_id).cloned() {
                    let hdrs = build_provenance_headers(
                        origin,
                        req,
                        "req-ctrl-reconcile",
                        "committed_observed",
                        "allowed",
                        "read",
                        None,
                        Some("dec-ctrl-reconciled"),
                        auth_scheme,
                        Some(&rec.request_digest),
                    );
                    return ServerAction::Http {
                        status: 200,
                        headers: hdrs,
                        body: serde_json::to_vec(&json!({
                            "recorded": true,
                            "commit_seq": rec.commit_seq
                        }))
                        .unwrap(),
                    };
                }
                return error_response(origin, req, 404, "not_found", "read", auth_scheme);
            }

            if func == "propodus_accept_review_receipt_v1" {
                let receipt_tenant = payload
                    .get("receipt_tenant")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let receipt_candidate = payload
                    .get("receipt_candidate")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let target_candidate = payload
                    .get("target_candidate")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if receipt_tenant != "decapodlabs/dactyl" || receipt_candidate != target_candidate {
                    return error_response(origin, req, 403, "scope_denied", "write", auth_scheme);
                }
            }

            if let Err(code) = check_idempotency_conflict(&state, &principal, req) {
                return error_response(origin, req, 409, code, "write", auth_scheme);
            }

            let att_id = req
                .header("decapod-cloud-attempt-id")
                .unwrap_or("ctrl-no-att")
                .to_owned();
            *state.mutation_dispatches.entry(att_id.clone()).or_insert(0) += 1;
            state.commit_counter += 1;
            let seq = state.commit_counter;
            let digest = req
                .header("decapod-cloud-request-digest")
                .unwrap_or("ctrl-digest")
                .to_owned();
            state.attempts.insert(
                att_id.clone(),
                RecordedAttempt {
                    principal,
                    request_digest: digest,
                    scope_ref: req.header("decapod-cloud-scope-ref").map(str::to_owned),
                    commit_seq: seq,
                },
            );
            if state.drop_after_commit_attempts.contains(&att_id) {
                return ServerAction::DropBeforeResponse;
            }
            let hdrs = build_provenance_headers(
                origin,
                req,
                "req-ctrl-ok",
                "committed_observed",
                "allowed",
                "write",
                None,
                Some("dec-ctrl-ok"),
                auth_scheme,
                None,
            );
            return ServerAction::Http {
                status: 200,
                headers: hdrs,
                body: serde_json::to_vec(&json!({"accepted": true, "commit_seq": seq})).unwrap(),
            };
        }

        if req.path.ends_with("/cloud-batch") {
            if let Err(code) = verify_opaque_context_and_grant(&mut state, &principal, &body_json) {
                return error_response(origin, req, 403, code, "write", auth_scheme);
            }
            if let Err(code) = check_idempotency_conflict(&state, &principal, req) {
                return error_response(origin, req, 409, code, "write", auth_scheme);
            }
            let ops = body_json
                .get("operations")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let snapshot = state.tasks.clone();
            let mut results = Vec::with_capacity(ops.len());
            for op in &ops {
                let sql = op.get("sql").and_then(Value::as_str).unwrap_or("");
                let params = op
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                match execute_sql_op(&mut state, &principal, sql, &params) {
                    Ok(res) => results.push(res),
                    Err((status, code)) => {
                        state.tasks = snapshot;
                        return error_response(origin, req, status, code, "write", auth_scheme);
                    }
                }
            }
            state.commit_counter += 1;
            let seq = state.commit_counter;
            if let Some(att_id) = req.header("decapod-cloud-attempt-id") {
                *state
                    .mutation_dispatches
                    .entry(att_id.to_owned())
                    .or_insert(0) += 1;
                state.attempts.insert(
                    att_id.to_owned(),
                    RecordedAttempt {
                        principal,
                        request_digest: req
                            .header("decapod-cloud-request-digest")
                            .unwrap_or("")
                            .to_owned(),
                        scope_ref: req.header("decapod-cloud-scope-ref").map(str::to_owned),
                        commit_seq: seq,
                    },
                );
                if state.drop_after_commit_attempts.contains(att_id) {
                    return ServerAction::DropBeforeResponse;
                }
            }
            let hdrs = build_provenance_headers(
                origin,
                req,
                "req-batch-ok",
                "committed_observed",
                "allowed",
                "write",
                None,
                Some("dec-batch-ok"),
                auth_scheme,
                None,
            );
            return ServerAction::Http {
                status: 200,
                headers: hdrs,
                body: serde_json::to_vec(&json!({"results": results})).unwrap(),
            };
        }

        if req.path.ends_with("/cloud-query") {
            let kind = body_json
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("read");
            let is_write = kind != "read";
            if let Err(code) = verify_opaque_context_and_grant(&mut state, &principal, &body_json) {
                return error_response(
                    origin,
                    req,
                    403,
                    code,
                    if is_write { "write" } else { "read" },
                    auth_scheme,
                );
            }
            if is_write {
                if let Err(code) = check_idempotency_conflict(&state, &principal, req) {
                    return error_response(origin, req, 409, code, "write", auth_scheme);
                }
            }
            let sql = body_json.get("sql").and_then(Value::as_str).unwrap_or("");
            let params = body_json
                .get("params")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let result = match execute_sql_op(&mut state, &principal, sql, &params) {
                Ok(res) => res,
                Err((status, code)) => {
                    return error_response(
                        origin,
                        req,
                        status,
                        code,
                        if is_write { "write" } else { "read" },
                        auth_scheme,
                    );
                }
            };
            if is_write {
                state.commit_counter += 1;
                let seq = state.commit_counter;
                if let Some(att_id) = req.header("decapod-cloud-attempt-id") {
                    *state
                        .mutation_dispatches
                        .entry(att_id.to_owned())
                        .or_insert(0) += 1;
                    state.attempts.insert(
                        att_id.to_owned(),
                        RecordedAttempt {
                            principal,
                            request_digest: req
                                .header("decapod-cloud-request-digest")
                                .unwrap_or("")
                                .to_owned(),
                            scope_ref: req.header("decapod-cloud-scope-ref").map(str::to_owned),
                            commit_seq: seq,
                        },
                    );
                    if state.drop_after_commit_attempts.contains(att_id) {
                        return ServerAction::DropBeforeResponse;
                    }
                }
            }
            let hdrs = build_provenance_headers(
                origin,
                req,
                if is_write {
                    "req-write-ok"
                } else {
                    "req-read-ok"
                },
                "committed_observed",
                "allowed",
                if is_write { "write" } else { "read" },
                None,
                Some("dec-query-ok"),
                auth_scheme,
                None,
            );
            return ServerAction::Http {
                status: 200,
                headers: hdrs,
                body: serde_json::to_vec(&result).unwrap(),
            };
        }

        error_response(origin, req, 404, "not_found", default_kind, auth_scheme)
    }

    fn open_gateway_connection(
        origin: &str,
        token: &str,
        signer: Arc<dyn RequestProofSigner>,
        context: StorageContext,
    ) -> Connection {
        let rpc = SupabaseRpcConfig::v1(origin, PUBLISHABLE_KEY).with_device_gateway();
        let route =
            DatastoreRoute::supabase_rpc(rpc, Some(token.to_owned())).with_proof_signer(signer);
        Connection::open_with_options_and_context(
            route,
            OpenOptions {
                access_mode: AccessMode::ReadWrite,
                ..OpenOptions::default()
            },
            Some(context),
        )
        .unwrap()
    }

    fn repo_context(
        org: &str,
        repo: &str,
        task_id: &str,
        parent_task_id: Option<&str>,
    ) -> StorageContext {
        StorageContext::new(
            1,
            json!({
                "org_id": org,
                "repo_id": repo,
                "task_id": task_id,
                "parent_task_id": parent_task_id,
                "operation": "nested_fanout_pilot"
            }),
        )
        .unwrap()
    }

    #[test]
    fn nested_host_fanout_two_engineers_interleaved_reads_and_concurrent_claims() {
        let srv = PilotCloudServer::spawn();
        let signer_a = DeviceDpopSigner::new(DEVICE_JKT_A, "host-a");
        let signer_b = DeviceDpopSigner::new(DEVICE_JKT_B, "host-b");

        // 1. Engineer A on Host A initializes parent task + two independent child tasks atomically.
        let conn_a = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_A,
            signer_a.clone(),
            repo_context("decapodlabs", "dactyl", "task-parent-1", None),
        );
        let init_attempt = OperationAttempt::new("att-eng-a-fanout-init")
            .unwrap()
            .with_scope_ref("decapodlabs/dactyl/task-parent-1")
            .unwrap();
        let mut init_meta = CloudResponseMetadata::default();
        let init_res = conn_a
            .atomic_with_attempt(
                &[
                    Operation::write(
                        "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                        vec![
                            Parameter::Text("task-parent-1".into()),
                            Parameter::Null,
                            Parameter::Text("open".into()),
                        ],
                    ),
                    Operation::write(
                        "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                        vec![
                            Parameter::Text("task-child-1".into()),
                            Parameter::Text("task-parent-1".into()),
                            Parameter::Text("open".into()),
                        ],
                    ),
                    Operation::write(
                        "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                        vec![
                            Parameter::Text("task-child-2".into()),
                            Parameter::Text("task-parent-1".into()),
                            Parameter::Text("open".into()),
                        ],
                    ),
                ],
                &init_attempt,
                &mut init_meta,
            )
            .unwrap();
        assert_eq!(init_res.results.len(), 3);
        let init_prov = init_meta.provenance().expect("init provenance");
        assert_eq!(init_prov.status(), EffectStatus::CommittedObserved);
        assert_eq!(init_prov.decision(), Some(DecisionOutcome::Allowed));
        assert_eq!(
            init_prov.observation_source(),
            ObservationSource::DirectResponse
        );
        assert_eq!(init_prov.auth_scheme(), Some(AuthScheme::DPoP));
        assert!(init_prov.origin_bound());

        // 2. Concurrent claims on task-child-1 (Engineer A vs Engineer B on separate hosts),
        //    independent claim on task-child-2 by Engineer A, and interleaved reads by Engineer B.
        let barrier = Arc::new(Barrier::new(4));
        let origin = srv.origin().to_owned();

        let (claim_a_rows, claim_b_rows, child2_rows, reader_counts) = thread::scope(|scope| {
            let b1 = barrier.clone();
            let orig1 = origin.clone();
            let s1 = signer_a.clone();
            let t_claim_a = scope.spawn(move || {
                let c = open_gateway_connection(
                    &orig1,
                    TOKEN_ENG_A,
                    s1,
                    repo_context(
                        "decapodlabs",
                        "dactyl",
                        "task-child-1",
                        Some("task-parent-1"),
                    ),
                );
                let att = OperationAttempt::new("att-eng-a-claim-child-1")
                    .unwrap()
                    .with_scope_ref("decapodlabs/dactyl/task-child-1")
                    .unwrap();
                let mut meta = CloudResponseMetadata::default();
                b1.wait();
                let wr = c
                    .write_with_attempt(
                        "UPDATE tasks SET owner = $3 WHERE id = $1 AND version = $2",
                        &[
                            Parameter::Text("task-child-1".into()),
                            Parameter::Integer(1),
                            Parameter::Text("eng-a".into()),
                        ],
                        &att,
                        &mut meta,
                    )
                    .unwrap();
                assert_eq!(
                    meta.provenance().unwrap().status(),
                    EffectStatus::CommittedObserved
                );
                wr.affected_rows
            });

            let b2 = barrier.clone();
            let orig2 = origin.clone();
            let s2 = signer_b.clone();
            let t_claim_b = scope.spawn(move || {
                let c = open_gateway_connection(
                    &orig2,
                    TOKEN_ENG_B,
                    s2,
                    repo_context(
                        "decapodlabs",
                        "dactyl",
                        "task-child-1",
                        Some("task-parent-1"),
                    ),
                );
                let att = OperationAttempt::new("att-eng-b-claim-child-1")
                    .unwrap()
                    .with_scope_ref("decapodlabs/dactyl/task-child-1")
                    .unwrap();
                let mut meta = CloudResponseMetadata::default();
                b2.wait();
                let wr = c
                    .write_with_attempt(
                        "UPDATE tasks SET owner = $3 WHERE id = $1 AND version = $2",
                        &[
                            Parameter::Text("task-child-1".into()),
                            Parameter::Integer(1),
                            Parameter::Text("eng-b".into()),
                        ],
                        &att,
                        &mut meta,
                    )
                    .unwrap();
                assert_eq!(
                    meta.provenance().unwrap().status(),
                    EffectStatus::CommittedObserved
                );
                wr.affected_rows
            });

            let b3 = barrier.clone();
            let orig3 = origin.clone();
            let s3 = signer_a.clone();
            let t_claim_child2 = scope.spawn(move || {
                let c = open_gateway_connection(
                    &orig3,
                    TOKEN_ENG_A,
                    s3,
                    repo_context(
                        "decapodlabs",
                        "dactyl",
                        "task-child-2",
                        Some("task-parent-1"),
                    ),
                );
                let att = OperationAttempt::new("att-eng-a-claim-child-2")
                    .unwrap()
                    .with_scope_ref("decapodlabs/dactyl/task-child-2")
                    .unwrap();
                let mut meta = CloudResponseMetadata::default();
                b3.wait();
                let wr = c
                    .write_with_attempt(
                        "UPDATE tasks SET owner = $3 WHERE id = $1 AND version = $2",
                        &[
                            Parameter::Text("task-child-2".into()),
                            Parameter::Integer(1),
                            Parameter::Text("eng-a".into()),
                        ],
                        &att,
                        &mut meta,
                    )
                    .unwrap();
                wr.affected_rows
            });

            let b4 = barrier.clone();
            let orig4 = origin.clone();
            let s4 = signer_b.clone();
            let t_reader = scope.spawn(move || {
                let c = open_gateway_connection(
                    &orig4,
                    TOKEN_ENG_B,
                    s4,
                    repo_context("decapodlabs", "dactyl", "task-parent-1", None),
                );
                b4.wait();
                let mut seen = Vec::new();
                for _ in 0..3 {
                    let rows = c
                        .read(
                            "SELECT id, parent_id, owner, status, version FROM tasks",
                            &[],
                        )
                        .unwrap();
                    seen.push(rows.as_slice().len());
                }
                seen
            });

            (
                t_claim_a.join().unwrap(),
                t_claim_b.join().unwrap(),
                t_claim_child2.join().unwrap(),
                t_reader.join().unwrap(),
            )
        });

        // Exactly one principal wins the exclusive CAS claim on task-child-1.
        assert_eq!(claim_a_rows + claim_b_rows, 1);
        assert_eq!(child2_rows, 1);
        assert_eq!(reader_counts, vec![3, 3, 3]);

        // 3. Engineer B resumes on Host B and reads consistent final Cloud state.
        let conn_b = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_B,
            signer_b.clone(),
            repo_context("decapodlabs", "dactyl", "task-parent-1", None),
        );
        let rows = conn_b
            .read(
                "SELECT id, parent_id, owner, status, version FROM tasks",
                &[],
            )
            .unwrap();
        assert_eq!(rows.as_slice().len(), 3);
        let mut by_id = HashMap::new();
        for row in rows.as_slice() {
            by_id.insert(
                row.get_str("id").unwrap(),
                (row.get_str("owner").ok(), row.get_str("status").unwrap()),
            );
        }
        let expected_child1_owner = if claim_a_rows == 1 { "eng-a" } else { "eng-b" };
        assert_eq!(
            by_id.get("task-child-1"),
            Some(&(Some(expected_child1_owner.to_owned()), "claimed".to_owned()))
        );
        assert_eq!(
            by_id.get("task-child-2"),
            Some(&(Some("eng-a".to_owned()), "claimed".to_owned()))
        );
        assert_eq!(by_id.get("task-parent-1"), Some(&(None, "open".to_owned())));

        let st = srv.state().lock().unwrap();
        assert!(st.observed_principals.iter().any(|p| p == "eng-a"));
        assert!(st.observed_principals.iter().any(|p| p == "eng-b"));
        assert!(st.observed_contexts.len() >= 8);
    }

    #[test]
    fn spoofed_child_session_provider_label_cross_repo_and_replayed_receipt_fail_closed() {
        let srv = PilotCloudServer::spawn();
        let signer_a = DeviceDpopSigner::new(DEVICE_JKT_A, "host-a");
        let signer_b = DeviceDpopSigner::new(DEVICE_JKT_B, "host-b");

        // 1. Host child-session ID and provider/model label NEVER become a service principal.
        for spoofed in [SPOOFED_CHILD_TOKEN, SPOOFED_PROVIDER_TOKEN] {
            let conn = open_gateway_connection(
                srv.origin(),
                spoofed,
                signer_a.clone(),
                repo_context(
                    "decapodlabs",
                    "dactyl",
                    "task-child-1",
                    Some("task-parent-1"),
                ),
            );
            let att = OperationAttempt::new("att-spoof-principal").unwrap();
            let mut meta = CloudResponseMetadata::default();
            let err = conn
                .write_with_attempt(
                    "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                    &[
                        Parameter::Text("task-spoof".into()),
                        Parameter::Null,
                        Parameter::Text("open".into()),
                    ],
                    &att,
                    &mut meta,
                )
                .unwrap_err();
            assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Authentication));
            assert_eq!(err.adapter_code(), Some("invalid_token"));
            assert_eq!(meta.provenance().unwrap().status(), EffectStatus::Refused);
            assert_eq!(
                err.operational_disposition_with_context(
                    OperationKind::Write,
                    Some(&att),
                    Some(&meta)
                )
                .action(),
                OperationalAction::Stop
            );
        }

        // 2. Task transfer is NOT automatically a grant: Engineer B has no grant for other-repo.
        let conn_b_other_repo = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_B,
            signer_b.clone(),
            repo_context("decapodlabs", "other-repo", "task-transferred-99", None),
        );
        let transfer_att = OperationAttempt::new("att-eng-b-ungranted-repo")
            .unwrap()
            .with_scope_ref("decapodlabs/other-repo/task-transferred-99")
            .unwrap();
        let mut transfer_meta = CloudResponseMetadata::default();
        let transfer_err = conn_b_other_repo
            .write_with_attempt(
                "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                &[
                    Parameter::Text("task-transferred-99".into()),
                    Parameter::Null,
                    Parameter::Text("open".into()),
                ],
                &transfer_att,
                &mut transfer_meta,
            )
            .unwrap_err();
        assert_eq!(
            transfer_err.adapter_kind(),
            Some(AdapterErrorKind::Authorization)
        );
        assert_eq!(transfer_err.adapter_code(), Some("scope_denied"));
        assert_eq!(transfer_err.failure_origin(), FailureOrigin::RemotePolicy);
        assert_eq!(
            transfer_meta.provenance().unwrap().status(),
            EffectStatus::Refused
        );
        assert_eq!(
            transfer_meta.provenance().unwrap().decision(),
            Some(DecisionOutcome::Refused)
        );
        assert_eq!(
            transfer_err
                .operational_disposition_with_context(
                    OperationKind::Write,
                    Some(&transfer_att),
                    Some(&transfer_meta)
                )
                .action(),
            OperationalAction::Stop
        );

        // 3. Cross-principal reuse of Engineer A's attempt_id fails closed with IdempotencyConflict.
        let conn_a = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_A,
            signer_a.clone(),
            repo_context("decapodlabs", "dactyl", "task-parent-1", None),
        );
        let shared_att = OperationAttempt::new("att-stable-id-100")
            .unwrap()
            .with_scope_ref("decapodlabs/dactyl/task-parent-1")
            .unwrap();
        let mut ok_meta = CloudResponseMetadata::default();
        conn_a
            .write_with_attempt(
                "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                &[
                    Parameter::Text("task-parent-1".into()),
                    Parameter::Null,
                    Parameter::Text("open".into()),
                ],
                &shared_att,
                &mut ok_meta,
            )
            .unwrap();

        let conn_b = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_B,
            signer_b.clone(),
            repo_context("decapodlabs", "dactyl", "task-parent-1", None),
        );
        let mut conflict_meta = CloudResponseMetadata::default();
        let conflict_err = conn_b
            .write_with_attempt(
                "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                &[
                    Parameter::Text("task-hijack".into()),
                    Parameter::Null,
                    Parameter::Text("open".into()),
                ],
                &shared_att,
                &mut conflict_meta,
            )
            .unwrap_err();
        assert_eq!(
            conflict_err.adapter_kind(),
            Some(AdapterErrorKind::IdempotencyConflict)
        );
        assert_eq!(conflict_err.adapter_code(), Some("idempotency_conflict"));
        assert_eq!(
            conflict_err
                .operational_disposition_with_context(
                    OperationKind::Write,
                    Some(&shared_att),
                    Some(&conflict_meta)
                )
                .action(),
            OperationalAction::Stop
        );

        // 4. Replayed reviewer receipt from another tenant/candidate is refused cleanly.
        let rpc = SupabaseRpcConfig::v1(srv.origin(), PUBLISHABLE_KEY).with_device_gateway();
        let connector_b = LogicalConnector::cloud_with_config(rpc)
            .unwrap()
            .with_proof_signer(signer_b);
        let receipt_att = OperationAttempt::new("att-replayed-receipt-1")
            .unwrap()
            .with_scope_ref("decapodlabs/dactyl/review")
            .unwrap();
        let mut receipt_meta = CloudResponseMetadata::default();
        let receipt_err = connector_b
            .control_request_with_attempt(
                "propodus_accept_review_receipt_v1",
                &json!({
                    "receipt_tenant": "other-org/other-repo",
                    "receipt_candidate": "sha-old-candidate",
                    "target_candidate": "sha-current-candidate"
                }),
                Some(TOKEN_ENG_B),
                None,
                OperationKind::Write,
                ResourceBudget::v1(),
                &receipt_att,
                &mut receipt_meta,
            )
            .unwrap_err();
        assert_eq!(
            receipt_err.adapter_kind(),
            Some(AdapterErrorKind::Authorization)
        );
        assert_eq!(receipt_err.adapter_code(), Some("scope_denied"));
        assert_eq!(
            receipt_meta.provenance().unwrap().status(),
            EffectStatus::Refused
        );
        assert_eq!(
            receipt_err
                .operational_disposition_with_context(
                    OperationKind::Write,
                    Some(&receipt_att),
                    Some(&receipt_meta)
                )
                .action(),
            OperationalAction::Stop
        );

        // Confirm zero spoofed/hijacked rows were committed.
        let st = srv.state().lock().unwrap();
        assert!(!st.tasks.contains_key("task-spoof"));
        assert!(!st.tasks.contains_key("task-transferred-99"));
        assert!(!st.tasks.contains_key("task-hijack"));
        assert_eq!(st.tasks.len(), 1);
    }

    #[test]
    fn lost_ack_after_commit_host_restart_reconciliation_revocation_and_redaction() {
        let srv = PilotCloudServer::spawn();
        let signer_a = DeviceDpopSigner::new(DEVICE_JKT_A, "host-a");
        let signer_b = DeviceDpopSigner::new(DEVICE_JKT_B, "host-b");

        // Seed task-child-2 cleanly.
        let conn_a = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_A,
            signer_a.clone(),
            repo_context(
                "decapodlabs",
                "dactyl",
                "task-child-2",
                Some("task-parent-1"),
            ),
        );
        let seed_att = OperationAttempt::new("att-seed-child-2").unwrap();
        let mut seed_meta = CloudResponseMetadata::default();
        conn_a
            .write_with_attempt(
                "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                &[
                    Parameter::Text("task-child-2".into()),
                    Parameter::Text("task-parent-1".into()),
                    Parameter::Text("claimed".into()),
                ],
                &seed_att,
                &mut seed_meta,
            )
            .unwrap();

        // Inject commit-before-ack loss for both a data mutation and a control mutation.
        {
            let mut st = srv.state().lock().unwrap();
            st.drop_after_commit_attempts
                .insert("att-lost-ack-write-1".to_owned());
            st.drop_after_commit_attempts
                .insert("att-lost-ack-ctrl-1".to_owned());
        }

        let write_att = OperationAttempt::new("att-lost-ack-write-1")
            .unwrap()
            .with_scope_ref("decapodlabs/dactyl/task-child-2")
            .unwrap();
        let mut write_meta = CloudResponseMetadata::default();
        let write_err = conn_a
            .write_with_attempt(
                "UPDATE tasks SET status = 'done' WHERE id = $1",
                &[Parameter::Text("task-child-2".into())],
                &write_att,
                &mut write_meta,
            )
            .unwrap_err();
        assert_eq!(write_err.mutation_outcome(), MutationOutcome::Uncertain);
        let write_prov = write_meta.provenance().expect("transport fault provenance");
        assert_eq!(write_prov.status(), EffectStatus::Uncertain);
        assert_eq!(
            write_prov.observation_source(),
            ObservationSource::TransportFault
        );
        let write_disp = write_err.operational_disposition_with_context(
            OperationKind::Write,
            Some(&write_att),
            Some(&write_meta),
        );
        assert_eq!(write_disp.action(), OperationalAction::Reconcile);
        let write_digest = write_prov
            .request_digest()
            .expect("client computed request digest")
            .to_owned();

        // Same commit-before-ack loss on control_request_with_attempt.
        let rpc_a = SupabaseRpcConfig::v1(srv.origin(), PUBLISHABLE_KEY).with_device_gateway();
        let connector_a = LogicalConnector::cloud_with_config(rpc_a)
            .unwrap()
            .with_proof_signer(signer_a.clone());
        let ctrl_att = OperationAttempt::new("att-lost-ack-ctrl-1")
            .unwrap()
            .with_scope_ref("decapodlabs/dactyl/proof")
            .unwrap();
        let mut ctrl_meta = CloudResponseMetadata::default();
        let ctrl_err = connector_a
            .control_request_with_attempt(
                "propodus_record_delivery_v1",
                &json!({"task_id": "task-child-2", "state": "done"}),
                Some(TOKEN_ENG_A),
                None,
                OperationKind::Write,
                ResourceBudget::v1(),
                &ctrl_att,
                &mut ctrl_meta,
            )
            .unwrap_err();
        assert_eq!(ctrl_err.mutation_outcome(), MutationOutcome::Uncertain);
        assert_eq!(
            ctrl_err
                .operational_disposition_with_context(
                    OperationKind::Write,
                    Some(&ctrl_att),
                    Some(&ctrl_meta)
                )
                .action(),
            OperationalAction::Reconcile
        );

        // Verify zero automatic mutation retries occurred.
        {
            let st = srv.state().lock().unwrap();
            assert_eq!(st.mutation_dispatches.get("att-lost-ack-write-1"), Some(&1));
            assert_eq!(st.mutation_dispatches.get("att-lost-ack-ctrl-1"), Some(&1));
            assert_eq!(st.commit_counter, 3);
        }

        // Simulate host restart: drop conn_a / connector_a and construct a fresh connector.
        drop(conn_a);
        drop(connector_a);
        let restarted_rpc =
            SupabaseRpcConfig::v1(srv.origin(), PUBLISHABLE_KEY).with_device_gateway();
        let restarted_connector = LogicalConnector::cloud_with_config(restarted_rpc)
            .unwrap()
            .with_proof_signer(DeviceDpopSigner::new(DEVICE_JKT_A, "host-a-restarted"));

        let rec_write_att = OperationAttempt::new("att-lost-ack-write-1")
            .unwrap()
            .with_request_digest(write_digest.clone())
            .unwrap()
            .with_scope_ref("decapodlabs/dactyl/task-child-2")
            .unwrap();
        let mut rec_write_meta = CloudResponseMetadata::default();
        let rec_write_obs = restarted_connector
            .reconcile_operation(
                &rec_write_att,
                TOKEN_ENG_A,
                None,
                Some(EffectStatus::Uncertain),
                &mut rec_write_meta,
            )
            .unwrap();
        assert_eq!(
            rec_write_obs.prior_client_status(),
            Some(EffectStatus::Uncertain)
        );
        assert_eq!(
            rec_write_obs.provenance().status(),
            EffectStatus::CommittedObserved
        );
        assert_eq!(
            rec_write_obs.provenance().observation_source(),
            ObservationSource::ServerReadback
        );
        assert_eq!(rec_write_obs.request_digest(), Some(write_digest.as_str()));
        // Original client metadata remains immutable.
        assert_eq!(
            write_meta.provenance().unwrap().status(),
            EffectStatus::Uncertain
        );

        let mut rec_ctrl_meta = CloudResponseMetadata::default();
        let rec_ctrl_obs = restarted_connector
            .reconcile_control_attempt(
                "dactyl_ctrl_status",
                &ctrl_att,
                Some(TOKEN_ENG_A),
                None,
                ResourceBudget::v1(),
                Some(EffectStatus::Uncertain),
                &mut rec_ctrl_meta,
            )
            .unwrap();
        assert_eq!(
            rec_ctrl_obs.prior_client_status(),
            Some(EffectStatus::Uncertain)
        );
        assert_eq!(
            rec_ctrl_obs.provenance().status(),
            EffectStatus::CommittedObserved
        );
        assert_eq!(
            rec_ctrl_obs.provenance().observation_source(),
            ObservationSource::ServerReadback
        );

        // Zero duplicate commits occurred during restart + reconciliation.
        assert_eq!(srv.state().lock().unwrap().commit_counter, 3);

        // Mid-pilot revocation: first revoke Engineer B's repository grant -> 403 grant_revoked.
        srv.state()
            .lock()
            .unwrap()
            .grants
            .get_mut("eng-b")
            .unwrap()
            .clear();
        let conn_b = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_B,
            signer_b.clone(),
            repo_context(
                "decapodlabs",
                "dactyl",
                "task-child-2",
                Some("task-parent-1"),
            ),
        );
        let rev_att = OperationAttempt::new("att-eng-b-after-grant-revoke").unwrap();
        let mut rev_meta = CloudResponseMetadata::default();
        let grant_err = conn_b
            .write_with_attempt(
                "UPDATE tasks SET status = 'done' WHERE id = $1",
                &[Parameter::Text("task-child-2".into())],
                &rev_att,
                &mut rev_meta,
            )
            .unwrap_err();
        assert_eq!(
            grant_err.adapter_kind(),
            Some(AdapterErrorKind::Authorization)
        );
        assert_eq!(grant_err.adapter_code(), Some("grant_revoked"));
        assert_eq!(
            rev_meta.provenance().unwrap().status(),
            EffectStatus::Refused
        );
        assert_eq!(
            grant_err
                .operational_disposition_with_context(
                    OperationKind::Write,
                    Some(&rev_att),
                    Some(&rev_meta)
                )
                .action(),
            OperationalAction::Stop
        );

        // Next revoke Engineer B's session -> 401 session_revoked on reads as well.
        srv.state()
            .lock()
            .unwrap()
            .revoked_sessions
            .insert("eng-b".to_owned());
        let sess_err = conn_b
            .read(
                "SELECT id, parent_id, owner, status, version FROM tasks",
                &[],
            )
            .unwrap_err();
        assert_eq!(
            sess_err.adapter_kind(),
            Some(AdapterErrorKind::Authentication)
        );
        assert_eq!(sess_err.adapter_code(), Some("session_revoked"));
        assert_eq!(
            sess_err
                .operational_disposition(OperationKind::Read)
                .action(),
            OperationalAction::Stop
        );

        // Strict Debug & Display secret redaction across routes, metadata, provenance,
        // operational dispositions, and errors.
        let route_dbg = format!(
            "{:?}",
            DatastoreRoute::supabase_rpc(
                SupabaseRpcConfig::v1(srv.origin(), PUBLISHABLE_KEY).with_device_gateway(),
                Some(TOKEN_ENG_A.to_owned()),
            )
            .with_proof_signer(signer_a)
        );
        let combined = format!(
            "{route_dbg}\n{write_att:?}\n{write_meta:?}\n{write_disp:?}\n{write_err}\n{write_err:?}\n{grant_err}\n{grant_err:?}\n{sess_err}\n{sess_err:?}\n{rec_write_meta:?}"
        );
        for secret in [
            TOKEN_ENG_A,
            TOKEN_ENG_B,
            DEVICE_JKT_A,
            DEVICE_JKT_B,
            "att-lost-ack-write-1",
            write_digest.as_str(),
            "decapodlabs/dactyl/task-child-2",
        ] {
            assert!(
                !combined.contains(secret),
                "redacted debug/display leaked secret `{secret}`"
            );
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn cloud_refusal_revocation_and_lost_ack_never_fallback_to_retained_local_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("retained_local.sqlite");
        let db_path_str = db_path.to_str().unwrap().to_owned();

        // Populate a valid local SQLite database as if the repository previously ran local mode.
        {
            let local_conn = Connection::open(DatastoreRoute::sqlite(&db_path_str)).unwrap();
            local_conn
                .write_result(
                    "CREATE TABLE tasks (id TEXT PRIMARY KEY, status TEXT NOT NULL)",
                    &[],
                )
                .unwrap();
            local_conn
                .write(
                    "INSERT INTO tasks (id, status) VALUES (?1, ?2)",
                    &[
                        Parameter::Text("retained-local-task".into()),
                        Parameter::Text("local-only".into()),
                    ],
                )
                .unwrap();
        }

        let bytes_before = std::fs::read(&db_path).expect("read local sqlite before");
        let wal_path = dir.path().join("retained_local.sqlite-wal");
        let shm_path = dir.path().join("retained_local.sqlite-shm");
        assert!(!wal_path.exists());
        assert!(!shm_path.exists());

        // Exercise Cloud refusals, revocations, and commit-ack loss on the same process.
        let srv = PilotCloudServer::spawn();
        {
            let mut st = srv.state().lock().unwrap();
            st.grants.get_mut("eng-b").unwrap().clear();
            st.drop_after_commit_attempts
                .insert("att-cloud-drop-no-fallback".to_owned());
        }

        let signer_a = DeviceDpopSigner::new(DEVICE_JKT_A, "host-a");
        let signer_b = DeviceDpopSigner::new(DEVICE_JKT_B, "host-b");

        let conn_b = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_B,
            signer_b,
            repo_context("decapodlabs", "dactyl", "task-cloud-1", None),
        );
        let mut meta_b = CloudResponseMetadata::default();
        let err_b = conn_b
            .write_with_attempt(
                "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                &[
                    Parameter::Text("task-cloud-1".into()),
                    Parameter::Null,
                    Parameter::Text("open".into()),
                ],
                &OperationAttempt::new("att-cloud-refused-no-fallback").unwrap(),
                &mut meta_b,
            )
            .unwrap_err();
        assert_eq!(err_b.adapter_kind(), Some(AdapterErrorKind::Authorization));
        assert_eq!(err_b.adapter_code(), Some("grant_revoked"));

        let conn_a = open_gateway_connection(
            srv.origin(),
            TOKEN_ENG_A,
            signer_a,
            repo_context("decapodlabs", "dactyl", "task-cloud-2", None),
        );
        let mut meta_a = CloudResponseMetadata::default();
        let err_a = conn_a
            .write_with_attempt(
                "INSERT INTO tasks (id, parent_id, status) VALUES ($1, $2, $3)",
                &[
                    Parameter::Text("task-cloud-2".into()),
                    Parameter::Null,
                    Parameter::Text("open".into()),
                ],
                &OperationAttempt::new("att-cloud-drop-no-fallback").unwrap(),
                &mut meta_a,
            )
            .unwrap_err();
        assert_eq!(err_a.mutation_outcome(), MutationOutcome::Uncertain);

        // Verify retained local SQLite file is byte-for-byte unchanged and untouched.
        let bytes_after = std::fs::read(&db_path).expect("read local sqlite after");
        assert_eq!(bytes_before, bytes_after);
        assert!(!wal_path.exists());
        assert!(!shm_path.exists());

        let ro = Connection::open_with_options(
            DatastoreRoute::sqlite(&db_path_str),
            OpenOptions {
                access_mode: AccessMode::ReadOnly,
                ..OpenOptions::default()
            },
        )
        .unwrap();
        let rows = ro.read("SELECT id, status FROM tasks", &[]).unwrap();
        assert_eq!(rows.as_slice().len(), 1);
        assert_eq!(
            rows.as_slice()[0].get_str("id").unwrap(),
            "retained-local-task"
        );
    }
}
