//! Integration and fault-injection conformance tests for DecapodLabs/dactyl#193:
//! bounded revision-bound observation publication and independent readback.

use dactyl_db::{
    classify_observation_publish_error, compute_observation_payload_digest, AdapterErrorKind,
    DactylError, ObservationPublishDisposition, ObservationPublishReceipt,
    ObservationPublishStatus, ObservationReadQuery, ObservationUnitRequest, OperationAttempt,
    MAX_OBSERVATION_COMPLETENESS_BYTES, MAX_OBSERVATION_PAYLOAD_BYTES,
    OBSERVATION_TRANSPORT_CONTRACT_VERSION,
};
use serde_json::{json, Value};

const SHA_REV1: &str = "1111111111111111111111111111111111111111";
const TREE_REV1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_REV2: &str = "2222222222222222222222222222222222222222";
const TREE_REV2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[allow(clippy::too_many_arguments)]
fn make_unit_request(
    project_id: &str,
    unit_kind: &str,
    unit_key: &str,
    commit_sha: &str,
    tree_sha: &str,
    predecessor_sha: Option<&str>,
    payload: Value,
    attempt_id: &str,
) -> ObservationUnitRequest {
    let content_digest = compute_observation_payload_digest(&payload).unwrap();
    ObservationUnitRequest {
        version: OBSERVATION_TRANSPORT_CONTRACT_VERSION,
        project_id: project_id.to_owned(),
        organization_id: Some("org-acme".to_owned()),
        schema_version: "observation.structural.v1".to_owned(),
        unit_kind: unit_kind.to_owned(),
        commit_sha: commit_sha.to_owned(),
        tree_sha: tree_sha.to_owned(),
        predecessor_sha: predecessor_sha.map(str::to_owned),
        unit_key: unit_key.to_owned(),
        producer_version: "producer/1.0.0".to_owned(),
        layout_revision: "layout-v1".to_owned(),
        content_digest,
        payload,
        completeness: Some(json!({
            "status": "complete",
            "partial_coverage": false
        })),
        attempt_id: attempt_id.to_owned(),
    }
}

#[test]
fn unconditional_preflight_validation_and_error_classification() {
    let valid = make_unit_request(
        "org-acme/repo-one",
        "overview",
        "overview",
        SHA_REV1,
        TREE_REV1,
        None,
        json!({ "commit_sha": SHA_REV1, "tree_sha": TREE_REV1, "components": 4 }),
        "att-obs-193-valid",
    );
    valid.validate().unwrap();
    let req_digest = valid.request_digest().unwrap();
    assert!(req_digest.starts_with("sha256:"));
    assert_eq!(req_digest.len(), 71);

    // Invalid content digest rejected locally.
    let mut bad_digest = valid.clone();
    bad_digest.content_digest = "md5:1234".to_owned();
    assert_eq!(
        bad_digest.validate().unwrap_err().adapter_code(),
        Some("invalid_request")
    );

    // Embedded commit_sha mismatch rejected locally.
    let mut bad_commit = valid.clone();
    bad_commit.payload = json!({ "commit_sha": SHA_REV2 });
    assert_eq!(
        bad_commit.validate().unwrap_err().adapter_code(),
        Some("commit_sha_mismatch")
    );

    // Embedded tree_sha mismatch rejected locally.
    let mut bad_tree = valid.clone();
    bad_tree.payload = json!({ "tree_sha": TREE_REV2 });
    assert_eq!(
        bad_tree.validate().unwrap_err().adapter_code(),
        Some("tree_sha_mismatch")
    );

    // Predecessor equal to commit rejected locally.
    let mut self_pred = valid.clone();
    self_pred.predecessor_sha = Some(SHA_REV1.to_owned());
    assert_eq!(
        self_pred.validate().unwrap_err().adapter_code(),
        Some("invalid_request")
    );

    // Payload exceeding 256 KiB rejected locally.
    let mut oversized = valid.clone();
    oversized.payload = json!({ "blob": "x".repeat(MAX_OBSERVATION_PAYLOAD_BYTES + 16) });
    assert_eq!(
        oversized.validate().unwrap_err().adapter_code(),
        Some("payload_too_large")
    );

    // Completeness exceeding 4 KiB rejected locally.
    let mut big_comp = valid.clone();
    big_comp.completeness =
        Some(json!({ "note": "x".repeat(MAX_OBSERVATION_COMPLETENESS_BYTES + 16) }));
    assert_eq!(
        big_comp.validate().unwrap_err().adapter_code(),
        Some("payload_too_large")
    );

    // Receipt integrity mismatch rejected fail-closed.
    let mut receipt = ObservationPublishReceipt {
        publish_status: ObservationPublishStatus::Published,
        trust_class: Some("producer_asserted".to_owned()),
        organization_id: "org-acme".to_owned(),
        project_id: "org-acme/repo-one".to_owned(),
        schema_version: "observation.structural.v1".to_owned(),
        unit_kind: "overview".to_owned(),
        commit_sha: SHA_REV1.to_owned(),
        tree_sha: TREE_REV1.to_owned(),
        predecessor_sha: None,
        unit_key: "overview".to_owned(),
        content_digest: valid.content_digest.clone(),
        canonical_digest: Some(valid.content_digest.clone()),
        payload_bytes: 64,
        published_at: Some("2026-12-13T12:00:00Z".to_owned()),
    };
    receipt.validate_against_request(&valid).unwrap();
    receipt.content_digest = format!("sha256:{}", "0".repeat(64));
    assert_eq!(
        receipt
            .validate_against_request(&valid)
            .unwrap_err()
            .adapter_code(),
        Some("outcome_integrity_failed")
    );

    // Disposition classification separates Conflict, Denied, Unavailable, and Unknown.
    let att = OperationAttempt::new("att-cls-1")
        .unwrap()
        .with_request_digest(&req_digest)
        .unwrap();

    let conflict_err = DactylError::Adapter {
        kind: AdapterErrorKind::Conflict,
        code: Some("projection_base_missing".to_owned()),
        message: "overview must be published first".to_owned(),
    };
    assert!(matches!(
        classify_observation_publish_error(&conflict_err, &att, None),
        ObservationPublishDisposition::Conflict { ref code, .. } if code == "projection_base_missing"
    ));

    let denied_err = DactylError::Adapter {
        kind: AdapterErrorKind::Authorization,
        code: Some("authorization_denied".to_owned()),
        message: "scope revoked".to_owned(),
    };
    assert!(matches!(
        classify_observation_publish_error(&denied_err, &att, None),
        ObservationPublishDisposition::Denied { ref code, .. } if code == "authorization_denied"
    ));

    let unknown_err = DactylError::Adapter {
        kind: AdapterErrorKind::Timeout,
        code: Some("outcome_unknown".to_owned()),
        message: "remote post-send failure (commit outcome uncertain)".to_owned(),
    };
    assert!(matches!(
        classify_observation_publish_error(&unknown_err, &att, None),
        ObservationPublishDisposition::Unknown { ref code, ref attempt_id, .. }
            if code == "outcome_unknown" && attempt_id == "att-cls-1"
    ));

    // Read query validation.
    let q = ObservationReadQuery::Latest {
        project_id: "org-acme/repo-one".to_owned(),
        organization_id: Some("org-acme".to_owned()),
        revisions_cursor: None,
        revisions_limit: Some(50),
    };
    q.validate().unwrap();
    let bad_q = ObservationReadQuery::Latest {
        project_id: "org-acme/repo-one".to_owned(),
        organization_id: None,
        revisions_cursor: None,
        revisions_limit: Some(0),
    };
    assert!(bad_q.validate().is_err());
}

#[cfg(feature = "supabase")]
mod supabase_http_tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use dactyl_db::{
        CloudConnector, CloudResponseMetadata, ObservationReadback, ReadRetryPolicy,
        ResourceBudget, SupabaseRpcConfig,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct StoredUnit {
        org_id: String,
        project_id: String,
        schema_version: String,
        unit_kind: String,
        commit_sha: String,
        tree_sha: String,
        predecessor_sha: Option<String>,
        unit_key: String,
        content_digest: String,
        completeness: Value,
        payload: Value,
        payload_bytes: u64,
        published_at: String,
    }

    #[derive(Default)]
    struct ServerState {
        units: BTreeMap<(String, String, String), StoredUnit>,
        revisions_order: Vec<String>,
        revoked_tokens: Vec<String>,
        drop_after_commit_once: bool,
        tamper_next_receipt: bool,
        publish_calls: usize,
        read_calls: usize,
    }

    struct MockObservationServer {
        origin: String,
        state: Arc<Mutex<ServerState>>,
        stop: Arc<AtomicBool>,
    }

    impl Drop for MockObservationServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    async fn read_http(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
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
        let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
        let mut headers = HashMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        Some((
            path,
            headers,
            buf[head_end..head_end + content_len].to_vec(),
        ))
    }

    async fn write_json(stream: &mut tokio::net::TcpStream, status: u16, body: &Value) {
        let bytes = serde_json::to_vec(body).unwrap();
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
    }

    async fn start_server() -> MockObservationServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let state = Arc::new(Mutex::new(ServerState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let state_c = Arc::clone(&state);
        let stop_c = Arc::clone(&stop);

        tokio::spawn(async move {
            while !stop_c.load(Ordering::SeqCst) {
                let accepted =
                    tokio::time::timeout(Duration::from_millis(25), listener.accept()).await;
                let Ok(Ok((mut stream, _))) = accepted else {
                    continue;
                };
                let state_h = Arc::clone(&state_c);
                tokio::spawn(async move {
                    let Some((path, headers, body)) = read_http(&mut stream).await else {
                        return;
                    };
                    let auth = headers.get("authorization").cloned().unwrap_or_default();
                    let token = auth
                        .strip_prefix("Bearer ")
                        .or_else(|| auth.strip_prefix("DPoP "))
                        .unwrap_or("")
                        .to_owned();
                    let outer: Value = match serde_json::from_slice(&body) {
                        Ok(v) => v,
                        Err(_) => {
                            write_json(
                                &mut stream,
                                400,
                                &json!({ "error": { "code": "invalid_request" } }),
                            )
                            .await;
                            return;
                        }
                    };
                    let req = outer.get("request").cloned().unwrap_or(outer);

                    if path.ends_with("/rpc/test_observation_publish_v1") {
                        let outcome: Option<(u16, Value)> = {
                            let mut st = state_h.lock().unwrap();
                            st.publish_calls += 1;
                            if st.revoked_tokens.iter().any(|t| t == &token) {
                                Some((403, json!({ "error": { "code": "authorization_denied" } })))
                            } else {
                                let unit_kind = req["unit_kind"].as_str().unwrap_or("").to_owned();
                                let commit_sha =
                                    req["commit_sha"].as_str().unwrap_or("").to_owned();
                                let tree_sha = req["tree_sha"].as_str().unwrap_or("").to_owned();
                                let pred = req["predecessor_sha"].as_str().map(str::to_owned);
                                let unit_key = req["unit_key"].as_str().unwrap_or("").to_owned();
                                let digest =
                                    req["content_digest"].as_str().unwrap_or("").to_owned();
                                let payload = req["payload"].clone();
                                let completeness = req["completeness"].clone();
                                let payload_bytes =
                                    serde_json::to_vec(&payload).unwrap().len() as u64;
                                let key = (unit_kind.clone(), commit_sha.clone(), unit_key.clone());

                                if let Some(existing) = st.units.get(&key) {
                                    if existing.content_digest == digest
                                        && existing.tree_sha == tree_sha
                                        && existing.predecessor_sha == pred
                                    {
                                        Some((
                                            200,
                                            json!({
                                                "version": 1,
                                                "status": "ok",
                                                "outcome": "duplicate_idempotent",
                                                "trust_class": "producer_asserted",
                                                "organization_id": existing.org_id,
                                                "project_id": existing.project_id,
                                                "schema_version": existing.schema_version,
                                                "unit_kind": existing.unit_kind,
                                                "commit_sha": existing.commit_sha,
                                                "tree_sha": existing.tree_sha,
                                                "predecessor_sha": existing.predecessor_sha,
                                                "unit_key": existing.unit_key,
                                                "content_digest": existing.content_digest,
                                                "canonical_digest": existing.content_digest,
                                                "payload_bytes": existing.payload_bytes,
                                                "published_at": existing.published_at,
                                            }),
                                        ))
                                    } else {
                                        Some((
                                            409,
                                            json!({ "error": { "code": "projection_conflict" } }),
                                        ))
                                    }
                                } else {
                                    let ordering_err = if unit_kind == "overview" {
                                        let stale_ancestor = st.units.values().any(|u| {
                                            u.unit_kind == "overview"
                                                && u.predecessor_sha.as_deref()
                                                    == Some(commit_sha.as_str())
                                        });
                                        if stale_ancestor {
                                            Some((
                                                409,
                                                json!({ "error": { "code": "projection_generation_mismatch" } }),
                                            ))
                                        } else {
                                            None
                                        }
                                    } else {
                                        let ov_key = (
                                            "overview".to_owned(),
                                            commit_sha.clone(),
                                            "overview".to_owned(),
                                        );
                                        match st.units.get(&ov_key) {
                                            None => Some((
                                                409,
                                                json!({ "error": { "code": "projection_base_missing" } }),
                                            )),
                                            Some(ov) if ov.tree_sha != tree_sha => Some((
                                                409,
                                                json!({ "error": { "code": "projection_generation_mismatch" } }),
                                            )),
                                            Some(_) => None,
                                        }
                                    };
                                    if let Some(err_resp) = ordering_err {
                                        Some(err_resp)
                                    } else {
                                        let stored = StoredUnit {
                                            org_id: req["organization_id"]
                                                .as_str()
                                                .unwrap_or("org-acme")
                                                .to_owned(),
                                            project_id: req["project_id"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_owned(),
                                            schema_version: req["schema_version"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_owned(),
                                            unit_kind: unit_kind.clone(),
                                            commit_sha: commit_sha.clone(),
                                            tree_sha: tree_sha.clone(),
                                            predecessor_sha: pred.clone(),
                                            unit_key: unit_key.clone(),
                                            content_digest: digest.clone(),
                                            completeness,
                                            payload,
                                            payload_bytes,
                                            published_at: "2026-12-13T12:00:00Z".to_owned(),
                                        };
                                        if unit_kind == "overview" {
                                            st.revisions_order.push(commit_sha.clone());
                                        }
                                        st.units.insert(key, stored.clone());

                                        if st.drop_after_commit_once {
                                            st.drop_after_commit_once = false;
                                            None
                                        } else {
                                            let reported_digest = if st.tamper_next_receipt {
                                                st.tamper_next_receipt = false;
                                                format!("sha256:{}", "f".repeat(64))
                                            } else {
                                                stored.content_digest.clone()
                                            };
                                            Some((
                                                200,
                                                json!({
                                                    "version": 1,
                                                    "status": "ok",
                                                    "outcome": "published",
                                                    "trust_class": "producer_asserted",
                                                    "organization_id": stored.org_id,
                                                    "project_id": stored.project_id,
                                                    "schema_version": stored.schema_version,
                                                    "unit_kind": stored.unit_kind,
                                                    "commit_sha": stored.commit_sha,
                                                    "tree_sha": stored.tree_sha,
                                                    "predecessor_sha": stored.predecessor_sha,
                                                    "unit_key": stored.unit_key,
                                                    "content_digest": reported_digest,
                                                    "canonical_digest": stored.content_digest,
                                                    "payload_bytes": stored.payload_bytes,
                                                    "published_at": stored.published_at,
                                                }),
                                            ))
                                        }
                                    }
                                }
                            }
                        };
                        match outcome {
                            Some((status, resp)) => write_json(&mut stream, status, &resp).await,
                            None => drop(stream),
                        }
                        return;
                    }

                    if path.ends_with("/rpc/test_observation_read_v1") {
                        let (status, resp): (u16, Value) = {
                            let mut st = state_h.lock().unwrap();
                            st.read_calls += 1;
                            if st.revoked_tokens.iter().any(|t| t == &token) {
                                (403, json!({ "error": { "code": "authorization_denied" } }))
                            } else {
                                let action = req["action"].as_str().unwrap_or("");
                                if action == "unit" {
                                    let key = (
                                        req["unit_kind"].as_str().unwrap_or("").to_owned(),
                                        req["commit_sha"].as_str().unwrap_or("").to_owned(),
                                        req["unit_key"].as_str().unwrap_or("").to_owned(),
                                    );
                                    match st.units.get(&key) {
                                        None => (
                                            404,
                                            json!({ "error": { "code": "projection_unit_not_found" } }),
                                        ),
                                        Some(u) => (
                                            200,
                                            json!({
                                                "version": 1,
                                                "status": "ok",
                                                "schema_version": u.schema_version,
                                                "organization_id": u.org_id,
                                                "project_id": u.project_id,
                                                "unit_kind": u.unit_kind,
                                                "commit_sha": u.commit_sha,
                                                "tree_sha": u.tree_sha,
                                                "predecessor_sha": u.predecessor_sha,
                                                "unit_key": u.unit_key,
                                                "content_digest": u.content_digest,
                                                "payload_bytes": u.payload_bytes,
                                                "published_at": u.published_at,
                                                "completeness": u.completeness,
                                                "payload": u.payload,
                                            }),
                                        ),
                                    }
                                } else if action == "latest" {
                                    let limit =
                                        req["revisions_limit"].as_u64().unwrap_or(50) as usize;
                                    let offset = req["revisions_cursor"]
                                        .as_str()
                                        .and_then(|c| c.strip_prefix("offset:"))
                                        .and_then(|n| n.parse::<usize>().ok())
                                        .unwrap_or(0);
                                    let rev_list: Vec<String> =
                                        st.revisions_order.iter().rev().cloned().collect();
                                    match rev_list.first().cloned() {
                                        None => (
                                            200,
                                            json!({
                                                "version": 1,
                                                "status": "not_published",
                                                "schema_version": "observation.structural.v1",
                                                "organization_id": "org-acme",
                                                "project_id": req["project_id"],
                                                "available_units": [],
                                                "available_revisions": [],
                                                "revisions_total": 0,
                                                "revisions_truncated": false
                                            }),
                                        ),
                                        Some(latest_sha) => {
                                            let latest_ov = st
                                                .units
                                                .get(&(
                                                    "overview".to_owned(),
                                                    latest_sha.clone(),
                                                    "overview".to_owned(),
                                                ))
                                                .unwrap();
                                            let page_shas: Vec<String> = rev_list
                                                .iter()
                                                .skip(offset)
                                                .take(limit)
                                                .cloned()
                                                .collect();
                                            let next_cursor = if offset + page_shas.len()
                                                < rev_list.len()
                                            {
                                                Some(format!("offset:{}", offset + page_shas.len()))
                                            } else {
                                                None
                                            };
                                            let avail_revs: Vec<Value> = page_shas
                                                .iter()
                                                .filter_map(|sha| {
                                                    st.units
                                                        .get(&(
                                                            "overview".to_owned(),
                                                            sha.clone(),
                                                            "overview".to_owned(),
                                                        ))
                                                        .map(|u| {
                                                            json!({
                                                                "commit_sha": u.commit_sha,
                                                                "tree_sha": u.tree_sha,
                                                                "predecessor_sha": u.predecessor_sha,
                                                                "content_digest": u.content_digest,
                                                                "completeness": u.completeness,
                                                                "published_at": u.published_at,
                                                            })
                                                        })
                                                })
                                                .collect();
                                            let avail_units: Vec<Value> = st
                                                .units
                                                .values()
                                                .filter(|u| {
                                                    u.commit_sha == latest_ov.commit_sha
                                                        && u.tree_sha == latest_ov.tree_sha
                                                })
                                                .map(|u| {
                                                    json!({
                                                        "unit_kind": u.unit_kind,
                                                        "commit_sha": u.commit_sha,
                                                        "tree_sha": u.tree_sha,
                                                        "predecessor_sha": u.predecessor_sha,
                                                        "unit_key": u.unit_key,
                                                        "content_digest": u.content_digest,
                                                        "payload_bytes": u.payload_bytes,
                                                        "published_at": u.published_at,
                                                    })
                                                })
                                                .collect();
                                            (
                                                200,
                                                json!({
                                                    "version": 1,
                                                    "status": "ok",
                                                    "schema_version": latest_ov.schema_version,
                                                    "organization_id": latest_ov.org_id,
                                                    "project_id": latest_ov.project_id,
                                                    "commit_sha": latest_ov.commit_sha,
                                                    "tree_sha": latest_ov.tree_sha,
                                                    "predecessor_sha": latest_ov.predecessor_sha,
                                                    "content_digest": latest_ov.content_digest,
                                                    "published_at": latest_ov.published_at,
                                                    "completeness": latest_ov.completeness,
                                                    "overview": latest_ov.payload,
                                                    "available_units": avail_units,
                                                    "available_revisions": avail_revs,
                                                    "revisions_total": rev_list.len(),
                                                    "next_revisions_cursor": next_cursor,
                                                    "revisions_truncated": next_cursor.is_some(),
                                                }),
                                            )
                                        }
                                    }
                                } else {
                                    (400, json!({ "error": { "code": "invalid_request" } }))
                                }
                            }
                        };
                        write_json(&mut stream, status, &resp).await;
                        return;
                    }

                    write_json(
                        &mut stream,
                        404,
                        &json!({ "error": { "code": "unsupported_rpc" } }),
                    )
                    .await;
                });
            }
        });

        MockObservationServer {
            origin,
            state,
            stop,
        }
    }

    fn connector_for(origin: &str) -> CloudConnector {
        let cfg = SupabaseRpcConfig::v1(origin, "sb_publishable_test_key_193");
        CloudConnector::with_config(cfg).unwrap()
    }

    #[tokio::test]
    async fn multi_revision_publish_replay_conflicts_unknown_recovery_and_cursor_pagination() {
        let server = start_server().await;
        let conn = connector_for(&server.origin);
        let budget = ResourceBudget::v1().with_read_retry_policy(ReadRetryPolicy::bounded());

        // 1. Out-of-order component before base overview fails cleanly with Conflict.
        let comp1 = make_unit_request(
            "org-acme/repo-one",
            "component",
            "src/core",
            SHA_REV1,
            TREE_REV1,
            None,
            json!({ "component": "src/core", "files": 3 }),
            "att-comp1-early",
        );
        let mut meta = CloudResponseMetadata::default();
        let disp = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &comp1,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp,
            ObservationPublishDisposition::Conflict { ref code, .. }
                if code == "projection_base_missing"
        ));

        // 2. Publish Rev1 overview + component, then replay idempotently.
        let ov1 = make_unit_request(
            "org-acme/repo-one",
            "overview",
            "overview",
            SHA_REV1,
            TREE_REV1,
            None,
            json!({ "commit_sha": SHA_REV1, "tree_sha": TREE_REV1, "units": 2 }),
            "att-ov1",
        );
        let disp_ov1 = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &ov1,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        let receipt_ov1 = match disp_ov1 {
            ObservationPublishDisposition::Published(r) => r,
            other => panic!("expected Published, got {other:?}"),
        };
        assert_eq!(receipt_ov1.commit_sha, SHA_REV1);

        // Idempotent replay returns AcceptedReplay.
        let disp_replay = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &ov1,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp_replay,
            ObservationPublishDisposition::AcceptedReplay(_)
        ));

        // Conflicting content on same key returns Conflict.
        let ov1_conflict = make_unit_request(
            "org-acme/repo-one",
            "overview",
            "overview",
            SHA_REV1,
            TREE_REV1,
            None,
            json!({ "commit_sha": SHA_REV1, "tree_sha": TREE_REV1, "units": 99 }),
            "att-ov1-conflict",
        );
        let disp_conflict = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &ov1_conflict,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp_conflict,
            ObservationPublishDisposition::Conflict { ref code, .. } if code == "projection_conflict"
        ));

        // 3. Post-commit TCP drop returns Unknown (never false success!), then
        // independent readback reconciles the exact persisted unit!
        server.state.lock().unwrap().drop_after_commit_once = true;
        let disp_drop = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &comp1,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(
            disp_drop.requires_readback_reconciliation(),
            "post-commit socket drop must return Unknown, got {disp_drop:?}"
        );
        let reconciled = conn
            .reconcile_observation_unit_async(
                "test_observation_read_v1",
                &comp1,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap()
            .expect("unit persisted before drop must be independently recovered");
        reconciled.verify_matches_request(&comp1).unwrap();
        assert_eq!(reconciled.content_digest, comp1.content_digest);

        // 4. Publish Rev2 with partial coverage + tamper check on Rev2 delta.
        let mut ov2 = make_unit_request(
            "org-acme/repo-one",
            "overview",
            "overview",
            SHA_REV2,
            TREE_REV2,
            Some(SHA_REV1),
            json!({ "commit_sha": SHA_REV2, "tree_sha": TREE_REV2, "units": 2 }),
            "att-ov2",
        );
        ov2.completeness = Some(json!({
            "status": "partial",
            "partial_coverage": true,
            "missing_reason": "shallow_ancestor"
        }));
        let disp_ov2 = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &ov2,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp_ov2,
            ObservationPublishDisposition::Published(_)
        ));

        // Tampered server receipt digest rejected fail-closed as Unknown!
        server.state.lock().unwrap().tamper_next_receipt = true;
        let delta2 = make_unit_request(
            "org-acme/repo-one",
            "delta",
            "1111111..2222222",
            SHA_REV2,
            TREE_REV2,
            Some(SHA_REV1),
            json!({ "from": SHA_REV1, "to": SHA_REV2, "changed": 1 }),
            "att-delta2",
        );
        let disp_tamper = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &delta2,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp_tamper,
            ObservationPublishDisposition::Unknown { ref code, .. }
                if code == "outcome_integrity_failed"
        ));

        // 5. Bounded Latest cursor traversal retrieves both revisions deterministically.
        let page1 = conn
            .read_observation_async(
                "test_observation_read_v1",
                &ObservationReadQuery::Latest {
                    project_id: "org-acme/repo-one".to_owned(),
                    organization_id: Some("org-acme".to_owned()),
                    revisions_cursor: None,
                    revisions_limit: Some(1),
                },
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        let cursor = match page1 {
            ObservationReadback::Latest(l) => {
                assert_eq!(l.commit_sha.as_deref(), Some(SHA_REV2));
                assert_eq!(l.revisions_total, Some(2));
                assert!(l.revisions_truncated);
                assert_eq!(l.available_revisions.len(), 1);
                assert_eq!(l.available_revisions[0].commit_sha, SHA_REV2);
                l.next_revisions_cursor.expect("next cursor required")
            }
            _ => panic!("expected Latest"),
        };
        let page2 = conn
            .read_observation_async(
                "test_observation_read_v1",
                &ObservationReadQuery::Latest {
                    project_id: "org-acme/repo-one".to_owned(),
                    organization_id: Some("org-acme".to_owned()),
                    revisions_cursor: Some(cursor),
                    revisions_limit: Some(1),
                },
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        match page2 {
            ObservationReadback::Latest(l) => {
                assert!(!l.revisions_truncated);
                assert_eq!(l.available_revisions.len(), 1);
                assert_eq!(l.available_revisions[0].commit_sha, SHA_REV1);
            }
            _ => panic!("expected Latest"),
        }

        // 6. Revoked scope returns Denied with zero retries.
        server
            .state
            .lock()
            .unwrap()
            .revoked_tokens
            .push("tok-revoked".to_owned());
        let calls_before = server.state.lock().unwrap().publish_calls;
        let disp_revoked = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &ov2,
                Some("tok-revoked"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(matches!(
            disp_revoked,
            ObservationPublishDisposition::Denied { ref code, .. } if code == "authorization_denied"
        ));
        assert_eq!(server.state.lock().unwrap().publish_calls, calls_before + 1);

        // 7. Concurrent clients publishing the same unit both confirm without
        // duplicate logical storage or error.
        let conn_a = connector_for(&server.origin);
        let conn_b = connector_for(&server.origin);
        let comp2 = make_unit_request(
            "org-acme/repo-one",
            "component",
            "src/net",
            SHA_REV2,
            TREE_REV2,
            Some(SHA_REV1),
            json!({ "component": "src/net", "files": 2 }),
            "att-comp2-conc",
        );
        let comp2_b = comp2.clone();
        let confirmed = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&confirmed);
        let c2 = Arc::clone(&confirmed);
        let (r1, r2) = tokio::join!(
            async move {
                let mut m = CloudResponseMetadata::default();
                let d = conn_a
                    .publish_observation_unit_async(
                        "test_observation_publish_v1",
                        &comp2,
                        Some("tok-valid"),
                        None,
                        budget,
                        &mut m,
                    )
                    .await
                    .unwrap();
                if d.is_confirmed() {
                    c1.fetch_add(1, Ordering::SeqCst);
                }
                d
            },
            async move {
                let mut m = CloudResponseMetadata::default();
                let d = conn_b
                    .publish_observation_unit_async(
                        "test_observation_publish_v1",
                        &comp2_b,
                        Some("tok-valid"),
                        None,
                        budget,
                        &mut m,
                    )
                    .await
                    .unwrap();
                if d.is_confirmed() {
                    c2.fetch_add(1, Ordering::SeqCst);
                }
                d
            }
        );
        assert_eq!(confirmed.load(Ordering::SeqCst), 2);
        let statuses = [r1.kind_str(), r2.kind_str()];
        assert!(statuses.contains(&"published"));
        assert!(statuses.contains(&"accepted_replay"));
    }

    #[tokio::test]
    async fn pre_commit_connect_refusal_stays_unavailable_or_retryable_never_false_success() {
        // Bind and immediately drop a port so TCP connect fails pre-dispatch.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let conn = connector_for(&format!("http://{addr}"));
        let budget = ResourceBudget::v1().with_read_retry_policy(ReadRetryPolicy::disabled());
        let ov = make_unit_request(
            "org-acme/repo-one",
            "overview",
            "overview",
            SHA_REV1,
            TREE_REV1,
            None,
            json!({ "commit_sha": SHA_REV1 }),
            "att-refused",
        );
        let mut meta = CloudResponseMetadata::default();
        let disp = conn
            .publish_observation_unit_async(
                "test_observation_publish_v1",
                &ov,
                Some("tok-valid"),
                None,
                budget,
                &mut meta,
            )
            .await
            .unwrap();
        assert!(!disp.is_confirmed());
        assert!(
            matches!(
                disp,
                ObservationPublishDisposition::Unavailable { .. }
                    | ObservationPublishDisposition::Retryable { .. }
                    | ObservationPublishDisposition::Unknown { .. }
            ),
            "unexpected disposition on refused connect: {disp:?}"
        );
    }
}
