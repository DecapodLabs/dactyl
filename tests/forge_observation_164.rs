//! Comprehensive unit and local mock HTTP server integration tests for
//! DecapodLabs/dactyl#164: authenticated PR merge observations, anti-spoofing,
//! ETag/304 cache provenance, same-name check collisions, and `#163` receipt bridge.

use dactyl_db::{
    normalize_github_pr_observation, ActionReceiptEnvelope, ActionReceiptStatus, AdapterErrorKind,
    CacheProvenance, ForgeProvider, MergeMethodObserved, MergeObservationState,
    ObservationUnknownReason, PullRequestObservation, PullRequestObservationQuery,
    RepositoryIdentity, FORGE_OBSERVATION_RECEIPT_KIND, FORGE_OBSERVATION_SCHEMA_VERSION,
    GENESIS_RECEIPT_CHAIN_HASH, MAX_FORGE_OBSERVATION_PAGES,
};
use serde_json::{json, Value};

const RECONCILIATION_164_FIXTURES: &str =
    include_str!("fixtures/wire_compat/reconciliation_164_fixtures.json");

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_BASE: &str = "1111111111111111111111111111111111111111";
const SHA_MERGE: &str = "cccccccccccccccccccccccccccccccccccccccc";

#[allow(clippy::too_many_arguments)]
fn sample_pr_json(
    owner: &str,
    repo: &str,
    repo_id: u64,
    number: u64,
    state: &str,
    draft: bool,
    merged: bool,
    head_ref: &str,
    head_sha: &str,
    merge_commit_sha: Option<&str>,
    merge_method: Option<&str>,
    head_repo_null: bool,
) -> Value {
    let mut obj = json!({
        "number": number,
        "state": state,
        "draft": draft,
        "merged": merged,
        "merged_at": if merged { json!("2026-12-03T12:00:00Z") } else { Value::Null },
        "merge_commit_sha": merge_commit_sha,
        "commits": 3,
        "base": {
            "ref": "main",
            "sha": SHA_BASE,
            "repo": {
                "id": repo_id,
                "full_name": format!("{owner}/{repo}")
            }
        },
        "head": {
            "ref": head_ref,
            "label": format!("{owner}:{head_ref}"),
            "sha": head_sha,
            "repo": if head_repo_null {
                Value::Null
            } else {
                json!({ "id": repo_id, "full_name": format!("{owner}/{repo}") })
            }
        }
    });
    if let Some(m) = merge_method {
        obj["merge_method"] = json!(m);
    }
    obj
}

#[test]
fn unverified_hint_always_fails_closed_unknown_and_rejects_laundering() {
    let repo = RepositoryIdentity::github("acme", "widget").unwrap();
    let obs = PullRequestObservation::from_unverified_hint(
        repo.clone(),
        Some(42),
        Some("agent/a/task-1".into()),
        Some(SHA_A.into()),
        "user claimed PR #42 was merged locally",
    )
    .unwrap();
    assert_eq!(obs.schema_version, FORGE_OBSERVATION_SCHEMA_VERSION);
    assert_eq!(obs.state, MergeObservationState::Unknown);
    assert_eq!(
        obs.unknown_reason,
        Some(ObservationUnknownReason::UnverifiedInput)
    );
    assert!(!obs.authenticated_observation);
    assert!(!obs.alternate_merge_paths_blocked_proven);
    obs.validate().unwrap();

    // Tampering unverified hint into Merged must fail validation even if digest is recomputed.
    let mut forged = obs.clone();
    forged.state = MergeObservationState::Merged;
    forged.unknown_reason = None;
    forged.observation_digest = forged.compute_digest().unwrap();
    let err = forged.validate().unwrap_err();
    assert_eq!(err.adapter_code(), Some("forge_observation_unverified"));

    // Bridging Unknown observation into #163 MUST produce OutcomeUnknown (never Completed).
    let req = obs
        .to_action_receipt_request(
            "org:acme/repo:widget/task:t1",
            "nonce-obs-1",
            "att-obs-1",
            "custody:gen-1:agent-a",
            "policy:dec-1",
            Vec::new(),
            "2026-12-03T12:00:00Z",
            "dactyl/0.23.0",
            Some(1),
        )
        .unwrap();
    assert_eq!(req.status, ActionReceiptStatus::OutcomeUnknown);
    assert!(req.effect_digest.is_none());
    let env = ActionReceiptEnvelope::from_request(&req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    let decoded = PullRequestObservation::from_action_receipt_envelope(&env).unwrap();
    assert_eq!(decoded, obs);
}

#[test]
fn normalize_github_pr_covers_states_methods_sha_mismatch_repo_move_and_check_collision() {
    let repo = RepositoryIdentity::github("acme", "widget")
        .unwrap()
        .with_repo_id(9901);

    // 1. Merged via squash with deleted fork repo + branch protection + same-name check collision.
    let query = PullRequestObservationQuery::by_number(repo.clone(), 164)
        .with_candidate_sha(SHA_A)
        .with_checks(true)
        .with_branch_protection(true);
    let pr = sample_pr_json(
        "acme",
        "widget",
        9901,
        164,
        "closed",
        false,
        true,
        "agent/a/feat-164",
        SHA_A,
        Some(SHA_MERGE),
        Some("squash"),
        true,
    );
    let checks = json!({
        "check_runs": [
            {
                "id": 1001,
                "name": "ci/rust-contract",
                "status": "completed",
                "conclusion": "success",
                "app": { "id": 15368, "slug": "github-actions" }
            },
            {
                "id": 1002,
                "name": "ci/rust-contract",
                "status": "completed",
                "conclusion": "failure",
                "app": { "id": 99999, "slug": "untrusted-third-party-app" }
            },
            {
                "id": 1003,
                "name": "decapod/validate",
                "status": "completed",
                "conclusion": "success",
                "app": { "id": 4242, "slug": "decapod" }
            }
        ]
    });
    let bp = json!({
        "required_status_checks": {
            "strict": true,
            "contexts": ["ci/rust-contract", "decapod/validate"]
        },
        "enforce_admins": { "enabled": true }
    });
    let obs = normalize_github_pr_observation(
        &pr,
        Some(&checks),
        Some(&bp),
        None,
        None,
        &query,
        CacheProvenance {
            etag: Some("\"etag-164\"".into()),
            pages_fetched: 1,
            ..CacheProvenance::default()
        },
    )
    .unwrap();
    assert_eq!(obs.state, MergeObservationState::Merged);
    assert!(obs.state.is_confirmed_merged());
    assert_eq!(obs.merge_method, MergeMethodObserved::Squash);
    assert_eq!(obs.head_ref_deleted, Some(true));
    assert!(!obs.alternate_merge_paths_blocked_proven);
    assert!(obs.has_same_name_check_collision());
    assert_eq!(obs.required_checks.len(), 3);
    assert!(obs
        .required_checks
        .iter()
        .filter(|c| c.name == "ci/rust-contract")
        .all(|c| c.same_name_collision));
    assert!(obs
        .required_checks
        .iter()
        .filter(|c| c.name == "decapod/validate")
        .all(|c| !c.same_name_collision));
    let bp_obs = obs.branch_protection.as_ref().unwrap();
    assert!(bp_obs.observed);
    assert!(!bp_obs.alternate_merge_paths_blocked_proven);

    // 2. Candidate SHA mismatch -> Unknown(CandidateShaMismatch)
    let bad_sha_query =
        PullRequestObservationQuery::by_number(repo.clone(), 164).with_candidate_sha(SHA_B);
    let mismatch = normalize_github_pr_observation(
        &pr,
        None,
        None,
        None,
        None,
        &bad_sha_query,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(mismatch.state, MergeObservationState::Unknown);
    assert_eq!(
        mismatch.unknown_reason,
        Some(ObservationUnknownReason::CandidateShaMismatch)
    );

    // 3. Moved/forked repository (full_name mismatch or immutable repo_id mismatch) -> Unknown(RepositoryMovedOrForked)
    let moved_pr = sample_pr_json(
        "evil-fork",
        "widget",
        9901,
        164,
        "closed",
        false,
        true,
        "agent/a/feat-164",
        SHA_A,
        Some(SHA_MERGE),
        Some("merge"),
        false,
    );
    let moved = normalize_github_pr_observation(
        &moved_pr,
        None,
        None,
        None,
        None,
        &query,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(moved.state, MergeObservationState::Unknown);
    assert_eq!(
        moved.unknown_reason,
        Some(ObservationUnknownReason::RepositoryMovedOrForked)
    );

    // 4. Draft, Open, ClosedUnmerged, and merge-commit parent classification (merge vs rebase).
    let draft_pr = sample_pr_json(
        "acme", "widget", 9901, 10, "open", true, false, "b", SHA_A, None, None, false,
    );
    let q10 = PullRequestObservationQuery::by_number(repo.clone(), 10);
    let draft_obs = normalize_github_pr_observation(
        &draft_pr,
        None,
        None,
        None,
        None,
        &q10,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(draft_obs.state, MergeObservationState::Draft);

    let closed_pr = sample_pr_json(
        "acme", "widget", 9901, 10, "closed", false, false, "b", SHA_A, None, None, false,
    );
    let closed_obs = normalize_github_pr_observation(
        &closed_pr,
        None,
        None,
        None,
        None,
        &q10,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(closed_obs.state, MergeObservationState::ClosedUnmerged);

    let rebased_pr = sample_pr_json(
        "acme",
        "widget",
        9901,
        10,
        "closed",
        false,
        true,
        "b",
        SHA_A,
        Some(SHA_A),
        None,
        false,
    );
    let one_parent_commit = json!({ "parents": [{ "sha": SHA_BASE }] });
    let rebased_obs = normalize_github_pr_observation(
        &rebased_pr,
        None,
        None,
        Some(&one_parent_commit),
        Some(true),
        &q10,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(rebased_obs.merge_method, MergeMethodObserved::Rebase);
    assert_eq!(rebased_obs.head_ref_deleted, Some(true));

    // 5. #163 bridge round-trip + status laundering refusal.
    let append_req = obs
        .to_action_receipt_request(
            "org:acme/repo:widget/task:t164",
            "nonce-164-obs",
            "att-1",
            "custody:gen-2:agent-a",
            "policy:dec-164",
            Vec::new(),
            "2026-12-03T12:01:00Z",
            "dactyl/0.23.0",
            Some(2),
        )
        .unwrap();
    assert_eq!(append_req.status, ActionReceiptStatus::Completed);
    assert_eq!(
        append_req.effect_digest.as_deref(),
        Some(obs.observation_digest.as_str())
    );
    assert_eq!(
        append_req.payload["kind"],
        json!(FORGE_OBSERVATION_RECEIPT_KIND)
    );
    let mut env =
        ActionReceiptEnvelope::from_request(&append_req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    let round_tripped = PullRequestObservation::from_action_receipt_envelope(&env).unwrap();
    assert_eq!(round_tripped, obs);

    // Status laundering (claiming OutcomeUnknown envelope holds Merged observation) fails closed.
    env.status = ActionReceiptStatus::OutcomeUnknown;
    let err = PullRequestObservation::from_action_receipt_envelope(&env).unwrap_err();
    assert_eq!(err.adapter_kind(), Some(AdapterErrorKind::Corrupt));
    assert_eq!(err.adapter_code(), Some("outcome_integrity_failed"));
}

#[test]
fn wire_compat_reconciliation_164_forge_fixtures_verify() {
    let fixture: Value =
        serde_json::from_str(RECONCILIATION_164_FIXTURES).expect("valid 164 fixture JSON");
    assert_eq!(fixture["schema_version"], 1);

    let observations = fixture["supported"]["forge_observations"]
        .as_array()
        .expect("forge_observations array");
    assert!(observations.len() >= 4);
    for entry in observations {
        let obs: PullRequestObservation =
            serde_json::from_value(entry["observation"].clone()).unwrap();
        obs.validate().unwrap();
        assert!(!obs.alternate_merge_paths_blocked_proven);
        if let Some(env_val) = entry.get("action_receipt_envelope") {
            let env: ActionReceiptEnvelope = serde_json::from_value(env_val.clone()).unwrap();
            env.verify_integrity(GENESIS_RECEIPT_CHAIN_HASH).unwrap();
            let extracted = PullRequestObservation::from_action_receipt_envelope(&env).unwrap();
            assert_eq!(extracted, obs);
        }
    }

    let rejected = fixture["rejected"]["forge_observations"]
        .as_array()
        .expect("rejected forge_observations array");
    assert!(rejected.len() >= 2);
    for bad in rejected {
        let obs: PullRequestObservation = serde_json::from_value(bad["payload"].clone()).unwrap();
        let expected_code = bad["expected_error_code"].as_str().unwrap();
        let err = obs.validate().unwrap_err();
        assert_eq!(err.adapter_code(), Some(expected_code));
    }

    // Unsupported provider fails closed cleanly.
    let gitlab_repo =
        RepositoryIdentity::new(ForgeProvider::GitLab, "https://gitlab.example", "acme", "x")
            .unwrap();
    let gl_q = PullRequestObservationQuery::by_number(gitlab_repo, 1);
    let gl_obs = normalize_github_pr_observation(
        &json!({}),
        None,
        None,
        None,
        None,
        &gl_q,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(gl_obs.state, MergeObservationState::Unknown);
    assert_eq!(
        gl_obs.unknown_reason,
        Some(ObservationUnknownReason::UnsupportedProvider)
    );
    assert_eq!(MAX_FORGE_OBSERVATION_PAGES, 5);
}

#[cfg(any(feature = "neon", feature = "supabase"))]
mod http_client_tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use dactyl_db::{
        ForgeObservationClient, ForgeProvider, MergeMethodObserved, MergeObservationState,
        ObservationUnknownReason, PullRequestObservation, PullRequestObservationQuery,
        RepositoryIdentity, ResourceBudget,
    };
    use serde_json::{json, Value};

    use super::{sample_pr_json, SHA_A, SHA_B, SHA_BASE, SHA_MERGE};

    struct MockResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResponse {
        fn json(status: u16, value: &Value) -> Self {
            Self {
                status,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: serde_json::to_vec(value).unwrap(),
            }
        }

        fn with_header(mut self, k: &str, v: &str) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    #[derive(Clone, Debug)]
    struct SeenRequest {
        path_and_query: String,
        headers: HashMap<String, String>,
    }

    struct MockForgeServer {
        origin: String,
        seen: Arc<Mutex<Vec<SeenRequest>>>,
    }

    impl MockForgeServer {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(&SeenRequest) -> MockResponse + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().unwrap();
            let origin = format!("http://127.0.0.1:{}", addr.port());
            let seen = Arc::new(Mutex::new(Vec::new()));
            let seen_bg = Arc::clone(&seen);
            let handler = Arc::new(handler);

            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let seen_req = Arc::clone(&seen_bg);
                    let h = Arc::clone(&handler);
                    thread::spawn(move || {
                        let mut stream = stream;
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 16384];
                        let n = match stream.read(&mut buf) {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let raw = String::from_utf8_lossy(&buf[..n]);
                        let mut lines = raw.lines();
                        let request_line = lines.next().unwrap_or("");
                        let path_and_query = request_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_owned();
                        let mut headers = HashMap::new();
                        for line in lines {
                            if line.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':') {
                                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                            }
                        }
                        let req = SeenRequest {
                            path_and_query,
                            headers,
                        };
                        seen_req.lock().unwrap().push(req.clone());
                        let resp = h(&req);
                        let reason = match resp.status {
                            200 => "OK",
                            301 => "Moved Permanently",
                            304 => "Not Modified",
                            307 => "Temporary Redirect",
                            308 => "Permanent Redirect",
                            401 => "Unauthorized",
                            403 => "Forbidden",
                            404 => "Not Found",
                            429 => "Too Many Requests",
                            _ => "Status",
                        };
                        let mut head = format!(
                            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            resp.status,
                            reason,
                            resp.body.len()
                        );
                        for (k, v) in &resp.headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes());
                        if !resp.body.is_empty() {
                            let _ = stream.write_all(&resp.body);
                        }
                        let _ = stream.flush();
                    });
                }
            });

            Self { origin, seen }
        }
    }

    #[test]
    fn mock_forge_http_matrix_covers_states_redirects_etag_304_errors_pagination_and_redaction() {
        let secret_token = "dactyl-test-forge-credential-987654";
        let expected_auth = format!("Bearer {secret_token}");

        let server = MockForgeServer::start(move |req| {
            // Verify auth header is present.
            if req.headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str())
            {
                return MockResponse::json(401, &json!({"message": "Bad credentials"}));
            }
            match req.path_and_query.as_str() {
                // 1. Merged squash PR with ETag + conditional 304
                "/repos/acme/widget/pulls/101" => {
                    if req.headers.get("if-none-match").map(String::as_str)
                        == Some("\"etag-pr-101\"")
                    {
                        return MockResponse {
                            status: 304,
                            headers: vec![
                                ("ETag".into(), "\"etag-pr-101\"".into()),
                                ("Date".into(), "Thu, 03 Dec 2026 12:10:00 GMT".into()),
                                ("X-RateLimit-Remaining".into(), "4990".into()),
                            ],
                            body: Vec::new(),
                        };
                    }
                    let pr = sample_pr_json(
                        "acme",
                        "widget",
                        777,
                        101,
                        "closed",
                        false,
                        true,
                        "agent/a/task-101",
                        SHA_A,
                        Some(SHA_MERGE),
                        None,
                        false,
                    );
                    MockResponse::json(200, &pr)
                        .with_header("ETag", "\"etag-pr-101\"")
                        .with_header("Date", "Thu, 03 Dec 2026 12:00:00 GMT")
                        .with_header("X-RateLimit-Remaining", "4995")
                }
                // Merge commit with 1 parent + (#101) message -> Squash
                p if p == format!("/repos/acme/widget/commits/{SHA_MERGE}") => MockResponse::json(
                    200,
                    &json!({
                        "sha": SHA_MERGE,
                        "parents": [{ "sha": SHA_BASE }],
                        "commit": { "message": "Implement feature (#101)" }
                    }),
                ),
                // Head ref deleted check -> 404 means head_ref_deleted == Some(true)
                "/repos/acme/widget/git/ref/heads/agent/a/task-101" => {
                    MockResponse::json(404, &json!({"message": "Not Found"}))
                }
                // Same-name check collision
                p if p == format!("/repos/acme/widget/commits/{SHA_A}/check-runs?per_page=100") => {
                    MockResponse::json(
                        200,
                        &json!({
                            "check_runs": [
                                {"id": 1, "name": "ci/build", "status": "completed", "conclusion": "success", "app": {"id": 1, "slug": "github-actions"}},
                                {"id": 2, "name": "ci/build", "status": "completed", "conclusion": "failure", "app": {"id": 2, "slug": "spoof-app"}}
                            ]
                        }),
                    )
                }
                // Open PR
                "/repos/acme/widget/pulls/102" => MockResponse::json(
                    200,
                    &sample_pr_json(
                        "acme",
                        "widget",
                        777,
                        102,
                        "open",
                        false,
                        false,
                        "agent/a/open",
                        SHA_A,
                        None,
                        None,
                        false,
                    ),
                ),
                // Draft PR
                "/repos/acme/widget/pulls/103" => MockResponse::json(
                    200,
                    &sample_pr_json(
                        "acme",
                        "widget",
                        777,
                        103,
                        "open",
                        true,
                        false,
                        "agent/a/draft",
                        SHA_A,
                        None,
                        None,
                        false,
                    ),
                ),
                // Closed unmerged PR
                "/repos/acme/widget/pulls/104" => MockResponse::json(
                    200,
                    &sample_pr_json(
                        "acme",
                        "widget",
                        777,
                        104,
                        "closed",
                        false,
                        false,
                        "agent/a/closed",
                        SHA_A,
                        None,
                        None,
                        false,
                    ),
                ),
                // 301 moved/forked repo (MUST NOT follow redirect!)
                "/repos/acme/moved/pulls/1" => MockResponse {
                    status: 301,
                    headers: vec![(
                        "Location".into(),
                        "https://api.github.com/repos/other/moved/pulls/1".into(),
                    )],
                    body: b"{\"message\":\"Moved Permanently\"}".to_vec(),
                },
                "/repos/acme/moved307/pulls/1" => MockResponse {
                    status: 307,
                    headers: vec![(
                        "Location".into(),
                        "https://api.github.com/repos/other/moved/pulls/1".into(),
                    )],
                    body: Vec::new(),
                },
                "/repos/acme/moved308/pulls/1" => MockResponse {
                    status: 308,
                    headers: vec![(
                        "Location".into(),
                        "https://api.github.com/repos/other/moved/pulls/1".into(),
                    )],
                    body: Vec::new(),
                },
                // 403 forbidden vs 429 rate-limited with Retry-After vs 404
                "/repos/acme/widget/pulls/403" => {
                    MockResponse::json(403, &json!({"message": "Resource not accessible"}))
                }
                "/repos/acme/widget/pulls/429" => {
                    MockResponse::json(429, &json!({"message": "Too many requests"}))
                        .with_header("Retry-After", "42")
                }
                "/repos/acme/widget/pulls/404" => {
                    MockResponse::json(404, &json!({"message": "Not Found"}))
                }
                // Two same-name heads -> Unknown(AmbiguousHeadMatch)
                "/repos/acme/ambiguous/pulls?state=all&per_page=100&page=1" => MockResponse::json(
                    200,
                    &json!([
                        sample_pr_json(
                            "acme",
                            "ambiguous",
                            888,
                            11,
                            "closed",
                            false,
                            false,
                            "agent/shared-name",
                            SHA_B,
                            None,
                            None,
                            false
                        ),
                        sample_pr_json(
                            "acme",
                            "ambiguous",
                            888,
                            12,
                            "open",
                            false,
                            false,
                            "agent/shared-name",
                            SHA_A,
                            None,
                            None,
                            false
                        )
                    ]),
                ),
                // Bounded pagination: match on page 2, and >5 pages limit test
                "/repos/acme/paged/pulls?state=all&per_page=100&page=1" => MockResponse::json(
                    200,
                    &json!([sample_pr_json(
                        "acme",
                        "paged",
                        889,
                        1,
                        "open",
                        false,
                        false,
                        "other-branch",
                        SHA_B,
                        None,
                        None,
                        false
                    )]),
                )
                .with_header("Link", "<http://127.0.0.1/page2>; rel=\"next\""),
                "/repos/acme/paged/pulls?state=all&per_page=100&page=2" => MockResponse::json(
                    200,
                    &json!([sample_pr_json(
                        "acme",
                        "paged",
                        889,
                        2,
                        "closed",
                        false,
                        true,
                        "target-page-2",
                        SHA_A,
                        Some(SHA_MERGE),
                        Some("rebase"),
                        false
                    )]),
                ),
                p if p.starts_with("/repos/acme/infinite/pulls?state=all&per_page=100&page=") => {
                    MockResponse::json(200, &json!([]))
                        .with_header("Link", "<http://127.0.0.1/next>; rel=\"next\"")
                }
                _ => MockResponse::json(404, &json!({"message": "unmatched mock route"})),
            }
        });

        let client =
            ForgeObservationClient::new(&server.origin, secret_token, ResourceBudget::v1())
                .unwrap();

        // Zero secret leakage in Debug.
        let dbg = format!("{client:?}");
        assert!(!dbg.contains(secret_token));
        assert!(!dbg.contains(&server.origin));

        let repo = RepositoryIdentity::new(
            ForgeProvider::GitHubEnterprise,
            &server.origin,
            "acme",
            "widget",
        )
        .unwrap()
        .with_repo_id(777);

        // 1. Merged squash PR + deleted head ref + same-name check collision + ETag.
        let q101 = PullRequestObservationQuery::by_number(repo.clone(), 101)
            .with_candidate_sha(SHA_A)
            .with_checks(true)
            .with_head_ref_deleted_check(true)
            .with_merge_commit_inspection(true);
        let obs101 = client.observe_pull_request(&q101).unwrap();
        assert_eq!(obs101.state, MergeObservationState::Merged);
        assert_eq!(obs101.merge_method, MergeMethodObserved::Squash);
        assert_eq!(obs101.head_ref_deleted, Some(true));
        assert!(obs101.has_same_name_check_collision());
        assert!(!obs101.alternate_merge_paths_blocked_proven);
        assert_eq!(obs101.cache.etag.as_deref(), Some("\"etag-pr-101\""));
        assert!(!obs101.cache.revalidated_304);
        let obs_json = serde_json::to_string(&obs101).unwrap();
        assert!(!obs_json.contains(secret_token));

        // 2. Strict 304 Not Modified revalidation with matching cached_observation.
        let q101_304 = q101
            .clone()
            .with_conditional_cache("\"etag-pr-101\"", Some(obs101.clone()));
        let revalidated = client.observe_pull_request(&q101_304).unwrap();
        assert_eq!(revalidated.state, MergeObservationState::Merged);
        assert!(revalidated.cache.revalidated_304);
        assert_eq!(revalidated.cache.rate_limit_remaining, Some(4990));

        // 3. 304 Not Modified without cached_observation -> Unknown(StaleCache).
        let q101_stale = q101.clone().with_conditional_cache("\"etag-pr-101\"", None);
        let stale = client.observe_pull_request(&q101_stale).unwrap();
        assert_eq!(stale.state, MergeObservationState::Unknown);
        assert_eq!(
            stale.unknown_reason,
            Some(ObservationUnknownReason::StaleCache)
        );

        // 4. Open, Draft, ClosedUnmerged.
        assert_eq!(
            client
                .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 102))
                .unwrap()
                .state,
            MergeObservationState::Open
        );
        assert_eq!(
            client
                .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 103))
                .unwrap()
                .state,
            MergeObservationState::Draft
        );
        assert_eq!(
            client
                .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 104))
                .unwrap()
                .state,
            MergeObservationState::ClosedUnmerged
        );

        // 5. Moved/forked 301/307/308 never followed -> Unknown(RepositoryMovedOrForked).
        for repo_name in ["moved", "moved307", "moved308"] {
            let moved_repo = RepositoryIdentity::new(
                ForgeProvider::GitHubEnterprise,
                &server.origin,
                "acme",
                repo_name,
            )
            .unwrap();
            let obs = client
                .observe_pull_request(&PullRequestObservationQuery::by_number(moved_repo, 1))
                .unwrap();
            assert_eq!(obs.state, MergeObservationState::Unknown);
            assert_eq!(
                obs.unknown_reason,
                Some(ObservationUnknownReason::RepositoryMovedOrForked)
            );
        }

        // 6. 401, 403, 429 (with Retry-After), 404.
        let bad_client =
            ForgeObservationClient::new(&server.origin, "wrong_token", ResourceBudget::v1())
                .unwrap();
        let obs401 = bad_client
            .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 102))
            .unwrap();
        assert_eq!(
            obs401.unknown_reason,
            Some(ObservationUnknownReason::Unauthenticated)
        );

        let obs403 = client
            .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 403))
            .unwrap();
        assert_eq!(
            obs403.unknown_reason,
            Some(ObservationUnknownReason::Forbidden)
        );

        let obs429 = client
            .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 429))
            .unwrap();
        assert_eq!(
            obs429.unknown_reason,
            Some(ObservationUnknownReason::RateLimited)
        );
        assert_eq!(obs429.cache.retry_after_seconds, Some(42));

        let obs404 = client
            .observe_pull_request(&PullRequestObservationQuery::by_number(repo.clone(), 404))
            .unwrap();
        assert_eq!(
            obs404.unknown_reason,
            Some(ObservationUnknownReason::NotFound)
        );

        // 7. Two same-name heads -> Unknown(AmbiguousHeadMatch).
        let ambig_repo = RepositoryIdentity::new(
            ForgeProvider::GitHubEnterprise,
            &server.origin,
            "acme",
            "ambiguous",
        )
        .unwrap();
        let obs_ambig = client
            .observe_pull_request(&PullRequestObservationQuery::by_head_ref(
                ambig_repo,
                "agent/shared-name",
            ))
            .unwrap();
        assert_eq!(obs_ambig.state, MergeObservationState::Unknown);
        assert_eq!(
            obs_ambig.unknown_reason,
            Some(ObservationUnknownReason::AmbiguousHeadMatch)
        );

        // 8. Bounded pagination (<= 5 pages): page 2 hit succeeds; >5 pages fails closed.
        let paged_repo = RepositoryIdentity::new(
            ForgeProvider::GitHubEnterprise,
            &server.origin,
            "acme",
            "paged",
        )
        .unwrap();
        let obs_p2 = client
            .observe_pull_request(
                &PullRequestObservationQuery::by_head_ref(paged_repo, "target-page-2")
                    .with_candidate_sha(SHA_A),
            )
            .unwrap();
        assert_eq!(obs_p2.state, MergeObservationState::Merged);
        assert_eq!(obs_p2.merge_method, MergeMethodObserved::Rebase);
        assert_eq!(obs_p2.cache.pages_fetched, 2);

        let inf_repo = RepositoryIdentity::new(
            ForgeProvider::GitHubEnterprise,
            &server.origin,
            "acme",
            "infinite",
        )
        .unwrap();
        let obs_inf = client
            .observe_pull_request(&PullRequestObservationQuery::by_head_ref(
                inf_repo,
                "missing-branch",
            ))
            .unwrap();
        assert_eq!(obs_inf.state, MergeObservationState::Unknown);
        assert_eq!(
            obs_inf.unknown_reason,
            Some(ObservationUnknownReason::PaginationLimitExceeded)
        );
        assert_eq!(obs_inf.cache.pages_fetched, 5);

        // 9. SHA mismatch via HTTP -> Unknown(CandidateShaMismatch).
        let obs_bad_sha = client
            .observe_pull_request(
                &PullRequestObservationQuery::by_number(repo.clone(), 101)
                    .with_candidate_sha(SHA_B),
            )
            .unwrap();
        assert_eq!(
            obs_bad_sha.unknown_reason,
            Some(ObservationUnknownReason::CandidateShaMismatch)
        );

        // 10. Offline/refused port -> Unknown(TransportOfflineOrTimeout).
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let dead_origin = format!("http://127.0.0.1:{dead_port}");
        let dead_repo = RepositoryIdentity::new(
            ForgeProvider::GitHubEnterprise,
            &dead_origin,
            "acme",
            "widget",
        )
        .unwrap();
        let dead_client =
            ForgeObservationClient::new(&dead_origin, secret_token, ResourceBudget::v1()).unwrap();
        let offline = dead_client
            .observe_pull_request(&PullRequestObservationQuery::by_number(dead_repo, 1))
            .unwrap();
        assert_eq!(offline.state, MergeObservationState::Unknown);
        assert_eq!(
            offline.unknown_reason,
            Some(ObservationUnknownReason::TransportOfflineOrTimeout)
        );
        assert!(!offline.authenticated_observation);

        // Confirm server actually received requests.
        assert!(!server.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn async_forge_client_matches_sync_observation_and_digest() {
        let server = MockForgeServer::start(|req| {
            if req.path_and_query == "/repos/acme/widget/pulls/55" {
                MockResponse::json(
                    200,
                    &sample_pr_json(
                        "acme",
                        "widget",
                        555,
                        55,
                        "closed",
                        false,
                        true,
                        "agent/async/55",
                        SHA_A,
                        Some(SHA_MERGE),
                        Some("merge_commit"),
                        true,
                    ),
                )
                .with_header("ETag", "\"etag-55\"")
            } else {
                MockResponse::json(404, &json!({"message": "not found"}))
            }
        });

        let repo = RepositoryIdentity::new(
            ForgeProvider::GitHubEnterprise,
            &server.origin,
            "acme",
            "widget",
        )
        .unwrap()
        .with_repo_id(555);
        let client =
            ForgeObservationClient::new(&server.origin, "tok-async", ResourceBudget::v1()).unwrap();
        let query = PullRequestObservationQuery::by_number(repo, 55).with_candidate_sha(SHA_A);

        let async_obs: PullRequestObservation =
            client.observe_pull_request_async(&query).await.unwrap();
        let sync_obs: PullRequestObservation = client.observe_pull_request(&query).unwrap();

        assert_eq!(async_obs.state, MergeObservationState::Merged);
        assert_eq!(async_obs.merge_method, MergeMethodObserved::MergeCommit);
        assert_eq!(async_obs.head_ref_deleted, Some(true));
        assert_eq!(async_obs, sync_obs);
    }
}
