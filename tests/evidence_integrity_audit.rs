use dactyl_db::{
    compute_observation_payload_digest, normalize_github_pr_observation,
    ActionReceiptAppendRequest, ActionReceiptEnvelope, ActionReceiptStatus, CacheProvenance,
    CleanupTarget, CleanupTargetKind, MergeObservationState, ObservationPublishReceipt,
    ObservationReadQuery, ObservationReadback, ObservationUnitRequest, OwnershipTag,
    PullRequestObservation, PullRequestObservationQuery, RepositoryIdentity, ResourceOwnerScope,
    RetentionClass, RunnerBackendKind, RunnerStoreScope, ACTION_RECEIPT_ENVELOPE_VERSION,
    GENESIS_RECEIPT_CHAIN_HASH, OBSERVATION_TRANSPORT_CONTRACT_VERSION,
};
use serde_json::json;

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TREE_A: &str = "1111111111111111111111111111111111111111";

#[test]
fn observation_receipt_and_readback_reject_cross_tenant_tampered_payload_and_dropped_denominators()
{
    let payload = json!({
        "commit_sha": SHA_A,
        "tree_sha": TREE_A,
        "summary": "authentic observation"
    });
    let digest = compute_observation_payload_digest(&payload).unwrap();
    let req = ObservationUnitRequest {
        version: OBSERVATION_TRANSPORT_CONTRACT_VERSION,
        organization_id: Some("org-alpha".to_owned()),
        project_id: "org-alpha/repo-1".to_owned(),
        schema_version: "observation.v1".to_owned(),
        unit_kind: "overview".to_owned(),
        commit_sha: SHA_A.to_owned(),
        tree_sha: TREE_A.to_owned(),
        predecessor_sha: None,
        unit_key: "overview".to_owned(),
        producer_version: "dactyl-test/1.0".to_owned(),
        layout_revision: "1".to_owned(),
        content_digest: digest.clone(),
        completeness: Some(json!({"complete": true})),
        payload: payload.clone(),
        attempt_id: "att-obs-1".to_owned(),
    };

    // 1. Cross-tenant ObservationPublishReceipt (org-beta vs org-alpha) MUST fail!
    let wrong_org_receipt = ObservationPublishReceipt::from_control_response(&json!({
        "status": "ok",
        "outcome": "published",
        "organization_id": "org-beta",
        "project_id": "org-alpha/repo-1",
        "schema_version": "observation.v1",
        "unit_kind": "overview",
        "commit_sha": SHA_A,
        "tree_sha": TREE_A,
        "predecessor_sha": null,
        "unit_key": "overview",
        "content_digest": digest,
        "canonical_digest": null,
        "payload_bytes": 64,
        "published_at": "2026-12-14T10:00:00Z"
    }))
    .unwrap();
    assert!(
        wrong_org_receipt.validate_against_request(&req).is_err(),
        "receipt from org-beta must fail validation against org-alpha request"
    );

    // 2. Cross-tenant / cross-project Unit readback MUST fail from_control_response!
    let unit_query = ObservationReadQuery::Unit {
        project_id: "org-alpha/repo-1".to_owned(),
        organization_id: Some("org-alpha".to_owned()),
        unit_kind: "overview".to_owned(),
        commit_sha: SHA_A.to_owned(),
        unit_key: "overview".to_owned(),
        expected_tree_sha: None,
    };
    let foreign_unit_json = json!({
        "status": "ok",
        "organization_id": "org-beta",
        "project_id": "org-beta/other-repo",
        "schema_version": "observation.v1",
        "unit_kind": "overview",
        "commit_sha": SHA_A,
        "tree_sha": TREE_A,
        "predecessor_sha": null,
        "unit_key": "overview",
        "content_digest": digest,
        "payload": payload
    });
    assert!(
        ObservationReadback::from_control_response(&unit_query, foreign_unit_json).is_err(),
        "cross-tenant/cross-project unit readback must fail closed"
    );

    // 3. Unit readback with tampered payload (digest disagrees with payload) MUST fail!
    let tampered_unit_json = json!({
        "status": "ok",
        "organization_id": "org-alpha",
        "project_id": "org-alpha/repo-1",
        "schema_version": "observation.v1",
        "unit_kind": "overview",
        "commit_sha": SHA_A,
        "tree_sha": TREE_A,
        "predecessor_sha": null,
        "unit_key": "overview",
        "content_digest": digest,
        "payload": { "commit_sha": SHA_A, "tree_sha": TREE_A, "summary": "TAMPERED" }
    });
    assert!(
        ObservationReadback::from_control_response(&unit_query, tampered_unit_json).is_err(),
        "unit readback whose payload disagrees with content_digest must fail closed"
    );

    // 4. Unit readback with empty tree_sha when expected_tree_sha is None MUST fail!
    let empty_tree_json = json!({
        "status": "ok",
        "organization_id": "org-alpha",
        "project_id": "org-alpha/repo-1",
        "schema_version": "observation.v1",
        "unit_kind": "overview",
        "commit_sha": SHA_A,
        "tree_sha": "",
        "predecessor_sha": null,
        "unit_key": "overview",
        "content_digest": digest,
        "payload": payload
    });
    assert!(
        ObservationReadback::from_control_response(&unit_query, empty_tree_json).is_err(),
        "unit readback with malformed/empty tree_sha must fail closed"
    );

    // 5. Latest readback with dropped/inconsistent denominator (revisions_total=50, 1 returned, revisions_truncated=false) MUST fail!
    let latest_query = ObservationReadQuery::Latest {
        project_id: "org-alpha/repo-1".to_owned(),
        organization_id: Some("org-alpha".to_owned()),
        revisions_limit: None,
        revisions_cursor: None,
    };
    let dropped_denom_json = json!({
        "status": "ok",
        "organization_id": "org-alpha",
        "project_id": "org-alpha/repo-1",
        "schema_version": "observation.v1",
        "commit_sha": SHA_A,
        "tree_sha": TREE_A,
        "available_revisions": [
            { "commit_sha": SHA_A, "tree_sha": TREE_A, "content_digest": digest }
        ],
        "revisions_total": 50,
        "revisions_truncated": false
    });
    assert!(
        ObservationReadback::from_control_response(&latest_query, dropped_denom_json).is_err(),
        "latest readback with revisions_total > available_revisions.len() and revisions_truncated=false must fail closed"
    );
}

#[test]
fn whitespace_only_evidence_references_are_rejected_across_receipts_and_queries() {
    // 1. ActionReceiptAppendRequest with whitespace-only fields MUST fail validation!
    let blank_receipt = ActionReceiptAppendRequest {
        schema_version: ACTION_RECEIPT_ENVELOPE_VERSION,
        stream_id: "   ".to_owned(),
        action_nonce: "nonce-1".to_owned(),
        attempt_id: "att-1".to_owned(),
        status: ActionReceiptStatus::Completed,
        source_custody: "   ".to_owned(),
        policy_decision_ref: "   ".to_owned(),
        input_digest: "   ".to_owned(),
        effect_digest: Some("   ".to_owned()),
        causal_parents: vec!["   ".to_owned()],
        timestamp_basis: "   ".to_owned(),
        producer_identity: "   ".to_owned(),
        expected_custody_generation: None,
        payload: json!({}),
    };
    assert!(
        blank_receipt.validate().is_err(),
        "whitespace-only action receipt evidence references must fail validation"
    );

    // 2. CleanupTarget with whitespace-only ownership tag MUST fail validation!
    let blank_target = CleanupTarget {
        backend: RunnerBackendKind::LocalScratchFs,
        store_scope: RunnerStoreScope::HostFs,
        target_kind: CleanupTargetKind::ScratchDirectory,
        target_id: "   ".to_owned(),
        authorized_root: Some("   ".to_owned()),
        ownership: OwnershipTag {
            repo_id: "   ".to_owned(),
            task_id: "   ".to_owned(),
            agent_id: "   ".to_owned(),
            lease_id: "   ".to_owned(),
            run_id: "   ".to_owned(),
            owner_scope: ResourceOwnerScope::TaskExclusive,
            retention_class: RetentionClass::EphemeralScratch,
        },
    };
    assert!(
        blank_target.validate().is_err(),
        "whitespace-only cleanup ownership tags must fail validation"
    );

    // 3. PullRequestObservationQuery with whitespace-only base_ref MUST fail validation!
    let repo = RepositoryIdentity::github("acme", "widget").unwrap();
    let blank_query = PullRequestObservationQuery::by_number(repo, 1).with_base_ref("   ");
    assert!(
        blank_query.validate().is_err(),
        "whitespace-only forge query base_ref must fail validation"
    );
}

#[test]
fn forge_observation_enforces_anti_spoofing_check_run_denominator_and_receipt_effect_digest() {
    let repo = RepositoryIdentity::github("acme", "widget")
        .unwrap()
        .with_repo_id(9901);

    // 1. Missing base.repo must NEVER bypass anti-spoofing!
    let query_main =
        PullRequestObservationQuery::by_number(repo.clone(), 164).with_base_ref("main");
    let no_base_repo = json!({
        "number": 164,
        "state": "closed",
        "merged": true,
        "base": { "ref": "main", "sha": SHA_B, "repo": null },
        "head": { "ref": "feat", "sha": SHA_A }
    });
    let obs_no_repo = normalize_github_pr_observation(
        &no_base_repo,
        None,
        None,
        None,
        None,
        &query_main,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(
        obs_no_repo.state,
        MergeObservationState::Unknown,
        "null/missing base.repo must fail closed to Unknown, not Merged"
    );

    // 2. Wrong base_ref vs query.base_ref must fail closed!
    let wrong_base = json!({
        "number": 164,
        "state": "closed",
        "merged": true,
        "base": { "ref": "evil-branch", "sha": SHA_B, "repo": { "id": 9901, "full_name": "acme/widget" } },
        "head": { "ref": "feat", "sha": SHA_A }
    });
    let obs_wrong_base = normalize_github_pr_observation(
        &wrong_base,
        None,
        None,
        None,
        None,
        &query_main,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(
        obs_wrong_base.state,
        MergeObservationState::Unknown,
        "PR base.ref mismatching query.base_ref must fail closed to Unknown"
    );

    // 3. Dropped denominator on /check-runs (total_count=105 > check_runs.len()=1) MUST fail closed!
    let good_pr = json!({
        "number": 164,
        "state": "closed",
        "merged": true,
        "base": { "ref": "main", "sha": SHA_B, "repo": { "id": 9901, "full_name": "acme/widget" } },
        "head": { "ref": "feat", "sha": SHA_A }
    });
    let truncated_checks = json!({
        "total_count": 105,
        "check_runs": [
            { "id": 1, "name": "ci", "status": "completed", "conclusion": "success", "app": { "id": 1, "slug": "github-actions" } }
        ]
    });
    let obs_trunc = normalize_github_pr_observation(
        &good_pr,
        Some(&truncated_checks),
        None,
        None,
        None,
        &query_main,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(
        obs_trunc.state,
        MergeObservationState::Unknown,
        "truncated check-runs denominator (total_count > len) must fail closed to Unknown"
    );

    // 4. Tampered effect_digest on ActionReceiptEnvelope readback MUST fail!
    let good_obs = normalize_github_pr_observation(
        &good_pr,
        None,
        None,
        None,
        None,
        &query_main,
        CacheProvenance::default(),
    )
    .unwrap();
    assert_eq!(good_obs.state, MergeObservationState::Merged);
    let mut append_req = good_obs
        .to_action_receipt_request(
            "stream-forge-1",
            "nonce-1",
            "att-1",
            "custody:1",
            "policy:1",
            vec![],
            "dactyl-test",
            "2026-12-14T10:00:00Z",
            None,
        )
        .unwrap();
    append_req.effect_digest = Some(format!("sha256:{}", "0".repeat(64)));
    let tampered_env =
        ActionReceiptEnvelope::from_request(&append_req, 1, GENESIS_RECEIPT_CHAIN_HASH).unwrap();
    assert!(
        PullRequestObservation::from_action_receipt_envelope(&tampered_env).is_err(),
        "envelope with mismatched effect_digest must fail closed on readback"
    );
}

#[cfg(unix)]
#[test]
fn runner_cleanup_does_not_coerce_context_not_found_error_into_already_absent() {
    use dactyl_db::{
        retire_owned_resource, CleanupEffectOutcome, DockerDriver, RunnerCleanupRequest,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let fake_docker = dir.path().join("fake-docker");
    std::fs::write(
        &fake_docker,
        "#!/bin/sh\necho 'Error: docker context \"staging\" not found' >&2\nexit 1\n",
    )
    .unwrap();
    let mut perms = std::fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_docker, perms).unwrap();

    let driver = DockerDriver::with_binary(&fake_docker);
    let target = CleanupTarget {
        backend: RunnerBackendKind::Docker,
        store_scope: RunnerStoreScope::DockerDefault,
        target_kind: CleanupTargetKind::Container,
        target_id: "decapod-test-container-1".to_owned(),
        authorized_root: None,
        ownership: OwnershipTag {
            repo_id: "repo:dactyl".to_owned(),
            task_id: "task-1".to_owned(),
            agent_id: "agent-1".to_owned(),
            lease_id: "lease-1".to_owned(),
            run_id: "run-1".to_owned(),
            owner_scope: ResourceOwnerScope::TaskExclusive,
            retention_class: RetentionClass::EphemeralScratch,
        },
    };
    let req = RunnerCleanupRequest::new(
        target,
        "stream-cleanup-1",
        "nonce-1",
        "att-1",
        "custody:1",
        "policy:1",
        "dactyl-test",
        "2026-12-14T10:00:00Z",
    );
    let receipt = retire_owned_resource(&driver, &req).unwrap();
    assert_ne!(
        receipt.outcome,
        CleanupEffectOutcome::AlreadyAbsentIdempotent,
        "docker context not found error must NEVER be coerced to AlreadyAbsentIdempotent"
    );
    assert_ne!(
        receipt.outcome,
        CleanupEffectOutcome::CompletedVerified,
        "docker context not found error must NEVER be coerced to CompletedVerified"
    );
}

#[cfg(feature = "supabase")]
#[tokio::test]
async fn forge_client_fails_closed_when_check_runs_returns_503_and_rejects_304_base_ref_mismatch() {
    use axum::{
        http::{HeaderMap, HeaderValue, StatusCode},
        routing::get,
        Json, Router,
    };
    use dactyl_db::{ForgeObservationClient, ForgeProvider, ObservationUnknownReason};

    let app = Router::new()
        .route(
            "/repos/acme/widget/pulls/42",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    == Some("\"e-42\"")
                {
                    let mut out = HeaderMap::new();
                    out.insert("etag", HeaderValue::from_static("\"e-42\""));
                    return (StatusCode::NOT_MODIFIED, out, Json(json!({})));
                }
                let mut out = HeaderMap::new();
                out.insert("etag", HeaderValue::from_static("\"e-42\""));
                (
                    StatusCode::OK,
                    out,
                    Json(json!({
                        "number": 42,
                        "state": "closed",
                        "merged": true,
                        "base": { "ref": "staging", "sha": SHA_B, "repo": { "id": 9901, "full_name": "acme/widget" } },
                        "head": { "ref": "feat", "sha": SHA_A }
                    })),
                )
            }),
        )
        .route(
            &format!("/repos/acme/widget/commits/{SHA_A}/check-runs"),
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"message": "unavailable"}))) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let origin = format!("http://{addr}");
    let client =
        ForgeObservationClient::new(&origin, "test-token", dactyl_db::ResourceBudget::v1())
            .unwrap();
    let repo = RepositoryIdentity::new(ForgeProvider::GitHubEnterprise, &origin, "acme", "widget")
        .unwrap()
        .with_repo_id(9901);

    // 1. fetch_checks=true with 503 on /check-runs MUST fail closed to Unknown (NOT Merged with empty checks!)
    let q_checks = PullRequestObservationQuery::by_number(repo.clone(), 42)
        .with_base_ref("staging")
        .with_checks(true);
    let obs_503 = client.observe_pull_request_async(&q_checks).await.unwrap();
    assert_eq!(
        obs_503.state,
        MergeObservationState::Unknown,
        "503 on /check-runs when fetch_checks=true must NOT be swallowed into Merged"
    );

    // 2. Fetch clean observation on base=staging (without checks), then 304 revalidate against base=main -> MUST fail closed StaleCache!
    let q_staging =
        PullRequestObservationQuery::by_number(repo.clone(), 42).with_base_ref("staging");
    let cached = client.observe_pull_request_async(&q_staging).await.unwrap();
    assert_eq!(cached.state, MergeObservationState::Merged);
    let q_main_304 = PullRequestObservationQuery::by_number(repo, 42)
        .with_base_ref("main")
        .with_conditional_cache("\"e-42\"", Some(cached));
    let reval = client
        .observe_pull_request_async(&q_main_304)
        .await
        .unwrap();
    assert_eq!(reval.state, MergeObservationState::Unknown);
    assert_eq!(
        reval.unknown_reason,
        Some(ObservationUnknownReason::StaleCache)
    );

    server.abort();
}
