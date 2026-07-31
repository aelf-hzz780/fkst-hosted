//! Tests for work-label auto-discovery: the `[github].work_labels` union across a
//! package set and its transitive `[event_deps]` closure, over a mocked GitHub
//! contents API.

use secrecy::SecretString;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::{
    apply_work_label_namespace, provider_session_issue_title, resolve_work_label_sets,
    resolve_work_labels, validate_work_label_namespace, WorkLabelDiscoveryError,
    GITHUB_LABEL_NAME_MAX_CHARS, MAX_EFFECTIVE_WORK_LABELS_PER_SESSION,
};
use crate::goals::trigger_parse::PackageRef;
use crate::models::RepoRef;
use crate::package_identity::MAX_WORK_LABEL_NODES;
use crate::reconcile::desired::{SessionDef, SessionRegistration};
use crate::reconcile::github_contents::{GitHubContentsReader, PublicMetadataNodeBudget};

fn pkg(owner: &str, repo: &str, git_ref: &str, path: &str) -> PackageRef {
    PackageRef {
        owner: owner.to_string(),
        repo: repo.to_string(),
        git_ref: git_ref.to_string(),
        path: path.to_string(),
    }
}

fn tok() -> SecretString {
    SecretString::from("t".to_string())
}

fn reg(
    session_id: &str,
    trigger_issue: i64,
    config_hash: &str,
    packages: Vec<PackageRef>,
    work_label: Option<&str>,
) -> SessionRegistration {
    SessionRegistration {
        installation_id: 42,
        repo: RepoRef {
            owner: "o".to_string(),
            name: "r".to_string(),
        },
        trigger_issue,
        trigger_author_id: 7,
        trigger_author_login: "author".to_string(),
        creator_login: "author".to_string(),
        creator_id: Some(7),
        def: SessionDef {
            name: session_id.to_string(),
            packages: packages.clone(),
            manifest_refs: vec![],
            work_label: work_label.map(str::to_string),
            environment: None,
            output_lang: None,
            engine_config: std::collections::BTreeMap::new(),
            source_branch: None,
            target_branch: None,
            package_env: crate::goals::package_env::PackageEnv::new(),
        },
        effective_packages: packages,
        effective_package_env: crate::goals::package_env::PackageEnv::new(),
        session_id: session_id.to_string(),
        config_hash: config_hash.to_string(),
        auto_merge: false,
        log_access: vec![],
        collaborators: vec![],
    }
}

async fn resolve(
    server: &MockServer,
    packages: &[PackageRef],
) -> std::collections::BTreeSet<String> {
    let client = reqwest::Client::new();
    let token = tok();
    let mut reader = GitHubContentsReader::new(
        &client,
        &server.uri(),
        Some(&token),
        Some(("acme", "site")),
        None,
    );
    resolve_work_labels(&mut reader, packages, None)
        .await
        .expect("work labels resolve")
}

#[test]
fn provider_session_title_expands_the_namespace_for_humans() {
    assert_eq!(
        provider_session_issue_title("chronoai-fkst-cloud", "Default FKST Substrate"),
        "🔔[CHRONOAI FKST CLOUD SESSION] Default FKST Substrate"
    );
}

/// Mount a `fkst.toml` body at `contents/{path}/fkst.toml`.
async fn mount_manifest(server: &MockServer, repo_path: &str, git_ref: &str, body: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/repos/{repo_path}/fkst.toml")))
        .and(query_param("ref", git_ref))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.to_string()))
        .mount(server)
        .await;
}

#[tokio::test]
async fn unions_declared_labels_across_packages() {
    let server = MockServer::start().await;
    mount_manifest(
        &server,
        "o/r/contents/packages/workflow-security",
        "main",
        "[github]\nwork_labels = [\"fkst-security\"]\n",
    )
    .await;
    mount_manifest(
        &server,
        "o/r/contents/packages/workflow-writer",
        "main",
        "[github]\nwork_labels = [\"fkst-workflow\"]\n",
    )
    .await;

    let labels = resolve(
        &server,
        &[
            pkg("o", "r", "main", "packages/workflow-security"),
            pkg("o", "r", "main", "packages/workflow-writer"),
        ],
    )
    .await;

    assert!(labels.contains("fkst-security"));
    assert!(labels.contains("fkst-workflow"));
    assert_eq!(labels.len(), 2);
}

async fn mount_authenticated_status_then_anonymous_manifest(
    server: &MockServer,
    repo_path: &str,
    git_ref: &str,
    status: u16,
    anonymous_status: u16,
    anonymous_body: Option<&str>,
) {
    Mock::given(method("GET"))
        .and(path(format!("/repos/{repo_path}/fkst.toml")))
        .and(query_param("ref", git_ref))
        .and(header("authorization", "Bearer t"))
        .respond_with(ResponseTemplate::new(status))
        .expect(1)
        .mount(server)
        .await;

    let mut response = ResponseTemplate::new(anonymous_status);
    if let Some(body) = anonymous_body {
        response = response.set_body_string(body.to_string());
    }
    Mock::given(method("GET"))
        .and(path(format!("/repos/{repo_path}/fkst.toml")))
        .and(query_param("ref", git_ref))
        .and(|request: &Request| !request.headers.contains_key("authorization"))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn authenticated_fallback_statuses_retry_public_package_manifest_read() {
    for status in [401, 403, 404] {
        let server = MockServer::start().await;
        let repo_path = "o/r/contents/packages/workflow-dev";

        mount_authenticated_status_then_anonymous_manifest(
            &server,
            repo_path,
            "main",
            status,
            200,
            Some("[github]\nwork_labels = [\"fkst-dev\"]\n"),
        )
        .await;

        let labels = resolve(&server, &[pkg("o", "r", "main", "packages/workflow-dev")]).await;

        assert!(
            labels.contains("fkst-dev"),
            "auth {status} should fall back anonymously"
        );
        assert_eq!(labels.len(), 1);
    }
}

#[tokio::test]
async fn authenticated_404_followed_by_anonymous_404_contributes_nothing() {
    let server = MockServer::start().await;
    let repo_path = "o/r/contents/packages/workflow-dev";

    mount_authenticated_status_then_anonymous_manifest(&server, repo_path, "main", 404, 404, None)
        .await;

    let labels = resolve(&server, &[pkg("o", "r", "main", "packages/workflow-dev")]).await;

    assert!(
        labels.is_empty(),
        "a final anonymous 404 is still a genuine missing package manifest"
    );
}

#[tokio::test]
async fn resolves_event_deps_transitively() {
    let server = MockServer::start().await;
    // Root package declares nothing itself but pulls in two sibling packages.
    mount_manifest(
        &server,
        "o/r/contents/packages/workflow-dev",
        "dev",
        "[event_deps]\npackages = [\"github-proxy\", \"security-adapter\"]\n",
    )
    .await;
    mount_manifest(
        &server,
        "o/r/contents/packages/github-proxy",
        "dev",
        "[github]\nwork_labels = [\"fkst-dev\"]\n[event_deps]\npackages = [\"security-adapter\"]\n",
    )
    .await;
    mount_manifest(
        &server,
        "o/r/contents/packages/security-adapter",
        "dev",
        "[github]\nwork_labels = [\"fkst-security\"]\n",
    )
    .await;

    let labels = resolve(&server, &[pkg("o", "r", "dev", "packages/workflow-dev")]).await;

    // Diamond (both root and github-proxy depend on security-adapter) is fetched
    // once and both transitive labels surface.
    assert!(labels.contains("fkst-dev"));
    assert!(labels.contains("fkst-security"));
    assert_eq!(labels.len(), 2);
}

#[tokio::test]
async fn missing_or_sectionless_manifests_contribute_nothing() {
    let server = MockServer::start().await;
    // A package whose manifest has no [github] section.
    mount_manifest(
        &server,
        "o/r/contents/packages/plain",
        "main",
        "kind = \"package.flat\"\nname = \"plain\"\n[code]\nroot = \".\"\n",
    )
    .await;
    // The other package path is not mounted → 404, contributes nothing (no panic).

    let labels = resolve(
        &server,
        &[
            pkg("o", "r", "main", "packages/plain"),
            pkg("o", "r", "main", "packages/missing"),
        ],
    )
    .await;

    assert!(labels.is_empty());
}

#[tokio::test]
async fn work_label_discovery_allows_exactly_the_node_limit() {
    let server = MockServer::start().await;
    let packages: Vec<PackageRef> = (0..MAX_WORK_LABEL_NODES)
        .map(|i| pkg("o", "r", "main", &format!("packages/node-{i}")))
        .collect();

    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let labels = resolve_work_labels(&mut reader, &packages, None)
        .await
        .expect("exactly the node cap is valid");

    assert!(labels.is_empty());
}

#[tokio::test]
async fn work_label_discovery_invalid_when_the_package_graph_exceeds_the_node_limit() {
    let server = MockServer::start().await;
    let packages: Vec<PackageRef> = (0..=MAX_WORK_LABEL_NODES)
        .map(|i| pkg("o", "r", "main", &format!("packages/node-{i}")))
        .collect();

    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let err = resolve_work_labels(&mut reader, &packages, None)
        .await
        .expect_err("over-limit package graph is invalid");

    assert!(matches!(err, WorkLabelDiscoveryError::Invalid(_)));
    assert!(
        err.to_string().contains(&MAX_WORK_LABEL_NODES.to_string()),
        "error should name the work-label node cap: {err}"
    );
}

#[tokio::test]
async fn malicious_event_dep_package_name_is_rejected_before_followup_http() {
    let server = MockServer::start().await;
    mount_manifest(
        &server,
        "o/r/contents/packages/root",
        "main",
        "[event_deps]\npackages = [\"../../../../../repos/target/private/contents/secret\"]\n",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/repos/target/private/contents/secret/fkst.toml"))
        .respond_with(ResponseTemplate::new(200).set_body_string("should-not-read"))
        .expect(0)
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let err = resolve_work_labels(&mut reader, &[pkg("o", "r", "main", "packages/root")], None)
        .await
        .expect_err("malicious event dependency is invalid");

    assert!(matches!(err, WorkLabelDiscoveryError::Invalid(_)));
    assert!(err.to_string().contains("event dependency"));
}

#[tokio::test]
async fn empty_event_dep_package_name_is_invalid() {
    let server = MockServer::start().await;
    mount_manifest(
        &server,
        "o/r/contents/packages/root",
        "main",
        "[event_deps]\npackages = [\"\"]\n",
    )
    .await;

    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let err = resolve_work_labels(&mut reader, &[pkg("o", "r", "main", "packages/root")], None)
        .await
        .expect_err("empty event dependency is invalid");

    assert!(matches!(err, WorkLabelDiscoveryError::Invalid(_)));
    assert!(err.to_string().contains("must not be empty"));
}

#[tokio::test]
async fn discovered_work_labels_allow_exactly_the_session_cap() {
    let server = MockServer::start().await;
    let labels: Vec<String> = (0..MAX_EFFECTIVE_WORK_LABELS_PER_SESSION)
        .map(|i| format!("\"label-{i}\""))
        .collect();
    mount_manifest(
        &server,
        "o/r/contents/packages/root",
        "main",
        &format!("[github]\nwork_labels = [{}]\n", labels.join(",")),
    )
    .await;

    let labels = resolve(&server, &[pkg("o", "r", "main", "packages/root")]).await;
    assert_eq!(labels.len(), MAX_EFFECTIVE_WORK_LABELS_PER_SESSION);
}

#[tokio::test]
async fn discovered_work_labels_over_the_session_cap_are_invalid() {
    let server = MockServer::start().await;
    let labels: Vec<String> = (0..=MAX_EFFECTIVE_WORK_LABELS_PER_SESSION)
        .map(|i| format!("\"label-{i}\""))
        .collect();
    mount_manifest(
        &server,
        "o/r/contents/packages/root",
        "main",
        &format!("[github]\nwork_labels = [{}]\n", labels.join(",")),
    )
    .await;

    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let err = resolve_work_labels(&mut reader, &[pkg("o", "r", "main", "packages/root")], None)
        .await
        .expect_err("over-cap work-label fan-out is invalid");

    assert!(matches!(err, WorkLabelDiscoveryError::Invalid(_)));
    assert!(
        err.to_string()
            .contains(&MAX_EFFECTIVE_WORK_LABELS_PER_SESSION.to_string()),
        "error should name the work-label cap: {err}"
    );
}

#[tokio::test]
async fn explicit_label_plus_discovered_cap_violation_demotes_only_offender() {
    let server = MockServer::start().await;
    let labels: Vec<String> = (0..MAX_EFFECTIVE_WORK_LABELS_PER_SESSION)
        .map(|i| format!("\"label-{i}\""))
        .collect();
    mount_manifest(
        &server,
        "o/r/contents/packages/bad",
        "main",
        &format!("[github]\nwork_labels = [{}]\n", labels.join(",")),
    )
    .await;
    mount_manifest(
        &server,
        "o/r/contents/packages/good",
        "main",
        "[github]\nwork_labels = [\"fkst-good\"]\n",
    )
    .await;

    let regs = vec![
        reg(
            "bad",
            20,
            "bad-labels",
            vec![pkg("o", "r", "main", "packages/bad")],
            Some("explicit-overflow"),
        ),
        reg(
            "good",
            21,
            "good-labels",
            vec![pkg("o", "r", "main", "packages/good")],
            Some("explicit-good"),
        ),
    ];
    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let outcome = resolve_work_label_sets(&mut reader, &regs, None).await;

    assert!(outcome.deferred.is_none());
    assert_eq!(outcome.demotions.len(), 1);
    assert_eq!(outcome.demotions[0].0, 20);
    assert!(!outcome.by_session.contains_key("bad"));
    assert_eq!(
        outcome.by_session.get("good").cloned().unwrap_or_default(),
        vec!["explicit-good".to_string(), "fkst-good".to_string()]
    );
}

#[tokio::test]
async fn work_label_set_demotion_does_not_block_healthy_sibling() {
    let server = MockServer::start().await;
    mount_manifest(
        &server,
        "o/r/contents/packages/bad",
        "main",
        "[event_deps]\npackages = [\"../escape\"]\n",
    )
    .await;
    mount_manifest(
        &server,
        "o/r/contents/packages/good",
        "main",
        "[github]\nwork_labels = [\"fkst-good\"]\n",
    )
    .await;

    let regs = vec![
        reg(
            "bad",
            10,
            "bad-hash",
            vec![pkg("o", "r", "main", "packages/bad")],
            None,
        ),
        reg(
            "good",
            11,
            "good-hash",
            vec![pkg("o", "r", "main", "packages/good")],
            Some("explicit-good"),
        ),
    ];
    let client = reqwest::Client::new();
    let token = tok();
    let mut reader =
        GitHubContentsReader::new(&client, &server.uri(), Some(&token), Some(("o", "r")), None);
    let outcome = resolve_work_label_sets(&mut reader, &regs, None).await;

    assert!(outcome.deferred.is_none());
    assert_eq!(outcome.demotions.len(), 1);
    assert_eq!(outcome.demotions[0].0, 10);
    assert!(!outcome.by_session.contains_key("bad"));
    assert_eq!(
        outcome.by_session.get("good").cloned().unwrap_or_default(),
        vec!["explicit-good".to_string(), "fkst-good".to_string()]
    );
}

#[test]
fn provider_namespace_maps_multiple_labels_deterministically() {
    let labels = apply_work_label_namespace(
        &[
            "fkst-security".to_string(),
            "fkst-dev".to_string(),
            "fkst-dev".to_string(),
        ],
        Some("chronoai-fkst"),
    )
    .expect("valid namespace");

    assert_eq!(
        labels.logical,
        vec!["fkst-dev".to_string(), "fkst-security".to_string()]
    );
    assert_eq!(
        labels.effective,
        vec![
            "fkst-dev-chronoai-fkst".to_string(),
            "fkst-security-chronoai-fkst".to_string(),
        ]
    );
    assert_eq!(
        labels.map_json().as_deref(),
        Some(
            r#"{"fkst-dev":"fkst-dev-chronoai-fkst","fkst-security":"fkst-security-chronoai-fkst"}"#
        )
    );
}

#[test]
fn absent_namespace_is_identity_and_omits_mapping_env() {
    let labels = apply_work_label_namespace(&["fkst-dev".to_string()], None)
        .expect("identity mapping is valid");
    assert_eq!(labels.logical, labels.effective);
    assert_eq!(labels.map_json(), None);
}

#[test]
fn namespace_and_derived_label_validation_fail_closed() {
    for invalid in [
        "ChronoAI-fkst",
        "chronoai_fkst",
        "-chronoai",
        "chronoai-",
        "chronoai--fkst",
        "provider namespace",
    ] {
        assert!(
            validate_work_label_namespace(invalid).is_err(),
            "{invalid} must be rejected"
        );
    }
    assert!(validate_work_label_namespace("chronoai-fkst").is_ok());

    let empty = apply_work_label_namespace(&[String::new()], Some("cloud"))
        .expect_err("an empty logical label cannot become valid through suffixing");
    assert!(empty.to_string().contains("must be non-empty"));

    let logical = "x".repeat(GITHUB_LABEL_NAME_MAX_CHARS);
    let error = apply_work_label_namespace(&[logical], Some("cloud"))
        .expect_err("derived label exceeds GitHub's limit");
    assert!(error.to_string().contains("at most 50"));
}

#[test]
fn case_insensitive_effective_collisions_are_rejected() {
    let error = apply_work_label_namespace(
        &["FKST-DEV".to_string(), "fkst-dev".to_string()],
        Some("cloud"),
    )
    .expect_err("GitHub label identity is case-insensitive");
    assert!(error.to_string().contains("collide"));
}
