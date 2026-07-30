//! wiremock tests for the package-ref reachability pre-flight: all-reachable is
//! `Ok`, an unreachable (404) ref is named in the `Err`, and a mix reports only
//! the bad refs.

use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::*;
use crate::reconcile::github_contents::GitHubContentsReader;

fn pkg(owner: &str, repo: &str, git_ref: &str, path_: &str) -> PackageRef {
    PackageRef {
        owner: owner.to_string(),
        repo: repo.to_string(),
        git_ref: git_ref.to_string(),
        path: path_.to_string(),
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().build().expect("client")
}

fn tok() -> secrecy::SecretString {
    secrecy::SecretString::from("reach-token".to_string())
}

async fn reachable(
    server: &MockServer,
    refs: &[PackageRef],
    token: Option<&secrecy::SecretString>,
) -> Result<(), ReachabilityError> {
    let http = client();
    let mut reader =
        GitHubContentsReader::new(&http, &server.uri(), token, Some(("acme", "site")), None);
    check_reachable(refs, &mut reader).await
}

fn unreachable(error: ReachabilityError) -> Vec<(String, String)> {
    match error {
        ReachabilityError::Unreachable(failures) => failures,
        ReachabilityError::Deferred(reason) => {
            panic!("expected unreachable, got deferred: {reason}")
        }
    }
}

/// Mount a `GET /repos/{owner}/{repo}/contents/{path}/fkst.toml?ref=..` that
/// answers `status` for one ref.
async fn mount(server: &MockServer, r: &PackageRef, status: u16) {
    let p = format!(
        "/repos/{}/{}/contents/{}/fkst.toml",
        r.owner, r.repo, r.path
    );
    Mock::given(method("GET"))
        .and(path(p))
        .and(query_param("ref", r.git_ref.as_str()))
        .and(header("accept", raw_accept_header()))
        .respond_with(ResponseTemplate::new(status))
        .mount(server)
        .await;
}

async fn mount_authenticated_status_then_anonymous_status(
    server: &MockServer,
    r: &PackageRef,
    authenticated_status: u16,
    anonymous_status: u16,
) {
    let p = format!(
        "/repos/{}/{}/contents/{}/fkst.toml",
        r.owner, r.repo, r.path
    );
    Mock::given(method("GET"))
        .and(path(p.as_str()))
        .and(query_param("ref", r.git_ref.as_str()))
        .and(header("accept", raw_accept_header()))
        .and(header("authorization", "Bearer reach-token"))
        .respond_with(ResponseTemplate::new(authenticated_status))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(p))
        .and(query_param("ref", r.git_ref.as_str()))
        .and(header("accept", raw_accept_header()))
        .and(|request: &Request| !request.headers.contains_key("authorization"))
        .respond_with(ResponseTemplate::new(anonymous_status))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn all_reachable_is_ok() {
    let server = MockServer::start().await;
    let a = pkg("acme", "pkgs", "dev", "packages/a");
    let b = pkg("acme", "pkgs", "main", "packages/b");
    mount(&server, &a, 200).await;
    mount(&server, &b, 200).await;

    let refs = vec![a, b];
    reachable(&server, &refs, None)
        .await
        .expect("all reachable");
}

#[tokio::test]
async fn authenticated_fallback_statuses_retry_public_package_reachability() {
    for status in [401, 403, 404] {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", "main", "packages/workflow-dev");
        mount_authenticated_status_then_anonymous_status(&server, &r, status, 200).await;

        let token = tok();
        reachable(&server, &[r], Some(&token))
            .await
            .unwrap_or_else(|failures| {
                panic!("auth {status} should fall back anonymously: {failures:?}")
            });
    }
}

#[tokio::test]
async fn authenticated_404_followed_by_anonymous_404_stays_not_found() {
    let server = MockServer::start().await;
    let r = pkg("acme", "missing-pkgs", "main", "packages/missing");
    mount_authenticated_status_then_anonymous_status(&server, &r, 404, 404).await;

    let token = tok();
    let failures = unreachable(
        reachable(&server, std::slice::from_ref(&r), Some(&token))
            .await
            .expect_err("anonymous 404 remains a genuine not-found"),
    );

    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, render_ref(&r));
    assert!(
        failures[0].1.contains("not reachable"),
        "reason: {}",
        failures[0].1
    );
}

#[tokio::test]
async fn scoped_403_defers_instead_of_flagging_unreachable() {
    let server = MockServer::start().await;
    let r = pkg("acme", "site", "main", "packages/workflow-dev");
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/site/contents/packages/workflow-dev/fkst.toml",
        ))
        .and(query_param("ref", "main"))
        .and(header("authorization", "Bearer reach-token"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/site/contents/packages/workflow-dev/fkst.toml",
        ))
        .and(|request: &Request| !request.headers.contains_key("authorization"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let token = tok();
    let err = reachable(&server, &[r], Some(&token))
        .await
        .expect_err("scoped authorization failures defer");
    assert!(
        matches!(err, ReachabilityError::Deferred(_)),
        "scoped auth failure must preserve live state: {err:?}"
    );
}

#[tokio::test]
async fn a_404_ref_is_named_in_the_error() {
    let server = MockServer::start().await;
    let bad = pkg("acme", "gone", "dev", "packages/x");
    mount(&server, &bad, 404).await;

    let refs = vec![bad.clone()];
    let failures = unreachable(
        reachable(&server, &refs, None)
            .await
            .expect_err("must fail"),
    );
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, render_ref(&bad), "names the bad ref");
    assert!(
        failures[0].1.contains("not reachable"),
        "reason: {}",
        failures[0].1
    );
}

#[tokio::test]
async fn mixed_reports_only_the_unreachable() {
    let server = MockServer::start().await;
    let good = pkg("acme", "pkgs", "dev", "packages/good");
    let bad = pkg("acme", "pkgs", "dev", "packages/bad");
    mount(&server, &good, 200).await;
    mount(&server, &bad, 404).await;

    let refs = vec![good, bad.clone()];
    let failures = unreachable(
        reachable(&server, &refs, None)
            .await
            .expect_err("one is unreachable"),
    );
    assert_eq!(failures.len(), 1, "only the bad ref is reported");
    assert_eq!(failures[0].0, render_ref(&bad));
}

#[tokio::test]
async fn a_non_404_status_is_reported_verbatim() {
    let server = MockServer::start().await;
    let r = pkg("acme", "pkgs", "dev", "packages/a");
    mount(&server, &r, 500).await;

    let refs = vec![r];
    let failures = reachable(&server, &refs, None)
        .await
        .expect_err("500 is deferred now");
    assert!(
        matches!(failures, ReachabilityError::Deferred(_)),
        "server errors should defer instead of flagging invalid: {failures:?}"
    );
}
