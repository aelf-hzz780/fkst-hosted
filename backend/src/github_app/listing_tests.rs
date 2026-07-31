//! wiremock tests for the Model B listing transport (`listing.rs`). Mirror the
//! setup in `api.rs`'s tests: a live `MockServer`, `HttpGithubListing` pointed at
//! it, and success + failure coverage per method.

use secrecy::SecretString;
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

const APP_JWT: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.test.payload";
const TOKEN: &str = "ghs_listing_token";

fn listing(server_uri: &str) -> HttpGithubListing {
    HttpGithubListing::new(server_uri).expect("listing client")
}

fn tok() -> SecretString {
    SecretString::from(TOKEN.to_string())
}

fn jwt() -> SecretString {
    SecretString::from(APP_JWT.to_string())
}

#[test]
fn issue_metadata_projection_copies_only_authorization_fields() {
    let issue = IssueSummary {
        number: 7,
        title: "attacker-controlled title".to_string(),
        body: "attacker-controlled body".to_string(),
        labels: vec!["fkst-dev".to_string()],
        state: "open".to_string(),
        assignees: vec!["alice".to_string()],
        user_login: "carol".to_string(),
        user_id: 42,
    };

    assert_eq!(
        issue.metadata(),
        IssueMetadata {
            number: 7,
            labels: vec!["fkst-dev".to_string()],
            state: "open".to_string(),
            assignees: vec!["alice".to_string()],
            user_login: "carol".to_string(),
            user_id: 42,
        }
    );
}

// ---- list_issues_by_label -------------------------------------------------

#[tokio::test]
async fn list_open_issues_uses_repo_issues_endpoint_without_search_or_label_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(query_param("state", "open"))
        .and(query_param("per_page", "100"))
        .and(query_param_is_missing("labels"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "number": 7,
                "title": "Do the thing",
                "body": "",
                "labels": [{ "name": "fkst-run" }],
                "state": "open",
                "assignees": [{ "login": "alice" }],
                "user": { "login": "carol", "id": 4242 }
            },
            {
                "number": 8,
                "title": "A PR, not an issue",
                "labels": [{ "name": "fkst-run" }],
                "state": "open",
                "assignees": [],
                "user": { "login": "dave", "id": 5 },
                "pull_request": { "url": "https://example/pulls/8" }
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/search/issues"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let issues = listing(&server.uri())
        .list_open_issues(&tok(), "acme", "site")
        .await
        .expect("ok");

    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].number, 7);
}

#[tokio::test]
async fn list_issues_maps_fields_and_sends_label_state_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(query_param("labels", "fkst-run"))
        .and(query_param("state", "open"))
        .and(query_param("per_page", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "number": 7,
                "title": "Do the thing",
                "body": "### Session Name\nsite\n",
                "labels": [{ "name": "fkst-run" }, { "name": "backend" }],
                "state": "open",
                "assignees": [{ "login": "alice" }, { "login": "bob" }],
                "user": { "login": "carol", "id": 4242 }
            },
            {
                // A pull request: the issues endpoint returns these too and they
                // MUST be filtered out (they carry a `pull_request` object).
                "number": 8,
                "title": "A PR, not an issue",
                "labels": [{ "name": "fkst-run" }],
                "state": "open",
                "assignees": [],
                "user": { "login": "dave", "id": 5 },
                "pull_request": { "url": "https://example/pulls/8" }
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let issues = listing(&server.uri())
        .list_issues_by_label(&tok(), "acme", "site", "fkst-run")
        .await
        .expect("ok");

    assert_eq!(issues.len(), 1, "the pull request must be excluded");
    let issue = &issues[0];
    assert_eq!(issue.number, 7);
    assert_eq!(issue.title, "Do the thing");
    assert_eq!(issue.body, "### Session Name\nsite\n");
    assert_eq!(issue.labels, vec!["fkst-run", "backend"]);
    assert_eq!(issue.state, "open");
    assert_eq!(issue.assignees, vec!["alice", "bob"]);
    assert_eq!(issue.user_login, "carol");
    assert_eq!(issue.user_id, 4242);
}

#[tokio::test]
async fn list_issues_follows_link_pagination_across_two_pages() {
    let server = MockServer::start().await;
    let next_link = format!(
        "<{}/repos/acme/site/issues?labels=fkst-run&state=open&per_page=100&page=2>; rel=\"next\"",
        server.uri()
    );

    // Page 1: carries a `Link: rel="next"` header pointing at page 2.
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", next_link.as_str())
                .set_body_json(serde_json::json!([
                    {
                        "number": 1,
                        "title": "first",
                        // GitHub sends `null` for a body-less issue; it must
                        // coerce to an empty string, not error the page decode.
                        "body": null,
                        "labels": [],
                        "state": "open",
                        "assignees": [],
                        "user": { "login": "u", "id": 1 }
                    }
                ])),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Page 2: no `Link` header -> the loop stops after this page.
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "number": 2,
                "title": "second",
                "labels": [],
                "state": "open",
                "assignees": [],
                "user": { "login": "u", "id": 1 }
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let issues = listing(&server.uri())
        .list_issues_by_label(&tok(), "acme", "site", "fkst-run")
        .await
        .expect("ok");

    let numbers: Vec<i64> = issues.iter().map(|i| i.number).collect();
    assert_eq!(numbers, vec![1, 2], "both pages must be collected in order");
    // The `"body": null` on issue 1 must have coerced to an empty string.
    assert_eq!(issues[0].body, "", "a null body must decode as empty");
}

#[tokio::test]
async fn list_issues_by_label_budget_is_shared_across_duplicate_heavy_labels() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "number": 7,
                "title": "same issue",
                "body": "",
                "labels": [{ "name": "fkst-run" }],
                "state": "open",
                "assignees": [],
                "user": { "login": "carol", "id": 4242 }
            }
        ])))
        .expect(MAX_AGGREGATE_LABEL_REQUESTS as u64)
        .mount(&server)
        .await;

    let listing = listing(&server.uri());
    let token = tok();
    let mut budget = IssueListingBudget::aggregate_label_scan();
    for idx in 0..MAX_AGGREGATE_LABEL_REQUESTS {
        let label = format!("dup-{idx}");
        listing
            .list_issues_by_label_with_budget(&token, "acme", "site", &label, &mut budget)
            .await
            .expect("within shared budget");
    }

    let err = listing
        .list_issues_by_label_with_budget(&token, "acme", "site", "dup-overflow", &mut budget)
        .await
        .expect_err("shared request budget must reject before HTTP");

    assert!(matches!(err, GithubAppError::CapacityExceeded(_)));
}

#[tokio::test]
async fn list_issues_404_is_not_found() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_issues_by_label(&tok(), "acme", "gone", "fkst-run")
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, GithubAppError::NotFound { .. }),
        "got {err:?}"
    );
}

#[tokio::test]
async fn list_issues_plain_403_is_app_auth() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_issues_by_label(&tok(), "acme", "site", "fkst-run")
        .await
        .expect_err("must fail");
    assert!(matches!(err, GithubAppError::AppAuth), "got {err:?}");
}

#[tokio::test]
async fn list_issues_403_with_rate_headers_is_rate_limited() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("x-ratelimit-remaining", "0")
                .insert_header("retry-after", "30"),
        )
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_issues_by_label(&tok(), "acme", "site", "fkst-run")
        .await
        .expect_err("must fail");
    match err {
        GithubAppError::RateLimited(secs) => assert_eq!(secs, 30),
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

// ---- count_open_issues_with_label -----------------------------------------

#[tokio::test]
async fn count_parses_total_count_and_url_encodes_the_label() {
    let server = MockServer::start().await;
    // A label with a space proves the qualifier (and thus the label) is
    // URL-encoded on the wire: wiremock decodes the query param, so this exact
    // match only succeeds if the client percent/`+`-encoded the space.
    Mock::given(method("GET"))
        .and(path("/search/issues"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(query_param(
            "q",
            "repo:acme/site type:issue state:open label:\"needs triage\"",
        ))
        .and(query_param("per_page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 42,
            "incomplete_results": false,
            "items": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    let count = listing(&server.uri())
        .count_open_issues_with_label(&tok(), "acme", "site", "needs triage")
        .await
        .expect("ok");
    assert_eq!(count, 42);
}

// ---- assignee-filtered reads ---------------------------------------------

#[tokio::test]
async fn list_issues_by_label_assignee_sends_filter_paginates_and_excludes_prs() {
    let server = MockServer::start().await;
    let next_link = format!(
        "<{}/repos/acme/site/issues?labels=fkst-dev&state=open&per_page=100&assignee=Alice&page=2>; rel=\"next\"",
        server.uri()
    );
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(query_param("labels", "fkst-dev"))
        .and(query_param("assignee", "Alice"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", next_link.as_str())
                .set_body_json(serde_json::json!([{
                    "number": 1,
                    "title": "first",
                    "body": "body",
                    "labels": [{ "name": "fkst-dev" }],
                    "state": "open",
                    "assignees": [{ "login": "Alice" }],
                    "user": { "login": "carol", "id": 9 }
                }])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/issues"))
        .and(query_param("assignee", "Alice"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "number": 2,
                "title": "pull request",
                "labels": [{ "name": "fkst-dev" }],
                "state": "open",
                "assignees": [{ "login": "Alice" }],
                "user": { "login": "carol", "id": 9 },
                "pull_request": { "url": "https://example/pulls/2" }
            },
            {
                "number": 3,
                "title": "third",
                "labels": [{ "name": "fkst-dev" }],
                "state": "open",
                "assignees": [{ "login": "Alice" }],
                "user": { "login": "carol", "id": 9 }
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let issues = listing(&server.uri())
        .list_issues_by_label_assignee(&tok(), "acme", "site", "fkst-dev", "Alice")
        .await
        .expect("ok");
    assert_eq!(
        issues.iter().map(|issue| issue.number).collect::<Vec<_>>(),
        vec![1, 3]
    );
}

#[tokio::test]
async fn count_with_assignee_builds_the_exact_search_qualifier() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/search/issues"))
        .and(query_param(
            "q",
            "repo:acme/site type:issue state:open label:\"needs triage\" assignee:Alice",
        ))
        .and(query_param("per_page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "incomplete_results": false,
            "items": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    let count = listing(&server.uri())
        .count_open_issues_with_label_assignee(&tok(), "acme", "site", "needs triage", "Alice")
        .await
        .expect("ok");
    assert_eq!(count, 2);
}

// ---- get_collaborator_role -----------------------------------------------

#[tokio::test]
async fn get_collaborator_role_reads_role_name_not_permission() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/collaborators/Alice/permission"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "permission": "write",
            "role_name": "maintain",
            "user": { "login": "Alice", "id": 1 }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let role = listing(&server.uri())
        .get_collaborator_role(&tok(), "acme", "site", "Alice")
        .await
        .expect("ok");
    assert_eq!(role.as_deref(), Some("maintain"));
}

#[tokio::test]
async fn get_collaborator_role_maps_404_to_none() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/collaborators/Alice/permission"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    let role = listing(&server.uri())
        .get_collaborator_role(&tok(), "acme", "site", "Alice")
        .await
        .expect("404 is absence");
    assert_eq!(role, None);
}

#[tokio::test]
async fn count_403_with_rate_headers_is_rate_limited() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/search/issues"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("x-ratelimit-remaining", "0")
                .insert_header("retry-after", "15"),
        )
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .count_open_issues_with_label(&tok(), "acme", "site", "fkst-run")
        .await
        .expect_err("must fail");
    match err {
        GithubAppError::RateLimited(secs) => assert_eq!(secs, 15),
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

// ---- list_installations ----------------------------------------------------

#[tokio::test]
async fn list_installations_uses_app_jwt_and_paginates() {
    let server = MockServer::start().await;
    let next_link = format!(
        "<{}/app/installations?per_page=100&page=2>; rel=\"next\"",
        server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/app/installations"))
        .and(header(
            "authorization",
            format!("Bearer {APP_JWT}").as_str(),
        ))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", next_link.as_str())
                .set_body_json(serde_json::json!([
                    { "id": 11, "account": { "login": "acme" } }
                ])),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app/installations"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            { "id": 22, "account": { "login": "globex" } }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let installs = listing(&server.uri())
        .list_installations(&jwt())
        .await
        .expect("ok");

    assert_eq!(
        installs,
        vec![
            InstallationSummary {
                id: 11,
                account_login: "acme".to_string()
            },
            InstallationSummary {
                id: 22,
                account_login: "globex".to_string()
            },
        ]
    );
}

#[tokio::test]
async fn list_installations_401_is_app_auth() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_installations(&jwt())
        .await
        .expect_err("must fail");
    assert!(matches!(err, GithubAppError::AppAuth), "got {err:?}");
}

// ---- list_installation_repos ----------------------------------------------

#[tokio::test]
async fn list_installation_repos_maps_to_repo_refs_and_paginates() {
    let server = MockServer::start().await;
    let next_link = format!(
        "<{}/installation/repositories?per_page=100&page=2>; rel=\"next\"",
        server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/installation/repositories"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", next_link.as_str())
                .set_body_json(serde_json::json!({
                    "total_count": 2,
                    "repositories": [
                        { "name": "site", "owner": { "login": "acme" } }
                    ]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/installation/repositories"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 2,
            "repositories": [
                { "name": "tools", "owner": { "login": "globex" } }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let repos = listing(&server.uri())
        .list_installation_repos(&tok())
        .await
        .expect("ok");

    assert_eq!(
        repos,
        vec![
            RepoRef {
                owner: "acme".to_string(),
                name: "site".to_string()
            },
            RepoRef {
                owner: "globex".to_string(),
                name: "tools".to_string()
            },
        ]
    );
}

#[tokio::test]
async fn list_installation_repos_plain_403_is_app_auth() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_installation_repos(&tok())
        .await
        .expect_err("must fail");
    assert!(matches!(err, GithubAppError::AppAuth), "got {err:?}");
}

// ---- list_repo_admins ------------------------------------------------------

#[tokio::test]
async fn list_repo_admins_maps_id_login_and_sends_permission_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/collaborators"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(query_param("permission", "admin"))
        .and(query_param("per_page", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            // A collaborator object carries many fields; only id + login are read.
            { "login": "alice", "id": 4242, "permissions": { "admin": true } },
            { "login": "org-owner", "id": 7 }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let admins = listing(&server.uri())
        .list_repo_admins(&tok(), "acme", "site")
        .await
        .expect("ok");

    assert_eq!(
        admins,
        vec![
            GithubActor {
                id: 4242,
                login: "alice".to_string()
            },
            GithubActor {
                id: 7,
                login: "org-owner".to_string()
            },
        ]
    );
}

#[tokio::test]
async fn list_repo_admins_follows_link_pagination_and_dedupes_by_id() {
    let server = MockServer::start().await;
    let next_link = format!(
        "<{}/repos/acme/site/collaborators?permission=admin&per_page=100&page=2>; rel=\"next\"",
        server.uri()
    );

    // Page 1: two admins + a `Link: rel="next"` header pointing at page 2.
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/collaborators"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", next_link.as_str())
                .set_body_json(serde_json::json!([
                    { "login": "alice", "id": 1 },
                    { "login": "bob", "id": 2 }
                ])),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Page 2: a fresh admin plus a DUPLICATE of alice (id 1) that must be deduped.
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/collaborators"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            { "login": "carol", "id": 3 },
            { "login": "alice", "id": 1 }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let admins = listing(&server.uri())
        .list_repo_admins(&tok(), "acme", "site")
        .await
        .expect("ok");

    let ids: Vec<i64> = admins.iter().map(|a| a.id).collect();
    assert_eq!(
        ids,
        vec![1, 2, 3],
        "both pages collected in first-seen order, the duplicate id 1 deduped"
    );
    assert_eq!(admins[0].login, "alice");
}

#[tokio::test]
async fn list_repo_admins_empty_is_ok_empty() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/site/collaborators"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
        .mount(&server)
        .await;

    let admins = listing(&server.uri())
        .list_repo_admins(&tok(), "acme", "site")
        .await
        .expect("ok");
    assert!(admins.is_empty(), "an empty page yields no admins");
}

#[tokio::test]
async fn list_repo_admins_plain_403_is_app_auth() {
    // A non-2xx must map to the SAME error category as the sibling list methods
    // (shared `classify_error`): a plain 403 is an auth failure.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_repo_admins(&tok(), "acme", "site")
        .await
        .expect_err("must fail");
    assert!(matches!(err, GithubAppError::AppAuth), "got {err:?}");
}

#[tokio::test]
async fn list_repo_admins_404_is_not_found() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let err = listing(&server.uri())
        .list_repo_admins(&tok(), "acme", "gone")
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, GithubAppError::NotFound { .. }),
        "got {err:?}"
    );
}
