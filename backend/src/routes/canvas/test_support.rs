//! Shared canvas handler-test fixtures: a pre-verified viewer identity, the
//! bearer header, an [`AppState`] pointed at a wiremock server, a real
//! [`GithubAppTokens`] with a throwaway RSA key, and the App-token mint mocks.

use axum::http::HeaderMap;
use secrecy::SecretString;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::config::Config;
use crate::github_app::{GithubAppConfig, GithubAppTokens};
use crate::github_identity::GithubUser;
use crate::state::{empty_self_router, AppState};

pub(crate) fn auth_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        "Bearer user-token".parse().unwrap(),
    );
    headers
}

pub(crate) fn viewer_user() -> GithubUser {
    GithubUser {
        login: "shining".to_string(),
        id: 9,
    }
}

/// A real [`GithubAppTokens`] pointed at the mock server (fresh throwaway RSA
/// key — the mock never verifies the JWT).
pub(crate) fn test_app(api_base: &str) -> GithubAppTokens {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::RsaPrivateKey;
    let mut rng = rand::rngs::OsRng;
    let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
    let pem = private.to_pkcs8_pem(LineEnding::LF).expect("pem");
    GithubAppTokens::new(&GithubAppConfig {
        app_id: 42,
        private_key_pem: SecretString::from(pem.to_string()),
        app_slug: Some("fkst-test".to_string()),
        webhook_secret: None,
        api_base: api_base.to_string(),
    })
    .expect("app tokens")
}

pub(crate) fn test_state(server_uri: &str, github_app: Option<GithubAppTokens>) -> AppState {
    let config = Config {
        github_api_base_url: server_uri.to_string(),
        ..Config::default()
    };
    AppState {
        config,
        recovery: Default::default(),
        github_app,
        github_app_webhook_secret: None,
        reconciler: None,
        session_backend: None,
        storage: None,
        log_registry: Default::default(),
        log_bundle_cache: Default::default(),
        contents_cache: Default::default(),
        public_metadata_governor: crate::reconcile::new_public_metadata_governor(),
        disposable_environments: Default::default(),
        self_router: empty_self_router(),
        chat: None,
    }
}

/// Grant the fixture viewer deployment-wide administrator access without
/// weakening the ordinary access policy. Handler tests use this instead of
/// constructing the otherwise-private policy fields directly.
pub(crate) fn grant_global_admin(state: &mut AppState, entry: &str) {
    state.config.access = crate::access_policy::AccessPolicy::from_vars(&[(
        "FKST_GLOBAL_ADMINS".to_string(),
        entry.to_string(),
    )])
    .expect("valid global-admin fixture");
}

/// Mount `GET /repos/{owner}/{name}` (user token) returning the caller's repo
/// permissions — programs the request-time repo-admin / org-owner authority tier
/// the R5 gates read. `admin == true` reads as "the caller administers this repo"
/// (which an org owner does on every org repo).
pub(crate) async fn mount_repo_admin(server: &MockServer, owner: &str, name: &str, admin: bool) {
    Mock::given(method("GET"))
        .and(path(format!("/repos/{owner}/{name}")))
        .and(header("authorization", "Bearer user-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "permissions": { "admin": admin }
        })))
        .mount(server)
        .await;
}

/// Mount the App-token mint pair (`…/installation` + `…/access_tokens`) for a repo.
pub(crate) async fn mount_app_token(server: &MockServer, owner: &str, name: &str, inst_id: i64) {
    Mock::given(method("GET"))
        .and(path(format!("/repos/{owner}/{name}/installation")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "id": inst_id })),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/app/installations/{inst_id}/access_tokens")))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "token": "ghs_test_installation_token",
            "expires_at": "2099-01-01T00:00:00Z"
        })))
        .mount(server)
        .await;
}
