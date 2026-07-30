//! GitHub-token identity verification + the [`GithubUser`] axum extractor.
//!
//! The per-user environment/secret store (PR4a) is keyed by the caller's
//! immutable numeric GitHub **id**, and identity is the GitHub token itself:
//! every protected endpoint carries `Authorization: Bearer <github token>`. The
//! control plane trades that token for the verified `{ login, id }` by calling
//! `GET {github_api_base}/user` once — the token needs no scopes, is never
//! stored, and is used solely to learn *who* is calling.
//!
//! Because the `id` comes from the verified `/user` response (NEVER from the
//! request path or body), a caller can only ever touch their OWN
//! `fkst-user-<id>` objects: there is no client-supplied identifier to forge.
//!
//! A missing/invalid token is `401`; an unreachable/misbehaving GitHub is `503`
//! (a dependency failure, distinct from "the caller is unauthenticated").

use std::sync::OnceLock;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde::Deserialize;

use crate::error::AppError;
use crate::state::AppState;

/// Request timeout for the `/user` identity check (mirrors the GitHub App
/// transport's 20s budget).
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The verified GitHub identity behind a request.
///
/// `id` is the user's immutable numeric GitHub id — logins are renamable, so the
/// store keys off the id. This type is the *verified* identity (never
/// client-supplied) and is deliberately NOT a request/response DTO: it never
/// appears in the OpenAPI components and is never serialized back to a client.
#[derive(Debug, Clone, Deserialize)]
pub struct GithubUser {
    /// The GitHub login (handle). Stamped as a label for readability only.
    pub login: String,
    /// The immutable numeric GitHub id. Determines the `fkst-user-<id>` objects.
    pub id: i64,
}

/// A pooled HTTP client for the identity check. Built once; `reqwest::Client`
/// holds a connection pool, so a per-request rebuild would lose keep-alive.
fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // GitHub rejects requests without a User-Agent.
            .user_agent("fkst-hosted")
            .build()
            .expect("build github identity http client")
    })
}

/// Verify a GitHub token by trading it for the caller's identity.
///
/// Calls `GET {base_url}/user` with `Authorization: Bearer <token>`:
/// - `200` → the parsed `{ login, id }`.
/// - `401` (or any other 4xx) → [`AppError::Unauthorized`] (token rejected); the
///   distinction is irrelevant to the caller — either way they are not
///   authenticated.
/// - `5xx` / transport / unparseable body → [`AppError::Unavailable`] (GitHub is
///   the failing dependency, not the caller).
///
/// The token is used here and dropped; it is never logged or stored.
pub async fn verify_token(base_url: &str, token: &str) -> Result<GithubUser, AppError> {
    let url = format!("{}/user", base_url.trim_end_matches('/'));
    let response = http_client()
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| {
            // Never log the token; only the transport error.
            tracing::warn!(error = %e, "github identity check transport error");
            AppError::Unavailable("github identity check failed (upstream unreachable)".to_string())
        })?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Err(AppError::Unauthorized("github token rejected".to_string()));
    }
    if status.is_server_error() {
        return Err(AppError::Unavailable(
            "github identity check failed (upstream error)".to_string(),
        ));
    }
    if !status.is_success() {
        // Any other non-2xx (e.g. 403): the token did not yield a usable identity.
        return Err(AppError::Unauthorized("github token rejected".to_string()));
    }

    response.json::<GithubUser>().await.map_err(|e| {
        tracing::warn!(error = %e, "github /user response did not parse");
        AppError::Unavailable("github identity check failed (bad upstream response)".to_string())
    })
}

/// Pull the bearer token out of the `Authorization` header, or 401.
fn bearer_token(parts: &Parts) -> Result<&str, AppError> {
    let header = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            AppError::Unauthorized(
                "missing Authorization: Bearer <github token> header".to_string(),
            )
        })?;
    // Accept either casing of the scheme; reject an empty token.
    header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            AppError::Unauthorized(
                "Authorization header must be 'Bearer <github token>'".to_string(),
            )
        })
}

#[async_trait::async_trait]
impl FromRequestParts<AppState> for GithubUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(parts)?;
        let user = verify_token(&state.config.github_api_base_url, token).await?;
        // Deployment-wide access policy (FKST_AUTH_MODEL + the FKST_ACCESS_*
        // lists): a VERIFIED identity the policy does not admit — unlisted under
        // an allowlist, or blocked under a denylist — is 403 (authenticated but
        // not allowed), enforced HERE so every token-authenticated route,
        // present and future, is covered by one gate. The wording stays
        // model-neutral: it must read correctly for both rejection reasons.
        if !state.config.access.allows(user.id, &user.login) {
            tracing::info!(
                user_id = user.id,
                "access policy: verified GitHub identity is not admitted"
            );
            return Err(AppError::Forbidden(
                "this deployment restricts access; your GitHub account is not permitted by \
                 the access policy"
                    .to_string(),
            ));
        }
        Ok(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use axum::http::Request;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// state_with_base + an enforced FKST_ACCESS_ALLOWED_USERS list.
    fn state_with_allowlist(base_url: &str, allowlist: &str) -> AppState {
        let mut state = state_with_base(base_url);
        state.config.access = crate::access_policy::AccessPolicy::from_vars(&[(
            "FKST_ACCESS_ALLOWED_USERS".to_string(),
            allowlist.to_string(),
        )])
        .expect("test allowlist parses");
        state
    }

    fn state_with_base(base_url: &str) -> AppState {
        let config = Config {
            github_api_base_url: base_url.to_string(),
            ..Config::default()
        };
        AppState {
            config,
            recovery: Default::default(),
            github_app: None,
            github_app_webhook_secret: None,
            reconciler: None,
            session_backend: None,
            storage: None,
            log_registry: Default::default(),
            log_bundle_cache: Default::default(),
            contents_cache: Default::default(),
            public_metadata_governor: crate::reconcile::new_public_metadata_governor(),
            disposable_environments: Default::default(),
            self_router: crate::state::empty_self_router(),
            chat: None,
        }
    }

    fn parts_with_auth(value: Option<&str>) -> Parts {
        let mut builder = Request::builder().uri("/api/v1/users/me/env");
        if let Some(v) = value {
            builder = builder.header(axum::http::header::AUTHORIZATION, v);
        }
        builder
            .body(axum::body::Body::empty())
            .expect("request builds")
            .into_parts()
            .0
    }

    #[tokio::test]
    async fn verify_token_returns_identity_on_200() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(header("authorization", "Bearer gho_validtoken"))
            .and(header("accept", "application/vnd.github+json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "login": "octocat",
                "id": 583231,
                "name": "The Octocat"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let user = verify_token(&server.uri(), "gho_validtoken")
            .await
            .expect("valid token verifies");
        assert_eq!(user.login, "octocat");
        assert_eq!(user.id, 583231);
    }

    #[tokio::test]
    async fn verify_token_maps_401_to_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let err = verify_token(&server.uri(), "bad")
            .await
            .expect_err("401 must reject");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn verify_token_maps_other_4xx_to_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;

        let err = verify_token(&server.uri(), "bad")
            .await
            .expect_err("403 must reject");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn verify_token_maps_5xx_to_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let err = verify_token(&server.uri(), "tok")
            .await
            .expect_err("5xx is a dependency failure");
        assert!(matches!(err, AppError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn extractor_accepts_a_valid_bearer_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(header("authorization", "Bearer gho_xyz"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "login": "alice", "id": 42 })),
            )
            .mount(&server)
            .await;

        let state = state_with_base(&server.uri());
        let mut parts = parts_with_auth(Some("Bearer gho_xyz"));
        let user = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect("extractor verifies the token");
        assert_eq!(user.id, 42);
        assert_eq!(user.login, "alice");
    }

    #[tokio::test]
    async fn extractor_rejects_a_missing_authorization_header() {
        // No server call should happen — the header is absent.
        let state = state_with_base("http://127.0.0.1:1");
        let mut parts = parts_with_auth(None);
        let err = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect_err("missing header must 401");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn extractor_rejects_a_non_bearer_authorization_header() {
        let state = state_with_base("http://127.0.0.1:1");
        let mut parts = parts_with_auth(Some("Basic dXNlcjpwYXNz"));
        let err = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect_err("non-bearer header must 401");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn extractor_rejects_an_empty_bearer_token() {
        let state = state_with_base("http://127.0.0.1:1");
        let mut parts = parts_with_auth(Some("Bearer    "));
        let err = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect_err("empty token must 401");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn extractor_rejects_verified_but_unlisted_identity_with_403() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "login": "mallory",
                "id": 999
            })))
            .mount(&server)
            .await;

        let state = state_with_allowlist(&server.uri(), "583231, alice");
        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        let err = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect_err("verified but unlisted identity must be rejected");
        assert!(
            matches!(err, AppError::Forbidden(_)),
            "must be 403 Forbidden (authenticated but not allowed), got {err:?}"
        );
    }

    #[tokio::test]
    async fn extractor_enforces_the_denylist_model_end_to_end() {
        // Under FKST_AUTH_MODEL=denylist, a verified identity matching
        // FKST_ACCESS_BLOCKED_USERS is 403 at the extractor, and any OTHER
        // GitHub identity passes — asserted through the real from_request_parts
        // path so the wiring (not just AccessPolicy) is covered.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "login": "mallory",
                "id": 999
            })))
            .mount(&server)
            .await;

        let denylist_state = |blocked: &str| {
            let mut state = state_with_base(&server.uri());
            state.config.access = crate::access_policy::AccessPolicy::from_vars(&[
                ("FKST_AUTH_MODEL".to_string(), "denylist".to_string()),
                ("FKST_ACCESS_BLOCKED_USERS".to_string(), blocked.to_string()),
            ])
            .expect("denylist policy parses");
            state
        };

        // Blocked by login (case-insensitive) → 403.
        let state = denylist_state("@Mallory");
        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        let err = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect_err("blocked identity must be rejected");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");

        // Blocked by numeric id → 403.
        let state = denylist_state("999");
        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        let err = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect_err("id-blocked identity must be rejected");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");

        // Not blocked → passes without being on any list.
        let state = denylist_state("someone-else");
        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        let user = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect("non-blocked identity passes under denylist");
        assert_eq!(user.login, "mallory");
    }

    #[tokio::test]
    async fn extractor_passes_allowlisted_identity_by_id_and_login() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "login": "OctoCat",
                "id": 583231
            })))
            .mount(&server)
            .await;

        // Listed by numeric id.
        let state = state_with_allowlist(&server.uri(), "583231");
        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        let user = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect("id-listed identity passes");
        assert_eq!(user.id, 583231);

        // Listed by login, case-insensitively.
        let state = state_with_allowlist(&server.uri(), "@octocat");
        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect("login-listed identity passes");
    }

    #[tokio::test]
    async fn extractor_passes_a_global_admin_not_repeated_in_the_allowlist() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "login": "ChronoAI-Shining",
                "id": 9
            })))
            .mount(&server)
            .await;

        let mut state = state_with_allowlist(&server.uri(), "someone-else");
        state.config.access = crate::access_policy::AccessPolicy::from_vars(&[
            ("FKST_AUTH_MODEL".to_string(), "allowlist".to_string()),
            (
                "FKST_ACCESS_ALLOWED_USERS".to_string(),
                "someone-else".to_string(),
            ),
            (
                "FKST_GLOBAL_ADMINS".to_string(),
                "chronoai-shining".to_string(),
            ),
        ])
        .expect("global-admin policy parses");

        let mut parts = parts_with_auth(Some("Bearer gho_valid"));
        let user = GithubUser::from_request_parts(&mut parts, &state)
            .await
            .expect("global admin bypasses the ordinary allowlist");
        assert_eq!(user.login, "ChronoAI-Shining");
    }
}
