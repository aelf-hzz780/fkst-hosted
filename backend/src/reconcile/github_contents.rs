//! Shared GitHub contents reader for package/manifest metadata.
//!
//! The reconciler reads package metadata from the GitHub Contents API in three
//! places: manifest expansion, work-label discovery, and reachability preflight.
//! This reader centralizes the auth fallback and failure classification so one
//! path cannot silently turn a GitHub transient/rate-limit into a durable invalid
//! trigger or an orphaned live session.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::header::{ACCEPT, CONTENT_LENGTH, RETRY_AFTER, USER_AGENT};
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};

use crate::goals::trigger_parse::PackageRef;

const USER_AGENT_VALUE: &str = "fkst-hosted-api";
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const RATE_LIMIT_FALLBACK_TTL: Duration = Duration::from_secs(60);
const MAX_BODY_BYTES: u64 = 1024 * 1024;
const DEFAULT_ANONYMOUS_FALLBACK_BUDGET: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RepoKey {
    owner: String,
    repo: String,
}

impl RepoKey {
    fn new(owner: &str, repo: &str) -> Self {
        Self {
            owner: owner.to_ascii_lowercase(),
            repo: repo.to_ascii_lowercase(),
        }
    }

    fn matches(&self, owner: &str, repo: &str) -> bool {
        self.owner == owner.to_ascii_lowercase() && self.repo == repo.to_ascii_lowercase()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CacheBucket {
    Anonymous,
    Authenticated(RepoKey),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CacheKey {
    bucket: CacheBucket,
    owner: String,
    repo: String,
    git_ref: String,
    path: String,
    accept: String,
}

impl CacheKey {
    fn new(bucket: CacheBucket, r: &PackageRef, path: &str, accept: &str) -> Self {
        Self {
            bucket,
            owner: r.owner.to_ascii_lowercase(),
            repo: r.repo.to_ascii_lowercase(),
            git_ref: r.git_ref.clone(),
            path: path.to_string(),
            accept: accept.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    value: Result<String, ContentsError>,
    expires_at: Instant,
}

/// Shared TTL cache for GitHub contents reads. It is process-local and bounded by
/// TTL rather than durability: stale public package metadata is much safer than
/// repeatedly consuming anonymous quota every reconcile sweep.
#[derive(Clone, Debug, Default)]
pub struct GitHubContentsCache(Arc<Mutex<HashMap<CacheKey, CacheEntry>>>);

pub fn new_github_contents_cache() -> GitHubContentsCache {
    GitHubContentsCache::default()
}

/// A typed, leak-free contents read failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentsError {
    #[error("contents path not found")]
    NotFound,
    #[error("contents access denied")]
    AccessDenied,
    #[error("github contents API rate limited; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("github contents API transient failure: {0}")]
    Transient(String),
    #[error("github contents body is invalid: {0}")]
    InvalidBody(String),
}

impl ContentsError {
    pub fn is_deferred(&self) -> bool {
        matches!(self, Self::RateLimited { .. } | Self::Transient(_))
    }

    fn cache_ttl(&self) -> Duration {
        match self {
            Self::RateLimited { retry_after_secs } => {
                Duration::from_secs((*retry_after_secs).max(1))
            }
            Self::Transient(_) => RATE_LIMIT_FALLBACK_TTL,
            Self::NotFound | Self::AccessDenied | Self::InvalidBody(_) => DEFAULT_CACHE_TTL,
        }
    }
}

/// Scope-aware GitHub contents reader. `credential_scope` names the repo covered
/// by the provided token. A 404/403 for that repo is authoritative and will not be
/// retried anonymously; an out-of-scope package repo may be retried anonymously
/// when GitHub hides public content from the scoped token.
pub struct GitHubContentsReader<'a> {
    http: &'a reqwest::Client,
    api_base: String,
    token: Option<&'a SecretString>,
    credential_scope: Option<RepoKey>,
    cache: Option<GitHubContentsCache>,
    anonymous_fallback_budget: usize,
}

impl<'a> GitHubContentsReader<'a> {
    pub fn new(
        http: &'a reqwest::Client,
        api_base: &str,
        token: Option<&'a SecretString>,
        credential_scope: Option<(&str, &str)>,
        cache: Option<GitHubContentsCache>,
    ) -> Self {
        Self {
            http,
            api_base: api_base.trim_end_matches('/').to_string(),
            token,
            credential_scope: credential_scope.map(|(owner, repo)| RepoKey::new(owner, repo)),
            cache,
            anonymous_fallback_budget: DEFAULT_ANONYMOUS_FALLBACK_BUDGET,
        }
    }

    pub async fn read_raw(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        let scoped = self
            .credential_scope
            .as_ref()
            .is_some_and(|scope| scope.matches(&r.owner, &r.repo));

        if !scoped {
            if let Some(value) = self.get_cached(CacheBucket::Anonymous, r, path, accept) {
                return value;
            }
        }
        if let Some(scope) = self.credential_scope.clone() {
            if let Some(value) = self.get_cached(CacheBucket::Authenticated(scope), r, path, accept)
            {
                return value;
            }
        }

        let auth_bucket = self
            .credential_scope
            .clone()
            .map(CacheBucket::Authenticated);
        if let Some(token) = self.token {
            let response = self
                .send_contents_request(r, path, accept, Some(token))
                .await
                .map_err(|err| ContentsError::Transient(err.to_string()))?;
            let status = response.status();

            if let Some(rate_limited) = classify_rate_limit(&response) {
                if let Some(bucket) = auth_bucket {
                    self.put_cached(bucket, r, path, accept, Err(rate_limited.clone()));
                }
                return Err(rate_limited);
            }

            if status.is_success() {
                let body = response_body(response).await;
                if let Some(bucket) = auth_bucket {
                    self.put_cached(bucket, r, path, accept, body.clone());
                }
                return body;
            }

            if !scoped && should_try_anonymous(status) {
                return self.read_anonymous(r, path, accept).await;
            }

            let classified = classify_non_success(status);
            if let Some(bucket) = auth_bucket {
                self.put_cached(bucket, r, path, accept, Err(classified.clone()));
            }
            return Err(classified);
        }

        self.read_anonymous(r, path, accept).await
    }

    async fn read_anonymous(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        if let Some(value) = self.get_cached(CacheBucket::Anonymous, r, path, accept) {
            return value;
        }
        if self.anonymous_fallback_budget == 0 {
            return Err(ContentsError::Transient(
                "anonymous contents fallback budget exhausted for this reconcile pass".to_string(),
            ));
        }
        self.anonymous_fallback_budget -= 1;

        let response = self
            .send_contents_request(r, path, accept, None)
            .await
            .map_err(|err| ContentsError::Transient(err.to_string()))?;
        if let Some(rate_limited) = classify_rate_limit(&response) {
            self.put_cached(
                CacheBucket::Anonymous,
                r,
                path,
                accept,
                Err(rate_limited.clone()),
            );
            return Err(rate_limited);
        }

        let status = response.status();
        let result = if status.is_success() {
            response_body(response).await
        } else {
            Err(classify_non_success(status))
        };
        self.put_cached(CacheBucket::Anonymous, r, path, accept, result.clone());
        result
    }

    async fn send_contents_request(
        &self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
        token: Option<&SecretString>,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let url = format!(
            "{}/repos/{}/{}/contents/{}",
            self.api_base, r.owner, r.repo, path
        );
        let mut request = self
            .http
            .get(url)
            .query(&[("ref", r.git_ref.as_str())])
            .header(ACCEPT, accept)
            .header(USER_AGENT, USER_AGENT_VALUE);
        if let Some(token) = token {
            request = request.bearer_auth(token.expose_secret());
        }
        request.send().await
    }

    fn get_cached(
        &self,
        bucket: CacheBucket,
        r: &PackageRef,
        path: &str,
        accept: &str,
    ) -> Option<Result<String, ContentsError>> {
        let cache = self.cache.as_ref()?;
        let key = CacheKey::new(bucket, r, path, accept);
        let now = Instant::now();
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        match guard.get(&key) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            Some(_) => {
                guard.remove(&key);
                None
            }
            None => None,
        }
    }

    fn put_cached(
        &self,
        bucket: CacheBucket,
        r: &PackageRef,
        path: &str,
        accept: &str,
        value: Result<String, ContentsError>,
    ) {
        let Some(cache) = self.cache.as_ref() else {
            return;
        };
        let ttl = value
            .as_ref()
            .err()
            .map(ContentsError::cache_ttl)
            .unwrap_or(DEFAULT_CACHE_TTL);
        let key = CacheKey::new(bucket, r, path, accept);
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        guard.insert(
            key,
            CacheEntry {
                value,
                expires_at: Instant::now() + ttl,
            },
        );
    }
}

pub fn raw_accept_header() -> &'static str {
    "application/vnd.github.raw"
}

pub fn json_accept_header() -> &'static str {
    "application/vnd.github+json"
}

fn should_try_anonymous(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    )
}

fn classify_non_success(status: StatusCode) -> ContentsError {
    match status {
        StatusCode::NOT_FOUND => ContentsError::NotFound,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ContentsError::AccessDenied,
        StatusCode::TOO_MANY_REQUESTS => ContentsError::RateLimited {
            retry_after_secs: 60,
        },
        status if status.is_server_error() => ContentsError::Transient(format!("HTTP {status}")),
        status => ContentsError::InvalidBody(format!("unexpected HTTP {status}")),
    }
}

fn classify_rate_limit(response: &reqwest::Response) -> Option<ContentsError> {
    let status = response.status();
    if !(status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS) {
        return None;
    }
    if let Some(secs) = retry_after(response) {
        return Some(ContentsError::RateLimited {
            retry_after_secs: secs,
        });
    }
    let remaining_zero = response
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == "0");
    if remaining_zero {
        return Some(ContentsError::RateLimited {
            retry_after_secs: reset_after(response).unwrap_or(60),
        });
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Some(ContentsError::RateLimited {
            retry_after_secs: 60,
        });
    }
    None
}

fn retry_after(response: &reqwest::Response) -> Option<u64> {
    response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
}

fn reset_after(response: &reqwest::Response) -> Option<u64> {
    let reset_epoch = response
        .headers()
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(reset_epoch.saturating_sub(now).max(1))
}

async fn response_body(response: reqwest::Response) -> Result<String, ContentsError> {
    if let Some(length) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
    {
        if length > MAX_BODY_BYTES {
            return Err(ContentsError::InvalidBody(format!(
                "body exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| ContentsError::Transient("body read error".to_string()))?;
    if bytes.len() as u64 > MAX_BODY_BYTES {
        return Err(ContentsError::InvalidBody(format!(
            "body exceeds {MAX_BODY_BYTES} bytes"
        )));
    }
    String::from_utf8(bytes.to_vec())
        .map_err(|_| ContentsError::InvalidBody("body is not valid UTF-8".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::AUTHORIZATION;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    fn pkg(owner: &str, repo: &str, git_ref: &str, path: &str) -> PackageRef {
        PackageRef {
            owner: owner.to_string(),
            repo: repo.to_string(),
            git_ref: git_ref.to_string(),
            path: path.to_string(),
        }
    }

    fn tok() -> SecretString {
        SecretString::from("ghs_contents_secret".to_string())
    }

    #[tokio::test]
    async fn target_repo_404_does_not_retry_anonymously() {
        let server = MockServer::start().await;
        let r = pkg("acme", "site", "main", "packages/missing/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/contents/packages/missing/fkst.toml"))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/contents/packages/missing/fkst.toml"))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("should-not-read"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        let mut reader = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            None,
        );
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("target 404 is authoritative");
        assert_eq!(err, ContentsError::NotFound);
    }

    #[tokio::test]
    async fn out_of_scope_404_can_retry_anonymously_and_cache() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        let mut first = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            Some(cache.clone()),
        );
        assert_eq!(
            first
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "body"
        );

        let mut second = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            Some(cache),
        );
        assert_eq!(
            second
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "body"
        );
    }

    #[tokio::test]
    async fn shared_cache_prevents_repeated_anonymous_fallback_across_sweeps() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        for _ in 0..121 {
            let mut reader = GitHubContentsReader::new(
                &client,
                &server.uri(),
                Some(&token),
                Some(("acme", "site")),
                Some(cache.clone()),
            );
            assert_eq!(
                reader
                    .read_raw(&r, &r.path, raw_accept_header())
                    .await
                    .unwrap(),
                "body"
            );
        }
    }

    #[tokio::test]
    async fn oversized_success_body_is_invalid_without_reading_unbounded_content() {
        let server = MockServer::start().await;
        let r = pkg("acme", "site", "main", "packages/huge/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/contents/packages/huge/fkst.toml"))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b'x';
                MAX_BODY_BYTES as usize
                    + 1
            ]))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        let mut reader = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            None,
        );
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("oversized body is invalid");
        assert!(matches!(err, ContentsError::InvalidBody(_)));
    }

    #[tokio::test]
    async fn rate_limited_auth_response_does_not_retry_anonymously() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(
                ResponseTemplate::new(403)
                    .insert_header("x-ratelimit-remaining", "0")
                    .insert_header("x-ratelimit-reset", "9999999999"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("should-not-read"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        let mut reader = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            None,
        );
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("rate-limit defers");
        assert!(matches!(err, ContentsError::RateLimited { .. }));
    }
}
