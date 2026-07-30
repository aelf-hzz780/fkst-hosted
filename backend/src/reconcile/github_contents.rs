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

use futures::StreamExt;
use reqwest::header::{HeaderMap, ACCEPT, CONTENT_LENGTH, RETRY_AFTER, USER_AGENT};
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};

use crate::goals::trigger_parse::PackageRef;
use crate::package_identity::{
    validate_canonical_path_segments, MAX_EFFECTIVE_PACKAGES, MAX_MANIFEST_REFS,
    MAX_WORK_LABEL_NODES,
};

const USER_AGENT_VALUE: &str = "fkst-hosted-api";
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(65 * 60);
const RATE_LIMIT_FALLBACK_TTL: Duration = Duration::from_secs(60);
const MAX_BODY_BYTES: u64 = 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_CACHE_ENTRIES: usize = 4096;
const DEFAULT_ANONYMOUS_FALLBACK_BUDGET: usize =
    MAX_MANIFEST_REFS + MAX_EFFECTIVE_PACKAGES + MAX_WORK_LABEL_NODES;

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
    #[error("github contents authorization temporarily unavailable")]
    AuthUnavailable,
    #[error("github contents API rate limited; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("github contents API transient failure: {0}")]
    Transient(String),
    #[error("github contents body is invalid: {0}")]
    InvalidBody(String),
}

impl ContentsError {
    pub fn is_deferred(&self) -> bool {
        matches!(
            self,
            Self::AuthUnavailable | Self::RateLimited { .. } | Self::Transient(_)
        )
    }

    fn cache_ttl(&self) -> Duration {
        match self {
            Self::RateLimited { retry_after_secs } => {
                Duration::from_secs((*retry_after_secs).max(1))
            }
            Self::AuthUnavailable | Self::Transient(_) => RATE_LIMIT_FALLBACK_TTL,
            Self::NotFound | Self::AccessDenied | Self::InvalidBody(_) => DEFAULT_CACHE_TTL,
        }
    }
}

/// Scope-aware GitHub contents reader. `credential_scope` names the repo covered
/// by the provided token. A 404 for that repo is authoritative and will not be
/// retried anonymously; a scoped 401/403 is treated as temporarily
/// auth-unavailable because GitHub App token and secondary-rate-limit failures can
/// present as authorization errors. An out-of-scope package repo may be retried
/// anonymously when GitHub hides public content from the scoped token.
pub struct GitHubContentsReader<'a> {
    http: &'a reqwest::Client,
    api_base: String,
    token: Option<&'a SecretString>,
    credential_scope: Option<RepoKey>,
    cache: Option<GitHubContentsCache>,
    cache_authenticated_reads: bool,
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
            cache_authenticated_reads: true,
            anonymous_fallback_budget: DEFAULT_ANONYMOUS_FALLBACK_BUDGET,
        }
    }

    /// Disable sharing authenticated contents results through this reader's cache.
    ///
    /// Reconciler callers use a single GitHub App installation token scoped to the
    /// reconciled repo, so authenticated cache entries are safe and useful there.
    /// Request-time dashboard/canvas callers use per-user OAuth tokens; only their
    /// anonymous public-read fallbacks may be shared across users.
    pub fn with_authenticated_read_cache(mut self, enabled: bool) -> Self {
        self.cache_authenticated_reads = enabled;
        self
    }

    pub async fn read_raw(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        validate_contents_path(path)?;

        let scoped = self
            .credential_scope
            .as_ref()
            .is_some_and(|scope| scope.matches(&r.owner, &r.repo));

        if !scoped {
            if let Some(value) = self.get_cached(CacheBucket::Anonymous, r, path, accept) {
                return value;
            }
        }
        if self.cache_authenticated_reads {
            if let Some(scope) = self.credential_scope.clone() {
                if let Some(value) =
                    self.get_cached(CacheBucket::Authenticated(scope), r, path, accept)
                {
                    return value;
                }
            }
        }

        let auth_bucket = if self.cache_authenticated_reads {
            self.credential_scope
                .clone()
                .map(CacheBucket::Authenticated)
        } else {
            None
        };
        if let Some(token) = self.token {
            let response = self
                .send_contents_request(r, path, accept, Some(token))
                .await?;
            let status = response.status();

            if status.is_success() {
                let body = response_body(response).await;
                if let Some(bucket) = auth_bucket {
                    self.put_cached(bucket, r, path, accept, body.clone());
                }
                return body;
            }

            let classified = classify_non_success_response(response, scoped).await;
            if !scoped && should_try_anonymous(status) && !classified.is_deferred() {
                return self.read_anonymous(r, path, accept).await;
            }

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

        let response = self.send_contents_request(r, path, accept, None).await?;

        let status = response.status();
        let result = if status.is_success() {
            response_body(response).await
        } else {
            Err(classify_non_success_response(response, false).await)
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
    ) -> Result<reqwest::Response, ContentsError> {
        let url = contents_url(&self.api_base, r, path)?;
        let mut request = self
            .http
            .get(url)
            .query(&[("ref", r.git_ref.as_str())])
            .header(ACCEPT, accept)
            .header(USER_AGENT, USER_AGENT_VALUE);
        if let Some(token) = token {
            request = request.bearer_auth(token.expose_secret());
        }
        request
            .send()
            .await
            .map_err(|err| ContentsError::Transient(err.to_string()))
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
        let now = Instant::now();
        guard.retain(|_, entry| entry.expires_at > now);
        if guard.len() >= MAX_CACHE_ENTRIES {
            let overflow = guard.len() + 1 - MAX_CACHE_ENTRIES;
            let mut oldest: Vec<_> = guard
                .iter()
                .map(|(key, entry)| (key.clone(), entry.expires_at))
                .collect();
            oldest.sort_by_key(|(_, expires_at)| *expires_at);
            for (key, _) in oldest.into_iter().take(overflow) {
                guard.remove(&key);
            }
        }
        guard.insert(
            key,
            CacheEntry {
                value,
                expires_at: now + ttl,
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

async fn classify_non_success_response(response: reqwest::Response, scoped: bool) -> ContentsError {
    let status = response.status();
    let headers = response.headers().clone();
    if let Some(rate_limited) = classify_rate_limit(status, &headers, None) {
        return rate_limited;
    }

    let body = response_error_body(response).await;
    if let Some(rate_limited) = classify_rate_limit(status, &headers, Some(&body)) {
        return rate_limited;
    }

    match status {
        StatusCode::NOT_FOUND => ContentsError::NotFound,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN if scoped => {
            ContentsError::AuthUnavailable
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ContentsError::AccessDenied,
        StatusCode::REQUEST_TIMEOUT => ContentsError::Transient("HTTP 408".to_string()),
        StatusCode::TOO_MANY_REQUESTS => ContentsError::RateLimited {
            retry_after_secs: 60,
        },
        status if status.is_server_error() => ContentsError::Transient(format!("HTTP {status}")),
        status => ContentsError::InvalidBody(format!("unexpected HTTP {status}")),
    }
}

fn classify_rate_limit(
    status: StatusCode,
    headers: &HeaderMap,
    body: Option<&str>,
) -> Option<ContentsError> {
    if !(status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS) {
        return None;
    }
    if let Some(secs) = retry_after(headers) {
        return Some(ContentsError::RateLimited {
            retry_after_secs: secs,
        });
    }
    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == "0");
    if remaining_zero {
        return Some(ContentsError::RateLimited {
            retry_after_secs: reset_after(headers).unwrap_or(60),
        });
    }
    if body.is_some_and(mentions_rate_limit) {
        return Some(ContentsError::RateLimited {
            retry_after_secs: 60,
        });
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Some(ContentsError::RateLimited {
            retry_after_secs: 60,
        });
    }
    None
}

fn retry_after(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
}

fn reset_after(headers: &HeaderMap) -> Option<u64> {
    let reset_epoch = headers
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(reset_epoch.saturating_sub(now).max(1))
}

fn mentions_rate_limit(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("secondary rate limit")
        || lower.contains("abuse detection")
        || lower.contains("rate limit")
}

fn validate_contents_path(path: &str) -> Result<(), ContentsError> {
    validate_canonical_path_segments(path)
        .map_err(|reason| ContentsError::InvalidBody(format!("unsafe contents path: {reason}")))?;
    if !path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'/'))
    {
        return Err(ContentsError::InvalidBody(
            "unsafe contents path: must match ^[A-Za-z0-9_./-]+$".to_string(),
        ));
    }
    Ok(())
}

fn contents_url(api_base: &str, r: &PackageRef, path: &str) -> Result<Url, ContentsError> {
    validate_contents_path(path)?;

    let mut url = Url::parse(&format!("{}/", api_base.trim_end_matches('/')))
        .map_err(|_| ContentsError::Transient("github api base URL is invalid".to_string()))?;
    let base_segments: Vec<String> = url
        .path_segments()
        .map(|segments| {
            segments
                .filter(|segment| !segment.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    url.set_path("");
    url.set_query(None);
    url.set_fragment(None);
    {
        let mut segments = url.path_segments_mut().map_err(|_| {
            ContentsError::Transient("github api base URL cannot be a base".to_string())
        })?;
        for segment in base_segments {
            segments.push(&segment);
        }
        segments.push("repos");
        segments.push(&r.owner);
        segments.push(&r.repo);
        segments.push("contents");
        for segment in path.split('/') {
            segments.push(segment);
        }
    }
    Ok(url)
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
    let bytes = response_bytes_limited(response, MAX_BODY_BYTES as usize).await?;
    String::from_utf8(bytes)
        .map_err(|_| ContentsError::InvalidBody("body is not valid UTF-8".to_string()))
}

async fn response_error_body(response: reqwest::Response) -> String {
    match response_bytes_limited(response, MAX_ERROR_BODY_BYTES).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}

async fn response_bytes_limited(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ContentsError> {
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ContentsError::Transient("body read error".to_string()))?;
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ContentsError::InvalidBody(format!(
                "body exceeds {max_bytes} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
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
    async fn target_repo_403_defers_instead_of_retrying_or_denying() {
        let server = MockServer::start().await;
        let r = pkg("acme", "site", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/contents/packages/a/fkst.toml"))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/contents/packages/a/fkst.toml"))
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
            .expect_err("scoped 403 preserves state");
        assert_eq!(err, ContentsError::AuthUnavailable);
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
    async fn authenticated_cache_can_be_disabled_for_user_scoped_readers() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "private-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/private-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_string("private-body"))
            .expect(2)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        for _ in 0..2 {
            let mut reader = GitHubContentsReader::new(
                &client,
                &server.uri(),
                Some(&token),
                Some(("acme", "site")),
                Some(cache.clone()),
            )
            .with_authenticated_read_cache(false);
            assert_eq!(
                reader
                    .read_raw(&r, &r.path, raw_accept_header())
                    .await
                    .unwrap(),
                "private-body"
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

    #[tokio::test]
    async fn secondary_rate_limit_body_does_not_retry_anonymously() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "message": "You have exceeded a secondary rate limit."
            })))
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
            .expect_err("secondary rate limit defers");
        assert!(matches!(err, ContentsError::RateLimited { .. }));
    }

    #[tokio::test]
    async fn unsafe_contents_path_is_rejected_before_http() {
        let server = MockServer::start().await;
        let r = pkg("acme", "site", "main", "packages/a");
        Mock::given(method("GET"))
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
            .read_raw(
                &r,
                "../../../../../repos/target/private/contents/secret",
                raw_accept_header(),
            )
            .await
            .expect_err("unsafe paths fail closed");
        assert!(matches!(err, ContentsError::InvalidBody(_)));
    }

    #[tokio::test]
    async fn request_timeout_is_transient() {
        let server = MockServer::start().await;
        let r = pkg("acme", "site", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/contents/packages/a/fkst.toml"))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(408))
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
            .expect_err("408 defers");
        assert!(matches!(err, ContentsError::Transient(_)));
    }
}
