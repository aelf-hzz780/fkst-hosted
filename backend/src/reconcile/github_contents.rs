//! Shared GitHub contents reader for package/manifest metadata.
//!
//! The reconciler reads package metadata from the GitHub Contents API in three
//! places: manifest expansion, work-label discovery, and reachability preflight.
//! This reader centralizes the auth fallback and failure classification so one
//! path cannot silently turn a GitHub transient/rate-limit into a durable invalid
//! trigger or an orphaned live session.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use reqwest::header::{HeaderMap, ACCEPT, CONTENT_LENGTH, RETRY_AFTER, USER_AGENT};
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};

use crate::goals::trigger_parse::PackageRef;
use crate::package_identity::{
    validate_canonical_path_segments, validate_github_repo_segment, MAX_EFFECTIVE_PACKAGES,
    MAX_MANIFEST_REFS, MAX_WORK_LABEL_NODES,
};

const USER_AGENT_VALUE: &str = "fkst-hosted-api";
const SUCCESS_CACHE_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(65 * 60);
const RATE_LIMIT_FALLBACK_TTL: Duration = Duration::from_secs(60);
const MAX_BODY_BYTES: u64 = 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_CACHE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CACHE_ENTRY_BYTES: usize = 256 * 1024;
const ERROR_CACHE_ENTRY_BYTES: usize = 256;
const ANONYMOUS_REQUESTS_PER_WINDOW: usize = 60;
const ANONYMOUS_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60 * 60);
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
    PublicMetadata,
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
    value: Result<Arc<str>, ContentsError>,
    expires_at: Instant,
    weight_bytes: usize,
}

/// Shared TTL cache for GitHub contents reads. It is process-local and bounded by
/// TTL + resident bytes rather than durability: stale public package metadata is
/// much safer than repeatedly consuming anonymous quota every reconcile sweep,
/// but cache admission remains capped well below the deployment memory limit.
#[derive(Clone, Debug)]
pub struct GitHubContentsCache(Arc<Mutex<CacheState>>);

#[derive(Debug)]
struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    total_weight_bytes: usize,
    in_flight: HashSet<CacheKey>,
    anonymous: AnonymousQuota,
}

#[derive(Debug)]
struct AnonymousQuota {
    window_start: Instant,
    used: usize,
    blocked_until: Option<Instant>,
}

impl Default for GitHubContentsCache {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(CacheState::new(Instant::now()))))
    }
}

impl CacheState {
    fn new(now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            total_weight_bytes: 0,
            in_flight: HashSet::new(),
            anonymous: AnonymousQuota {
                window_start: now,
                used: 0,
                blocked_until: None,
            },
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let expired: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.remove_entry(&key);
        }
    }

    fn remove_entry(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.total_weight_bytes = self.total_weight_bytes.saturating_sub(entry.weight_bytes);
        }
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(key) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(key, _)| key.clone())
        else {
            return false;
        };
        self.remove_entry(&key);
        true
    }

    fn refresh_anonymous_window(&mut self, now: Instant) {
        if now.duration_since(self.anonymous.window_start) >= ANONYMOUS_RATE_LIMIT_WINDOW {
            self.anonymous.window_start = now;
            self.anonymous.used = 0;
            self.anonymous.blocked_until = None;
        }
    }
}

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
            Self::NotFound | Self::AccessDenied | Self::InvalidBody(_) => NEGATIVE_CACHE_TTL,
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
    public_read_token: Option<&'a SecretString>,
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
            public_read_token: None,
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

    /// Prefer a deployment-owned read-only GitHub token for out-of-scope package
    /// metadata before falling back to anonymous public reads.
    pub fn with_public_read_token(mut self, token: Option<&'a SecretString>) -> Self {
        self.public_read_token = token;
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

        if !scoped && self.token.is_some() {
            if let Some(value) =
                self.get_cached_success(CacheBucket::PublicMetadata, r, path, accept)
            {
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
                return self.read_public_or_anonymous(r, path, accept).await;
            }

            if let Some(bucket) = auth_bucket {
                self.put_cached(bucket, r, path, accept, Err(classified.clone()));
            }
            return Err(classified);
        }

        self.read_public_or_anonymous(r, path, accept).await
    }

    async fn read_public_or_anonymous(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        if let Some(public_read_token) = self.public_read_token {
            return self
                .read_public_metadata(r, path, accept, public_read_token)
                .await;
        }
        self.read_anonymous(r, path, accept).await
    }

    async fn read_public_metadata(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
        token: &SecretString,
    ) -> Result<String, ContentsError> {
        if let Some(value) = self.get_cached(CacheBucket::PublicMetadata, r, path, accept) {
            return value;
        }
        let _fetch_guard = self.begin_cached_fetch(CacheBucket::PublicMetadata, r, path, accept)?;

        let response = self
            .send_contents_request(r, path, accept, Some(token))
            .await?;
        let status = response.status();
        let result = if status.is_success() {
            response_body(response).await
        } else {
            Err(classify_non_success_response(response, true).await)
        };
        self.put_cached(CacheBucket::PublicMetadata, r, path, accept, result.clone());
        result
    }

    async fn read_anonymous(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        if let Some(value) = self.get_cached(CacheBucket::PublicMetadata, r, path, accept) {
            return value;
        }
        if self.anonymous_fallback_budget == 0 {
            return Err(ContentsError::Transient(
                "anonymous contents fallback budget exhausted for this reconcile pass".to_string(),
            ));
        }
        let _fetch_guard = self.begin_cached_fetch(CacheBucket::PublicMetadata, r, path, accept)?;
        self.reserve_anonymous_slot()?;
        self.anonymous_fallback_budget -= 1;

        let response = self.send_contents_request(r, path, accept, None).await?;

        let status = response.status();
        let result = if status.is_success() {
            response_body(response).await
        } else {
            Err(classify_non_success_response(response, false).await)
        };
        self.note_anonymous_result(&result);
        self.put_cached(CacheBucket::PublicMetadata, r, path, accept, result.clone());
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
        request.send().await.map_err(|err| {
            tracing::warn!(error = %err, "github contents request transport error");
            ContentsError::Transient("transport error".to_string())
        })
    }

    fn get_cached_success(
        &self,
        bucket: CacheBucket,
        r: &PackageRef,
        path: &str,
        accept: &str,
    ) -> Option<Result<String, ContentsError>> {
        match self.get_cached(bucket, r, path, accept)? {
            Ok(body) => Some(Ok(body)),
            Err(_) => None,
        }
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
        match guard.entries.get(&key) {
            Some(entry) if entry.expires_at > now => {
                Some(entry.value.clone().map(|body| body.as_ref().to_string()))
            }
            Some(_) => {
                guard.remove_entry(&key);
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
        let Some(weight_bytes) = cached_value_weight(&value) else {
            return;
        };
        let ttl = value
            .as_ref()
            .err()
            .map(ContentsError::cache_ttl)
            .unwrap_or(SUCCESS_CACHE_TTL);
        let key = CacheKey::new(bucket, r, path, accept);
        let value = value.map(Arc::<str>::from);
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        guard.prune_expired(now);
        guard.remove_entry(&key);
        while (guard.entries.len() >= MAX_CACHE_ENTRIES
            || guard.total_weight_bytes.saturating_add(weight_bytes) > MAX_CACHE_BYTES)
            && guard.evict_oldest()
        {}
        guard.total_weight_bytes = guard.total_weight_bytes.saturating_add(weight_bytes);
        guard.entries.insert(
            key,
            CacheEntry {
                value,
                expires_at: now + ttl,
                weight_bytes,
            },
        );
    }

    fn begin_cached_fetch(
        &self,
        bucket: CacheBucket,
        r: &PackageRef,
        path: &str,
        accept: &str,
    ) -> Result<CacheFetchGuard, ContentsError> {
        let Some(cache) = self.cache.clone() else {
            return Ok(CacheFetchGuard::default());
        };
        let key = CacheKey::new(bucket, r, path, accept);
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        if !guard.in_flight.insert(key.clone()) {
            return Err(ContentsError::Transient(
                "github contents request already in flight".to_string(),
            ));
        }
        drop(guard);
        Ok(CacheFetchGuard {
            cache: Some(cache),
            key: Some(key),
        })
    }

    fn reserve_anonymous_slot(&self) -> Result<(), ContentsError> {
        let Some(cache) = self.cache.as_ref() else {
            return Ok(());
        };
        let now = Instant::now();
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        guard.refresh_anonymous_window(now);
        if let Some(blocked_until) = guard.anonymous.blocked_until {
            if blocked_until > now {
                return Err(ContentsError::RateLimited {
                    retry_after_secs: seconds_until(now, blocked_until),
                });
            }
            guard.anonymous.blocked_until = None;
        }
        if guard.anonymous.used >= ANONYMOUS_REQUESTS_PER_WINDOW {
            let blocked_until = guard.anonymous.window_start + ANONYMOUS_RATE_LIMIT_WINDOW;
            guard.anonymous.blocked_until = Some(blocked_until);
            return Err(ContentsError::RateLimited {
                retry_after_secs: seconds_until(now, blocked_until),
            });
        }
        guard.anonymous.used += 1;
        Ok(())
    }

    fn note_anonymous_result(&self, result: &Result<String, ContentsError>) {
        let Err(ContentsError::RateLimited { retry_after_secs }) = result else {
            return;
        };
        let Some(cache) = self.cache.as_ref() else {
            return;
        };
        let now = Instant::now();
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        guard.anonymous.blocked_until = Some(now + Duration::from_secs((*retry_after_secs).max(1)));
    }
}

#[derive(Default)]
struct CacheFetchGuard {
    cache: Option<GitHubContentsCache>,
    key: Option<CacheKey>,
}

impl Drop for CacheFetchGuard {
    fn drop(&mut self) {
        let (Some(cache), Some(key)) = (self.cache.as_ref(), self.key.as_ref()) else {
            return;
        };
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        guard.in_flight.remove(key);
    }
}

fn cached_value_weight(value: &Result<String, ContentsError>) -> Option<usize> {
    match value {
        Ok(body) if body.len() <= MAX_CACHE_ENTRY_BYTES => Some(body.len()),
        Ok(_) => None,
        Err(error) => Some(ERROR_CACHE_ENTRY_BYTES.saturating_add(error.to_string().len())),
    }
}

fn seconds_until(now: Instant, until: Instant) -> u64 {
    until.saturating_duration_since(now).as_secs().max(1)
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
    validate_github_repo_segment(&r.owner).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents owner segment: {reason}"))
    })?;
    validate_github_repo_segment(&r.repo).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents repo segment: {reason}"))
    })?;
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
    async fn public_read_token_preempts_anonymous_fallback() {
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
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body"))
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
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            Some(cache),
        )
        .with_public_read_token(Some(&public));

        assert_eq!(
            reader
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "body"
        );
    }

    #[tokio::test]
    async fn anonymous_negative_cache_does_not_mask_authenticated_success() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_string("auth-body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let mut anonymous =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()));
        assert_eq!(
            anonymous
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .expect_err("anonymous miss is cached"),
            ContentsError::NotFound
        );

        let token = tok();
        let mut authenticated = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("other", "repo")),
            Some(cache),
        );
        assert_eq!(
            authenticated
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "auth-body"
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
    async fn anonymous_gate_preserves_progress_across_rate_windows() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        Mock::given(method("GET"))
            .and(query_param("ref", "main"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body"))
            .expect(ANONYMOUS_REQUESTS_PER_WINDOW as u64 + 1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        for i in 0..ANONYMOUS_REQUESTS_PER_WINDOW {
            let r = pkg(
                "acme",
                "public-pkgs",
                "main",
                &format!("packages/workflow-{i}/fkst.toml"),
            );
            let mut reader =
                GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()));
            assert_eq!(
                reader
                    .read_raw(&r, &r.path, raw_accept_header())
                    .await
                    .unwrap(),
                "body"
            );
        }

        let blocked = pkg(
            "acme",
            "public-pkgs",
            "main",
            "packages/rate-window-blocked/fkst.toml",
        );
        let mut reader =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()));
        let err = reader
            .read_raw(&blocked, &blocked.path, raw_accept_header())
            .await
            .expect_err("anonymous quota is process-wide");
        assert!(matches!(err, ContentsError::RateLimited { .. }));

        {
            let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
            guard.anonymous.window_start = Instant::now() - ANONYMOUS_RATE_LIMIT_WINDOW;
            guard.anonymous.blocked_until = None;
        }

        let mut reader =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()));
        assert_eq!(
            reader
                .read_raw(&blocked, &blocked.path, raw_accept_header())
                .await
                .unwrap(),
            "body"
        );

        let first = pkg(
            "acme",
            "public-pkgs",
            "main",
            "packages/workflow-0/fkst.toml",
        );
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache));
        assert_eq!(
            reader
                .read_raw(&first, &first.path, raw_accept_header())
                .await
                .unwrap(),
            "body",
            "success cache keeps earlier-window progress instead of refetching it"
        );
    }

    #[test]
    fn cache_admission_is_bounded_by_resident_bytes() {
        let cache = new_github_contents_cache();
        let client = reqwest::Client::new();
        let reader = GitHubContentsReader::new(
            &client,
            "https://api.github.test",
            None,
            None,
            Some(cache.clone()),
        );
        let payload = "x".repeat(MAX_CACHE_ENTRY_BYTES);
        let entries = (MAX_CACHE_BYTES / MAX_CACHE_ENTRY_BYTES) + 8;
        for i in 0..entries {
            let r = pkg(
                "acme",
                "public-pkgs",
                "main",
                &format!("packages/cache-{i}/fkst.toml"),
            );
            reader.put_cached(
                CacheBucket::PublicMetadata,
                &r,
                &r.path,
                raw_accept_header(),
                Ok(payload.clone()),
            );
        }

        let oversized = pkg("acme", "public-pkgs", "main", "packages/huge/fkst.toml");
        reader.put_cached(
            CacheBucket::PublicMetadata,
            &oversized,
            &oversized.path,
            raw_accept_header(),
            Ok("x".repeat(MAX_CACHE_ENTRY_BYTES + 1)),
        );

        let guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        assert!(
            guard.total_weight_bytes <= MAX_CACHE_BYTES,
            "cache bytes {} exceed cap {MAX_CACHE_BYTES}",
            guard.total_weight_bytes
        );
        assert!(
            guard.entries.len() < entries,
            "byte cap should evict old entries before the entry-count cap"
        );
        assert!(
            !guard.entries.contains_key(&CacheKey::new(
                CacheBucket::PublicMetadata,
                &oversized,
                &oversized.path,
                raw_accept_header(),
            )),
            "oversized success bodies are returned to callers but not admitted"
        );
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
    async fn dot_only_repo_segment_is_rejected_before_http() {
        let server = MockServer::start().await;
        let r = pkg("..", "site", "main", "packages/a/fkst.toml");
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
            Some(("..", "site")),
            None,
        );
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("dot-only owner fails closed");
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
