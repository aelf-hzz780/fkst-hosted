//! Shared GitHub contents reader for package/manifest metadata.
//!
//! The reconciler reads package metadata from the GitHub Contents API in three
//! places: manifest expansion, work-label discovery, and reachability preflight.
//! This reader centralizes the auth fallback and failure classification so one
//! path cannot silently turn a GitHub transient/rate-limit into a durable invalid
//! trigger or an orphaned live session.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use reqwest::header::{HeaderMap, ACCEPT, CONTENT_LENGTH, RETRY_AFTER, USER_AGENT};
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::goals::trigger_parse::PackageRef;
use crate::package_identity::{
    is_full_commit_sha, validate_canonical_path_segments, validate_github_repo_segment,
    PackageRefId, MAX_EFFECTIVE_PACKAGES, MAX_MANIFEST_REFS, MAX_PACKAGE_GIT_REF_BYTES,
    MAX_PACKAGE_PATH_BYTES, MAX_PACKAGE_WORKSPACES, MAX_WORK_LABEL_NODES,
};

const USER_AGENT_VALUE: &str = "fkst-hosted-api";
const PUBLIC_SUCCESS_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const AUTHENTICATED_SUCCESS_CACHE_TTL: Duration = Duration::from_secs(60 * 60);
const PUBLIC_VISIBILITY_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(65 * 60);
const RATE_LIMIT_FALLBACK_TTL: Duration = Duration::from_secs(60);
const MAX_BODY_BYTES: usize = 128 * 1024;
const MAX_CONTENTS_PATH_BYTES: usize = MAX_PACKAGE_PATH_BYTES + 64;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CACHE_ENTRY_BYTES: usize = MAX_BODY_BYTES;
const CACHE_ENTRY_OVERHEAD_BYTES: usize = 512;
const ERROR_CACHE_ENTRY_BYTES: usize = 256;
const MAX_IN_FLIGHT_REQUESTS: usize = 128;
const ANONYMOUS_REQUESTS_PER_WINDOW: usize = 60;
const ANONYMOUS_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60 * 60);
const PUBLIC_METADATA_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60 * 60);
const DEFAULT_ANONYMOUS_FALLBACK_BUDGET: usize =
    MAX_MANIFEST_REFS + MAX_EFFECTIVE_PACKAGES + MAX_WORK_LABEL_NODES + MAX_PACKAGE_WORKSPACES;
pub const PUBLIC_METADATA_REQUESTS_PER_NODE: usize = 8;
pub const PUBLIC_METADATA_REQUEST_BUDGET_PER_REPO_PASS: usize = 4_000;
pub const MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS: usize =
    PUBLIC_METADATA_REQUEST_BUDGET_PER_REPO_PASS / PUBLIC_METADATA_REQUESTS_PER_NODE;

pub fn validate_public_metadata_repo_pass_budget(
    public_metadata_node_count: usize,
    public_read_token_configured: bool,
) -> Result<(), String> {
    if !public_read_token_configured || public_metadata_node_count == 0 {
        return Ok(());
    }
    if public_metadata_node_count > MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS {
        return Err(format!(
            "{public_metadata_node_count} public metadata nodes exceed the per-pass admission cap of {MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS} nodes ({PUBLIC_METADATA_REQUEST_BUDGET_PER_REPO_PASS} reserved public-token requests / {PUBLIC_METADATA_REQUESTS_PER_NODE} requests per node)"
        ));
    }
    Ok(())
}

pub fn count_out_of_scope_metadata_refs<'a>(
    refs: impl IntoIterator<Item = &'a PackageRef>,
    owner: &str,
    repo: &str,
) -> usize {
    refs.into_iter()
        .filter(|r| !r.owner.eq_ignore_ascii_case(owner) || !r.repo.eq_ignore_ascii_case(repo))
        .map(|r| PackageRefId::new(&r.owner, &r.repo, &r.git_ref, &r.path))
        .collect::<BTreeSet<_>>()
        .len()
}

#[derive(Debug, Clone)]
pub struct PublicMetadataNodeBudget {
    owner: String,
    repo: String,
    public_read_token_configured: bool,
    seen: BTreeSet<PackageRefId>,
}

impl PublicMetadataNodeBudget {
    pub fn new(owner: &str, repo: &str, public_read_token_configured: bool) -> Self {
        Self {
            owner: owner.to_ascii_lowercase(),
            repo: repo.to_ascii_lowercase(),
            public_read_token_configured,
            seen: BTreeSet::new(),
        }
    }

    pub fn seed<'a>(
        &mut self,
        refs: impl IntoIterator<Item = &'a PackageRef>,
    ) -> Result<(), String> {
        for r in refs {
            self.reserve(r)?;
        }
        Ok(())
    }

    pub fn reserve(&mut self, r: &PackageRef) -> Result<(), String> {
        if !self.public_read_token_configured
            || (r.owner.eq_ignore_ascii_case(&self.owner) && r.repo.eq_ignore_ascii_case(&self.repo))
        {
            return Ok(());
        }
        self.seen
            .insert(PackageRefId::new(&r.owner, &r.repo, &r.git_ref, &r.path));
        validate_public_metadata_repo_pass_budget(self.seen.len(), true)
    }

    pub fn used(&self) -> usize {
        self.seen.len()
    }
}

#[derive(Clone, Debug)]
pub struct PublicMetadataGovernor(Arc<Mutex<PublicMetadataGovernorState>>);

#[derive(Debug)]
struct PublicMetadataGovernorState {
    window_start: Instant,
    used: usize,
    budget: usize,
}

impl PublicMetadataGovernor {
    pub fn new(budget: usize) -> Self {
        Self(Arc::new(Mutex::new(PublicMetadataGovernorState {
            window_start: Instant::now(),
            used: 0,
            budget,
        })))
    }

    fn reserve(&self) -> Result<(), ContentsError> {
        let now = Instant::now();
        let mut guard = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        if now.duration_since(guard.window_start) >= PUBLIC_METADATA_RATE_LIMIT_WINDOW {
            guard.window_start = now;
            guard.used = 0;
        }
        if guard.used >= guard.budget {
            let reset_at = guard.window_start + PUBLIC_METADATA_RATE_LIMIT_WINDOW;
            return Err(ContentsError::RateLimited {
                retry_after_secs: seconds_until(now, reset_at),
            });
        }
        guard.used += 1;
        Ok(())
    }
}

pub fn new_public_metadata_governor() -> PublicMetadataGovernor {
    PublicMetadataGovernor::new(PUBLIC_METADATA_REQUEST_BUDGET_PER_REPO_PASS)
}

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
    PublicMetadata { repository_id: Option<u64> },
    Authenticated(RepoKey),
}

impl CacheBucket {
    fn success_ttl(&self) -> Duration {
        match self {
            Self::PublicMetadata { .. } => PUBLIC_SUCCESS_CACHE_TTL,
            Self::Authenticated(_) => AUTHENTICATED_SUCCESS_CACHE_TTL,
        }
    }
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

#[derive(Debug, Clone)]
struct VisibilityEntry {
    value: Result<PublicRepoProof, ContentsError>,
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
    public_visibility: HashMap<RepoKey, VisibilityEntry>,
    total_weight_bytes: usize,
    in_flight: HashMap<CacheKey, usize>,
    in_flight_weight_bytes: usize,
    anonymous: AnonymousQuota,
}

#[derive(Debug)]
struct AnonymousQuota {
    window_start: Instant,
    used: usize,
    lifetime_used: usize,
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
            public_visibility: HashMap::new(),
            total_weight_bytes: 0,
            in_flight: HashMap::new(),
            in_flight_weight_bytes: 0,
            anonymous: AnonymousQuota {
                window_start: now,
                used: 0,
                lifetime_used: 0,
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
        let expired_visibility: Vec<RepoKey> = self
            .public_visibility
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired_visibility {
            self.remove_visibility(&key);
        }
    }

    fn remove_entry(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.total_weight_bytes = self.total_weight_bytes.saturating_sub(entry.weight_bytes);
        }
    }

    fn remove_visibility(&mut self, key: &RepoKey) {
        if let Some(entry) = self.public_visibility.remove(key) {
            self.total_weight_bytes = self.total_weight_bytes.saturating_sub(entry.weight_bytes);
        }
    }

    fn evict_oldest_cache_item(&mut self) -> bool {
        match (
            self.entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, entry)| (key.clone(), entry.expires_at)),
            self.public_visibility
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, entry)| (key.clone(), entry.expires_at)),
        ) {
            (Some((entry_key, entry_expires)), Some((visibility_key, visibility_expires))) => {
                if entry_expires <= visibility_expires {
                    self.remove_entry(&entry_key);
                } else {
                    self.remove_visibility(&visibility_key);
                }
                true
            }
            (Some((entry_key, _)), None) => {
                self.remove_entry(&entry_key);
                true
            }
            (None, Some((visibility_key, _))) => {
                self.remove_visibility(&visibility_key);
                true
            }
            (None, None) => false,
        }
    }

    fn reserved_weight_bytes(&self) -> usize {
        self.total_weight_bytes
            .saturating_add(self.in_flight_weight_bytes)
    }

    fn refresh_anonymous_window(&mut self, now: Instant) {
        if now.duration_since(self.anonymous.window_start) >= ANONYMOUS_RATE_LIMIT_WINDOW {
            self.anonymous.window_start = now;
            self.anonymous.used = 0;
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
    #[error(
        "public GitHub package metadata requires FKST_GITHUB_PUBLIC_READ_TOKEN after {attempted_reads} anonymous reads (limit {max_reads})"
    )]
    RequiresPublicReadToken {
        attempted_reads: usize,
        max_reads: usize,
    },
    #[error("github contents API rate limited; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("github contents API transient failure: {0}")]
    Transient(String),
    #[error("github contents verification race: {0}")]
    VerificationRace(String),
    #[error("github contents body is invalid: {0}")]
    InvalidBody(String),
}

impl ContentsError {
    pub fn is_deferred(&self) -> bool {
        matches!(
            self,
            Self::AuthUnavailable
                | Self::RequiresPublicReadToken { .. }
                | Self::RateLimited { .. }
                | Self::Transient(_)
                | Self::VerificationRace(_)
        )
    }

    fn cache_ttl(&self) -> Duration {
        match self {
            Self::RateLimited { retry_after_secs } => {
                Duration::from_secs((*retry_after_secs).max(1))
            }
            Self::AuthUnavailable | Self::Transient(_) => RATE_LIMIT_FALLBACK_TTL,
            Self::VerificationRace(_) => RATE_LIMIT_FALLBACK_TTL,
            Self::RequiresPublicReadToken { .. } => RATE_LIMIT_FALLBACK_TTL,
            Self::NotFound | Self::AccessDenied | Self::InvalidBody(_) => NEGATIVE_CACHE_TTL,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RepoMetadataResponse {
    id: Option<u64>,
    visibility: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicRepoProof {
    repository_id: u64,
}

#[derive(Debug, Deserialize)]
struct GitReferenceResponse {
    object: GitReferenceObject,
}

#[derive(Debug, Deserialize)]
struct GitReferenceObject {
    sha: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize)]
struct GitCommitResponse {
    sha: String,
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
    public_metadata_request_budget: usize,
    public_metadata_governor: Option<PublicMetadataGovernor>,
    public_repo_proofs: HashMap<RepoKey, PublicRepoProof>,
    public_commit_resolutions: HashMap<PackageRefId, String>,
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
            public_metadata_request_budget: PUBLIC_METADATA_REQUEST_BUDGET_PER_REPO_PASS,
            public_metadata_governor: None,
            public_repo_proofs: HashMap::new(),
            public_commit_resolutions: HashMap::new(),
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

    pub fn with_public_metadata_request_budget(mut self, budget: usize) -> Self {
        self.public_metadata_request_budget = budget;
        self
    }

    pub fn with_public_metadata_governor(mut self, governor: PublicMetadataGovernor) -> Self {
        self.public_metadata_governor = Some(governor);
        self
    }

    pub async fn read_raw(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        validate_ref_for_contents(r, path)?;

        let scoped = self
            .credential_scope
            .as_ref()
            .is_some_and(|scope| scope.matches(&r.owner, &r.repo));

        if !scoped && self.token.is_some() {
            if let Some(value) = self.get_cached_success(
                CacheBucket::PublicMetadata {
                    repository_id: None,
                },
                r,
                path,
                accept,
            ) {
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

    /// Resolve a package ref into the ref shape the runtime can clone safely.
    ///
    /// Out-of-scope public packages read through `FKST_GITHUB_PUBLIC_READ_TOKEN`
    /// are pinned to the same immutable commit SHA proof model used for contents
    /// metadata. Scoped target-repo packages keep their authored branch/tag ref;
    /// short SHA prefixes are expanded to full SHAs before the runtime sees them.
    /// Explicit `refs/heads/*` / `refs/tags/*` refs stay typed here so a branch or
    /// tag named like a 40-hex SHA cannot be misclassified as a commit checkout.
    pub async fn resolve_runtime_package_ref(
        &mut self,
        r: &PackageRef,
    ) -> Result<PackageRef, ContentsError> {
        validate_ref_for_contents(r, &format!("{}/fkst.toml", r.path))?;
        let scoped = self
            .credential_scope
            .as_ref()
            .is_some_and(|scope| scope.matches(&r.owner, &r.repo));
        let mut resolved = r.clone();
        if scoped && is_hex_commit_prefix(&r.git_ref) {
            if let Some(token) = self.token {
                resolved.git_ref = self
                    .resolve_public_commitish(r, &r.git_ref, Some(token), false)
                    .await?;
                return Ok(resolved);
            }
        }
        if !scoped {
            if let Some(public_read_token) = self.public_read_token {
                self.ensure_public_repo_visible(r, public_read_token)
                    .await?;
                resolved.git_ref = self.resolve_public_commit(r, public_read_token).await?;
                return Ok(resolved);
            }
            if is_hex_commit_prefix(&r.git_ref) {
                resolved.git_ref = self
                    .resolve_public_commitish(r, &r.git_ref, None, true)
                    .await?;
                return Ok(resolved);
            }
        }
        Ok(resolved)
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
        let pre_proof = self.ensure_public_repo_visible(r, token).await?;
        let commit_sha = self.resolve_public_commit(r, token).await?;
        let object_ref = PackageRef {
            owner: r.owner.clone(),
            repo: r.repo.clone(),
            git_ref: commit_sha.clone(),
            path: r.path.clone(),
        };
        let bucket = CacheBucket::PublicMetadata {
            repository_id: Some(pre_proof.repository_id),
        };
        if let Some(value) = self.get_cached(bucket.clone(), &object_ref, path, accept) {
            return value;
        }
        let _fetch_guard = self.begin_cached_fetch(bucket.clone(), &object_ref, path, accept)?;

        self.reserve_public_metadata_request()?;
        let response = self
            .send_contents_request(&object_ref, path, accept, Some(token))
            .await?;
        let provisional = if response.status().is_success() {
            response_body(response).await
        } else {
            Err(classify_non_success_response(response, true).await)
        };
        let (result, cacheable) = match self
            .verify_public_snapshot_after_read(r, token, &pre_proof, &commit_sha)
            .await
        {
            Ok(()) => (provisional, true),
            Err(error) => (Err(error), false),
        };
        if cacheable {
            self.put_cached(bucket, &object_ref, path, accept, result.clone());
        }
        result
    }

    async fn verify_public_snapshot_after_read(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
        pre_proof: &PublicRepoProof,
        commit_sha: &str,
    ) -> Result<(), ContentsError> {
        match self.ensure_public_repo_visible_fresh(r, token, false).await {
            Ok(post_proof) if post_proof.repository_id == pre_proof.repository_id => {}
            Ok(_) => {
                return Err(ContentsError::VerificationRace(
                    "github repository identity changed during public metadata read".to_string(),
                ));
            }
            Err(error) => return Err(post_verification_error(error)),
        }
        match self.resolve_public_commit_fresh(r, token).await {
            Ok(post_commit_sha) if post_commit_sha == commit_sha => Ok(()),
            Ok(_) => Err(ContentsError::VerificationRace(
                "github ref changed during public metadata read".to_string(),
            )),
            Err(error) => Err(post_verification_error(error)),
        }
    }

    async fn ensure_public_repo_visible(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
    ) -> Result<PublicRepoProof, ContentsError> {
        let repo_key = RepoKey::new(&r.owner, &r.repo);
        if let Some(proof) = self.public_repo_proofs.get(&repo_key) {
            return Ok(proof.clone());
        }
        if let Some(Err(error)) = self.get_public_visibility_cached(&repo_key) {
            return Err(error);
        }

        self.ensure_public_repo_visible_fresh(r, token, true).await
    }

    async fn ensure_public_repo_visible_fresh(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
        cache_negative: bool,
    ) -> Result<PublicRepoProof, ContentsError> {
        let repo_key = RepoKey::new(&r.owner, &r.repo);
        self.reserve_public_metadata_request()?;
        let response = self.send_repo_metadata_request(r, token).await?;
        let status = response.status();
        let result = if status.is_success() {
            response_body(response)
                .await
                .and_then(parse_public_visibility_proof)
        } else {
            Err(classify_non_success_response(response, true).await)
        };
        if result.is_err() && cache_negative {
            self.put_public_visibility_cached(repo_key, result.clone());
        } else if let Ok(proof) = &result {
            self.public_repo_proofs.insert(repo_key, proof.clone());
        }
        result
    }

    async fn resolve_public_commit(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
    ) -> Result<String, ContentsError> {
        let cache_key = PackageRefId::new(&r.owner, &r.repo, &r.git_ref, "");
        if let Some(commit) = self.public_commit_resolutions.get(&cache_key) {
            return Ok(commit.clone());
        }
        let resolved = self.resolve_public_commit_fresh(r, token).await?;
        self.public_commit_resolutions
            .insert(cache_key, resolved.clone());
        Ok(resolved)
    }

    async fn resolve_public_commit_fresh(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
    ) -> Result<String, ContentsError> {
        let resolved = if is_hex_commit_prefix(&r.git_ref) {
            self.resolve_public_commitish(r, &r.git_ref, Some(token), true)
                .await
        } else {
            match public_ref_lookup(&r.git_ref)? {
                PublicRefLookup::Branch(branch) => {
                    self.resolve_public_named_ref(r, token, "heads", &branch)
                        .await
                }
                PublicRefLookup::Tag(tag) => {
                    self.resolve_public_named_ref(r, token, "tags", &tag).await
                }
                PublicRefLookup::BranchOrTag(name) => {
                    match self
                        .resolve_public_named_ref(r, token, "heads", &name)
                        .await
                    {
                        Ok(commit) => Ok(commit),
                        Err(ContentsError::NotFound) => {
                            self.resolve_public_named_ref(r, token, "tags", &name).await
                        }
                        Err(error) => Err(error),
                    }
                }
            }
        }?;
        Ok(resolved)
    }

    async fn resolve_public_named_ref(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
        namespace: &str,
        git_ref: &str,
    ) -> Result<String, ContentsError> {
        self.reserve_public_metadata_request()?;
        let response = self
            .send_git_ref_request_for(r, token, namespace, git_ref)
            .await?;
        if response.status().is_success() {
            return self.parse_public_git_ref_target(r, token, response).await;
        }
        Err(classify_non_success_response(response, true).await)
    }

    async fn parse_public_git_ref_target(
        &mut self,
        r: &PackageRef,
        token: &SecretString,
        response: reqwest::Response,
    ) -> Result<String, ContentsError> {
        match parse_git_ref_target(response).await? {
            GitObjectTarget::Commit(sha) => Ok(sha),
            GitObjectTarget::Tag(tag_sha) => {
                self.reserve_public_metadata_request()?;
                let response = self.send_git_tag_request(r, &tag_sha, token).await?;
                if response.status().is_success() {
                    return parse_git_tag_commit(response).await;
                }
                Err(classify_non_success_response(response, true).await)
            }
        }
    }

    async fn resolve_public_commitish(
        &mut self,
        r: &PackageRef,
        commitish: &str,
        token: Option<&SecretString>,
        charge_public_budget: bool,
    ) -> Result<String, ContentsError> {
        if charge_public_budget {
            self.reserve_public_metadata_request()?;
        }
        let response = self
            .send_commit_metadata_request(r, commitish, token)
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify_non_success_response(response, token.is_some()).await);
        }
        let body = response_body(response).await?;
        let parsed: GitCommitResponse = serde_json::from_str(&body).map_err(|_| {
            ContentsError::InvalidBody("github commit response is not valid JSON".to_string())
        })?;
        if is_full_commit_sha(&parsed.sha) {
            Ok(parsed.sha.to_ascii_lowercase())
        } else {
            Err(ContentsError::InvalidBody(
                "github commit response SHA is not a full commit SHA".to_string(),
            ))
        }
    }

    async fn read_anonymous(
        &mut self,
        r: &PackageRef,
        path: &str,
        accept: &'static str,
    ) -> Result<String, ContentsError> {
        if let Some(value) = self.get_cached(
            CacheBucket::PublicMetadata {
                repository_id: None,
            },
            r,
            path,
            accept,
        ) {
            return value;
        }
        if self.anonymous_fallback_budget == 0 {
            return Err(ContentsError::RequiresPublicReadToken {
                attempted_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
                max_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
            });
        }
        let _fetch_guard = self.begin_cached_fetch(
            CacheBucket::PublicMetadata {
                repository_id: None,
            },
            r,
            path,
            accept,
        )?;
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
        self.put_cached(
            CacheBucket::PublicMetadata {
                repository_id: None,
            },
            r,
            path,
            accept,
            result.clone(),
        );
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

    async fn send_repo_metadata_request(
        &self,
        r: &PackageRef,
        token: &SecretString,
    ) -> Result<reqwest::Response, ContentsError> {
        let url = repo_url(&self.api_base, r)?;
        self.http
            .get(url)
            .header(ACCEPT, json_accept_header())
            .header(USER_AGENT, USER_AGENT_VALUE)
            .bearer_auth(token.expose_secret())
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(error = %err, "github repo metadata request transport error");
                ContentsError::Transient("transport error".to_string())
            })
    }

    async fn send_git_ref_request_for(
        &self,
        r: &PackageRef,
        token: &SecretString,
        namespace: &str,
        git_ref: &str,
    ) -> Result<reqwest::Response, ContentsError> {
        let url = git_ref_url(&self.api_base, r, namespace, git_ref)?;
        self.http
            .get(url)
            .header(ACCEPT, json_accept_header())
            .header(USER_AGENT, USER_AGENT_VALUE)
            .bearer_auth(token.expose_secret())
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(error = %err, "github git-ref request transport error");
                ContentsError::Transient("transport error".to_string())
            })
    }

    async fn send_git_tag_request(
        &self,
        r: &PackageRef,
        tag_sha: &str,
        token: &SecretString,
    ) -> Result<reqwest::Response, ContentsError> {
        let url = git_tag_url(&self.api_base, r, tag_sha)?;
        self.http
            .get(url)
            .header(ACCEPT, json_accept_header())
            .header(USER_AGENT, USER_AGENT_VALUE)
            .bearer_auth(token.expose_secret())
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(error = %err, "github git tag request transport error");
                ContentsError::Transient("transport error".to_string())
            })
    }

    async fn send_commit_metadata_request(
        &self,
        r: &PackageRef,
        sha: &str,
        token: Option<&SecretString>,
    ) -> Result<reqwest::Response, ContentsError> {
        let url = commit_url(&self.api_base, r, sha)?;
        let mut request = self
            .http
            .get(url)
            .header(ACCEPT, json_accept_header())
            .header(USER_AGENT, USER_AGENT_VALUE);
        if let Some(token) = token {
            request = request.bearer_auth(token.expose_secret());
        }
        request.send().await.map_err(|err| {
            tracing::warn!(error = %err, "github commit metadata request transport error");
            ContentsError::Transient("transport error".to_string())
        })
    }

    fn reserve_public_metadata_request(&mut self) -> Result<(), ContentsError> {
        if let Some(governor) = &self.public_metadata_governor {
            return governor.reserve();
        }
        if self.public_metadata_request_budget == 0 {
            return Err(ContentsError::Transient(format!(
                "github public package metadata request budget exhausted after {PUBLIC_METADATA_REQUEST_BUDGET_PER_REPO_PASS} reserved public-token requests"
            )));
        }
        self.public_metadata_request_budget -= 1;
        Ok(())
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
            .unwrap_or_else(|| bucket.success_ttl());
        let key = CacheKey::new(bucket, r, path, accept);
        let Some(weight_bytes) = cached_value_weight(&key, &value) else {
            return;
        };
        let value = value.map(Arc::<str>::from);
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        guard.prune_expired(now);
        guard.remove_entry(&key);
        while (guard.entries.len() + guard.public_visibility.len() >= MAX_CACHE_ENTRIES
            || guard.reserved_weight_bytes().saturating_add(weight_bytes) > MAX_CACHE_BYTES)
            && guard.evict_oldest_cache_item()
        {}
        if guard.reserved_weight_bytes().saturating_add(weight_bytes) > MAX_CACHE_BYTES {
            return;
        }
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

    fn get_public_visibility_cached(
        &self,
        repo_key: &RepoKey,
    ) -> Option<Result<PublicRepoProof, ContentsError>> {
        let cache = self.cache.as_ref()?;
        let now = Instant::now();
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        match guard.public_visibility.get(repo_key) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            Some(_) => {
                guard.remove_visibility(repo_key);
                None
            }
            None => None,
        }
    }

    fn put_public_visibility_cached(
        &self,
        repo_key: RepoKey,
        value: Result<PublicRepoProof, ContentsError>,
    ) {
        let Some(cache) = self.cache.as_ref() else {
            return;
        };
        let ttl = value
            .as_ref()
            .err()
            .map(ContentsError::cache_ttl)
            .unwrap_or(PUBLIC_VISIBILITY_NEGATIVE_CACHE_TTL);
        let weight_bytes = visibility_value_weight(&repo_key, &value);
        let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        guard.prune_expired(now);
        guard.remove_visibility(&repo_key);
        while (guard.entries.len() + guard.public_visibility.len() >= MAX_CACHE_ENTRIES
            || guard.reserved_weight_bytes().saturating_add(weight_bytes) > MAX_CACHE_BYTES)
            && guard.evict_oldest_cache_item()
        {}
        if guard.reserved_weight_bytes().saturating_add(weight_bytes) > MAX_CACHE_BYTES {
            return;
        }
        guard.total_weight_bytes = guard.total_weight_bytes.saturating_add(weight_bytes);
        guard.public_visibility.insert(
            repo_key,
            VisibilityEntry {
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
        if guard.in_flight.contains_key(&key) {
            return Err(ContentsError::Transient(
                "github contents request already in flight".to_string(),
            ));
        }
        if guard.in_flight.len() >= MAX_IN_FLIGHT_REQUESTS {
            return Err(ContentsError::Transient(
                "too many github contents requests already in flight".to_string(),
            ));
        }
        let weight_bytes = cache_key_weight(&key);
        let now = Instant::now();
        guard.prune_expired(now);
        while guard.reserved_weight_bytes().saturating_add(weight_bytes) > MAX_CACHE_BYTES
            && guard.evict_oldest_cache_item()
        {}
        if guard.reserved_weight_bytes().saturating_add(weight_bytes) > MAX_CACHE_BYTES {
            return Err(ContentsError::Transient(
                "github contents cache budget is temporarily exhausted".to_string(),
            ));
        }
        guard.in_flight.insert(key.clone(), weight_bytes);
        guard.in_flight_weight_bytes = guard.in_flight_weight_bytes.saturating_add(weight_bytes);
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
        if guard.anonymous.lifetime_used >= ANONYMOUS_REQUESTS_PER_WINDOW {
            return Err(ContentsError::RequiresPublicReadToken {
                attempted_reads: guard.anonymous.lifetime_used,
                max_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
            });
        }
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
            return Err(ContentsError::RequiresPublicReadToken {
                attempted_reads: guard.anonymous.used,
                max_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
            });
        }
        guard.anonymous.used += 1;
        guard.anonymous.lifetime_used += 1;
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
        let candidate = now + Duration::from_secs((*retry_after_secs).max(1));
        guard.anonymous.blocked_until = Some(match guard.anonymous.blocked_until {
            Some(existing) if existing > candidate => existing,
            _ => candidate,
        });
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
        if let Some(weight_bytes) = guard.in_flight.remove(key) {
            guard.in_flight_weight_bytes =
                guard.in_flight_weight_bytes.saturating_sub(weight_bytes);
        }
    }
}

fn cached_value_weight(key: &CacheKey, value: &Result<String, ContentsError>) -> Option<usize> {
    let key_weight = cache_key_weight(key);
    match value {
        Ok(body) if body.len() <= MAX_CACHE_ENTRY_BYTES => {
            Some(key_weight.saturating_add(body.len()))
        }
        Ok(_) => None,
        Err(error) => Some(
            key_weight
                .saturating_add(ERROR_CACHE_ENTRY_BYTES)
                .saturating_add(error.to_string().len()),
        ),
    }
}

fn visibility_value_weight(key: &RepoKey, value: &Result<PublicRepoProof, ContentsError>) -> usize {
    let base = CACHE_ENTRY_OVERHEAD_BYTES
        .saturating_add(key.owner.len())
        .saturating_add(key.repo.len());
    match value {
        Ok(proof) => base.saturating_add(std::mem::size_of_val(&proof.repository_id)),
        Err(error) => base
            .saturating_add(ERROR_CACHE_ENTRY_BYTES)
            .saturating_add(error.to_string().len()),
    }
}

fn cache_key_weight(key: &CacheKey) -> usize {
    let bucket_weight = match &key.bucket {
        CacheBucket::PublicMetadata { repository_id } => std::mem::size_of_val(repository_id),
        CacheBucket::Authenticated(scope) => scope.owner.len().saturating_add(scope.repo.len()),
    };
    CACHE_ENTRY_OVERHEAD_BYTES
        .saturating_add(bucket_weight)
        .saturating_add(key.owner.len())
        .saturating_add(key.repo.len())
        .saturating_add(key.git_ref.len())
        .saturating_add(key.path.len())
        .saturating_add(key.accept.len())
}

fn parse_public_visibility_proof(body: String) -> Result<PublicRepoProof, ContentsError> {
    let metadata: RepoMetadataResponse = serde_json::from_str(&body).map_err(|_| {
        ContentsError::InvalidBody("github repo metadata is not valid JSON".to_string())
    })?;
    let repository_id = metadata.id.ok_or_else(|| {
        ContentsError::InvalidBody("github repo metadata is missing the id field".to_string())
    })?;
    match metadata.visibility.as_deref() {
        Some("public") => Ok(PublicRepoProof { repository_id }),
        Some("private" | "internal") => Err(ContentsError::AccessDenied),
        Some(other) => Err(ContentsError::InvalidBody(format!(
            "github repo visibility {other:?} is not accepted for public metadata"
        ))),
        None => Err(ContentsError::InvalidBody(
            "github repo metadata is missing the visibility field".to_string(),
        )),
    }
}

enum GitObjectTarget {
    Commit(String),
    Tag(String),
}

enum PublicRefLookup {
    Branch(String),
    Tag(String),
    BranchOrTag(String),
}

fn public_ref_lookup(git_ref: &str) -> Result<PublicRefLookup, ContentsError> {
    if let Some(branch) = git_ref.strip_prefix("refs/heads/") {
        if branch.is_empty() {
            return Err(ContentsError::InvalidBody(
                "github ref namespace refs/heads/ requires a branch name".to_string(),
            ));
        }
        return Ok(PublicRefLookup::Branch(branch.to_string()));
    }
    if let Some(tag) = git_ref.strip_prefix("refs/tags/") {
        if tag.is_empty() {
            return Err(ContentsError::InvalidBody(
                "github ref namespace refs/tags/ requires a tag name".to_string(),
            ));
        }
        return Ok(PublicRefLookup::Tag(tag.to_string()));
    }
    if git_ref.starts_with("refs/") {
        return Err(ContentsError::InvalidBody(
            "github ref namespace must be refs/heads/ or refs/tags/".to_string(),
        ));
    }
    Ok(PublicRefLookup::BranchOrTag(git_ref.to_string()))
}

fn is_hex_commit_prefix(value: &str) -> bool {
    (7..=40).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn post_verification_error(error: ContentsError) -> ContentsError {
    match error {
        ContentsError::RateLimited { .. } => error,
        other => ContentsError::VerificationRace(other.to_string()),
    }
}

async fn parse_git_ref_target(
    response: reqwest::Response,
) -> Result<GitObjectTarget, ContentsError> {
    let body = response_body(response).await?;
    let parsed: GitReferenceResponse = serde_json::from_str(&body).map_err(|_| {
        ContentsError::InvalidBody("github git ref response is not valid JSON".to_string())
    })?;
    if !is_full_commit_sha(&parsed.object.sha) {
        return Err(ContentsError::InvalidBody(
            "github git ref response object SHA is not a full SHA".to_string(),
        ));
    }
    let sha = parsed.object.sha.to_ascii_lowercase();
    match parsed.object.kind.as_str() {
        "commit" => Ok(GitObjectTarget::Commit(sha)),
        "tag" => Ok(GitObjectTarget::Tag(sha)),
        _ => Err(ContentsError::InvalidBody(format!(
            "github git ref resolved to unsupported object type {:?}",
            parsed.object.kind
        ))),
    }
}

async fn parse_git_tag_commit(response: reqwest::Response) -> Result<String, ContentsError> {
    let body = response_body(response).await?;
    let parsed: GitReferenceResponse = serde_json::from_str(&body).map_err(|_| {
        ContentsError::InvalidBody("github git tag response is not valid JSON".to_string())
    })?;
    if parsed.object.kind != "commit" {
        return Err(ContentsError::InvalidBody(format!(
            "github git tag resolved to unsupported object type {:?}",
            parsed.object.kind
        )));
    }
    if !is_full_commit_sha(&parsed.object.sha) {
        return Err(ContentsError::InvalidBody(
            "github git tag response object SHA is not a full commit SHA".to_string(),
        ));
    }
    Ok(parsed.object.sha.to_ascii_lowercase())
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
    if path.len() > MAX_CONTENTS_PATH_BYTES {
        return Err(ContentsError::InvalidBody(format!(
            "unsafe contents path: must be at most {MAX_CONTENTS_PATH_BYTES} bytes"
        )));
    }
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

fn validate_ref_for_contents(r: &PackageRef, path: &str) -> Result<(), ContentsError> {
    validate_github_repo_segment(&r.owner).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents owner segment: {reason}"))
    })?;
    validate_github_repo_segment(&r.repo).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents repo segment: {reason}"))
    })?;
    if r.git_ref.is_empty() {
        return Err(ContentsError::InvalidBody(
            "unsafe contents git ref: must not be empty".to_string(),
        ));
    }
    if r.git_ref.len() > MAX_PACKAGE_GIT_REF_BYTES {
        return Err(ContentsError::InvalidBody(format!(
            "unsafe contents git ref: must be at most {MAX_PACKAGE_GIT_REF_BYTES} bytes"
        )));
    }
    if r.git_ref.split('/').any(|segment| segment == "..") {
        return Err(ContentsError::InvalidBody(
            "unsafe contents git ref: must not contain a `..` path segment".to_string(),
        ));
    }
    if !r
        .git_ref
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'/'))
    {
        return Err(ContentsError::InvalidBody(
            "unsafe contents git ref: must match ^[A-Za-z0-9_./-]+$".to_string(),
        ));
    }
    validate_contents_path(path)?;
    Ok(())
}

fn validate_git_ref_name(git_ref: &str) -> Result<(), ContentsError> {
    if git_ref.is_empty() {
        return Err(ContentsError::InvalidBody(
            "unsafe github ref name: must not be empty".to_string(),
        ));
    }
    if git_ref.len() > MAX_PACKAGE_GIT_REF_BYTES {
        return Err(ContentsError::InvalidBody(format!(
            "unsafe github ref name: must be at most {MAX_PACKAGE_GIT_REF_BYTES} bytes"
        )));
    }
    if git_ref.split('/').any(|segment| segment == "..") {
        return Err(ContentsError::InvalidBody(
            "unsafe github ref name: must not contain a `..` path segment".to_string(),
        ));
    }
    if !git_ref
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'/' | b'-'))
    {
        return Err(ContentsError::InvalidBody(
            "unsafe github ref name: must match ^[A-Za-z0-9_./-]+$".to_string(),
        ));
    }
    Ok(())
}

fn repo_url(api_base: &str, r: &PackageRef) -> Result<Url, ContentsError> {
    validate_github_repo_segment(&r.owner).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents owner segment: {reason}"))
    })?;
    validate_github_repo_segment(&r.repo).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents repo segment: {reason}"))
    })?;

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
    }
    Ok(url)
}

fn git_ref_url(
    api_base: &str,
    r: &PackageRef,
    namespace: &str,
    git_ref: &str,
) -> Result<Url, ContentsError> {
    validate_ref_for_contents(r, &r.path)?;
    validate_git_ref_name(git_ref)?;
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
        segments.push("git");
        segments.push("ref");
        segments.push(namespace);
        for segment in git_ref.split('/') {
            segments.push(segment);
        }
    }
    Ok(url)
}

fn git_tag_url(api_base: &str, r: &PackageRef, tag_sha: &str) -> Result<Url, ContentsError> {
    validate_ref_for_contents(r, &r.path)?;
    if !is_full_commit_sha(tag_sha) {
        return Err(ContentsError::InvalidBody(
            "github git tag object SHA is not a full SHA".to_string(),
        ));
    }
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
        segments.push("git");
        segments.push("tags");
        segments.push(tag_sha);
    }
    Ok(url)
}

fn commit_url(api_base: &str, r: &PackageRef, commitish: &str) -> Result<Url, ContentsError> {
    validate_github_repo_segment(&r.owner).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents owner segment: {reason}"))
    })?;
    validate_github_repo_segment(&r.repo).map_err(|reason| {
        ContentsError::InvalidBody(format!("unsafe contents repo segment: {reason}"))
    })?;
    if !is_hex_commit_prefix(commitish) {
        return Err(ContentsError::InvalidBody(
            "github commit ref is not a 7-40 byte hex SHA".to_string(),
        ));
    }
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
        segments.push("commits");
        segments.push(commitish);
    }
    Ok(url)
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
        if length > MAX_BODY_BYTES as u64 {
            return Err(ContentsError::InvalidBody(format!(
                "body exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
    }
    let bytes = response_bytes_limited(response, MAX_BODY_BYTES).await?;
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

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

    fn commit_sha() -> &'static str {
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }

    fn tag_sha() -> &'static str {
        "dddddddddddddddddddddddddddddddddddddddd"
    }

    struct SequentialGitRefResponder {
        calls: Arc<AtomicUsize>,
        first: &'static str,
        second: &'static str,
    }

    impl Respond for SequentialGitRefResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let sha = if call == 0 { self.first } else { self.second };
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": sha,
                    "type": "commit"
                }
            }))
        }
    }

    struct SequentialRepoVisibilityResponder {
        calls: Arc<AtomicUsize>,
    }

    impl Respond for SequentialRepoVisibilityResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": 3002,
                    "visibility": "public"
                }))
            } else {
                ResponseTemplate::new(404)
            }
        }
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
        )
        .with_public_metadata_request_budget(0);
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
    async fn public_read_token_requires_public_visibility_before_contents() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "private-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/private-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/private-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 1001,
                "visibility": "private",
                "private": true
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/private-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("private-body"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        let public = SecretString::from("github_public_read".to_string());
        let mut first = GitHubContentsReader::new(
            &client,
            &server.uri(),
            Some(&token),
            Some(("acme", "site")),
            Some(cache.clone()),
        )
        .with_public_read_token(Some(&public));
        let err = first
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("private repo visibility fails closed");
        assert_eq!(err, ContentsError::AccessDenied);

        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/private-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let mut second = GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache));
        let err = second
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("private body was not seeded into the public metadata cache");
        assert_eq!(err, ContentsError::NotFound);
    }

    #[tokio::test]
    async fn public_read_token_missing_visibility_fails_closed() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 1002
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public));
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("missing visibility field fails closed");
        assert!(matches!(err, ContentsError::InvalidBody(_)));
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
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 1003,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/heads/main"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": commit_sha(),
                    "type": "commit"
                }
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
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
    async fn public_read_visibility_proof_does_not_authorize_new_paths() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let first_ref = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        let second_ref = pkg("acme", "public-pkgs", "main", "packages/b/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 1004,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/heads/main"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": commit_sha(),
                    "type": "commit"
                }
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("public-body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut first =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()))
                .with_public_read_token(Some(&public));
        assert_eq!(
            first
                .read_raw(&first_ref, &first_ref.path, raw_accept_header())
                .await
                .unwrap(),
            "public-body"
        );

        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read_private"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 1004,
                "visibility": "private"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/b/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer github_public_read_private"))
            .respond_with(ResponseTemplate::new(200).set_body_string("private-body"))
            .expect(0)
            .mount(&server)
            .await;

        let private_public = SecretString::from("github_public_read_private".to_string());
        let mut second = GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache))
            .with_public_read_token(Some(&private_public));
        let err = second
            .read_raw(&second_ref, &second_ref.path, raw_accept_header())
            .await
            .expect_err("path A visibility proof must not authorize path B");
        assert_eq!(err, ContentsError::AccessDenied);
    }

    #[tokio::test]
    async fn public_read_cache_is_bound_to_resolved_commit() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        let c0 = commit_sha();
        let c1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for (token, sha, body) in [
            ("github_public_read_c0", c0, "body-c0"),
            ("github_public_read_c1", c1, "body-c1"),
        ] {
            Mock::given(method("GET"))
                .and(path("/repos/acme/public-pkgs"))
                .and(header("authorization", format!("Bearer {token}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": 2001,
                    "visibility": "public"
                })))
                .expect(2)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/repos/acme/public-pkgs/git/ref/heads/main"))
                .and(header("authorization", format!("Bearer {token}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "object": {
                        "sha": sha,
                        "type": "commit"
                    }
                })))
                .expect(2)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(
                    "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
                ))
                .and(query_param("ref", sha))
                .and(header("authorization", format!("Bearer {token}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", c0))
            .and(header("authorization", "Bearer github_public_read_c1"))
            .respond_with(ResponseTemplate::new(200).set_body_string("stale-body"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public_c0 = SecretString::from("github_public_read_c0".to_string());
        let mut first =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()))
                .with_public_read_token(Some(&public_c0));
        assert_eq!(
            first
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "body-c0"
        );

        let public_c1 = SecretString::from("github_public_read_c1".to_string());
        let mut second = GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache))
            .with_public_read_token(Some(&public_c1));
        assert_eq!(
            second
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "body-c1"
        );
    }

    #[tokio::test]
    async fn public_read_ref_change_between_pre_and_post_does_not_cache_body() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        let c0 = commit_sha();
        let c_secret = "cccccccccccccccccccccccccccccccccccccccc";
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 3001,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;

        let ref_calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/heads/main"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(SequentialGitRefResponder {
                calls: ref_calls,
                first: c0,
                second: c_secret,
            })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", c0))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body-c0"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", c_secret))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("private-body"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()))
                .with_public_read_token(Some(&public));
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("mutable ref changed between pre and post checks");
        assert!(matches!(err, ContentsError::VerificationRace(_)));

        let guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        assert!(
            guard
                .entries
                .values()
                .all(|entry| !matches!(&entry.value, Ok(body) if body.as_ref() == "body-c0")),
            "body read under an unstable ref must not be cached"
        );
    }

    #[tokio::test]
    async fn public_read_non_success_contents_waits_for_post_proof_before_cache() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        let c0 = commit_sha();
        let c1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 3003,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;

        let ref_calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/heads/main"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(SequentialGitRefResponder {
                calls: ref_calls,
                first: c0,
                second: c1,
            })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", c0))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()))
                .with_public_read_token(Some(&public));
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("non-success contents read must still converge after post-proof");
        assert!(matches!(err, ContentsError::VerificationRace(_)));

        let guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        assert!(
            guard.entries.is_empty(),
            "non-success contents result under an unstable ref must not be cached"
        );
    }

    #[tokio::test]
    async fn public_read_post_repo_failure_is_deferred_and_does_not_cache_body() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        let repo_calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(SequentialRepoVisibilityResponder { calls: repo_calls })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/heads/main"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": commit_sha(),
                    "type": "commit"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body-before-race"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()))
                .with_public_read_token(Some(&public));
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("post repo proof failed after body read");
        assert!(matches!(err, ContentsError::VerificationRace(_)));
        assert!(err.is_deferred());

        let guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
        assert!(
            guard.entries.values().all(
                |entry| !matches!(&entry.value, Ok(body) if body.as_ref() == "body-before-race")
            ),
            "body read under a failed post repo proof must not be cached"
        );
    }

    #[tokio::test]
    async fn public_read_token_resolves_annotated_tags_to_commits() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", "v1.2.3", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 4001,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/heads/v1.2.3"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(404))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/tags/v1.2.3"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": tag_sha(),
                    "type": "tag"
                }
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/public-pkgs/git/tags/{}",
                tag_sha()
            )))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": commit_sha(),
                    "type": "commit"
                }
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("tag-body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public));
        assert_eq!(
            reader
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "tag-body"
        );
    }

    #[tokio::test]
    async fn public_read_token_honors_refs_tags_prefix() {
        let server = MockServer::start().await;
        let r = pkg(
            "acme",
            "public-pkgs",
            "refs/tags/v1.2.3",
            "packages/a/fkst.toml",
        );
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 4003,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/git/ref/heads/refs/tags/v1.2.3",
            ))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("wrong"))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs/git/ref/tags/v1.2.3"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": {
                    "sha": commit_sha(),
                    "type": "commit"
                }
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("prefixed-tag-body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public));
        assert_eq!(
            reader
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "prefixed-tag-body"
        );
    }

    #[tokio::test]
    async fn public_read_short_sha_resolves_to_full_public_commit() {
        let server = MockServer::start().await;
        let short = &commit_sha()[..12];
        let r = pkg("acme", "public-pkgs", short, "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 4004,
                "visibility": "public"
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/repos/acme/public-pkgs/commits/{short}")))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sha": commit_sha()
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("short-sha-body"))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public));
        assert_eq!(
            reader
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            "short-sha-body"
        );
    }

    #[tokio::test]
    async fn public_read_full_sha_requires_public_token_commit_proof() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", commit_sha(), "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 4002,
                "visibility": "public"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/public-pkgs/commits/{}",
                commit_sha()
            )))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/public-pkgs/commits/{}",
                commit_sha()
            )))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sha": commit_sha()
            })))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .and(query_param("ref", commit_sha()))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_string("token-only-body"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public));
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("token-only SHA objects are not public metadata");
        assert_eq!(err, ContentsError::NotFound);
    }

    #[tokio::test]
    async fn scoped_short_sha_runtime_ref_resolves_with_scoped_token() {
        let server = MockServer::start().await;
        let short = &commit_sha()[..12];
        let r = pkg("acme", "site", short, "packages/a");
        Mock::given(method("GET"))
            .and(path(format!("/repos/acme/site/commits/{short}")))
            .and(header("authorization", "Bearer ghs_contents_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sha": commit_sha()
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/repos/acme/site/commits/{short}")))
            .and(|request: &Request| !request.headers.contains_key(AUTHORIZATION.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            })))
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

        let resolved = reader
            .resolve_runtime_package_ref(&r)
            .await
            .expect("scoped short SHA resolves before runtime");

        assert_eq!(resolved.git_ref, commit_sha());
    }

    #[tokio::test]
    async fn public_read_token_commit_proof_auth_failure_is_deferred() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", commit_sha(), "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .and(path("/repos/acme/public-pkgs"))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 4005,
                "visibility": "public"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/public-pkgs/commits/{}",
                commit_sha()
            )))
            .and(header("authorization", "Bearer github_public_read"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/a/fkst.toml",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("should-not-read"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public));
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("public-token auth failures are deployment/transient, not author invalid");

        assert_eq!(err, ContentsError::AuthUnavailable);
        assert!(err.is_deferred());
    }

    #[tokio::test]
    async fn explicit_prefixed_hex_refs_keep_branch_or_tag_semantics_for_runtime() {
        let server = MockServer::start().await;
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

        for git_ref in [
            format!("refs/heads/{}", commit_sha()),
            format!("refs/tags/{}", commit_sha()),
        ] {
            let r = pkg("acme", "site", &git_ref, "packages/a");
            let resolved = reader
                .resolve_runtime_package_ref(&r)
                .await
                .expect("explicit ref namespace is runtime cloneable");
            assert_eq!(resolved.git_ref, git_ref);
        }
    }

    #[tokio::test]
    async fn public_metadata_request_budget_exhausts_before_http() {
        let server = MockServer::start().await;
        let r = pkg("acme", "public-pkgs", "main", "packages/a/fkst.toml");
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("should-not-read"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let public = SecretString::from("github_public_read".to_string());
        let mut reader = GitHubContentsReader::new(&client, &server.uri(), None, None, None)
            .with_public_read_token(Some(&public))
            .with_public_metadata_request_budget(0);
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("budget is checked before public-token HTTP");
        assert!(matches!(err, ContentsError::Transient(_)));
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
    async fn anonymous_gate_requires_public_read_token_after_single_window() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        Mock::given(method("GET"))
            .and(query_param("ref", "main"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body"))
            .expect(ANONYMOUS_REQUESTS_PER_WINDOW as u64)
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
            .expect_err("anonymous metadata has an explicit single-window support limit");
        assert!(matches!(
            err,
            ContentsError::RequiresPublicReadToken {
                attempted_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
                max_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
            }
        ));

        {
            let mut guard = cache.0.lock().unwrap_or_else(|poison| poison.into_inner());
            guard.anonymous.window_start = Instant::now() - ANONYMOUS_RATE_LIMIT_WINDOW;
            guard.anonymous.blocked_until = None;
        }

        let rollover = pkg(
            "acme",
            "public-pkgs",
            "main",
            "packages/rate-window-rollover/fkst.toml",
        );
        let mut reader =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()));
        let err = reader
            .read_raw(&rollover, &rollover.path, raw_accept_header())
            .await
            .expect_err("anonymous metadata must not keep converging across rate windows");
        assert!(matches!(
            err,
            ContentsError::RequiresPublicReadToken {
                attempted_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
                max_reads: ANONYMOUS_REQUESTS_PER_WINDOW,
            }
        ));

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
                CacheBucket::PublicMetadata {
                    repository_id: None,
                },
                &r,
                &r.path,
                raw_accept_header(),
                Ok(payload.clone()),
            );
        }

        let oversized = pkg("acme", "public-pkgs", "main", "packages/huge/fkst.toml");
        reader.put_cached(
            CacheBucket::PublicMetadata {
                repository_id: None,
            },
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
                CacheBucket::PublicMetadata {
                    repository_id: None,
                },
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
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; MAX_BODY_BYTES + 1]))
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
    async fn max_size_success_body_is_admitted_to_public_cache() {
        let server = MockServer::start().await;
        let cache = new_github_contents_cache();
        let r = pkg("acme", "public-pkgs", "main", "packages/max/fkst.toml");
        let body = "x".repeat(MAX_BODY_BYTES);
        Mock::given(method("GET"))
            .and(path(
                "/repos/acme/public-pkgs/contents/packages/max/fkst.toml",
            ))
            .and(query_param("ref", "main"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let mut first =
            GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache.clone()));
        assert_eq!(
            first
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            body
        );

        let mut second = GitHubContentsReader::new(&client, &server.uri(), None, None, Some(cache));
        assert_eq!(
            second
                .read_raw(&r, &r.path, raw_accept_header())
                .await
                .unwrap(),
            body,
            "every body accepted by the reader must be admitted to cache"
        );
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
    async fn long_ref_or_contents_path_is_rejected_before_http() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("should-not-read"))
            .expect(0)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let token = tok();
        let long_ref = "r".repeat(MAX_PACKAGE_GIT_REF_BYTES + 1);
        let r = pkg("acme", "site", &long_ref, "packages/a/fkst.toml");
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
            .expect_err("long git ref fails closed");
        assert!(matches!(err, ContentsError::InvalidBody(_)));

        let long_path = "p".repeat(MAX_CONTENTS_PATH_BYTES + 1);
        let r = pkg("acme", "site", "main", &long_path);
        let err = reader
            .read_raw(&r, &r.path, raw_accept_header())
            .await
            .expect_err("long contents path fails closed");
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

    #[test]
    fn public_metadata_admission_rejects_over_budget_before_http() {
        assert!(validate_public_metadata_repo_pass_budget(
            MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS,
            true
        )
        .is_ok());
        let err = validate_public_metadata_repo_pass_budget(
            MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS + 1,
            true,
        )
        .expect_err("over-budget public metadata graph must be rejected up front");
        assert!(err.contains(&MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS.to_string()));
        assert!(validate_public_metadata_repo_pass_budget(
            MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS + 1,
            false
        )
        .is_ok());
    }

    #[test]
    fn target_repo_metadata_refs_do_not_consume_public_admission() {
        let refs: Vec<_> = (0..4)
            .map(|i| {
                pkg(
                    "Acme",
                    "Site",
                    "main",
                    &format!("packages/workflow-{i}/fkst.toml"),
                )
            })
            .collect();
        let public_nodes = count_out_of_scope_metadata_refs(refs.iter(), "acme", "site");
        assert_eq!(public_nodes, 0);
        assert!(validate_public_metadata_repo_pass_budget(public_nodes, true).is_ok());
    }

    #[test]
    fn public_metadata_admission_counts_root_and_transitive_refs_together() {
        let root_refs: Vec<_> = (0..MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS)
            .map(|i| {
                pkg(
                    "acme",
                    "public-manifests",
                    "main",
                    &format!("manifests/root-{i}.json"),
                )
            })
            .collect();
        let transitive_refs = [pkg(
            "acme",
            "public-pkgs",
            "main",
            "packages/transitive/fkst.toml",
        )];

        let root_nodes = count_out_of_scope_metadata_refs(root_refs.iter(), "acme", "site");
        let transitive_nodes =
            count_out_of_scope_metadata_refs(transitive_refs.iter(), "acme", "site");
        assert!(validate_public_metadata_repo_pass_budget(root_nodes, true).is_ok());
        assert!(validate_public_metadata_repo_pass_budget(transitive_nodes, true).is_ok());

        let aggregate_nodes = count_out_of_scope_metadata_refs(
            root_refs.iter().chain(transitive_refs.iter()),
            "acme",
            "site",
        );
        assert_eq!(aggregate_nodes, MAX_PUBLIC_METADATA_NODES_PER_REPO_PASS + 1);
        assert!(validate_public_metadata_repo_pass_budget(aggregate_nodes, true).is_err());
    }

    #[test]
    fn public_metadata_governor_shares_one_request_budget() {
        let governor = PublicMetadataGovernor::new(1);
        assert!(governor.reserve().is_ok());
        assert!(matches!(
            governor.reserve(),
            Err(ContentsError::RateLimited { .. })
        ));
    }
}
