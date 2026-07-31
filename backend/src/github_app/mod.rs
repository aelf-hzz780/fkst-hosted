//! GitHub App installation-token service: `token_for_repo` with caching,
//! expiry buffering, and typed "not installed" errors carrying an install URL.
//!
//! The module mints short-lived, repo-scoped GitHub installation tokens on
//! demand. Tokens are cached per `(repo, permissions)` pair and re-minted
//! 5 minutes before expiry — so a cache hit may legally carry as little as
//! `EXPIRY_BUFFER` of life. That is fine for the reconciler's own millisecond
//! read calls and wrong for anything handed to a long-lived consumer, which is
//! why every SESSION-bound mint goes through the `_forced` variant (#3410).
//! Installation IDs are cached in memory only (#141):
//! the durable installation store was removed, so resolution is stateless —
//! cache hit -> on-demand `GET …/installation` probe -> cache. Each cache entry
//! carries a jittered ~15-minute expiry (`INSTALLATION_TTL_BASE` ± up to
//! `INSTALLATION_TTL_JITTER`) so a worker fleet does not re-probe in lockstep.
//!
//! Cache lock discipline: locks are held for map access only; minting happens
//! outside the lock (rare duplicate mints accepted over lock contention).
//!
//! `InstallationGone` invalidates BOTH caches and makes one transparent
//! re-resolve attempt before surfacing — this is the self-correct path that
//! makes the stateless model safe (a stale mapping is repaired at the next mint).

pub mod api;
pub mod config;
pub mod contents;
pub mod jwt;
pub mod listing;
mod template_install;
pub mod templates;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use rand::Rng;
use regex::Regex;
use secrecy::SecretString;

use api::{GithubApi, HttpGithubApi, InstallationTokenRequest};
use jwt::{build_encoding_key, mint_app_jwt};

/// Re-export config for downstream use (main.rs, error.rs).
pub use config::GithubAppConfig;

/// Re-export API types for downstream consumers.
pub use api::{
    InstallationId, InstallationToken, PullFileMeta, PullRequestSummary, TokenPermissions,
};

/// Re-export the Contents READ helper types (#179): the `get_contents` result
/// shapes + the injectable `ContentsReader` abstraction the pre-flight uses.
pub use contents::{ContentsEntry, ContentsListing, ContentsReader};

/// Re-export the Model B listing transport (#359 PR1): the injectable
/// `GithubListing` abstraction + its HTTP impl and result shapes the reconciler
/// enumerates work with.
pub use listing::{
    GithubListing, HttpGithubListing, InstallationSummary, IssueMetadata, IssueSummary,
};

/// Re-export the issue-template reconcile surface: the compile-time version
/// constant, the injectable `IssueTemplateGithub` abstraction its ensure uses,
/// and the install outcome (merged vs pending-PR) the ensure gates on.
pub use templates::{IssueTemplateGithub, TemplateInstallOutcome, FKST_ISSUE_TEMPLATES_VERSION};

// `InstallationProbe` is defined in this module; it is `pub` already and needs
// no re-export.

/// Buffer before token expiry at which we re-mint (5 minutes).
const EXPIRY_BUFFER: Duration = Duration::from_secs(300);

/// Base TTL for an in-memory installation-cache entry (15 minutes). With the
/// durable installation store removed (#141), each entry is a cheap optimisation
/// over the on-demand `GET …/installation` probe, so the window is deliberately
/// short: a stale mapping self-corrects at the next mint (the `InstallationGone`
/// backstop), and a shorter window bounds how long a removed install lingers.
const INSTALLATION_TTL_BASE: Duration = Duration::from_secs(900);

/// Per-entry jitter added on top of [`INSTALLATION_TTL_BASE`] (0..=5 minutes).
///
/// why: a fleet of N stateless workers that all cold-probe the same repo would
/// otherwise expire and re-probe in lockstep, synchronising an N-wide stampede
/// against the shared 5000/hr GitHub REST budget every TTL window. Spreading the
/// expiry uniformly over a ±5-minute window de-synchronises the refresh so the
/// re-probes smear across the window instead of bunching at one instant.
const INSTALLATION_TTL_JITTER: Duration = Duration::from_secs(300);

/// Sample a uniform random jitter `Duration` in `0..=INSTALLATION_TTL_JITTER`.
/// Added to [`INSTALLATION_TTL_BASE`] when computing a cache entry's `expires_at`
/// so per-entry expiries de-synchronise across the worker fleet (see the const
/// docs above). The inclusive upper bound is intentional: an entry may live for
/// the full base + max-jitter window.
fn rand_jitter() -> Duration {
    let jitter_secs = INSTALLATION_TTL_JITTER.as_secs();
    Duration::from_secs(rand::thread_rng().gen_range(0..=jitter_secs))
}

/// Regex for validating `owner/repo` format.
static REPO_REF_RE: once_cell::sync::Lazy<Regex> = once_cell::sync::Lazy::new(|| {
    Regex::new(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$").expect("valid regex")
});

fn canonical_repository_scope(
    owner_repo: &str,
    additional_repositories: &[String],
) -> Result<Vec<String>, GithubAppError> {
    let mut repositories = Vec::with_capacity(additional_repositories.len() + 1);
    for repository in std::iter::once(owner_repo).chain(
        additional_repositories
            .iter()
            .map(std::string::String::as_str),
    ) {
        if !REPO_REF_RE.is_match(repository) {
            return Err(GithubAppError::InvalidRepoRef);
        }
        if !repositories
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(repository))
        {
            repositories.push(repository.to_string());
        }
    }
    // Keep the lifecycle repository first for byte-compatible one-repo requests;
    // sort only the additional scope so equivalent policies share one cache key.
    repositories[1..].sort_by_key(|repository| repository.to_ascii_lowercase());
    Ok(repositories)
}

/// GitHub App errors, mapped by `error.rs` to HTTP status codes.
#[derive(Clone, thiserror::Error)]
pub enum GithubAppError {
    #[error("github app not installed on {owner_repo}")]
    NotInstalled {
        owner_repo: String,
        install_url: Option<String>,
    },
    #[error("github app installation vanished for {owner_repo}")]
    InstallationGone { owner_repo: String },
    #[error("cross-repository token scope spans multiple github app installations")]
    InstallationMismatch { repositories: Vec<String> },
    #[error("github contents path not found: {owner_repo}/{path}")]
    NotFound { owner_repo: String, path: String },
    #[error("github app auth failed (key or app id rejected)")]
    AppAuth,
    #[error("github rate limited; reset in {0}s")]
    RateLimited(u64),
    #[error("github token request rejected")]
    TokenRequestRejected(String),
    #[error("invalid github app private key")]
    InvalidKey,
    #[error("invalid repository reference")]
    InvalidRepoRef,
    #[error("git ref already exists")]
    RefExists,
    #[error("blob exceeds the maximum previewable size")]
    BlobTooLarge,
    #[error("github listing capacity exceeded: {0}")]
    CapacityExceeded(String),
    #[error("github http error")]
    Http(String),
}

impl std::fmt::Debug for GithubAppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled {
                owner_repo,
                install_url,
            } => f
                .debug_struct("NotInstalled")
                .field("owner_repo", owner_repo)
                .field("install_url", install_url)
                .finish(),
            Self::InstallationGone { owner_repo } => f
                .debug_struct("InstallationGone")
                .field("owner_repo", owner_repo)
                .finish(),
            Self::InstallationMismatch { repositories } => f
                .debug_struct("InstallationMismatch")
                .field("repositories", repositories)
                .finish(),
            Self::NotFound { owner_repo, path } => f
                .debug_struct("NotFound")
                .field("owner_repo", owner_repo)
                .field("path", path)
                .finish(),
            Self::AppAuth => write!(f, "AppAuth"),
            Self::RateLimited(secs) => f.debug_tuple("RateLimited").field(secs).finish(),
            // Deliberately redact the detail from Debug: it may contain
            // GitHub error messages with token-like strings.
            Self::TokenRequestRejected(_) => write!(f, "TokenRequestRejected(<redacted>)"),
            Self::InvalidKey => write!(f, "InvalidKey"),
            Self::InvalidRepoRef => write!(f, "InvalidRepoRef"),
            Self::RefExists => write!(f, "RefExists"),
            Self::BlobTooLarge => write!(f, "BlobTooLarge"),
            Self::CapacityExceeded(_) => write!(f, "CapacityExceeded(<redacted>)"),
            // Redact the HTTP context from Debug as well: it may contain
            // response bodies with sensitive data.
            Self::Http(_) => write!(f, "Http(<redacted>)"),
        }
    }
}

/// Outcome of [`GithubAppTokens::probe_installation`] (issue #108): the App's
/// install state for a repo, used to drive the new-repo install hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallationProbe {
    /// A token minted: installed and granted the needed permissions.
    Installed,
    /// No installation covers the repo; the user must install the App.
    NotInstalled { install_url: Option<String> },
    /// An installation exists but a requested permission is not granted (the
    /// mint 422s) — the owner must re-approve the install for the added
    /// Repository permission.
    AwaitingApproval,
}

/// Default token permissions for the general reconcile/read/comment mints
/// (`token_for_repo(repo, None)`): write to `contents` (issue-template PR files,
/// reading package refs), `issues` (trigger/work-issue comments, labels, seed
/// issues), and `pull_requests` (list/merge the App bot's PRs).
///
/// It deliberately withholds `administration`. The pre-Model-B design (issue
/// #110) requested `administration: write` to give sessions an admin-equivalent
/// role, but Model B (#359) moved the session pod to least-privilege
/// [`session_permissions`], auto-merge and issue-templates got their own
/// no-admin presets, and repo creation runs on the *user's* token — so no
/// App-token operation performs a repo-administration action. Leaving
/// `administration` in the default forced every unscoped mint to require an
/// admin grant the App is documented NOT to hold (deployment guide §14.3: "no
/// Administration"), 422-ing the whole reconcile on a correctly least-privilege
/// install.
///
/// The mint can only request a subset of what the GitHub App was granted; the
/// App must declare these as Read & write Repository permissions or the mint
/// returns 422 (see `docs/github-app.md`). `metadata` is omitted because
/// installation tokens always include `metadata: read` implicitly.
pub fn default_permissions() -> TokenPermissions {
    TokenPermissions {
        contents: Some("write".to_string()),
        pull_requests: Some("write".to_string()),
        issues: Some("write".to_string()),
        administration: None,
        metadata: None,
    }
}

/// Least-privilege permissions for the SESSION POD's installation token
/// (Model B, issue #359). The pod needs to push commits (`contents`), manage the
/// driving issue and its labels (`issues`), and open pull requests
/// (`pull_requests`) — but it must NOT administer the repo, so it withholds
/// `administration`. (Post-Model-B this matches [`default_permissions`]; the two
/// are kept distinct because the session token is the longer-lived per-pod one
/// and its scope is asserted independently.) `metadata` is omitted because
/// installation tokens always include `metadata: read` implicitly.
pub fn session_permissions() -> TokenPermissions {
    TokenPermissions {
        contents: Some("write".to_string()),
        issues: Some("write".to_string()),
        pull_requests: Some("write".to_string()),
        administration: None,
        metadata: None,
    }
}

/// Least-privilege permissions for the issue-template reconcile PR: `contents:
/// write` (write the template files + create the branch) and `pull_requests:
/// write` (open + merge the PR) ONLY. It deliberately withholds `administration`
/// (and `issues`), so the mint does NOT require the admin grant
/// [`default_permissions`] needs — otherwise a repo that never granted
/// `administration` would 422 on this mint and never receive its templates.
/// `metadata` is omitted because installation tokens always include
/// `metadata: read` implicitly.
pub fn issue_templates_permissions() -> TokenPermissions {
    TokenPermissions {
        contents: Some("write".to_string()),
        pull_requests: Some("write".to_string()),
        issues: None,
        administration: None,
        metadata: None,
    }
}

/// Least-privilege permissions for the reconciler's bot-PR auto-merge:
/// `pull_requests:write` (merge) + `contents:write` (the merge commit) +
/// `issues:write` (close the merged PR's linked work issue) ONLY — deliberately
/// withholding `administration` so a repo that never granted it can still
/// auto-merge. The read calls (list/mergeable) and the post-merge issue close ride
/// this one superset token. The App already declares Issues: Read & write, so
/// adding `issues:write` here never introduces a new grant requirement.
pub fn auto_merge_permissions() -> TokenPermissions {
    TokenPermissions {
        contents: Some("write".to_string()),
        pull_requests: Some("write".to_string()),
        issues: Some("write".to_string()),
        administration: None,
        metadata: None,
    }
}

// ---------------------------------------------------------------------------
// Cross-worker eviction broadcast seam (#141)
// ---------------------------------------------------------------------------

/// Cross-worker installation-eviction broadcast seam (#141).
///
/// The stateless model (#141) keeps no durable installation record: each pod
/// resolves on demand and caches in memory. The webhook terminates on whichever
/// pod serves public ingress (the controller), so after that pod busts its own
/// caches it must fan the eviction out to every other worker — otherwise a
/// worker's local cache could keep minting for a repo the App was uninstalled
/// from until its own TTL lapses.
///
/// This is the injectable seam for that fan-out. The default
/// [`NoopEvictionBroadcaster`] is wired today: the controller→worker "evict"
/// channel does not yet exist (worker engine execution was deferred to #151;
/// the internal protocol currently only carries register/heartbeat/pull/
/// draining/released), so the controller-local eviction + session-fail still
/// runs and the broadcast is a no-op. Swapping in a real broadcaster that writes
/// to the controller→worker channel is then a one-line change at construction.
///
/// `Send + Sync` so it can live behind the `Arc` shared by every `GithubAppTokens`
/// clone; the method is intentionally synchronous and best-effort (a dead or
/// unreachable worker is logged by the implementation, never fatal — it
/// self-corrects at its next mint via the `InstallationGone` backstop).
pub trait InstallationEvictionBroadcaster: Send + Sync + std::fmt::Debug {
    /// Fan an eviction of `owner/name` out to every other worker (best-effort).
    fn broadcast_evict(&self, owner: &str, name: &str);
}

/// Default no-op broadcaster: the controller→worker evict channel is not wired
/// yet (#134/#151), so the cluster-wide fan-out degrades to controller-local
/// eviction. Each worker self-corrects on its own TTL lapse / next-mint
/// `InstallationGone` until the real channel lands.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEvictionBroadcaster;

impl InstallationEvictionBroadcaster for NoopEvictionBroadcaster {
    fn broadcast_evict(&self, owner: &str, name: &str) {
        // TODO(#134/#151): fan eviction out to workers over the
        // controller→worker channel. Until that channel exists, the broadcast
        // is a no-op and each worker self-corrects at its next mint.
        tracing::debug!(
            owner = %owner,
            name = %name,
            "installation eviction broadcast is a no-op (controller→worker channel not wired)"
        );
    }
}

// ---------------------------------------------------------------------------
// Cache types
// ---------------------------------------------------------------------------

/// Cache key: `(exact repository set, permissions_hash)`. A single-repository
/// request therefore retains the historical key cardinality, while a granted
/// session can never reuse a token minted for a narrower scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TokenKey {
    repositories: Vec<String>,
    perms: TokenPermissions,
}

#[derive(Debug)]
struct CachedToken {
    token: SecretString,
    expires_at: SystemTime,
}

#[derive(Debug)]
struct CachedInstallation {
    id: InstallationId,
    /// Absolute expiry, computed at insert time as
    /// `now + INSTALLATION_TTL_BASE + rand_jitter()`. Storing the absolute
    /// instant (instead of a `resolved_at` + a fixed TTL) lets each entry carry
    /// its own jittered lifetime so expiries de-synchronise across the fleet.
    expires_at: SystemTime,
}

// ---------------------------------------------------------------------------
// Inner (shared state)
// ---------------------------------------------------------------------------

struct Inner {
    app_id: u64,
    encoding_key: jsonwebtoken::EncodingKey,
    app_slug: Option<String>,
    /// GitHub REST base URL, retained so the Contents READ helper (#179) can
    /// build its direct-`reqwest` transport against the SAME base the `api`
    /// transport uses (trailing `/` trimmed).
    api_base: String,
    api: std::sync::Arc<dyn GithubApi>,
    /// Cross-worker eviction fan-out (#141). `evict_repo` calls this after the
    /// local cache bust so the eviction reaches every other worker. Defaults to
    /// [`NoopEvictionBroadcaster`] until the controller→worker channel is wired
    /// (#134/#151).
    eviction_broadcaster: std::sync::Arc<dyn InstallationEvictionBroadcaster>,
    token_cache: Mutex<HashMap<TokenKey, CachedToken>>,
    installation_cache: Mutex<HashMap<String, CachedInstallation>>,
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// Clonable handle to the GitHub App token service.
#[derive(Clone)]
pub struct GithubAppTokens {
    inner: std::sync::Arc<Inner>,
}

impl std::fmt::Debug for GithubAppTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubAppTokens")
            .field("app_id", &self.inner.app_id)
            .field("app_slug", &self.inner.app_slug)
            .finish()
    }
}

impl GithubAppTokens {
    /// Construct the service with the default `HttpGithubApi` transport.
    pub fn new(config: &GithubAppConfig) -> Result<Self, GithubAppError> {
        let api = HttpGithubApi::new(&config.api_base)?;
        Self::with_api(config, std::sync::Arc::new(api))
    }

    /// Construct the service with an injected transport (for tests). Uses the
    /// default [`NoopEvictionBroadcaster`] (#141) — the controller→worker evict
    /// channel is not wired yet, so the cross-worker fan-out degrades to
    /// controller-local eviction.
    pub fn with_api(
        config: &GithubAppConfig,
        api: std::sync::Arc<dyn GithubApi>,
    ) -> Result<Self, GithubAppError> {
        Self::with_api_and_broadcaster(config, api, std::sync::Arc::new(NoopEvictionBroadcaster))
    }

    /// Construct with an injected transport AND eviction broadcaster (#141).
    /// `pub(crate)` so the webhook layer and unit tests can inject a recording
    /// broadcaster to assert the cross-worker fan-out is invoked; the public
    /// constructors remain [`Self::new`] / [`Self::with_api`], both of which
    /// default to [`NoopEvictionBroadcaster`].
    pub(crate) fn with_api_and_broadcaster(
        config: &GithubAppConfig,
        api: std::sync::Arc<dyn GithubApi>,
        eviction_broadcaster: std::sync::Arc<dyn InstallationEvictionBroadcaster>,
    ) -> Result<Self, GithubAppError> {
        let encoding_key =
            build_encoding_key(&config.private_key_pem).map_err(|_| GithubAppError::InvalidKey)?;
        Ok(Self {
            inner: std::sync::Arc::new(Inner {
                app_id: config.app_id,
                encoding_key,
                app_slug: config.app_slug.clone(),
                api_base: config.api_base.trim_end_matches('/').to_string(),
                api,
                eviction_broadcaster,
                token_cache: Mutex::new(HashMap::new()),
                installation_cache: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Mint (or return cached) installation token for `owner/repo`, returning
    /// only the token. Thin wrapper over [`Self::token_with_expiry_for_repo`]
    /// for callers that do not need the expiry.
    ///
    /// - `perms`: `None` => [`default_permissions()`].
    /// - `owner_repo` must match `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`.
    /// - Token cached per `(repo, perms)` until 5 min before expiry.
    /// - `InstallationGone` invalidates both caches + one re-resolve.
    pub async fn token_for_repo(
        &self,
        owner_repo: &str,
        perms: Option<TokenPermissions>,
    ) -> Result<SecretString, GithubAppError> {
        Ok(self.token_with_expiry_for_repo(owner_repo, perms).await?.0)
    }

    /// Post a comment on `owner/repo`'s issue `number` as the App: mint an
    /// installation token, then call the GitHub issues API. Used by the Job
    /// watcher (no user token present) to report a session's final disposition.
    pub async fn post_issue_comment(
        &self,
        owner_repo: &str,
        number: u64,
        body: &str,
    ) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .create_issue_comment(&token, owner, repo, number, body)
            .await
    }

    /// Create a new issue on `owner/repo` as the App: mint an installation token,
    /// then `POST /issues` with the title/body/labels and optional assignees.
    /// Returns the new number.
    /// Used by the install-time trigger-issue seeder.
    pub async fn create_issue(
        &self,
        owner_repo: &str,
        title: &str,
        body: &str,
        labels: &[String],
        assignees: &[String],
    ) -> Result<u64, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .create_issue(&token, owner, repo, title, body, labels, assignees)
            .await
    }

    /// Add assignees to `owner/repo`'s issue `number` as the App.
    pub async fn add_issue_assignees(
        &self,
        owner_repo: &str,
        number: u64,
        assignees: &[String],
    ) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .add_issue_assignees(&token, owner, repo, number, assignees)
            .await
    }

    /// The numbers of OPEN issues on `owner/repo` carrying `label` (excludes PRs).
    /// The seeder's idempotency probe.
    pub async fn open_issues_with_label(
        &self,
        owner_repo: &str,
        label: &str,
    ) -> Result<Vec<u64>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .open_issues_with_label(&token, owner, repo, label)
            .await
    }

    /// Add labels to `owner/repo`'s issue `number` as the App (additive).
    pub async fn add_issue_labels(
        &self,
        owner_repo: &str,
        number: u64,
        labels: &[String],
    ) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .add_issue_labels(&token, owner, repo, number, labels)
            .await
    }

    /// Remove ONE label from `owner/repo`'s issue `number` as the App.
    pub async fn remove_issue_label(
        &self,
        owner_repo: &str,
        number: u64,
        label: &str,
    ) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .remove_issue_label(&token, owner, repo, number, label)
            .await
    }

    /// List the changed files of `owner/repo`'s pull request `pull_number` as the
    /// App (mints an installation token, then delegates to the transport). The
    /// canvas outcomes surface calls this once per session PR.
    pub async fn list_pull_files(
        &self,
        owner_repo: &str,
        pull_number: i64,
    ) -> Result<Vec<api::PullFileMeta>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .list_pull_files(
                secrecy::ExposeSecret::expose_secret(&token),
                owner,
                repo,
                pull_number,
            )
            .await
    }

    /// Read `owner/repo`'s blob `blob_sha` RAW bytes as the App, capped to
    /// `max_bytes` ([`GithubAppError::BlobTooLarge`] above it). The blob-stream
    /// endpoint serves file previews/downloads with this.
    pub async fn get_blob_raw(
        &self,
        owner_repo: &str,
        blob_sha: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .get_blob_raw(
                secrecy::ExposeSecret::expose_secret(&token),
                owner,
                repo,
                blob_sha,
                max_bytes,
            )
            .await
    }

    /// Read `owner/repo`'s issue `number` current label NAMES as the App. Used by
    /// the session-health scrape to decide whether its degraded flag already sits
    /// on the trigger issue (so it comments only on the health TRANSITION).
    pub async fn get_issue_labels(
        &self,
        owner_repo: &str,
        number: u64,
    ) -> Result<Vec<String>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .get_issue_labels(&token, owner, repo, number)
            .await
    }

    /// List `owner/repo`'s issue `number` comment BODIES as the App (author order).
    /// Used by the config-immutability check to recover the original `full_config_hash`
    /// the one-time announcement latched (as a hidden marker). A 404 yields an empty
    /// list. Mirrors [`Self::get_issue_labels`].
    pub async fn list_issue_comments(
        &self,
        owner_repo: &str,
        number: u64,
    ) -> Result<Vec<String>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .list_issue_comments(&token, owner, repo, number)
            .await
    }

    /// List `owner/repo`'s OPEN pull requests as the App (auto-merge step). Minted
    /// with the least-privilege [`auto_merge_permissions`] set (never logged).
    pub async fn list_open_pull_requests(
        &self,
        owner_repo: &str,
    ) -> Result<Vec<PullRequestSummary>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self
            .token_for_repo(owner_repo, Some(auto_merge_permissions()))
            .await?;
        self.inner.api.list_open_pulls(&token, owner, repo).await
    }

    /// Read one PR's `mergeable` tri-state (`Some(true|false)` / `None` =
    /// uncomputed) as the App.
    pub async fn pull_request_mergeable(
        &self,
        owner_repo: &str,
        number: u64,
    ) -> Result<Option<bool>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self
            .token_for_repo(owner_repo, Some(auto_merge_permissions()))
            .await?;
        self.inner
            .api
            .pull_request_mergeable(&token, owner, repo, number)
            .await
    }

    /// Merge `owner/repo`'s PR `number` as the App (default merge commit).
    pub async fn merge_pull_request(
        &self,
        owner_repo: &str,
        number: u64,
        commit_title: &str,
    ) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self
            .token_for_repo(owner_repo, Some(auto_merge_permissions()))
            .await?;
        self.inner
            .api
            .merge_pull_request(&token, owner, repo, number, commit_title)
            .await
    }

    /// Close `owner/repo`'s issue `number` as the App (auto-merge completion: the
    /// merged bot PR's linked work issue). Minted with the least-privilege
    /// [`auto_merge_permissions`] set (never logged), which carries `issues:write`
    /// so the same cached auto-merge token also authorizes the close.
    pub async fn close_issue(&self, owner_repo: &str, number: u64) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self
            .token_for_repo(owner_repo, Some(auto_merge_permissions()))
            .await?;
        self.inner
            .api
            .close_issue(&token, owner, repo, number)
            .await
    }

    /// Resolve a repository's configured default branch through an installation
    /// token minted for that repository.
    pub async fn repo_default_branch(&self, owner_repo: &str) -> Result<String, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .repo_default_branch(&token, owner, repo)
            .await
    }

    /// Resolve a branch head, returning `None` when GitHub reports the ref is
    /// absent.
    pub async fn branch_head_sha(
        &self,
        owner_repo: &str,
        branch: &str,
    ) -> Result<Option<String>, GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .branch_head_sha(&token, owner, repo, branch)
            .await
    }

    /// Create `refs/heads/{branch}` at `sha` through a repository installation
    /// token. A concurrent creator is surfaced as [`GithubAppError::RefExists`].
    pub async fn create_ref(
        &self,
        owner_repo: &str,
        branch: &str,
        sha: &str,
    ) -> Result<(), GithubAppError> {
        let (owner, repo) = owner_repo
            .split_once('/')
            .ok_or(GithubAppError::InvalidRepoRef)?;
        let token = self.token_for_repo(owner_repo, None).await?;
        self.inner
            .api
            .create_ref(&token, owner, repo, branch, sha)
            .await
    }

    /// Mint (or return cached) installation token for `owner/repo`, returning the
    /// token AND its `expires_at`. Same caching / `InstallationGone` semantics as
    /// [`Self::token_for_repo`], which means the returned token may have as little
    /// as [`EXPIRY_BUFFER`] of life left.
    ///
    /// That makes this the WRONG variant for anything that hands the token to a
    /// long-lived consumer — use [`Self::token_with_expiry_for_repo_forced`] there.
    /// The `expires_at` a session's credential file carries is recorded for
    /// observability only: no in-pod reader acts on it (the git credential helper
    /// and the `gh` shim read the `token` field and cannot mint), so freshness is
    /// purely a control-plane-side invariant enforced at mint time (#3410).
    pub async fn token_with_expiry_for_repo(
        &self,
        owner_repo: &str,
        perms: Option<TokenPermissions>,
    ) -> Result<(SecretString, SystemTime), GithubAppError> {
        self.token_with_expiry_inner(owner_repo, &[], perms, false)
            .await
    }

    /// Like [`Self::token_with_expiry_for_repo`] but ALWAYS re-mints, bypassing the
    /// cache-hit.
    ///
    /// Every SESSION-bound token goes through here, because a session is a long-lived
    /// consumer of a token the control plane only revisits once per rotation interval:
    ///
    /// - the token-rotation loop, so a live session's mounted token is extended a FULL
    ///   TTL every interval — the cached path only re-mints in the last
    ///   [`EXPIRY_BUFFER`] before expiry, so a rotation interval longer than that
    ///   buffer would otherwise leave the credential file holding an expired token
    ///   between the rotation that ran too early and the next one;
    /// - session credential DELIVERY (spawn + crash-recovery, #3410), so a session can
    ///   never start life on a cached token that has only [`EXPIRY_BUFFER`] left and
    ///   then 401 long before the first rotation tick reaches it.
    ///
    /// The cache is not wrong for the reconciler's own millisecond read calls — it is
    /// wrong only for these long-lived consumers, so the distinction stays at the call
    /// site rather than in [`EXPIRY_BUFFER`].
    pub async fn token_with_expiry_for_repo_forced(
        &self,
        owner_repo: &str,
        perms: Option<TokenPermissions>,
    ) -> Result<(SecretString, SystemTime), GithubAppError> {
        self.token_with_expiry_inner(owner_repo, &[], perms, true)
            .await
    }

    /// Mint or reuse one token scoped to `owner_repo` plus the exact additional
    /// repositories. Every repository is resolved through the App and all must
    /// belong to one installation. Session delivery uses the forced variant.
    pub async fn token_with_expiry_for_repositories(
        &self,
        owner_repo: &str,
        additional_repositories: &[String],
        perms: Option<TokenPermissions>,
    ) -> Result<(SecretString, SystemTime), GithubAppError> {
        self.token_with_expiry_inner(owner_repo, additional_repositories, perms, false)
            .await
    }

    /// Full-TTL session token for one lifecycle repository plus its explicitly
    /// granted implementation repositories.
    pub async fn token_with_expiry_for_repositories_forced(
        &self,
        owner_repo: &str,
        additional_repositories: &[String],
        perms: Option<TokenPermissions>,
    ) -> Result<(SecretString, SystemTime), GithubAppError> {
        self.token_with_expiry_inner(owner_repo, additional_repositories, perms, true)
            .await
    }

    /// Shared implementation: mint (or, unless `force_refresh`, return a still-valid
    /// cached) installation token for `owner/repo` plus its `expires_at`.
    async fn token_with_expiry_inner(
        &self,
        owner_repo: &str,
        additional_repositories: &[String],
        perms: Option<TokenPermissions>,
        force_refresh: bool,
    ) -> Result<(SecretString, SystemTime), GithubAppError> {
        let repositories = canonical_repository_scope(owner_repo, additional_repositories)?;

        let perms = perms.unwrap_or_else(default_permissions);
        let key = TokenKey {
            repositories: repositories
                .iter()
                .map(|repository| repository.to_ascii_lowercase())
                .collect(),
            perms: perms.clone(),
        };

        // 1. Check token cache (lock held for map access only) — UNLESS a forced
        //    refresh (the rotation loop) is deliberately extending a live session's
        //    token ahead of the cache's own 5-min-before-expiry re-mint window.
        if !force_refresh {
            let cache = self.inner.token_cache.lock().expect("token cache lock");
            if let Some(cached) = cache.get(&key) {
                if cached.expires_at > SystemTime::now() + EXPIRY_BUFFER {
                    tracing::debug!(
                        owner_repo = %owner_repo,
                        "github app token cache hit"
                    );
                    return Ok((cached.token.clone(), cached.expires_at));
                }
            }
        }

        // 2. Resolve every repository through the App. GitHub accepts a
        //    repository-set token only within one installation.
        let install_id = self.resolve_shared_installation(&repositories).await?;

        // 3. Mint token outside the lock.
        let req = InstallationTokenRequest {
            repositories: repositories
                .iter()
                .map(|repository| {
                    repository
                        .split_once('/')
                        .expect("validated repository scope")
                        .1
                        .to_string()
                })
                .collect(),
            permissions: Some(perms.clone()),
        };

        let app_jwt = mint_app_jwt(self.inner.app_id, &self.inner.encoding_key)
            .map_err(|e| GithubAppError::Http(format!("jwt mint: {e}")))?;

        let token_result = self
            .inner
            .api
            .create_installation_token(&app_jwt, install_id, &req)
            .await;

        let token_result = match token_result {
            Ok(token) => token,
            Err(GithubAppError::InstallationGone { .. }) => {
                // Invalidate both caches and retry once.
                tracing::warn!(
                    owner_repo = %owner_repo,
                    "installation gone; invalidating caches and retrying"
                );
                for repository in &repositories {
                    self.invalidate_caches_for_repo(repository);
                }
                let install_id = self.resolve_shared_installation(&repositories).await?;
                let app_jwt = mint_app_jwt(self.inner.app_id, &self.inner.encoding_key)
                    .map_err(|e| GithubAppError::Http(format!("jwt mint retry: {e}")))?;
                self.inner
                    .api
                    .create_installation_token(&app_jwt, install_id, &req)
                    .await?
            }
            Err(GithubAppError::TokenRequestRejected(detail)) => {
                // A 422 here almost always means the GitHub App was not granted
                // a permission we requested, so the mint can only subset what the
                // App holds. Surface it loudly at the mint site so it is
                // diagnosable on EVERY caller path (including the background token
                // refresh, which otherwise only logs the permission-less Display
                // string). The detail is GitHub's 422 message describing the
                // rejected permission, never the token (the token only appears in
                // a 201 success body).
                tracing::error!(
                    owner_repo = %owner_repo,
                    detail = %detail,
                    "github installation-token mint rejected (422); verify the \
                     fkst-hosted GitHub App declares the requested Repository \
                     permissions (contents, issues, pull_requests) at Read & \
                     write and the install was re-approved"
                );
                return Err(GithubAppError::TokenRequestRejected(detail));
            }
            Err(e) => return Err(e),
        };

        tracing::debug!(
            owner_repo = %owner_repo,
            "github app token minted"
        );

        // 4. Store in cache.
        let expires_at = token_result.expires_at;
        {
            let mut cache = self.inner.token_cache.lock().expect("token cache lock");
            cache.insert(
                key,
                CachedToken {
                    token: token_result.token.clone(),
                    expires_at,
                },
            );
        }

        Ok((token_result.token, expires_at))
    }

    /// The configured GitHub REST base URL (trailing `/` trimmed). Used by the
    /// Contents READ helper (#179) to build its transport against the same base.
    pub(crate) fn api_base(&self) -> String {
        self.inner.api_base.clone()
    }

    /// The shared GitHub API transport. `pub(super)` so the sibling
    /// [`templates`] module can drive the template-reconcile reads/writes through
    /// the same (injectable) transport the token service uses — keeping that
    /// orchestration fakeable in tests without exposing `inner` more widely.
    pub(super) fn api(&self) -> &std::sync::Arc<dyn GithubApi> {
        &self.inner.api
    }

    /// Mint a short-lived App JWT (Bearer credential for the `/app/*` endpoints).
    /// The Model B reconciler's full-resync uses it to enumerate the App's
    /// installations ([`GithubListing::list_installations`]). Never logged.
    pub fn app_jwt(&self) -> Result<SecretString, GithubAppError> {
        mint_app_jwt(self.inner.app_id, &self.inner.encoding_key)
            .map_err(|e| GithubAppError::Http(format!("jwt mint: {e}")))
    }

    /// Mint an installation-WIDE token (all repos the installation covers, default
    /// permissions) for `installation_id`. The Model B reconciler's full-resync
    /// uses it to list the installation's repositories
    /// ([`GithubListing::list_installation_repos`]); unlike
    /// [`Self::token_for_repo`] it is not scoped to a single repo and is not
    /// cached (it is minted once per resync tick). Never logged.
    pub async fn installation_wide_token(
        &self,
        installation_id: i64,
    ) -> Result<SecretString, GithubAppError> {
        let app_jwt = self.app_jwt()?;
        let req = InstallationTokenRequest {
            repositories: Vec::new(),
            permissions: None,
        };
        let token = self
            .inner
            .api
            .create_installation_token(&app_jwt, InstallationId(installation_id as u64), &req)
            .await?;
        Ok(token.token)
    }

    /// The configured App slug (`FKST_GITHUB_APP_SLUG`), when set.
    pub fn app_slug(&self) -> Option<&str> {
        self.inner.app_slug.as_deref()
    }

    /// The install URL for this app (if slug is configured).
    pub fn install_url(&self) -> Option<String> {
        self.inner
            .app_slug
            .as_ref()
            .map(|slug| format!("https://github.com/apps/{slug}/installations/new"))
    }

    /// Probe whether the App can act on `owner/repo` by attempting a token mint
    /// (issue #108, new-repo install bridge). The mint IS the authoritative
    /// installation check: it resolves the installation AND verifies the App
    /// holds the requested permissions. Distinguishes three states:
    ///
    /// - [`InstallationProbe::Installed`] — a token minted (the App is installed
    ///   and granted the needed permissions).
    /// - [`InstallationProbe::NotInstalled`] — no installation covers the repo;
    ///   carries the install URL for actionable guidance.
    /// - [`InstallationProbe::AwaitingApproval`] — an installation EXISTS but the
    ///   requested permission is still pending (a 422 on mint): for an org this
    ///   is the owner-approval-pending state, not a hard failure.
    ///
    /// Other errors (auth, rate limit, transport) surface as `Err` so the
    /// caller can map them to the right status — the probe is only about the
    /// install lifecycle, not infrastructure failures.
    pub async fn probe_installation(
        &self,
        owner_repo: &str,
    ) -> Result<InstallationProbe, GithubAppError> {
        match self.token_for_repo(owner_repo, None).await {
            Ok(_) => Ok(InstallationProbe::Installed),
            Err(GithubAppError::NotInstalled { .. }) => Ok(InstallationProbe::NotInstalled {
                install_url: self.install_url(),
            }),
            Err(GithubAppError::InstallationGone { .. }) => Ok(InstallationProbe::NotInstalled {
                install_url: self.install_url(),
            }),
            Err(GithubAppError::TokenRequestRejected(_)) => Ok(InstallationProbe::AwaitingApproval),
            Err(other) => Err(other),
        }
    }

    /// Resolve the installation ID for a repo. Stateless (#141), in order:
    ///   1. the in-memory installation cache (jittered ~15-min TTL);
    ///   2. the on-demand `GET /repos/{owner}/{repo}/installation` GitHub probe,
    ///      whose result is cached so the next resolve is a cache hit.
    ///
    /// The durable installation store was removed (#141): a cold pod probes on
    /// demand and a stale mapping self-corrects at the next mint (the
    /// `InstallationGone` backstop in `token_with_expiry_for_repo`).
    async fn resolve_installation(
        &self,
        owner_repo: &str,
    ) -> Result<InstallationId, GithubAppError> {
        // 1. In-memory cache (each entry carries its own jittered expiry).
        {
            let cache = self
                .inner
                .installation_cache
                .lock()
                .expect("installation cache lock");
            if let Some(cached) = cache.get(&owner_repo.to_ascii_lowercase()) {
                if cached.expires_at > SystemTime::now() {
                    return Ok(cached.id);
                }
            }
        }

        let (owner, repo) = owner_repo.split_once('/').expect("validated by regex");

        // 2. On-demand GitHub probe.
        let app_jwt = mint_app_jwt(self.inner.app_id, &self.inner.encoding_key)
            .map_err(|e| GithubAppError::Http(format!("jwt mint for installation: {e}")))?;

        let install_id = self
            .inner
            .api
            .installation_for_repo(&app_jwt, owner, repo)
            .await
            .map_err(|e| match e {
                GithubAppError::NotInstalled { .. } => GithubAppError::NotInstalled {
                    owner_repo: owner_repo.to_string(),
                    install_url: self.install_url(),
                },
                other => other,
            })?;

        self.cache_installation(owner_repo, install_id);

        Ok(install_id)
    }

    /// Resolve an exact repository set and require one shared App installation.
    /// Installation ids are globally unique, so equality is the authoritative
    /// same-installation proof even when repository owner spelling differs.
    async fn resolve_shared_installation(
        &self,
        repositories: &[String],
    ) -> Result<InstallationId, GithubAppError> {
        let mut resolved = None;
        for repository in repositories {
            let installation = self.resolve_installation(repository).await?;
            match resolved {
                None => resolved = Some(installation),
                Some(expected) if expected == installation => {}
                Some(_) => {
                    return Err(GithubAppError::InstallationMismatch {
                        repositories: repositories.to_vec(),
                    })
                }
            }
        }
        resolved.ok_or(GithubAppError::InvalidRepoRef)
    }

    /// Insert/refresh the in-memory installation cache entry for a repo. The
    /// entry's `expires_at` is `now + INSTALLATION_TTL_BASE + rand_jitter()`, so
    /// each entry carries its own jittered lifetime (#141).
    fn cache_installation(&self, owner_repo: &str, id: InstallationId) {
        let expires_at = SystemTime::now() + INSTALLATION_TTL_BASE + rand_jitter();
        let mut cache = self
            .inner
            .installation_cache
            .lock()
            .expect("installation cache lock");
        cache.insert(
            owner_repo.to_ascii_lowercase(),
            CachedInstallation { id, expires_at },
        );
    }

    /// Evict the in-memory caches for a repo (#141) and broadcast the eviction
    /// to other workers. Called by the webhook handler on an `installation
    /// deleted` / `repository removed` event so the next mint correctly 404s
    /// instead of reusing a stale id. There is no durable record to forget — the
    /// stateless model relies on the next-mint `InstallationGone` self-correct
    /// for any pod that misses the broadcast.
    #[allow(clippy::unused_async)] // kept async: callers await it and a future broadcast hook may await
    pub async fn evict_repo(&self, owner: &str, repo: &str) {
        let owner_repo = format!("{owner}/{repo}");
        self.invalidate_caches_for_repo(&owner_repo);
        // Fan the eviction out to every other worker (best-effort; a dead worker
        // is logged by the broadcaster, never fatal — it self-corrects at mint).
        self.inner.eviction_broadcaster.broadcast_evict(owner, repo);
        tracing::info!(owner_repo = %owner_repo, "evicted installation caches for repo");
    }

    /// Evict every in-memory cache entry for `owner`'s repos (#141). Used by the
    /// webhook for the account-wide uninstall path (an `installation deleted` /
    /// `suspend` that enumerates no concrete repos): every cache key prefixed
    /// `"{owner}/"` is dropped from both caches so the next mint for any of that
    /// owner's repos correctly re-probes (and 404s if the App is gone).
    ///
    /// No cross-worker broadcast is fanned here: the broadcaster seam is
    /// per-repo and this path has no enumerated repos to name. Each other worker
    /// self-corrects at its next mint via the `InstallationGone` backstop.
    #[allow(clippy::unused_async)] // kept async to mirror evict_repo and stay await-compatible for callers
    pub async fn evict_owner(&self, owner: &str) {
        let prefix = format!("{}/", owner.to_ascii_lowercase());
        {
            let mut cache = self.inner.token_cache.lock().expect("token cache lock");
            cache.retain(|key, _| {
                !key.repositories
                    .iter()
                    .any(|repository| repository.to_ascii_lowercase().starts_with(&prefix))
            });
        }
        {
            let mut cache = self
                .inner
                .installation_cache
                .lock()
                .expect("installation cache lock");
            cache.retain(|k, _| !k.to_ascii_lowercase().starts_with(&prefix));
        }
        tracing::info!(owner = %owner, "evicted installation caches for owner (account-wide)");
    }

    /// Invalidate both token and installation caches for a repo.
    fn invalidate_caches_for_repo(&self, owner_repo: &str) {
        {
            let mut cache = self.inner.token_cache.lock().expect("token cache lock");
            cache.retain(|key, _| {
                !key.repositories
                    .iter()
                    .any(|repository| repository.eq_ignore_ascii_case(owner_repo))
            });
        }
        {
            let mut cache = self
                .inner
                .installation_cache
                .lock()
                .expect("installation cache lock");
            cache.remove(&owner_repo.to_ascii_lowercase());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use async_trait::async_trait;
    use secrecy::{ExposeSecret, SecretString};

    use super::api::{
        GithubApi, InstallationId, InstallationToken, InstallationTokenRequest, TokenPermissions,
    };
    use super::config::GithubAppConfig;
    use super::*;

    // ---- recording eviction broadcaster (#141) -------------------------------

    /// Records every cross-worker eviction broadcast so a test can assert the
    /// fan-out seam fires exactly once per evicted repo.
    #[derive(Debug, Default)]
    struct RecordingBroadcaster {
        broadcasts: std::sync::Mutex<Vec<String>>,
    }

    impl InstallationEvictionBroadcaster for RecordingBroadcaster {
        fn broadcast_evict(&self, owner: &str, name: &str) {
            self.broadcasts
                .lock()
                .unwrap()
                .push(format!("{owner}/{name}"));
        }
    }

    // ---- fake transport -------------------------------------------------------

    #[derive(Debug, Default)]
    struct FakeApi {
        installation_id: InstallationId,
        installation_ids: std::sync::Mutex<std::collections::HashMap<String, InstallationId>>,
        mint_count: AtomicUsize,
        installation_calls: AtomicUsize,
        /// If set, the next token mint returns Gone.
        next_mint_gone: std::sync::Mutex<bool>,
        /// If set, the next installation lookup returns NotInstalled.
        next_install_not_found: std::sync::Mutex<bool>,
        /// Records the `repositories` of the most recent token-mint request
        /// (regression coverage for #276 — owner vs repo name).
        last_mint_repos: std::sync::Mutex<Vec<String>>,
    }

    impl FakeApi {
        fn new(id: u64) -> Self {
            Self {
                installation_id: InstallationId(id),
                ..Self::default()
            }
        }

        fn mint_count(&self) -> usize {
            self.mint_count.load(Ordering::SeqCst)
        }

        fn installation_calls(&self) -> usize {
            self.installation_calls.load(Ordering::SeqCst)
        }

        fn last_mint_repos(&self) -> Vec<String> {
            self.last_mint_repos.lock().unwrap().clone()
        }

        fn set_installation_id(&self, owner_repo: &str, id: u64) {
            self.installation_ids
                .lock()
                .unwrap()
                .insert(owner_repo.to_ascii_lowercase(), InstallationId(id));
        }

        fn set_next_mint_gone(&self, gone: bool) {
            *self.next_mint_gone.lock().unwrap() = gone;
        }

        fn set_next_install_not_found(&self, not_found: bool) {
            *self.next_install_not_found.lock().unwrap() = not_found;
        }
    }

    #[async_trait]
    impl GithubApi for FakeApi {
        async fn installation_for_repo(
            &self,
            _app_jwt: &SecretString,
            owner: &str,
            repo: &str,
        ) -> Result<InstallationId, GithubAppError> {
            self.installation_calls.fetch_add(1, Ordering::SeqCst);
            if *self.next_install_not_found.lock().unwrap() {
                return Err(GithubAppError::NotInstalled {
                    owner_repo: format!("{owner}/{repo}"),
                    install_url: None,
                });
            }
            Ok(self
                .installation_ids
                .lock()
                .unwrap()
                .get(&format!("{owner}/{repo}").to_ascii_lowercase())
                .copied()
                .unwrap_or(self.installation_id))
        }

        async fn create_installation_token(
            &self,
            _app_jwt: &SecretString,
            id: InstallationId,
            req: &InstallationTokenRequest,
        ) -> Result<InstallationToken, GithubAppError> {
            *self.last_mint_repos.lock().unwrap() = req.repositories.clone();
            self.mint_count.fetch_add(1, Ordering::SeqCst);
            if *self.next_mint_gone.lock().unwrap() {
                *self.next_mint_gone.lock().unwrap() = false;
                return Err(GithubAppError::InstallationGone {
                    owner_repo: String::new(),
                });
            }
            Ok(InstallationToken {
                token: SecretString::from(format!(
                    "ghs_fake_{}_{}",
                    id.0,
                    self.mint_count.load(Ordering::SeqCst)
                )),
                expires_at: SystemTime::now() + Duration::from_secs(3600),
            })
        }
    }

    fn test_config() -> GithubAppConfig {
        use rand::rngs::OsRng;
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        use rsa::RsaPrivateKey;
        let mut rng = OsRng;
        let private = RsaPrivateKey::new(&mut rng, 2048).expect("key");
        let pem = private.to_pkcs8_pem(LineEnding::LF).expect("pem");

        GithubAppConfig {
            app_id: 42,
            private_key_pem: SecretString::from(pem.to_string()),
            app_slug: Some("fkst-test".to_string()),
            webhook_secret: None,
            api_base: "https://api.github.com".to_string(),
        }
    }

    fn service(api: Arc<dyn GithubApi>) -> GithubAppTokens {
        let config = test_config();
        GithubAppTokens::with_api(&config, api).expect("service")
    }

    // ---- tests ----------------------------------------------------------------

    #[tokio::test]
    async fn cache_hit_within_expiry() {
        let api = Arc::new(FakeApi::new(1));
        let svc = service(api.clone());

        let t1 = svc.token_for_repo("acme/site", None).await.expect("first");
        let t2 = svc.token_for_repo("acme/site", None).await.expect("second");
        assert_eq!(t1.expose_secret(), t2.expose_secret(), "must be same token");
        assert_eq!(api.mint_count(), 1, "only one mint");
    }

    #[tokio::test]
    async fn mint_scopes_token_to_repo_name_not_owner() {
        // Regression for #276: the installation token must be scoped to the
        // repository NAME (the part after the slash), not the owner (before it).
        // Sending the owner makes GitHub 422 "repository does not exist".
        let api = Arc::new(FakeApi::new(5));
        let svc = service(api.clone());

        svc.token_for_repo("chronoai-shining/hr-fkst", None)
            .await
            .expect("mint");

        assert_eq!(
            api.last_mint_repos(),
            vec!["hr-fkst".to_string()],
            "token must be scoped to the repo name, not the owner"
        );
    }

    #[tokio::test]
    async fn multi_repo_mint_requires_one_installation_and_requests_exact_repositories() {
        let api = Arc::new(FakeApi::new(5));
        let svc = service(api.clone());
        let additional = vec!["acme/tools".to_string(), "acme/api".to_string()];

        svc.token_with_expiry_for_repositories("acme/site", &additional, None)
            .await
            .expect("repositories share one installation");

        assert_eq!(api.installation_calls(), 3);
        assert_eq!(
            api.last_mint_repos(),
            vec!["site".to_string(), "api".to_string(), "tools".to_string()],
            "the lifecycle repo stays first and the exact additional scope is stable"
        );
    }

    #[tokio::test]
    async fn multi_repo_mint_rejects_installation_mismatch_before_minting() {
        let api = Arc::new(FakeApi::new(5));
        api.set_installation_id("acme/tools", 9);
        let svc = service(api.clone());

        let error = svc
            .token_with_expiry_for_repositories("acme/site", &["acme/tools".to_string()], None)
            .await
            .expect_err("different installations must fail closed");

        assert!(matches!(error, GithubAppError::InstallationMismatch { .. }));
        assert_eq!(
            api.mint_count(),
            0,
            "no over-broad token request is attempted"
        );
    }

    #[tokio::test]
    async fn repository_set_is_part_of_the_token_cache_key() {
        let api = Arc::new(FakeApi::new(5));
        let svc = service(api.clone());

        svc.token_with_expiry_for_repo("acme/site", None)
            .await
            .expect("single repo");
        svc.token_with_expiry_for_repositories(
            "acme/site",
            &["acme/tools".to_string(), "acme/api".to_string()],
            None,
        )
        .await
        .expect("multi repo");
        svc.token_with_expiry_for_repositories(
            "ACME/SITE",
            &["ACME/API".to_string(), "ACME/TOOLS".to_string()],
            None,
        )
        .await
        .expect("equivalent scope is a cache hit");

        assert_eq!(
            api.mint_count(),
            2,
            "a wider repository set never reuses the single-repo token, while case and order do not split equivalent scopes"
        );
    }

    #[tokio::test]
    async fn evicting_any_scoped_repo_invalidates_a_multi_repo_token() {
        let api = Arc::new(FakeApi::new(5));
        let svc = service(api.clone());
        let additional = vec!["acme/tools".to_string()];

        svc.token_with_expiry_for_repositories("acme/site", &additional, None)
            .await
            .expect("prime");
        svc.evict_repo("ACME", "TOOLS").await;
        svc.token_with_expiry_for_repositories("acme/site", &additional, None)
            .await
            .expect("re-mint after eviction");

        assert_eq!(api.mint_count(), 2);
    }

    #[tokio::test]
    async fn re_mint_inside_buffer() {
        let api = Arc::new(FakeApi::new(1));
        let config = test_config();
        let svc = GithubAppTokens::with_api(&config, api.clone()).expect("svc");

        // Inject an about-to-expire token directly into the cache.
        let key = TokenKey {
            repositories: vec!["acme/site".to_string()],
            perms: default_permissions(),
        };
        {
            let mut cache = svc.inner.token_cache.lock().unwrap();
            cache.insert(
                key,
                CachedToken {
                    token: SecretString::from("ghs_expired".to_string()),
                    expires_at: SystemTime::now() + Duration::from_secs(100), // inside 300s buffer
                },
            );
        }

        let t = svc.token_for_repo("acme/site", None).await.expect("ok");
        assert_ne!(t.expose_secret(), "ghs_expired", "must re-mint");
        assert_eq!(api.mint_count(), 1);
    }

    #[tokio::test]
    async fn token_with_expiry_returns_a_future_expiry_and_caches() {
        let api = Arc::new(FakeApi::new(7));
        let svc = service(api.clone());

        let (t1, exp1) = svc
            .token_with_expiry_for_repo("acme/site", None)
            .await
            .expect("first");
        assert!(exp1 > SystemTime::now(), "expiry must be in the future");
        // A second call is a cache hit: same token, same expiry, no new mint.
        let (t2, exp2) = svc
            .token_with_expiry_for_repo("acme/site", None)
            .await
            .expect("second");
        assert_eq!(t1.expose_secret(), t2.expose_secret());
        assert_eq!(exp1, exp2, "cached expiry must be stable");
        assert_eq!(api.mint_count(), 1, "only one mint across both calls");
    }

    #[tokio::test]
    async fn forced_variant_re_mints_over_a_live_cache_entry() {
        // The primitive every SESSION-bound token goes through (#384 rotation, #3410
        // delivery): it must ignore an entry the cached variant would happily serve,
        // and it must leave the fresh token behind as the new cache entry.
        let api = Arc::new(FakeApi::new(9));
        let svc = service(api.clone());

        let (cached, _) = svc
            .token_with_expiry_for_repo("acme/site", None)
            .await
            .expect("prime");
        let (forced, forced_exp) = svc
            .token_with_expiry_for_repo_forced("acme/site", None)
            .await
            .expect("forced");
        assert_ne!(
            cached.expose_secret(),
            forced.expose_secret(),
            "forced must re-mint even though the cached entry is still servable"
        );
        assert!(
            forced_exp > SystemTime::now() + Duration::from_secs(3000),
            "the forced call returns a full-TTL expiry"
        );
        assert_eq!(api.mint_count(), 2, "exactly one extra mint");

        // The forced mint replaced the cache entry, so ordinary readers pick it up.
        let (after, after_exp) = svc
            .token_with_expiry_for_repo("acme/site", None)
            .await
            .expect("after");
        assert_eq!(after.expose_secret(), forced.expose_secret());
        assert_eq!(after_exp, forced_exp);
        assert_eq!(api.mint_count(), 2, "the follow-up read is a cache hit");
    }

    #[tokio::test]
    async fn distinct_perms_get_distinct_tokens() {
        let api = Arc::new(FakeApi::new(1));
        let svc = service(api.clone());

        let perms_a = TokenPermissions {
            contents: Some("write".to_string()),
            ..TokenPermissions::default()
        };
        let perms_b = TokenPermissions {
            contents: Some("read".to_string()),
            ..TokenPermissions::default()
        };

        let t1 = svc
            .token_for_repo("acme/site", Some(perms_a))
            .await
            .expect("a");
        let t2 = svc
            .token_for_repo("acme/site", Some(perms_b))
            .await
            .expect("b");
        assert_ne!(
            t1.expose_secret(),
            t2.expose_secret(),
            "different perms => different tokens"
        );
        assert_eq!(api.mint_count(), 2);
    }

    #[tokio::test]
    async fn installation_cached_then_invalidated_on_gone() {
        let api = Arc::new(FakeApi::new(1));
        let svc = service(api.clone());

        // First call caches the installation.
        svc.token_for_repo("acme/site", None).await.expect("first");
        let calls_after_first = api.installation_calls();

        // Second call reuses cached installation AND cached token.
        svc.token_for_repo("acme/site", None).await.expect("second");
        assert_eq!(
            api.installation_calls(),
            calls_after_first,
            "installation should be cached"
        );

        // Inject a nearly-expired token so the next call will try to mint.
        {
            let mut cache = svc.inner.token_cache.lock().unwrap();
            let key = TokenKey {
                repositories: vec!["acme/site".to_string()],
                perms: default_permissions(),
            };
            if let Some(cached) = cache.get_mut(&key) {
                cached.expires_at = SystemTime::now() + Duration::from_secs(100);
            }
        }

        // Make the next mint return Gone, then succeed.
        api.set_next_mint_gone(true);
        svc.token_for_repo("acme/site", None)
            .await
            .expect("recovered from Gone");
        // After Gone, caches are invalidated => re-resolve => re-mint.
        assert!(
            api.installation_calls() > calls_after_first,
            "installation must be re-resolved after Gone"
        );
    }

    #[tokio::test]
    async fn not_installed_carries_install_url() {
        let api = Arc::new(FakeApi::new(1));
        api.set_next_install_not_found(true);
        let svc = service(api.clone());

        let err = svc
            .token_for_repo("acme/missing", None)
            .await
            .expect_err("must fail");
        match err {
            GithubAppError::NotInstalled { install_url, .. } => {
                assert!(
                    install_url.is_some(),
                    "must carry install URL when slug configured"
                );
                assert!(
                    install_url.unwrap().contains("fkst-test"),
                    "URL must contain slug"
                );
            }
            other => panic!("expected NotInstalled, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn invalid_repo_shape_rejected() {
        let api = Arc::new(FakeApi::new(1));
        let svc = service(api.clone());

        // Cases that don't match ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$
        for bad in &[
            "noslash",
            "a/../../../b",
            "a/b/c",
            "",
            "a/",
            "has space/repo",
        ] {
            let err = svc
                .token_for_repo(bad, None)
                .await
                .expect_err("must reject");
            assert!(
                matches!(err, GithubAppError::InvalidRepoRef),
                "{bad}: got {err:?}"
            );
        }
    }

    #[test]
    fn default_permissions_is_least_privilege_without_administration() {
        // Post-Model-B: the default reconcile/read/comment mint writes
        // contents/issues/pull_requests but MUST NOT request `administration`
        // — no App-token operation administers the repo, and the App is
        // documented not to hold Administration (deployment guide §14.3), so a
        // default that carried it would 422 the whole reconcile. `metadata` is
        // implicit on installation tokens, so it is deliberately left unset.
        let perms = default_permissions();
        assert_eq!(perms.contents.as_deref(), Some("write"));
        assert_eq!(perms.pull_requests.as_deref(), Some("write"));
        assert_eq!(perms.issues.as_deref(), Some("write"));
        assert_eq!(
            perms.administration, None,
            "default token must not request administration"
        );
        assert_eq!(perms.metadata, None);
    }

    #[test]
    fn session_permissions_is_least_privilege_without_administration() {
        // Issue #359 (Model B): the session pod's token grants write to
        // contents/issues/pull_requests but MUST NOT carry `administration`.
        let perms = session_permissions();
        assert_eq!(perms.contents.as_deref(), Some("write"));
        assert_eq!(perms.issues.as_deref(), Some("write"));
        assert_eq!(perms.pull_requests.as_deref(), Some("write"));
        assert_eq!(
            perms.administration, None,
            "session token must not request administration"
        );
        assert_eq!(perms.metadata, None);
        // No App-token preset requests administration any more (the App is
        // documented not to hold it).
        assert_eq!(default_permissions().administration, None);
    }

    // ---- stateless resolution (#141) -----------------------------------------

    #[tokio::test]
    async fn resolve_uses_on_demand_probe_then_caches() {
        // First mint cold-probes the installation once; a second mint within the
        // TTL is a cache hit (no second probe). Replaces the removed durable
        // store: resolution is now probe-on-cold-cache, in-memory only.
        let api = Arc::new(FakeApi::new(1));
        let svc = service(api.clone());

        let _ = svc.token_for_repo("acme/site", None).await.expect("first");
        assert_eq!(
            api.installation_calls(),
            1,
            "the cold cache triggers exactly one on-demand installation probe"
        );

        let _ = svc.token_for_repo("acme/site", None).await.expect("second");
        assert_eq!(
            api.installation_calls(),
            1,
            "a second call within TTL is a cache hit (no extra probe)"
        );
    }

    #[tokio::test]
    async fn evict_repo_busts_installation_cache() {
        // Prime the cache, evict, then assert the next resolve re-probes (the
        // cache was busted) AND the cross-worker broadcast fired once per evict.
        let api = Arc::new(FakeApi::new(1));
        let broadcaster = Arc::new(RecordingBroadcaster::default());
        let config = test_config();
        let svc =
            GithubAppTokens::with_api_and_broadcaster(&config, api.clone(), broadcaster.clone())
                .expect("svc");

        let _ = svc.token_for_repo("acme/site", None).await.expect("prime");
        assert_eq!(api.installation_calls(), 1, "primed with one probe");

        svc.evict_repo("acme", "site").await;
        assert_eq!(
            broadcaster.broadcasts.lock().unwrap().clone(),
            vec!["acme/site".to_string()],
            "evict_repo broadcasts the eviction to other workers exactly once"
        );

        // The token cache was also busted, so the next call re-resolves the
        // installation (the probe count grows).
        let _ = svc
            .token_for_repo("acme/site", None)
            .await
            .expect("after evict");
        assert_eq!(
            api.installation_calls(),
            2,
            "installation cache was busted; resolve re-probes after eviction"
        );
    }

    #[test]
    fn installation_ttl_has_jitter_within_bounds() {
        // The jitter helper must stay within [0, JITTER], and the computed
        // expiry within [now+BASE, now+BASE+JITTER]. Sample many times to catch
        // an off-by-one at either inclusive bound.
        let jitter_max = INSTALLATION_TTL_JITTER;
        for _ in 0..1000 {
            let jitter = rand_jitter();
            assert!(
                jitter <= jitter_max,
                "jitter {jitter:?} exceeds max {jitter_max:?}"
            );
            // (Duration is unsigned, so the lower bound `>= 0` is structural.)

            let before = SystemTime::now();
            let expires_at = before + INSTALLATION_TTL_BASE + rand_jitter();
            let lower = before + INSTALLATION_TTL_BASE;
            let upper = before + INSTALLATION_TTL_BASE + INSTALLATION_TTL_JITTER;
            assert!(
                expires_at >= lower,
                "expiry {expires_at:?} earlier than now+BASE {lower:?}"
            );
            assert!(
                expires_at <= upper,
                "expiry {expires_at:?} later than now+BASE+JITTER {upper:?}"
            );
        }
    }

    #[tokio::test]
    async fn probe_installation_distinguishes_states() {
        // Installed: a token mints.
        let api = Arc::new(FakeApi::new(1));
        let svc = service(api.clone());
        assert_eq!(
            svc.probe_installation("acme/site").await.expect("probe"),
            InstallationProbe::Installed
        );

        // Not installed: the installation lookup 404s.
        let api = Arc::new(FakeApi::new(1));
        api.set_next_install_not_found(true);
        let svc = service(api.clone());
        match svc.probe_installation("acme/missing").await.expect("probe") {
            InstallationProbe::NotInstalled { install_url } => {
                assert!(install_url.is_some(), "carries install url when slug set");
            }
            other => panic!("expected NotInstalled, got {other:?}"),
        }
    }
}
