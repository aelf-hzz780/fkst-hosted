//! The action executor: turn one pure [`ReconcileAction`] into its Kubernetes /
//! GitHub effect (issue #359 §4.2/§5.3, PR5b).
//!
//! The planner ([`crate::reconcile::desired::plan_repo`]) is a pure function; this
//! module is its effectful other half. Every effect is IDEMPOTENT and BEST-EFFORT:
//! a spawn is a 409-tolerant create, a kill/cleanup is a 404-tolerant delete, a
//! flag/clear is an additive label + one comment. Nothing here ever panics or
//! aborts the caller — every failure is logged with context and swallowed at THIS
//! boundary so one bad action never stalls the reconcile of the rest of the repo.
//!
//! Secret hygiene: the minted installation token is serialized into the
//! `github-token` Secret value and never logged; comments/labels carry only public
//! metadata (the offending refs / the parser's 422 message).

use std::collections::BTreeMap;
use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use crate::access_policy::AccessPolicy;
use crate::config::Config;
use crate::disposable_environment::{
    DisposableEnvironmentLookup, DisposableEnvironmentRegistry, DISPOSABLE_ENVIRONMENT_MARKER,
};
use crate::environment_profile::EnvironmentProfileStore;
use crate::github_app::listing::GithubListing;
use crate::github_app::{session_permissions, GithubAppError, GithubAppTokens};
use crate::k8s::{session_github_token_json, SessionPodSpec};
use crate::models::RepoRef;
use crate::reconcile::announce::announce_session_comment;
use crate::reconcile::branches::DEFAULT_TARGET_BRANCH;
use crate::reconcile::desired::{
    runtime_config_hash, KillReason, ReconcileAction, SessionRegistration,
};
use crate::reconcile::execute_comments::{
    config_rejected_comment, env_not_ready_comment, env_verify_failed_comment,
    flag_invalid_comment, invalid_refs_comment, trigger_unauthorized_comment,
};
use crate::reconcile::github_contents::GitHubContentsReader;
use crate::reconcile::reachability;
use crate::reconcile::retire::retire_work_issues;
use crate::reconcile::work_labels::{apply_work_label_namespace, WorkLabelError};
use crate::session_backend::{BackendError, EnsureOutcome, SessionBackend};
use crate::session_spec::creds::{credential_secret_data, StorageWriterCreds};

use super::{
    SUBSTRATE_ANNOUNCED_LABEL, SUBSTRATE_CONFIG_REJECTED_LABEL, SUBSTRATE_INVALID_LABEL,
    TRIGGER_UNAUTHORIZED_LABEL,
};

/// The `validation-status` annotation value a fully-written environment carries;
/// only a `ready` environment is injected into a session (mirrors Model A).
const ENV_STATUS_READY: &str = "ready";

/// Everything the executor needs, bundled so the per-repo driver + the loops can
/// share ONE cheap-to-clone context: the Kubernetes client, the GitHub App token
/// minter (+ comment/label), the listing transport, an HTTP client for the
/// reachability probe, and the loaded config. Every field is itself cheap to clone
/// (all are `Arc`-backed or handles), so a `ReconcileCtx` is cheap to clone into a
/// per-repo task.
#[derive(Clone)]
pub struct ReconcileCtx {
    /// The session runtime the executor drives every pod effect through (spawn /
    /// mark-pending / stop / cleanup / observe). Backend-neutral: the executor never
    /// touches a concrete Kubernetes type, only this `Arc<dyn SessionBackend>`.
    pub backend: Arc<dyn SessionBackend>,
    /// The environment-profile store the spawn pre-flight reads
    /// (`resolve_environment`). Held behind the backend-agnostic
    /// [`EnvironmentProfileStore`] trait so the storage backend is swappable.
    pub env_store: Arc<dyn EnvironmentProfileStore>,
    /// GitHub App token service: mints the session token + posts comments/labels.
    pub github: GithubAppTokens,
    /// Read-side GitHub transport the driver enumerates issues + counts work with.
    pub listing: Arc<dyn GithubListing>,
    /// Unauthenticated HTTP client for the package-ref reachability pre-flight.
    pub http: reqwest::Client,
    /// The loaded control-plane config (pod knobs, reconciler knobs, LLM key).
    pub config: Config,
    /// Repos with ≥1 open trigger registration. [`reconcile_repo`] maintains it and
    /// the sweep re-enqueues each member, so a first-spawn repo (registration but no
    /// pod) is reconciled every sweep instead of only by the slow full-resync.
    pub active_repos: crate::reconcile::ActiveRepos,
    /// Per-repo issue-template ensure gate (mirrors `active_repos`): bounds the
    /// version-aware template reconcile to one GitHub round-trip per repo per
    /// (version, TTL) so it is a cheap no-op on the vast majority of reconciles.
    pub ensured_templates: crate::reconcile::EnsuredTemplates,
    /// TTL cache shared by manifest expansion, work-label discovery, and package
    /// reachability contents reads across reconcile sweeps.
    pub contents_cache: crate::reconcile::GitHubContentsCache,
    /// Shared public metadata request governor. Reachability must consume the same
    /// provider-token budget as manifest and work-label metadata reads.
    pub public_metadata_governor: crate::reconcile::PublicMetadataGovernor,
    /// The shared `session_id -> log-access context` registry the reconciler upserts
    /// each sweep so the identity-gated log-download endpoint can reverse a
    /// `session_id` to its authorization context. A cheap `Arc`-backed handle.
    pub log_registry: crate::log_access::LogAccessRegistry,
    /// Private create-request handoff for disposable environments. Resolution is
    /// creator-bound and entries are removed only after the backend accepts the
    /// complete sandbox credential bundle.
    pub disposable_environments: DisposableEnvironmentRegistry,
}

/// Execute ONE action for the repo it belongs to. Best-effort: logs and swallows
/// every error at this boundary (see the module docs). `repo` scopes the GitHub
/// issue effects (flag/clear); the pod effects address the deterministic
/// `fkst-sess-<session_id>` pod directly.
pub async fn execute(action: ReconcileAction, repo: &RepoRef, ctx: &ReconcileCtx) {
    let owner_repo = format!("{}/{}", repo.owner, repo.name);
    match action {
        // The session's FULL effective work-label set (explicit ∪ package-discovered)
        // becomes the pod's comma-joined work label (epic #594 I4), so a session whose
        // `### Work Label` was omitted still wakes on its packages' auto-declared labels.
        ReconcileAction::Spawn {
            reg,
            detected_work_labels,
        } => spawn_session(reg, detected_work_labels, ctx).await,
        ReconcileAction::TouchPending { session_id } => touch_pending(&session_id, ctx).await,
        ReconcileAction::RecoverCredentials {
            reg,
            detected_work_labels,
        } => recover_credentials(reg, detected_work_labels, ctx).await,
        ReconcileAction::Kill { session_id, reason } => kill(&session_id, reason, ctx).await,
        ReconcileAction::CleanupTerminal { session_id } => cleanup_terminal(&session_id, ctx).await,
        ReconcileAction::RetireWorkIssues { work_labels } => {
            // Retire the still-open work issues across EVERY label the retired session
            // claimed (its full effective set, recovered from the pod annotation). An
            // empty set (a pre-multi-label pod that recorded no label) has none to notify.
            if !work_labels.is_empty() {
                retire_work_issues(&ctx.github, ctx.listing.as_ref(), repo, &work_labels).await
            }
        }
        ReconcileAction::FlagInvalid {
            trigger_issue,
            detail,
        } => {
            flag_invalid(
                &ctx.github,
                &owner_repo,
                trigger_issue,
                &flag_invalid_comment(&detail),
            )
            .await
        }
        ReconcileAction::ClearInvalid { trigger_issue } => {
            clear_invalid(&ctx.github, &owner_repo, trigger_issue).await
        }
        ReconcileAction::FlagTriggerUnauthorized {
            trigger_issue,
            detail,
        } => {
            flag_trigger_unauthorized(
                &ctx.github,
                &owner_repo,
                trigger_issue,
                &trigger_unauthorized_comment(&detail),
            )
            .await
        }
        ReconcileAction::ClearTriggerUnauthorized { trigger_issue } => {
            clear_trigger_unauthorized(&ctx.github, &owner_repo, trigger_issue).await
        }
        ReconcileAction::AnnounceSession {
            trigger_issue,
            session_id,
            session_name,
            work_label,
            // The session's FULL effective work-label set (explicit ∪ package-discovered,
            // I2, epic #594) — rendered into the announcement (I5) so a label-less
            // auto-detect session's discovered labels appear, not just the explicit one.
            detected_work_labels,
            packages,
            package_env,
            environment,
            source_branch,
            target_branch,
            auto_merge,
            creator_login,
            full_config_hash,
        } => {
            let effective_labels = match apply_work_label_namespace(
                &detected_work_labels,
                ctx.config.reconcile.work_label_namespace.as_deref(),
            ) {
                Ok(labels) => labels,
                Err(error) => {
                    tracing::error!(
                        trigger_issue,
                        error = %error,
                        "reconcile announce: effective work-label validation failed"
                    );
                    return;
                }
            };
            let effective_explicit = work_label
                .as_ref()
                .and_then(|logical| effective_labels.logical_to_effective.get(logical).cloned());
            // Build the identity-gated log-download link from the configured public
            // base URL; `None` (unset) omits the log line. The endpoint authorizes
            // every request, so the static URL is safe to post.
            let log_url =
                ctx.config.log.public_base_url.as_ref().map(|base| {
                    format!("{}/api/v1/logs/{}", base.trim_end_matches('/'), session_id)
                });
            let comment = announce_session_comment(
                &session_name,
                effective_explicit.as_deref(),
                &effective_labels.effective,
                &packages,
                environment.as_deref(),
                source_branch.as_deref(),
                &target_branch,
                auto_merge,
                &creator_login,
                // The dashboard block renders only when a frontend URL is set.
                ctx.config.log.frontend_url.as_deref(),
                log_url.as_deref(),
                &full_config_hash,
                &package_env,
            );
            announce_session(&ctx.github, &owner_repo, trigger_issue, &comment).await
        }
        ReconcileAction::RejectConfigChange { trigger_issue } => {
            reject_config_change(&ctx.github, &owner_repo, trigger_issue).await
        }
    }
}

// --- Spawn -------------------------------------------------------------------

/// Spawn a session pod for a desired-but-absent registration: reachability →
/// environment → token → pod. Any gate that fails posts issue feedback and skips
/// the spawn (never a partial pod). `detected_work_labels` is the session's FULL
/// effective work-label set — the reconciler rejects a label-less session upstream, so
/// this is always non-empty here (the pod's comma-joined work label is built from it).
async fn spawn_session(
    mut reg: SessionRegistration,
    detected_work_labels: Vec<String>,
    ctx: &ReconcileCtx,
) {
    let owner_repo = format!("{}/{}", reg.repo.owner, reg.repo.name);

    // 1. Reachability: every EFFECTIVE package ref (explicit ∪ manifest-expanded, I7)
    //    must resolve on GitHub. Author-actionable failures flag the trigger issue
    //    (comment + latch label) and skip the spawn. Transient/rate-limited reads defer
    //    the pass without mutating issue state or pod state. The shared contents reader
    //    uses the target repo installation token where scoped and only falls back
    //    anonymously for out-of-scope package repos where GitHub may hide public content
    //    from that token.
    let reach_token = match ctx.github.token_for_repo(&owner_repo, None).await {
        Ok(token) => token,
        Err(error) => {
            tracing::warn!(
                session_id = %reg.session_id,
                error = %error,
                "reconcile spawn: package reachability auth unavailable; preserving current state"
            );
            return;
        }
    };
    let mut contents_reader = GitHubContentsReader::new(
        &ctx.http,
        &ctx.config.github_api_base_url,
        Some(&reach_token),
        Some((&reg.repo.owner, &reg.repo.name)),
        Some(ctx.contents_cache.clone()),
    )
    .with_public_read_token(ctx.config.github_public_read_token.as_ref())
    .with_public_metadata_governor(ctx.public_metadata_governor.clone());
    match resolve_runtime_package_refs(&reg, &mut contents_reader).await {
        Ok(resolved) => {
            reg.effective_packages = resolved;
        }
        Err(reachability::ReachabilityError::Unreachable(bad)) => {
            tracing::info!(
                session_id = %reg.session_id,
                unreachable = bad.len(),
                "reconcile spawn: package refs could not be resolved for runtime; flagging invalid, not spawning"
            );
            flag_invalid(
                &ctx.github,
                &owner_repo,
                reg.trigger_issue,
                &invalid_refs_comment(&bad),
            )
            .await;
            return;
        }
        Err(reachability::ReachabilityError::Deferred(reason)) => {
            tracing::warn!(
                session_id = %reg.session_id,
                reason = %reason,
                "reconcile spawn: runtime package-ref resolution deferred; preserving current state"
            );
            return;
        }
    }
    if let Err(error) =
        reachability::check_reachable(&reg.effective_packages, &mut contents_reader).await
    {
        match error {
            reachability::ReachabilityError::Unreachable(bad) => {
                tracing::info!(
                    session_id = %reg.session_id,
                    unreachable = bad.len(),
                    "reconcile spawn: package refs unreachable; flagging invalid, not spawning"
                );
                flag_invalid(
                    &ctx.github,
                    &owner_repo,
                    reg.trigger_issue,
                    &invalid_refs_comment(&bad),
                )
                .await;
            }
            reachability::ReachabilityError::Deferred(reason) => {
                tracing::warn!(
                    session_id = %reg.session_id,
                    reason = %reason,
                    "reconcile spawn: package reachability deferred; preserving current state"
                );
            }
        }
        return;
    }

    // Provision the target ref before constructing a runtime. This is retried on
    // every spawn pass, never resets an existing target, and deliberately emits
    // logs only: the spawn path has no durable comment-dedupe latch.
    let Some(branches) = ensure_branch_topology(&reg, ctx).await else {
        return;
    };

    // 2-5. Rebuild the launch spec + complete credential bundle from authoritative
    // sources. The same resolver drives live-runtime recovery, so spawn and restart
    // healing cannot drift to different credential layouts.
    let (spec, creds) = match resolve_session_credentials(
        &reg,
        &detected_work_labels,
        &branches,
        ctx,
    )
    .await
    {
        Ok(ready) => ready,
        Err(CredentialResolutionError::EnvironmentBlocked { comment }) => {
            post_comment_best_effort(&ctx.github, &owner_repo, reg.trigger_issue, &comment).await;
            return;
        }
        Err(CredentialResolutionError::TokenMintFailed(error)) => {
            tracing::error!(session_id = %reg.session_id, error = %error, "reconcile spawn: token mint failed; not spawning");
            return;
        }
        Err(CredentialResolutionError::WorkLabelsInvalid(error)) => {
            tracing::error!(session_id = %reg.session_id, error = %error, "reconcile spawn: effective work labels invalid; not spawning");
            return;
        }
    };

    // 6. Ensure the session runtime exists (409 = already-live no-op). The backend
    //    builds + creates the pod and its owner-referenced creds Secret; on failure it
    //    has already logged the specific error, so an `Err` here is a swallowed no-op.
    match ctx.backend.ensure_session(&spec, creds).await {
        Ok(EnsureOutcome::Created) => {
            complete_disposable_handoff(&reg, ctx);
            tracing::info!(session_id = %spec.session_id, owner = %reg.repo.owner, "reconcile spawn: session pod created")
        }
        Ok(EnsureOutcome::AlreadyLive) => {
            complete_disposable_handoff(&reg, ctx);
            tracing::info!(session_id = %spec.session_id, "reconcile spawn: session pod already live (no-op)")
        }
        Err(_) => {}
    }
}

async fn resolve_runtime_package_refs(
    reg: &SessionRegistration,
    contents_reader: &mut GitHubContentsReader<'_>,
) -> Result<Vec<crate::goals::trigger_parse::PackageRef>, reachability::ReachabilityError> {
    let mut resolved = Vec::with_capacity(reg.effective_packages.len());
    let mut failures = Vec::new();
    for package in &reg.effective_packages {
        match contents_reader.resolve_runtime_package_ref(package).await {
            Ok(package) => resolved.push(package),
            Err(error) if error.is_deferred() => {
                return Err(reachability::ReachabilityError::Deferred(error.to_string()));
            }
            Err(error) => failures.push((reachability::render_ref(package), error.to_string())),
        }
    }
    if failures.is_empty() {
        Ok(resolved)
    } else {
        Err(reachability::ReachabilityError::Unreachable(failures))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedBranchTopology {
    upstream: String,
    integration: String,
}

/// Resolve the source/upstream branch and ensure the target/integration branch
/// exists. The source remains load-bearing after target creation: github-devloop
/// promotes completed integration work back into it.
async fn ensure_branch_topology(
    reg: &SessionRegistration,
    ctx: &ReconcileCtx,
) -> Option<ResolvedBranchTopology> {
    let owner_repo = format!("{}/{}", reg.repo.owner, reg.repo.name);
    let upstream = match &reg.def.source_branch {
        Some(source) => source.clone(),
        None => match ctx.github.repo_default_branch(&owner_repo).await {
            Ok(source) => source,
            Err(error) => {
                tracing::warn!(
                    session_id = %reg.session_id,
                    error = %error,
                    "reconcile spawn: default source branch lookup failed; retrying next pass"
                );
                return None;
            }
        },
    };
    let integration = reg
        .def
        .target_branch
        .clone()
        .unwrap_or_else(|| DEFAULT_TARGET_BRANCH.to_string());
    let topology = ResolvedBranchTopology {
        upstream,
        integration,
    };

    match ctx
        .github
        .branch_head_sha(&owner_repo, &topology.integration)
        .await
    {
        Ok(Some(_)) => return Some(topology),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(
                session_id = %reg.session_id,
                target_branch = %topology.integration,
                error = %error,
                "reconcile spawn: target branch lookup failed; retrying next pass"
            );
            return None;
        }
    }

    let source_sha = match ctx
        .github
        .branch_head_sha(&owner_repo, &topology.upstream)
        .await
    {
        Ok(Some(sha)) => sha,
        Ok(None) => {
            tracing::warn!(
                session_id = %reg.session_id,
                source_branch = %topology.upstream,
                "reconcile spawn: source branch disappeared before target provisioning; retrying next pass"
            );
            return None;
        }
        Err(error) => {
            tracing::warn!(
                session_id = %reg.session_id,
                source_branch = %topology.upstream,
                error = %error,
                "reconcile spawn: source branch lookup failed; retrying next pass"
            );
            return None;
        }
    };
    match ctx
        .github
        .create_ref(&owner_repo, &topology.integration, &source_sha)
        .await
    {
        Ok(()) | Err(GithubAppError::RefExists) => Some(topology),
        Err(error) => {
            tracing::warn!(
                session_id = %reg.session_id,
                source_branch = %topology.upstream,
                target_branch = %topology.integration,
                error = %error,
                "reconcile spawn: target branch creation failed; retrying next pass"
            );
            None
        }
    }
}

/// Rebuild and adopt the complete credential bundle for a live pending runtime.
/// `ensure_session` remains the single idempotent backend boundary: Kubernetes keeps
/// its already-live no-op, while OpenSandbox uses the supplied bundle to reconstruct
/// its process-local cache and restore a missing sentinel without replacing the
/// deterministically identified runtime.
async fn recover_credentials(
    mut reg: SessionRegistration,
    detected_work_labels: Vec<String>,
    ctx: &ReconcileCtx,
) {
    let session_id = reg.session_id.clone();
    let owner_repo = format!("{}/{}", reg.repo.owner, reg.repo.name);
    match ctx.backend.credential_recovery_needed(&session_id).await {
        Ok(false) => return,
        Ok(true) => {}
        Err(error) => {
            tracing::warn!(
                session_id = %session_id,
                error = %error,
                "reconcile credential recovery: need probe failed; retrying next reconcile"
            );
            return;
        }
    }
    // A backend may report recovery needed and then discover the runtime vanished
    // at `ensure_session`. Apply the same branch precondition as the ordinary
    // spawn path before that race can recreate a runtime.
    let recovery_token = match ctx.github.token_for_repo(&owner_repo, None).await {
        Ok(token) => token,
        Err(error) => {
            tracing::warn!(
                session_id = %session_id,
                error = %error,
                "reconcile credential recovery: package ref auth unavailable; retrying next reconcile"
            );
            return;
        }
    };
    let mut contents_reader = GitHubContentsReader::new(
        &ctx.http,
        &ctx.config.github_api_base_url,
        Some(&recovery_token),
        Some((&reg.repo.owner, &reg.repo.name)),
        Some(ctx.contents_cache.clone()),
    )
    .with_public_read_token(ctx.config.github_public_read_token.as_ref())
    .with_public_metadata_governor(ctx.public_metadata_governor.clone());
    match resolve_runtime_package_refs(&reg, &mut contents_reader).await {
        Ok(resolved) => {
            reg.effective_packages = resolved;
        }
        Err(reachability::ReachabilityError::Unreachable(bad)) => {
            tracing::warn!(
                session_id = %session_id,
                unreachable = bad.len(),
                "reconcile credential recovery: runtime package-ref resolution failed; retrying next reconcile"
            );
            return;
        }
        Err(reachability::ReachabilityError::Deferred(reason)) => {
            tracing::warn!(
                session_id = %session_id,
                reason = %reason,
                "reconcile credential recovery: runtime package-ref resolution deferred; retrying next reconcile"
            );
            return;
        }
    }
    let Some(branches) = ensure_branch_topology(&reg, ctx).await else {
        return;
    };
    let (spec, creds) = match resolve_session_credentials(
        &reg,
        &detected_work_labels,
        &branches,
        ctx,
    )
    .await
    {
        Ok(ready) => ready,
        Err(CredentialResolutionError::EnvironmentBlocked { .. }) => {
            tracing::warn!(
                session_id = %session_id,
                "reconcile credential recovery: environment unavailable; retrying next reconcile"
            );
            return;
        }
        Err(CredentialResolutionError::TokenMintFailed(error)) => {
            tracing::warn!(
                session_id = %session_id,
                error = %error,
                "reconcile credential recovery: token mint failed; retrying next reconcile"
            );
            return;
        }
        Err(CredentialResolutionError::WorkLabelsInvalid(error)) => {
            tracing::error!(
                session_id = %session_id,
                error = %error,
                "reconcile credential recovery: effective work labels invalid"
            );
            return;
        }
    };

    match ctx.backend.ensure_session(&spec, creds).await {
        Ok(EnsureOutcome::Created) => {
            complete_disposable_handoff(&reg, ctx);
            tracing::warn!(
                session_id = %session_id,
                "reconcile credential recovery: runtime vanished after observation; recreated with complete credentials"
            )
        }
        Ok(EnsureOutcome::AlreadyLive) => {
            complete_disposable_handoff(&reg, ctx);
            tracing::debug!(
                session_id = %session_id,
                "reconcile credential recovery: complete credential bundle adopted"
            )
        }
        Err(error) => tracing::warn!(
            session_id = %session_id,
            error = %error,
            "reconcile credential recovery: backend ensure failed; retrying next reconcile"
        ),
    }
}

enum CredentialResolutionError {
    EnvironmentBlocked { comment: String },
    TokenMintFailed(GithubAppError),
    WorkLabelsInvalid(WorkLabelError),
}

/// Resolve the current full session credential bundle from durable/control-plane
/// sources: the registration, environment store, static service configuration, and a
/// repository-scoped GitHub token. No bundle is persisted in GitHub or logs.
///
/// The GitHub token is FORCE-minted (#3410): see the call site for why a session may
/// never be handed a cached one.
async fn resolve_session_credentials(
    reg: &SessionRegistration,
    detected_work_labels: &[String],
    branches: &ResolvedBranchTopology,
    ctx: &ReconcileCtx,
) -> Result<(SessionPodSpec, BTreeMap<String, SecretString>), CredentialResolutionError> {
    let environment = match resolve_environment(reg, ctx).await {
        EnvResolution::Proceed(environment) => environment,
        EnvResolution::Blocked { comment } => {
            return Err(CredentialResolutionError::EnvironmentBlocked { comment });
        }
    };

    let owner_repo = format!("{}/{}", reg.repo.owner, reg.repo.name);
    // FORCED re-mint (#3410). A session is a LONG-LIVED consumer of this token, and the
    // control plane only revisits it every `pod_token_refresh_secs` (default 45 min).
    // The cached variant may legally serve a token with as little as the shared
    // `EXPIRY_BUFFER` (5 min) of life left — harmless for the reconciler's own
    // millisecond read calls, fatal here: the session's `gh`/`git` would start returning
    // `Bad credentials` minutes after spawn and stay broken until the next rotation tick.
    // Nor is the poisoning entry rare: the cache is keyed on `(repo, permissions)` and
    // `session_permissions()` is structurally equal to `default_permissions()`, so ANY
    // App call on the repo — the reachability probe a few lines up, a branch lookup, an
    // issue comment — leaves behind the entry this mint would otherwise read.
    // Forcing the mint makes the delivered life a full token TTL, which
    // [`ReconcileConfig`] already bounds strictly above `pod_token_refresh_secs`, so the
    // next rotation always lands before expiry. This is the same reasoning the rotation
    // sweep applies (`k8s::token_rotation::rotate_one`); delivery — spawn AND
    // crash-recovery, on both session backends — needs it just as much.
    let implementation_repos = ctx
        .config
        .delivery_grants
        .implementation_repos_for(&reg.repo);
    let mint_result = if implementation_repos.is_empty() {
        ctx.github
            .token_with_expiry_for_repo_forced(&owner_repo, Some(session_permissions()))
            .await
    } else {
        ctx.github
            .token_with_expiry_for_repositories_forced(
                &owner_repo,
                &implementation_repos,
                Some(session_permissions()),
            )
            .await
    };
    let (token, expires_at) = match mint_result {
        Ok(pair) => pair,
        Err(error) => return Err(CredentialResolutionError::TokenMintFailed(error)),
    };
    let github_token_json = session_github_token_json(&token, expires_at);
    let spec = session_pod_spec_from(
        reg,
        detected_work_labels,
        branches,
        ctx.config.reconcile.github_bot_login.clone(),
        &ctx.config.access,
        ctx.config.delivery_grants.session_json_for(&reg.repo),
        ctx.config.reconcile.work_label_namespace.as_deref(),
    )
    .map_err(CredentialResolutionError::WorkLabelsInvalid)?;
    let storage = storage_writer_creds(&ctx.config);
    let creds = credential_secret_data(
        &github_token_json,
        ctx.config.llm_api_key.expose_secret(),
        environment
            .user_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str())),
        &environment.install,
        &environment.secret_keys,
        storage,
    )
    .into_iter()
    .map(|(key, value)| (key, SecretString::from(value)))
    .collect();

    Ok((spec, creds))
}

/// The transient registry is only an API-to-reconciler handoff. Once the
/// backend confirms it accepted the complete bundle, the sandbox/backend owns
/// the material and the control plane forgets it.
fn complete_disposable_handoff(reg: &SessionRegistration, ctx: &ReconcileCtx) {
    if reg.def.environment.as_deref() != Some(DISPOSABLE_ENVIRONMENT_MARKER) {
        return;
    }
    let Some(creator_id) = reg.creator_id else {
        return;
    };
    if ctx.disposable_environments.remove(
        &reg.repo.owner,
        &reg.repo.name,
        reg.trigger_issue,
        creator_id,
    ) {
        tracing::info!(
            session_id = %reg.session_id,
            "reconcile spawn: disposable environment handoff consumed"
        );
    }
}

/// Build the launch spec from a registration + its effective work-label set (pure;
/// unit-tested). `package_roots` are the EFFECTIVE package refs (explicit ∪
/// manifest-expanded, I7) rendered back to `owner/repo@ref:path` — so the pod clones a
/// manifest's packages too (`FKST_SESSION_PACKAGE_ROOTS`). The pod's `work_label` is the
/// comma-joined `detected_work_labels` (the explicit `### Work Label` ∪ package-discovered
/// labels — the set that actually wakes the session), NOT just the explicit label, so a
/// `### Work Label`-less session runs on its packages' auto-declared labels (epic #594
/// I4). `bot_login` falls back to empty when unset.
fn session_pod_spec_from(
    reg: &SessionRegistration,
    detected_work_labels: &[String],
    branches: &ResolvedBranchTopology,
    bot_login: Option<String>,
    access: &AccessPolicy,
    delivery_grants_json: Option<String>,
    work_label_namespace: Option<&str>,
) -> Result<SessionPodSpec, WorkLabelError> {
    let labels = apply_work_label_namespace(detected_work_labels, work_label_namespace)?;
    Ok(SessionPodSpec {
        session_id: reg.session_id.clone(),
        installation_id: reg.installation_id,
        repo: reg.repo.clone(),
        trigger_issue_number: reg.trigger_issue,
        package_roots: reg
            .effective_packages
            .iter()
            .map(reachability::render_ref)
            .collect(),
        work_label: crate::k8s::work_label_wire::join_work_labels(&labels.effective),
        work_label_map_json: labels.map_json(),
        // Serialized only when the session configures at least one package, so an
        // unconfigured session renders no key. BTreeMap ordering makes the JSON
        // deterministic, which matters because this value feeds the runtime config
        // hash: a non-deterministic rendering would look like config drift and
        // respawn the pod on every pass.
        package_env_json: if reg.effective_package_env.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&reg.effective_package_env)
                    .expect("a BTreeMap of strings always serializes"),
            )
        },
        bot_login: bot_login.unwrap_or_default(),
        config_hash: runtime_config_hash(&reg.config_hash, work_label_namespace),
        output_lang: reg.def.output_lang.clone(),
        engine_config: reg.def.engine_config.clone(),
        creator_login: reg.creator_login.clone(),
        contributors: session_contributors(reg, access),
        upstream_branch: branches.upstream.clone(),
        target_branch: branches.integration.clone(),
        delivery_grants_json,
    })
}

/// Package-side work authors: creator first, then Session Collaborators, then
/// login-shaped deployment admins. Log-access/FKST-Contributor entries are not
/// work authority and deliberately do not feed this environment contract.
fn session_contributors(reg: &SessionRegistration, access: &AccessPolicy) -> Vec<String> {
    let mut contributors: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let creator = reg.creator_login.trim();
    let admin_logins: Vec<&str> = access.global_admin_login_entries().collect();
    let excluded_admins = access
        .global_admin_count()
        .saturating_sub(admin_logins.len());
    if excluded_admins > 0 {
        tracing::debug!(
            excluded_global_admin_entries = excluded_admins,
            "session env: numeric global-admin entries omitted from login-only author policy"
        );
    }
    for token in std::iter::once(creator)
        .chain(reg.collaborators.iter().map(String::as_str))
        .chain(admin_logins)
    {
        if token.is_empty() {
            continue;
        }
        let folded = token.to_ascii_lowercase();
        if !seen.contains(&folded) {
            seen.push(folded);
            contributors.push(token.to_string());
        }
    }
    contributors
}

/// Resolve the chrono-storage SA creds to inject into a session Secret, or `None`
/// when the control plane has no storage config (the in-pod uploader then fails
/// closed — no bundle). The single configured NyxID SA serves both the control
/// plane's own storage calls and the in-pod uploader. Borrows the config, exposing
/// the client secret only to copy it into the Secret builder.
fn storage_writer_creds(config: &Config) -> Option<StorageWriterCreds<'_>> {
    let storage = config.storage.as_ref()?;
    Some(StorageWriterCreds {
        client_id: &storage.nyxid_client_id,
        client_secret: storage.nyxid_client_secret.expose_secret(),
        token_url: &storage.nyxid_token_url,
        base_url: &storage.base_url,
        bucket: &storage.bucket,
    })
}

// --- Pod lifecycle effects ---------------------------------------------------

/// Refresh a live pod's `last-pending-at` annotation to now (via the backend).
/// 404-tolerant: a pod deleted between the plan and the patch is a benign no-op.
async fn touch_pending(session_id: &str, ctx: &ReconcileCtx) {
    match ctx.backend.mark_pending(session_id).await {
        Ok(()) => tracing::debug!(session_id = %session_id, "reconcile: touched last-pending-at"),
        Err(BackendError::NotFound) => {}
        Err(error) => {
            tracing::warn!(session_id = %session_id, error = %error, "reconcile: touch last-pending-at failed")
        }
    }
}

/// Stop a pod for `reason`, honouring the configured termination grace (via the
/// backend). 404-tolerant (already gone).
async fn kill(session_id: &str, reason: KillReason, ctx: &ReconcileCtx) {
    tracing::info!(session_id = %session_id, ?reason, "reconcile: killing session pod");
    match ctx.backend.stop_session(session_id, reason).await {
        Ok(()) => {}
        Err(BackendError::NotFound) => {}
        Err(error) => {
            tracing::warn!(session_id = %session_id, error = %error, "reconcile: kill delete failed")
        }
    }
}

/// GC a terminal pod (its owner-referenced Secret cascades away in the background,
/// via the backend). 404-tolerant.
async fn cleanup_terminal(session_id: &str, ctx: &ReconcileCtx) {
    match ctx.backend.remove_terminal(session_id).await {
        Ok(()) => {
            tracing::info!(session_id = %session_id, "reconcile: cleaned up terminal session pod")
        }
        Err(BackendError::NotFound) => {}
        Err(error) => {
            tracing::warn!(session_id = %session_id, error = %error, "reconcile: terminal cleanup failed")
        }
    }
}

// --- GitHub issue effects (testable against a fake transport) -----------------

/// Flag an invalid trigger issue: post `comment`, then latch the invalid label.
/// Both are best-effort + idempotent (label add is additive; the planner emits
/// this only on the FIRST observation of an invalid issue).
async fn flag_invalid(github: &GithubAppTokens, owner_repo: &str, issue: i64, comment: &str) {
    post_comment_best_effort(github, owner_repo, issue, comment).await;
    if let Err(error) = github
        .add_issue_labels(
            owner_repo,
            issue as u64,
            &[SUBSTRATE_INVALID_LABEL.to_string()],
        )
        .await
    {
        tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: latch invalid label failed");
    }
}

/// Announce a freshly-registered session: post `comment`, then latch the durable
/// announced label. Both are best-effort + idempotent (the label add is additive;
/// the planner emits this only on the FIRST observation of a not-yet-announced valid
/// registration). Mirrors [`flag_invalid`], minus any clear path (announcements are
/// never un-latched — see [`SUBSTRATE_ANNOUNCED_LABEL`]).
async fn announce_session(github: &GithubAppTokens, owner_repo: &str, issue: i64, comment: &str) {
    post_comment_best_effort(github, owner_repo, issue, comment).await;
    if let Err(error) = github
        .add_issue_labels(
            owner_repo,
            issue as u64,
            &[SUBSTRATE_ANNOUNCED_LABEL.to_string()],
        )
        .await
    {
        tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: latch announced label failed");
    }
}

/// Reject a config edit on an already-triggered issue: post the "config is immutable"
/// feedback, then latch the durable rejected label. Both are best-effort + idempotent
/// (the label add is additive; the planner emits this only on the change TRANSITION).
/// Mirrors [`flag_invalid`]/[`announce_session`], minus any clear path — the only way
/// to change config is to close the session and open a new one.
async fn reject_config_change(github: &GithubAppTokens, owner_repo: &str, issue: i64) {
    post_comment_best_effort(github, owner_repo, issue, &config_rejected_comment()).await;
    if let Err(error) = github
        .add_issue_labels(
            owner_repo,
            issue as u64,
            &[SUBSTRATE_CONFIG_REJECTED_LABEL.to_string()],
        )
        .await
    {
        tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: latch config-rejected label failed");
    }
}

/// Clear the invalid label from an issue that now parses (404-tolerant: the label
/// may already be gone).
async fn clear_invalid(github: &GithubAppTokens, owner_repo: &str, issue: i64) {
    match github
        .remove_issue_label(owner_repo, issue as u64, SUBSTRATE_INVALID_LABEL)
        .await
    {
        Ok(()) => {
            tracing::info!(owner_repo = %owner_repo, issue, "reconcile: cleared invalid flag")
        }
        Err(GithubAppError::NotFound { .. }) => {}
        Err(error) => {
            tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: clear invalid flag failed")
        }
    }
}

/// Reject an unauthorized trigger with a durable once-only latch. The label is
/// written before the comment: it is the dedupe gate, so a failed label write must
/// not risk an unlatched duplicate comment on the next reconcile.
async fn flag_trigger_unauthorized(
    github: &GithubAppTokens,
    owner_repo: &str,
    issue: i64,
    comment: &str,
) {
    if let Err(error) = github
        .add_issue_labels(
            owner_repo,
            issue as u64,
            &[TRIGGER_UNAUTHORIZED_LABEL.to_string()],
        )
        .await
    {
        tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: latch trigger-unauthorized label failed");
        return;
    }
    post_comment_best_effort(github, owner_repo, issue, comment).await;
}

/// Clear the creator-authorization latch after authority is definitively granted.
async fn clear_trigger_unauthorized(github: &GithubAppTokens, owner_repo: &str, issue: i64) {
    match github
        .remove_issue_label(owner_repo, issue as u64, TRIGGER_UNAUTHORIZED_LABEL)
        .await
    {
        Ok(()) => {
            tracing::info!(owner_repo = %owner_repo, issue, "reconcile: cleared trigger-unauthorized flag")
        }
        Err(GithubAppError::NotFound { .. }) => {}
        Err(error) => {
            tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: clear trigger-unauthorized flag failed")
        }
    }
}

/// Post a comment, logging (never propagating) any failure.
async fn post_comment_best_effort(
    github: &GithubAppTokens,
    owner_repo: &str,
    issue: i64,
    body: &str,
) {
    if let Err(error) = github
        .post_issue_comment(owner_repo, issue as u64, body)
        .await
    {
        tracing::warn!(owner_repo = %owner_repo, issue, error = %error, "reconcile: issue comment failed");
    }
}

// --- Environment resolution (mirrors the Model-A webhook pre-flight) ----------

/// The outcome of pre-flighting the issue's named environment.
struct ResolvedEnvironment {
    user_env: BTreeMap<String, String>,
    install: Vec<String>,
    secret_keys: Vec<String>,
}

impl Drop for ResolvedEnvironment {
    fn drop(&mut self) {
        for command in &mut self.install {
            command.zeroize();
        }
        for key in &mut self.secret_keys {
            key.zeroize();
        }
        for (mut key, mut value) in std::mem::take(&mut self.user_env) {
            key.zeroize();
            value.zeroize();
        }
    }
}

enum EnvResolution {
    /// Launch with the merged variables/secret VALUES to inject, the ordered install
    /// commands to run in the pod, and the NAMES of the env vars that are secrets
    /// (so the pod can keep them out of the codex config). All empty when the issue
    /// declared no environment.
    Proceed(ResolvedEnvironment),
    /// Do NOT launch; post `comment` on the trigger issue explaining why.
    Blocked { comment: String },
}

/// Resolve either the exact disposable marker through the private handoff, or a
/// normal saved profile through the durable environment store.
async fn resolve_environment(reg: &SessionRegistration, ctx: &ReconcileCtx) -> EnvResolution {
    if reg.def.environment.as_deref() != Some(DISPOSABLE_ENVIRONMENT_MARKER) {
        return resolve_named_environment(
            ctx.env_store.as_ref(),
            reg.creator_id,
            &reg.creator_login,
            reg.def.environment.as_deref(),
        )
        .await;
    }

    let Some(creator_id) = reg.creator_id else {
        tracing::warn!(
            session_id = %reg.session_id,
            "reconcile spawn: disposable environment has no numeric creator; blocking"
        );
        return EnvResolution::Blocked {
            comment: disposable_environment_unavailable_comment(),
        };
    };
    match ctx.disposable_environments.resolve(
        &reg.repo.owner,
        &reg.repo.name,
        reg.trigger_issue,
        creator_id,
    ) {
        DisposableEnvironmentLookup::Found(material) => {
            tracing::info!(
                session_id = %reg.session_id,
                install_commands = material.install.len(),
                env_vars = material.user_env.len(),
                secret_env_vars = material.secret_keys.len(),
                "reconcile spawn: disposable environment resolved"
            );
            EnvResolution::Proceed(ResolvedEnvironment {
                user_env: material.user_env,
                install: material.install,
                secret_keys: material.secret_keys,
            })
        }
        DisposableEnvironmentLookup::Missing => {
            tracing::warn!(
                session_id = %reg.session_id,
                "reconcile spawn: disposable environment handoff missing; blocking"
            );
            EnvResolution::Blocked {
                comment: disposable_environment_unavailable_comment(),
            }
        }
        DisposableEnvironmentLookup::CreatorMismatch => {
            tracing::warn!(
                session_id = %reg.session_id,
                "reconcile spawn: disposable environment creator mismatch; blocking"
            );
            EnvResolution::Blocked {
                comment: disposable_environment_unavailable_comment(),
            }
        }
    }
}

fn disposable_environment_unavailable_comment() -> String {
    "This session's disposable one-time environment is unavailable. Close this trigger and create a new session to submit the environment again."
        .to_string()
}

/// Pre-flight the issue's named environment against the CREATOR's store (keyed by
/// the signed numeric GitHub id). An assignee-derived creator has no id in issue
/// metadata, so environment resolution is unavailable and the session proceeds
/// without an environment (auto-seeded triggers never select one). `None` → an
/// empty session. A named selection for an id-bearing creator must exist and be
/// `ready`; otherwise the launch is blocked with feedback — fail closed.
async fn resolve_named_environment(
    env_store: &dyn EnvironmentProfileStore,
    creator_id: Option<i64>,
    creator_login: &str,
    environment: Option<&str>,
) -> EnvResolution {
    let Some(creator_id) = creator_id else {
        tracing::info!(
            creator = %creator_login,
            requested_environment = environment.unwrap_or_default(),
            "reconcile spawn: creator has no numeric id; resolving no environment"
        );
        return EnvResolution::Proceed(ResolvedEnvironment {
            user_env: BTreeMap::new(),
            install: Vec::new(),
            secret_keys: Vec::new(),
        });
    };

    let name = match environment {
        None => {
            return EnvResolution::Proceed(ResolvedEnvironment {
                user_env: BTreeMap::new(),
                install: Vec::new(),
                secret_keys: Vec::new(),
            })
        }
        Some(name) => name,
    };

    match env_store.get_environment(creator_id, name).await {
        Ok(Some(record)) if record.status == ENV_STATUS_READY => {
            match env_store
                .load_environment_for_session(creator_id, name)
                .await
            {
                Ok(Some((install, user_env, secret_keys))) => {
                    tracing::info!(
                        github_user_id = creator_id,
                        environment = %name,
                        install_commands = install.len(),
                        env_vars = user_env.len(),
                        secret_env_vars = secret_keys.len(),
                        "reconcile spawn: named environment resolved"
                    );
                    EnvResolution::Proceed(ResolvedEnvironment {
                        user_env,
                        install,
                        secret_keys,
                    })
                }
                Ok(None) => EnvResolution::Blocked {
                    comment: env_not_ready_comment(name),
                },
                Err(error) => {
                    tracing::error!(environment = %name, error = %error, "reconcile spawn: environment load failed");
                    EnvResolution::Blocked {
                        comment: env_verify_failed_comment(name),
                    }
                }
            }
        }
        Ok(_) => EnvResolution::Blocked {
            comment: env_not_ready_comment(name),
        },
        Err(error) => {
            tracing::error!(environment = %name, error = %error, "reconcile spawn: environment pre-flight read failed");
            EnvResolution::Blocked {
                comment: env_verify_failed_comment(name),
            }
        }
    }
}

#[cfg(test)]
#[path = "execute_routing_tests.rs"]
mod routing_tests;
#[cfg(test)]
#[path = "execute_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "execute_token_tests.rs"]
mod token_tests;
