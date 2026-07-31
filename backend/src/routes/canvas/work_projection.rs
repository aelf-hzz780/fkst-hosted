//! Shared read-side projection from a session registration to its GitHub work issues.
//!
//! The reconciler accepts both an explicit `### Work Label` and labels discovered from
//! the registration's effective package set, including packages supplied by a
//! `### Manifest`. Canvas reads must use that same set; otherwise a valid manifest-only
//! session runs work that the dashboard cannot display.

use std::collections::{HashMap, HashSet};

use secrecy::SecretString;

use crate::error::AppError;
use crate::reconcile::desired::SessionRegistration;
use crate::reconcile::effective_packages::resolve_effective_packages;
use crate::reconcile::github_contents::{
    count_out_of_scope_metadata_refs, validate_public_metadata_repo_pass_budget,
    GitHubContentsCache, GitHubContentsReader, PublicMetadataGovernor,
};
use crate::reconcile::routing::{route_work_issue, WorkRouting};
use crate::reconcile::work_authz::is_work_author_allowed_with_bot;
use crate::reconcile::work_issue_snapshot::MAX_UNIQUE_WORK_LABELS_PER_REPO_PASS;
use crate::reconcile::work_labels::{
    apply_work_label_namespace, resolve_work_label_sets, WorkLabelSets,
    MAX_EFFECTIVE_WORK_LABELS_PER_SESSION,
};
use crate::routes::dashboard::{DashboardGithub, IssueWithMeta};

const MAX_CANVAS_WORK_LABELS_PER_REQUEST: usize = MAX_EFFECTIVE_WORK_LABELS_PER_SESSION;

/// The work projection for a repo's sessions: each session's issues plus the
/// resolved applicable-label set the issues were fetched by (explicit
/// `### Work Label` ∪ package/manifest-discovered labels, sorted/deduplicated).
pub(super) struct WorkProjection {
    /// Deduplicated newest-first work issues keyed by session id.
    pub issues_by_session: HashMap<String, Vec<IssueWithMeta>>,
    /// Each session's full applicable work-label set, keyed by session id —
    /// the same set the reconciler's wake-gate honors, so the canvas can offer
    /// exactly the labels that will actually wake the session.
    pub labels_by_session: HashMap<String, Vec<String>>,
}

pub(super) struct WorkMetadataReads<'a> {
    pub contents_cache: GitHubContentsCache,
    pub public_metadata_governor: PublicMetadataGovernor,
    pub public_read_token: Option<&'a SecretString>,
}

pub(super) struct WorkProjectionContext<'a> {
    pub work_label_namespace: Option<&'a str>,
    pub metadata_reads: WorkMetadataReads<'a>,
    pub access_policy: &'a crate::access_policy::AccessPolicy,
    pub github_bot_login: Option<&'a str>,
}

/// Resolve every registration's effective labels, fetch each distinct label's issues
/// once, and return the per-session issues plus the resolved label sets.
pub(super) async fn work_issues_by_session(
    gh: &DashboardGithub,
    token: &SecretString,
    owner: &str,
    repo: &str,
    regs: &mut [SessionRegistration],
    context: WorkProjectionContext<'_>,
) -> Result<WorkProjection, AppError> {
    let WorkProjectionContext {
        work_label_namespace,
        metadata_reads,
        access_policy,
        github_bot_login,
    } = context;
    let manifest_public_metadata_nodes = count_out_of_scope_metadata_refs(
        regs.iter().flat_map(|reg| reg.def.manifest_refs.iter()),
        owner,
        repo,
    );
    validate_public_metadata_repo_pass_budget(
        manifest_public_metadata_nodes,
        metadata_reads.public_read_token.is_some(),
    )
    .map_err(|reason| {
        AppError::Unavailable(format!(
            "github public package metadata admission rejected before HTTP: {reason}"
        ))
    })?;
    let mut contents_reader = GitHubContentsReader::new(
        &gh.client,
        &gh.api_base,
        Some(token),
        Some((owner, repo)),
        Some(metadata_reads.contents_cache),
    )
    .with_public_read_token(metadata_reads.public_read_token)
    .with_public_metadata_governor(metadata_reads.public_metadata_governor.clone())
    .with_authenticated_read_cache(false);
    let effective = resolve_effective_packages(&mut contents_reader, regs).await;
    if let Some(reason) = effective.deferred {
        return Err(AppError::Unavailable(format!(
            "github package metadata temporarily unavailable: {reason}"
        )));
    }
    let mut resolved_regs = Vec::with_capacity(regs.len());
    for reg in regs {
        let Some(packages) = effective.by_session.get(&reg.session_id) else {
            if let Some((_, reason)) = effective
                .demotions
                .iter()
                .find(|(issue, _)| *issue == reg.trigger_issue)
            {
                tracing::debug!(
                    session_id = %reg.session_id,
                    trigger_issue = reg.trigger_issue,
                    reason = %reason,
                    "canvas work projection: effective package resolution failed"
                );
            }
            continue;
        };
        reg.effective_packages = packages.clone();
        resolved_regs.push(reg.clone());
    }

    let package_public_metadata_nodes = count_out_of_scope_metadata_refs(
        resolved_regs
            .iter()
            .flat_map(|reg| reg.effective_packages.iter()),
        owner,
        repo,
    );
    validate_public_metadata_repo_pass_budget(
        package_public_metadata_nodes,
        metadata_reads.public_read_token.is_some(),
    )
    .map_err(|reason| {
        AppError::Unavailable(format!(
            "github public package metadata admission rejected before HTTP: {reason}"
        ))
    })?;

    let WorkLabelSets {
        by_session: logical_labels_by_session,
        demotions: work_label_demotions,
        deferred: work_label_deferred,
    } = resolve_work_label_sets(&mut contents_reader, &resolved_regs).await;
    if let Some(reason) = work_label_deferred {
        return Err(AppError::Unavailable(format!(
            "github package work-label metadata temporarily unavailable: {reason}"
        )));
    }
    if !work_label_demotions.is_empty() {
        for (trigger_issue, reason) in &work_label_demotions {
            tracing::debug!(
                trigger_issue,
                reason = %reason,
                "canvas work projection: package work-label discovery failed"
            );
        }
    }
    let demoted_issues: HashSet<i64> = work_label_demotions
        .iter()
        .map(|(issue, _)| *issue)
        .collect();
    let mut labels_by_session = HashMap::new();
    let mut effective_regs = Vec::with_capacity(resolved_regs.len());
    for reg in resolved_regs {
        if demoted_issues.contains(&reg.trigger_issue) {
            continue;
        }
        let logical = logical_labels_by_session
            .get(&reg.session_id)
            .cloned()
            .unwrap_or_default();
        match apply_work_label_namespace(&logical, work_label_namespace) {
            Ok(labels) => {
                labels_by_session.insert(reg.session_id.clone(), labels.effective);
                effective_regs.push(reg);
            }
            Err(error) => tracing::debug!(
                session_id = %reg.session_id,
                trigger_issue = reg.trigger_issue,
                error = %error,
                "canvas work projection: effective work-label validation failed"
            ),
        }
    }
    enforce_canvas_work_label_budget(&mut effective_regs, &mut labels_by_session);

    let repo_issues =
        canvas_work_issues_by_label(gh, token, owner, repo, &labels_by_session).await?;

    let mut projected = HashMap::new();
    for reg in effective_regs {
        let mut seen = HashSet::new();
        let mut issues = Vec::new();
        if let Some(labels) = labels_by_session.get(&reg.session_id) {
            for issue in &repo_issues {
                let metadata = issue.summary.metadata();
                if issue_matches_any_label(issue, labels)
                    && route_work_issue(&metadata, &reg.creator_login) == WorkRouting::Routed
                    && is_work_author_allowed_with_bot(
                        &reg,
                        access_policy,
                        metadata.user_id,
                        &metadata.user_login,
                        github_bot_login,
                    )
                    && seen.insert(issue.summary.number)
                {
                    issues.push(issue.clone());
                }
            }
        }
        // Each GitHub label query is newest-first. Restore that contract after merging
        // several independently ordered result sets.
        issues.sort_by(|left, right| right.created_at.cmp(&left.created_at));
        projected.insert(reg.session_id, issues);
    }
    Ok(WorkProjection {
        issues_by_session: projected,
        labels_by_session,
    })
}

fn enforce_canvas_work_label_budget(
    regs: &mut Vec<SessionRegistration>,
    labels_by_session: &mut HashMap<String, Vec<String>>,
) {
    let mut seen = HashSet::new();
    let mut skipped = HashSet::new();
    let mut ordered: Vec<&SessionRegistration> = regs.iter().collect();
    ordered.sort_by_key(|reg| reg.trigger_issue);

    for reg in ordered {
        let labels = labels_by_session
            .get(&reg.session_id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let new_labels = labels
            .iter()
            .map(|label| label.to_ascii_lowercase())
            .filter(|label| !seen.contains(label))
            .count();
        if seen.len().saturating_add(new_labels) > MAX_CANVAS_WORK_LABELS_PER_REQUEST {
            skipped.insert(reg.session_id.clone());
            tracing::debug!(
                session_id = %reg.session_id,
                trigger_issue = reg.trigger_issue,
                max_unique_work_labels = MAX_CANVAS_WORK_LABELS_PER_REQUEST,
                "canvas work projection: skipping later session to keep aggregate issue scan bounded"
            );
            continue;
        }
        for label in labels {
            seen.insert(label.to_ascii_lowercase());
        }
    }

    if skipped.is_empty() {
        return;
    }
    regs.retain(|reg| !skipped.contains(&reg.session_id));
    for session_id in skipped {
        labels_by_session.remove(&session_id);
    }
}

async fn canvas_work_issues_by_label(
    gh: &DashboardGithub,
    token: &SecretString,
    owner: &str,
    repo: &str,
    labels_by_session: &HashMap<String, Vec<String>>,
) -> Result<Vec<IssueWithMeta>, AppError> {
    let mut labels = Vec::new();
    let mut seen_labels = HashSet::new();
    for label in labels_by_session.values().flat_map(|labels| labels.iter()) {
        let folded = label.to_ascii_lowercase();
        if seen_labels.insert(folded) {
            labels.push(label.clone());
        }
    }
    labels.sort();
    if labels.is_empty() {
        return Ok(Vec::new());
    }
    if labels.len() > MAX_UNIQUE_WORK_LABELS_PER_REPO_PASS {
        return Err(AppError::Unavailable(format!(
            "canvas work projection has {} unique work labels, exceeding the maximum of {MAX_UNIQUE_WORK_LABELS_PER_REPO_PASS}",
            labels.len()
        )));
    }

    let mut issues = Vec::new();
    let mut seen_issues = HashSet::new();
    for label in labels {
        for issue in gh.issues_by_label_all(token, owner, repo, &label).await? {
            if seen_issues.insert(issue.summary.number) {
                issues.push(issue);
            }
        }
    }
    Ok(issues)
}

fn issue_matches_any_label(issue: &IssueWithMeta, labels: &[String]) -> bool {
    issue.summary.labels.iter().any(|issue_label| {
        labels
            .iter()
            .any(|label| issue_label.eq_ignore_ascii_case(label))
    })
}
