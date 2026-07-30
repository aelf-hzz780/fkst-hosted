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
    validate_public_metadata_repo_pass_budget, GitHubContentsCache, GitHubContentsReader,
};
use crate::reconcile::work_labels::{
    apply_work_label_namespace, resolve_work_label_sets, WorkLabelSets,
};
use crate::routes::dashboard::{DashboardGithub, IssueWithMeta};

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
    pub public_read_token: Option<&'a SecretString>,
}

/// Resolve every registration's effective labels, fetch each distinct label's issues
/// once, and return the per-session issues plus the resolved label sets.
pub(super) async fn work_issues_by_session(
    gh: &DashboardGithub,
    token: &SecretString,
    owner: &str,
    repo: &str,
    regs: &mut [SessionRegistration],
    work_label_namespace: Option<&str>,
    metadata_reads: WorkMetadataReads<'_>,
) -> Result<WorkProjection, AppError> {
    validate_public_metadata_repo_pass_budget(
        regs.len(),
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

    // Several sessions can share package configuration, and one issue can carry
    // more than one effective label. Fetch the repo issue snapshot once, then
    // filter locally; this avoids spending one GitHub request per work label.
    let has_any_work_label = labels_by_session.values().any(|labels| !labels.is_empty());
    let repo_issues = if has_any_work_label {
        gh.issues_all(token, owner, repo, "all").await?
    } else {
        Vec::new()
    };

    let mut projected = HashMap::new();
    for reg in effective_regs {
        let mut seen = HashSet::new();
        let mut issues = Vec::new();
        if let Some(labels) = labels_by_session.get(&reg.session_id) {
            for issue in &repo_issues {
                if issue_matches_any_label(issue, labels) && seen.insert(issue.summary.number) {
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

fn issue_matches_any_label(issue: &IssueWithMeta, labels: &[String]) -> bool {
    issue.summary.labels.iter().any(|issue_label| {
        labels
            .iter()
            .any(|label| issue_label.eq_ignore_ascii_case(label))
    })
}
