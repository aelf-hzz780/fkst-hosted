//! Shared read-side projection from a session registration to its GitHub work issues.
//!
//! The reconciler accepts both an explicit `### Work Label` and labels discovered from
//! the registration's effective package set, including packages supplied by a
//! `### Manifest`. Canvas reads must use that same set; otherwise a valid manifest-only
//! session runs work that the dashboard cannot display.

use std::collections::{HashMap, HashSet};

use secrecy::SecretString;

use crate::error::AppError;
use crate::github_app::listing::IssueListingBudget;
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
    let manifest_metadata_refs: Vec<_> = regs
        .iter()
        .flat_map(|reg| reg.def.manifest_refs.iter().cloned())
        .collect();
    let manifest_public_metadata_nodes =
        count_out_of_scope_metadata_refs(manifest_metadata_refs.iter(), owner, repo);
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

    let aggregate_public_metadata_nodes = count_out_of_scope_metadata_refs(
        manifest_metadata_refs.iter().chain(
            resolved_regs
                .iter()
                .flat_map(|reg| reg.effective_packages.iter()),
        ),
        owner,
        repo,
    );
    validate_public_metadata_repo_pass_budget(
        aggregate_public_metadata_nodes,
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
    let mut budget = IssueListingBudget::aggregate_label_scan();
    for label in labels {
        for issue in gh
            .issues_by_label_all_with_budget(token, owner, repo, &label, &mut budget)
            .await?
        {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github_app::listing::MAX_AGGREGATE_LABEL_REQUESTS;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn tok() -> SecretString {
        SecretString::from("ghs_canvas_token".to_string())
    }

    #[tokio::test]
    async fn canvas_label_fetch_fails_closed_instead_of_pruning_sessions_over_budget() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/site/issues"))
            .and(query_param("state", "all"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "number": 7,
                    "title": "same issue",
                    "body": "",
                    "state": "open",
                    "labels": [{ "name": "fkst-run" }],
                    "user": { "login": "alice", "id": 7 },
                    "assignees": [],
                    "html_url": "https://github.com/acme/site/issues/7",
                    "created_at": "2026-07-01T00:00:00Z",
                    "updated_at": "2026-07-01T00:00:00Z",
                    "closed_at": null
                }
            ])))
            .expect(MAX_AGGREGATE_LABEL_REQUESTS as u64)
            .mount(&server)
            .await;

        let gh = DashboardGithub::new(&server.uri()).expect("dashboard github");
        let mut labels_by_session = HashMap::new();
        labels_by_session.insert(
            "s1".to_string(),
            (0..32).map(|idx| format!("work-a-{idx}")).collect(),
        );
        labels_by_session.insert(
            "s2".to_string(),
            (32..=MAX_AGGREGATE_LABEL_REQUESTS)
                .map(|idx| format!("work-b-{idx}"))
                .collect(),
        );

        let err = canvas_work_issues_by_label(&gh, &tok(), "acme", "site", &labels_by_session)
            .await
            .expect_err("canvas must fail closed when aggregate label scan exceeds budget");

        assert!(
            err.to_string()
                .contains("exceeded the aggregate request budget"),
            "{err}"
        );
    }
}
