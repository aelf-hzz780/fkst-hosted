//! Repo-level work issue snapshot.
//!
//! The GitHub Search API has a much lower rate limit than ordinary REST issue
//! listing. A reconciler pass therefore reads one bounded open-issue snapshot for
//! the repository and performs label/assignee/author routing in memory.

use std::collections::HashSet;

use secrecy::SecretString;

use crate::access_policy::AccessPolicy;
use crate::error::AppError;
use crate::github_app::listing::{GithubListing, IssueMetadata, IssueSummary};
use crate::models::RepoRef;
use crate::reconcile::desired::SessionRegistration;
use crate::reconcile::routing::{route_work_issue, WorkRouting};
use crate::reconcile::work_authz::is_work_author_allowed_with_bot;

pub const MAX_UNIQUE_WORK_LABELS_PER_REPO_PASS: usize = 256;

#[derive(Debug, Clone)]
pub struct WorkIssueSnapshot {
    issues: Vec<IssueSummary>,
}

impl WorkIssueSnapshot {
    pub async fn fetch(
        listing: &dyn GithubListing,
        token: &SecretString,
        repo: &RepoRef,
    ) -> Result<Self, AppError> {
        let issues = listing
            .list_open_issues(token, &repo.owner, &repo.name)
            .await?;
        Ok(Self { issues })
    }

    pub fn from_issues(issues: Vec<IssueSummary>) -> Self {
        Self { issues }
    }

    pub fn has_pending(
        &self,
        work_labels: &[String],
        reg: &SessionRegistration,
        global_admins: &AccessPolicy,
        github_bot_login: Option<&str>,
    ) -> bool {
        self.issue_metadata_for_labels(work_labels)
            .into_iter()
            .any(|meta| {
                route_work_issue(&meta, &reg.creator_login) == WorkRouting::Routed
                    && is_work_author_allowed_with_bot(
                        reg,
                        global_admins,
                        meta.user_id,
                        &meta.user_login,
                        github_bot_login,
                    )
            })
    }

    pub fn issue_metadata_for_labels(&self, work_labels: &[String]) -> Vec<IssueMetadata> {
        let label_set = normalized_label_set(work_labels.iter().map(String::as_str));
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for issue in &self.issues {
            if !issue
                .labels
                .iter()
                .any(|label| label_set.contains(&normalize_label(label)))
            {
                continue;
            }
            if seen.insert(issue.number) {
                out.push(issue.metadata());
            }
        }
        out
    }
}

fn normalized_label_set<'a>(labels: impl Iterator<Item = &'a str>) -> HashSet<String> {
    labels.map(normalize_label).collect()
}

fn normalize_label(label: &str) -> String {
    label.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::desired::{SessionDef, SessionRegistration};

    fn issue(number: i64, labels: &[&str], assignees: &[&str], user_login: &str) -> IssueSummary {
        IssueSummary {
            number,
            title: "work".to_string(),
            body: String::new(),
            labels: labels.iter().map(|label| label.to_string()).collect(),
            state: "open".to_string(),
            assignees: assignees
                .iter()
                .map(|assignee| assignee.to_string())
                .collect(),
            user_login: user_login.to_string(),
            user_id: 7,
        }
    }

    fn reg() -> SessionRegistration {
        SessionRegistration {
            installation_id: 42,
            repo: RepoRef {
                owner: "acme".to_string(),
                name: "site".to_string(),
            },
            trigger_issue: 1,
            trigger_author_id: 7,
            trigger_author_login: "alice".to_string(),
            creator_login: "alice".to_string(),
            creator_id: Some(7),
            def: SessionDef {
                name: "demo".to_string(),
                packages: Vec::new(),
                manifest_refs: Vec::new(),
                work_label: Some("fkst-work".to_string()),
                environment: None,
                output_lang: None,
                engine_config: Default::default(),
                source_branch: None,
                target_branch: None,
                package_env: Default::default(),
            },
            effective_packages: Vec::new(),
            effective_package_env: Default::default(),
            session_id: "s1".to_string(),
            config_hash: "hash".to_string(),
            auto_merge: false,
            log_access: Vec::new(),
            collaborators: Vec::new(),
        }
    }

    #[test]
    fn snapshot_filters_labels_locally_without_search() {
        let snapshot = WorkIssueSnapshot::from_issues(vec![
            issue(1, &["FKST-WORK"], &["alice"], "alice"),
            issue(2, &["other"], &["alice"], "alice"),
        ]);
        let labels = vec!["fkst-work".to_string()];
        assert_eq!(snapshot.issue_metadata_for_labels(&labels).len(), 1);
        assert!(snapshot.has_pending(&labels, &reg(), &AccessPolicy::default(), None));
    }
}
