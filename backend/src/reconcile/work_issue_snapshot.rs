//! Repo-level work issue snapshot.
//!
//! The GitHub Search API has a much lower rate limit than ordinary REST issue
//! listing. A reconciler pass therefore reads one bounded open-issue snapshot for
//! the repository and performs label/assignee/author routing in memory.

use std::collections::HashSet;

use secrecy::SecretString;

use crate::access_policy::AccessPolicy;
use crate::error::AppError;
use crate::github_app::listing::{GithubListing, IssueListingBudget, IssueMetadata, IssueSummary};
use crate::github_app::GithubAppError;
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

    pub async fn fetch_for_labels(
        listing: &dyn GithubListing,
        token: &SecretString,
        repo: &RepoRef,
        work_labels: &[String],
    ) -> Result<Self, AppError> {
        if work_labels.is_empty() {
            return Ok(Self::from_issues(Vec::new()));
        }
        match listing
            .list_open_issues(token, &repo.owner, &repo.name)
            .await
        {
            Ok(issues) => Ok(Self { issues }),
            Err(error) if is_open_snapshot_capacity_error(&error) => {
                tracing::warn!(
                    owner = %repo.owner,
                    name = %repo.name,
                    labels = work_labels.len(),
                    error = %error,
                    "work snapshot exceeded repo-level cap; falling back to label-scoped REST listing"
                );
                Self::fetch_by_label_listing(listing, token, repo, work_labels).await
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn fetch_by_label_listing(
        listing: &dyn GithubListing,
        token: &SecretString,
        repo: &RepoRef,
        work_labels: &[String],
    ) -> Result<Self, AppError> {
        let mut seen_labels = HashSet::new();
        let mut seen_issues = HashSet::new();
        let mut issues = Vec::new();
        let mut budget = IssueListingBudget::aggregate_label_scan();
        for label in work_labels {
            if !seen_labels.insert(normalize_label(label)) {
                continue;
            }
            if seen_labels.len() > MAX_UNIQUE_WORK_LABELS_PER_REPO_PASS {
                return Err(AppError::Unavailable(format!(
                    "work snapshot label fallback exceeded the maximum of {MAX_UNIQUE_WORK_LABELS_PER_REPO_PASS} unique labels"
                )));
            }
            for issue in listing
                .list_issues_by_label_with_budget(
                    token,
                    &repo.owner,
                    &repo.name,
                    label,
                    &mut budget,
                )
                .await?
            {
                if seen_issues.insert(issue.number) {
                    issues.push(issue);
                }
            }
        }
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

fn is_open_snapshot_capacity_error(error: &GithubAppError) -> bool {
    matches!(error, GithubAppError::CapacityExceeded(_))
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
    use crate::github_app::listing::{MAX_AGGREGATE_LABEL_REQUESTS, MAX_OPEN_WORK_ISSUES};
    use crate::models::GithubActor;
    use crate::reconcile::desired::{SessionDef, SessionRegistration};
    use async_trait::async_trait;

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

    struct FallbackListing;

    #[async_trait]
    impl GithubListing for FallbackListing {
        async fn list_open_issues(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
        ) -> Result<Vec<IssueSummary>, GithubAppError> {
            Err(GithubAppError::CapacityExceeded(
                "list_open_issues exceeded the maximum of 10 pages".to_string(),
            ))
        }

        async fn list_issues_by_label(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
            label: &str,
        ) -> Result<Vec<IssueSummary>, GithubAppError> {
            Ok(vec![issue(10, &[label], &["alice"], "alice")])
        }

        async fn count_open_issues_with_label(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
            _label: &str,
        ) -> Result<u64, GithubAppError> {
            Ok(0)
        }

        async fn list_installations(
            &self,
            _app_jwt: &SecretString,
        ) -> Result<Vec<crate::github_app::listing::InstallationSummary>, GithubAppError> {
            Ok(Vec::new())
        }

        async fn list_installation_repos(
            &self,
            _token: &SecretString,
        ) -> Result<Vec<RepoRef>, GithubAppError> {
            Ok(Vec::new())
        }

        async fn list_repo_admins(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
        ) -> Result<Vec<GithubActor>, GithubAppError> {
            Ok(Vec::new())
        }
    }

    struct OverflowFallbackListing;

    #[async_trait]
    impl GithubListing for OverflowFallbackListing {
        async fn list_open_issues(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
        ) -> Result<Vec<IssueSummary>, GithubAppError> {
            Err(GithubAppError::CapacityExceeded(
                "list_open_issues exceeded the maximum of 10 pages".to_string(),
            ))
        }

        async fn list_issues_by_label(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
            label: &str,
        ) -> Result<Vec<IssueSummary>, GithubAppError> {
            let count = if label == "overflow-a" {
                MAX_OPEN_WORK_ISSUES
            } else {
                1
            };
            Ok((0..count)
                .map(|idx| {
                    issue(
                        (idx + if label == "overflow-a" {
                            1
                        } else {
                            MAX_OPEN_WORK_ISSUES + 1
                        }) as i64,
                        &[label],
                        &["alice"],
                        "alice",
                    )
                })
                .collect())
        }

        async fn count_open_issues_with_label(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
            _label: &str,
        ) -> Result<u64, GithubAppError> {
            Ok(0)
        }

        async fn list_installations(
            &self,
            _app_jwt: &SecretString,
        ) -> Result<Vec<crate::github_app::listing::InstallationSummary>, GithubAppError> {
            Ok(Vec::new())
        }

        async fn list_installation_repos(
            &self,
            _token: &SecretString,
        ) -> Result<Vec<RepoRef>, GithubAppError> {
            Ok(Vec::new())
        }

        async fn list_repo_admins(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
        ) -> Result<Vec<GithubActor>, GithubAppError> {
            Ok(Vec::new())
        }
    }

    struct DuplicateHeavyFallbackListing;

    #[async_trait]
    impl GithubListing for DuplicateHeavyFallbackListing {
        async fn list_open_issues(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
        ) -> Result<Vec<IssueSummary>, GithubAppError> {
            Err(GithubAppError::CapacityExceeded(
                "list_open_issues exceeded the maximum of 10 pages".to_string(),
            ))
        }

        async fn list_issues_by_label(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
            label: &str,
        ) -> Result<Vec<IssueSummary>, GithubAppError> {
            Ok(vec![issue(10, &[label], &["alice"], "alice")])
        }

        async fn count_open_issues_with_label(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
            _label: &str,
        ) -> Result<u64, GithubAppError> {
            Ok(0)
        }

        async fn list_installations(
            &self,
            _app_jwt: &SecretString,
        ) -> Result<Vec<crate::github_app::listing::InstallationSummary>, GithubAppError> {
            Ok(Vec::new())
        }

        async fn list_installation_repos(
            &self,
            _token: &SecretString,
        ) -> Result<Vec<RepoRef>, GithubAppError> {
            Ok(Vec::new())
        }

        async fn list_repo_admins(
            &self,
            _token: &SecretString,
            _owner: &str,
            _repo: &str,
        ) -> Result<Vec<GithubActor>, GithubAppError> {
            Ok(Vec::new())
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

    #[tokio::test]
    async fn oversized_repo_snapshot_falls_back_to_label_listing() {
        let listing = FallbackListing;
        let repo = RepoRef {
            owner: "acme".to_string(),
            name: "site".to_string(),
        };
        let token = SecretString::from("ghs_test".to_string());
        let labels = vec!["fkst-work".to_string()];

        let snapshot = WorkIssueSnapshot::fetch_for_labels(&listing, &token, &repo, &labels)
            .await
            .expect("capacity errors fall back to label-scoped REST listing");

        assert_eq!(snapshot.issue_metadata_for_labels(&labels).len(), 1);
    }

    #[tokio::test]
    async fn label_fallback_enforces_aggregate_issue_cap() {
        let listing = OverflowFallbackListing;
        let repo = RepoRef {
            owner: "acme".to_string(),
            name: "site".to_string(),
        };
        let token = SecretString::from("ghs_test".to_string());
        let labels = vec!["overflow-a".to_string(), "overflow-b".to_string()];

        let err = WorkIssueSnapshot::fetch_for_labels(&listing, &token, &repo, &labels)
            .await
            .expect_err("aggregate fallback must reject issue fan-out");

        assert!(
            err.to_string().contains("github listing capacity exceeded"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn duplicate_heavy_label_fallback_enforces_aggregate_request_cap() {
        let listing = DuplicateHeavyFallbackListing;
        let repo = RepoRef {
            owner: "acme".to_string(),
            name: "site".to_string(),
        };
        let token = SecretString::from("ghs_test".to_string());
        let labels: Vec<String> = (0..=MAX_AGGREGATE_LABEL_REQUESTS)
            .map(|idx| format!("dup-{idx}"))
            .collect();

        let err = WorkIssueSnapshot::fetch_for_labels(&listing, &token, &repo, &labels)
            .await
            .expect_err("aggregate fallback must reject duplicate-heavy label fan-out");

        assert!(
            err.to_string()
                .contains("exceeded the aggregate request budget"),
            "{err}"
        );
    }
}
