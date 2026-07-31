//! Auto-discovery of a session's GitHub work labels from its packages.
//!
//! A github-issue-driven fkst package declares the label(s) it polls in a
//! host-readable `[github] work_labels = [...]` section of its `fkst.toml` (the
//! engine ignores the section; see the `github-issue` library in fkst-packages).
//! This module resolves, for a session's package set, the UNION of those declared
//! labels — walking each package's `[event_deps]` transitively, since a composed
//! package's effective labels include those of the sibling packages it pulls in.
//!
//! The result feeds the reconcile wake-gate ([`crate::reconcile::pending`]): a
//! session's pod is spawned/kept alive when ANY of its discovered labels (plus the
//! trigger's explicit work label) has an open issue — so a package's own label
//! wakes the session without the operator restating it in the trigger issue.
//!
//! Reads are best-effort for author-controlled absence: an unreachable manifest or
//! a package without a `[github]` section simply contributes nothing. GitHub
//! transient/rate-limit responses are not collapsed into "no label"; they defer the
//! reconcile pass so live session state is preserved.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;

use crate::goals::trigger_parse::PackageRef;
use crate::package_identity::{
    validate_event_dep_package_name, PackageRefId, MAX_WORK_LABEL_NODES,
};
use crate::reconcile::desired::SessionRegistration;
use crate::reconcile::github_contents::{
    raw_accept_header, ContentsError, GitHubContentsReader, PublicMetadataNodeBudget,
};

/// GitHub's maximum label-name length, measured in Unicode scalar values.
pub const GITHUB_LABEL_NAME_MAX_CHARS: usize = 50;

/// Maximum distinct effective work labels one session may poll/retire/ack
/// against. This bounds downstream GitHub API fan-out: each label can trigger a
/// count/list query pair in the pending gate and similar per-label calls in
/// ack/canvas/retire paths.
pub const MAX_EFFECTIVE_WORK_LABELS_PER_SESSION: usize = 32;

/// The package-side contract carrying the logical-to-effective label mapping.
pub const SESSION_WORK_LABEL_MAP_JSON_ENV: &str = "FKST_SESSION_WORK_LABEL_MAP_JSON";

/// Render the GitHub trigger-issue title used by a namespaced hosted provider.
/// The namespace is already validated as a lowercase hyphenated slug at config
/// load; its human-facing form is uppercase with each hyphen rendered as a space.
pub(crate) fn provider_session_issue_title(namespace: &str, session_name: &str) -> String {
    let provider_name = namespace.replace('-', " ").to_ascii_uppercase();
    format!("🔔[{provider_name} SESSION] {session_name}")
}

/// A session's provider-neutral labels and their deployment-effective identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveWorkLabels {
    pub logical: Vec<String>,
    pub effective: Vec<String>,
    pub logical_to_effective: BTreeMap<String, String>,
    namespaced: bool,
}

impl EffectiveWorkLabels {
    /// Deterministic JSON for the package runtime. An unnamespaced deployment omits
    /// the variable entirely so its historical environment surface stays unchanged.
    pub fn map_json(&self) -> Option<String> {
        self.namespaced.then(|| {
            serde_json::to_string(&self.logical_to_effective)
                .expect("a string-to-string work-label map always serializes")
        })
    }
}

/// A configuration or package label that cannot be represented safely on GitHub.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct WorkLabelError(String);

impl WorkLabelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Validate the provider namespace configured by `FKST_WORK_LABEL_NAMESPACE`.
///
/// The 48-character bound is derived from GitHub's 50-character label limit: it
/// leaves room for the shortest valid logical label plus the joining hyphen.
pub fn validate_work_label_namespace(namespace: &str) -> Result<(), WorkLabelError> {
    let len = namespace.chars().count();
    let valid_shape = !namespace.is_empty()
        && namespace.is_ascii()
        && namespace
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !namespace.starts_with('-')
        && !namespace.ends_with('-')
        && !namespace.contains("--");
    if !valid_shape {
        return Err(WorkLabelError::new(
            "must be a lowercase ASCII slug (letters, digits, and single interior hyphens)",
        ));
    }
    if len > GITHUB_LABEL_NAME_MAX_CHARS - 2 {
        return Err(WorkLabelError::new(format!(
            "must be at most {} characters",
            GITHUB_LABEL_NAME_MAX_CHARS - 2
        )));
    }
    Ok(())
}

fn validate_effective_label(label: &str) -> Result<(), WorkLabelError> {
    if label.is_empty() || label.trim() != label {
        return Err(WorkLabelError::new(format!(
            "effective work label `{label}` must be non-empty with no surrounding whitespace"
        )));
    }
    if label.contains(',') {
        return Err(WorkLabelError::new(format!(
            "effective work label `{label}` cannot contain a comma"
        )));
    }
    if label.chars().any(char::is_control) {
        return Err(WorkLabelError::new(format!(
            "effective work label `{label}` cannot contain control characters"
        )));
    }
    let len = label.chars().count();
    if len > GITHUB_LABEL_NAME_MAX_CHARS {
        return Err(WorkLabelError::new(format!(
            "effective work label `{label}` is {len} characters; GitHub allows at most {GITHUB_LABEL_NAME_MAX_CHARS}"
        )));
    }
    Ok(())
}

/// Apply an optional provider namespace to a complete logical work-label set.
///
/// Exact labels become `<logical>-<namespace>`. The result is sorted and
/// deduplicated, and case-insensitive output collisions fail closed because GitHub
/// label identity is case-insensitive.
pub fn apply_work_label_namespace(
    labels: &[String],
    namespace: Option<&str>,
) -> Result<EffectiveWorkLabels, WorkLabelError> {
    if let Some(namespace) = namespace {
        validate_work_label_namespace(namespace)?;
    }

    let logical: BTreeSet<String> = labels.iter().cloned().collect();
    let mut effective = Vec::with_capacity(logical.len());
    let mut logical_to_effective = BTreeMap::new();
    let mut owners_by_folded_effective: HashMap<String, String> = HashMap::new();

    for logical_label in &logical {
        if logical_label.is_empty() {
            return Err(WorkLabelError::new("logical work labels must be non-empty"));
        }
        let effective_label = match namespace {
            Some(namespace) => format!("{logical_label}-{namespace}"),
            None => logical_label.clone(),
        };
        validate_effective_label(&effective_label)?;

        let folded = effective_label.to_lowercase();
        if let Some(owner) = owners_by_folded_effective.insert(folded, logical_label.clone()) {
            if owner != *logical_label {
                return Err(WorkLabelError::new(format!(
                    "logical work labels `{owner}` and `{logical_label}` collide as effective label `{effective_label}`"
                )));
            }
        }
        logical_to_effective.insert(logical_label.clone(), effective_label.clone());
        effective.push(effective_label);
    }

    Ok(EffectiveWorkLabels {
        logical: logical.into_iter().collect(),
        effective,
        logical_to_effective,
        namespaced: namespace.is_some(),
    })
}

/// The slice of a package `fkst.toml` this module reads. `#[serde(default)]` +
/// no `deny_unknown_fields`: every other manifest section (`[code]`, `[lib_deps]`,
/// …) is ignored, and a manifest with neither section parses to empty.
#[derive(Debug, Default, Deserialize)]
struct Manifest {
    #[serde(default)]
    github: GithubMeta,
    #[serde(default)]
    event_deps: EventDeps,
}

#[derive(Debug, Default, Deserialize)]
struct GithubMeta {
    #[serde(default)]
    work_labels: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct EventDeps {
    #[serde(default)]
    packages: Vec<String>,
}

/// Resolve the union of `[github].work_labels` declared across `packages` and
/// their transitive `[event_deps]` closure. Unreachable or unparseable manifests
/// contribute nothing (the wake-gate degrades to the trigger's explicit label);
/// transient/rate-limited reads return [`WorkLabelDiscoveryError::Deferred`].
/// Deterministic author-controlled graph errors return
/// [`WorkLabelDiscoveryError::Invalid`] so callers can demote only the offending
/// registration while preserving healthy siblings in the same repo pass.
pub async fn resolve_work_labels(
    reader: &mut GitHubContentsReader<'_>,
    packages: &[PackageRef],
    mut public_metadata_budget: Option<&mut PublicMetadataNodeBudget>,
) -> Result<BTreeSet<String>, WorkLabelDiscoveryError> {
    let mut labels: BTreeSet<String> = BTreeSet::new();
    // Visited/worklist keyed by (owner, repo, git_ref, path) so a diamond in the
    // event-dep graph is fetched once and a cycle terminates.
    let mut visited: BTreeSet<PackageRefId> = BTreeSet::new();
    let mut worklist: Vec<PackageRef> = packages.to_vec();

    while let Some(node) = worklist.pop() {
        let node_id = PackageRefId::new(&node.owner, &node.repo, &node.git_ref, &node.path);
        if !visited.insert(node_id) {
            continue;
        }
        if visited.len() > MAX_WORK_LABEL_NODES {
            return Err(WorkLabelDiscoveryError::Invalid(format!(
                "work-label discovery touched more than {MAX_WORK_LABEL_NODES} package nodes"
            )));
        }
        if let Some(budget) = public_metadata_budget.as_deref_mut() {
            budget.reserve(&node).map_err(|reason| {
                WorkLabelDiscoveryError::Deferred(format!(
                    "github public package metadata admission rejected before HTTP: {reason}"
                ))
            })?;
        }
        let manifest = match fetch_manifest(reader, &node).await {
            Ok(Some(manifest)) => manifest,
            Ok(None) => continue,
            Err(error) => return Err(WorkLabelDiscoveryError::Deferred(error.to_string())),
        };
        for label in manifest.github.work_labels {
            let trimmed = label.trim();
            if !trimmed.is_empty() {
                labels.insert(trimmed.to_string());
                validate_work_label_count(labels.len())?;
            }
        }
        // Event-dep siblings live under `packages/<name>` on the SAME repo+ref
        // (workspace convention: package name == directory basename).
        for name in manifest.event_deps.packages {
            let name = name.trim();
            validate_event_dep_package_name(name).map_err(|reason| {
                WorkLabelDiscoveryError::Invalid(format!(
                    "event dependency package name {name:?} is invalid: {reason}"
                ))
            })?;
            worklist.push(PackageRef {
                owner: node.owner.clone(),
                repo: node.repo.clone(),
                git_ref: node.git_ref.clone(),
                path: format!("packages/{name}"),
            });
        }
    }
    Ok(labels)
}

/// The outcome of resolving all registrations' work-label sets for one pass.
pub struct WorkLabelSets {
    /// `session_id -> logical work-label set` for registrations that resolved
    /// cleanly. Invalid registrations have no entry here and are listed under
    /// [`Self::demotions`].
    pub by_session: HashMap<String, Vec<String>>,
    /// `(trigger_issue, reason)` demotion markers for deterministic package graph
    /// errors found while discovering labels.
    pub demotions: Vec<(i64, String)>,
    /// A non-author-actionable upstream failure. When set, callers must abort the
    /// pass without demoting sessions or executing plan actions from partial data.
    pub deferred: Option<String>,
}

/// Resolve every registration's complete work-label set: its explicit
/// `### Work Label` plus every label auto-discovered from its effective package
/// set. Results are keyed by session id and sorted/deduplicated by label.
///
/// Registrations must already carry their manifest-expanded
/// [`SessionRegistration::effective_packages`]. Discovery is cached per config
/// hash for the duration of this call so sessions with identical immutable
/// package configuration do not repeat the same GitHub contents reads.
pub async fn resolve_work_label_sets(
    reader: &mut GitHubContentsReader<'_>,
    regs: &[SessionRegistration],
    mut public_metadata_budget: Option<&mut PublicMetadataNodeBudget>,
) -> WorkLabelSets {
    let mut discovered_cache: HashMap<String, Result<BTreeSet<String>, WorkLabelDiscoveryError>> =
        HashMap::new();
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let mut demotions: Vec<(i64, String)> = Vec::new();
    let mut deferred = None;

    for reg in regs {
        let discovered = match discovered_cache.get(&reg.config_hash) {
            Some(cached) => cached.clone(),
            None => {
                let result = resolve_work_labels(
                    reader,
                    &reg.effective_packages,
                    public_metadata_budget.as_deref_mut(),
                )
                .await;
                discovered_cache.insert(reg.config_hash.clone(), result.clone());
                result
            }
        };
        let discovered = match discovered {
            Ok(set) => set,
            Err(WorkLabelDiscoveryError::Invalid(reason)) => {
                demotions.push((
                    reg.trigger_issue,
                    format!("package work-label discovery failed: {reason}"),
                ));
                continue;
            }
            Err(WorkLabelDiscoveryError::Deferred(reason)) => {
                deferred = Some(reason);
                break;
            }
        };
        let mut labels = discovered;
        if let Some(work_label) = &reg.def.work_label {
            labels.insert(work_label.clone());
        }
        if let Err(reason) = validate_work_label_count(labels.len()) {
            demotions.push((
                reg.trigger_issue,
                format!("package work-label discovery failed: {reason}"),
            ));
            continue;
        }
        out.insert(reg.session_id.clone(), labels.into_iter().collect());
    }
    demotions.sort_by_key(|(issue, _)| *issue);
    WorkLabelSets {
        by_session: out,
        demotions,
        deferred,
    }
}

fn validate_work_label_count(count: usize) -> Result<(), WorkLabelDiscoveryError> {
    if count > MAX_EFFECTIVE_WORK_LABELS_PER_SESSION {
        return Err(WorkLabelDiscoveryError::Invalid(format!(
            "effective work-label set has {count} labels, exceeding the maximum of {MAX_EFFECTIVE_WORK_LABELS_PER_SESSION}"
        )));
    }
    Ok(())
}

/// Fetch + parse one package's `fkst.toml` via the GitHub raw contents API.
/// `Ok(None)` on author-controlled non-presence/invalid TOML; `Err` on
/// transient/rate-limited reads that must not be collapsed into "no label".
async fn fetch_manifest(
    reader: &mut GitHubContentsReader<'_>,
    package: &PackageRef,
) -> Result<Option<Manifest>, ContentsError> {
    let path = format!("{}/fkst.toml", package.path);
    match reader.read_raw(package, &path, raw_accept_header()).await {
        Ok(body) => Ok(toml::from_str::<Manifest>(&body).ok()),
        Err(error) if error.is_deferred() => Err(error),
        Err(_) => Ok(None),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkLabelDiscoveryError {
    #[error("{0}")]
    Deferred(String),
    #[error("{0}")]
    Invalid(String),
}

#[cfg(test)]
#[path = "work_labels_tests.rs"]
mod tests;
