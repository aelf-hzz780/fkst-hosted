//! Canonical package and workspace identities shared by the control plane and
//! the in-pod substrate launcher.
//!
//! Package refs are authored as `owner/repo@ref:path`. GitHub repository identity
//! is case-insensitive, while refs and repo-relative paths are case-sensitive.
//! Keeping that rule in one module prevents the reconciler from deduping by one
//! identity while the pod planner clones by another.

use std::collections::BTreeSet;

/// Maximum distinct `(owner, repo, git_ref)` package workspaces a single session
/// may clone.
pub const MAX_PACKAGE_WORKSPACES: usize = 64;

/// Maximum concrete package refs passed to one supervised session after manifest
/// expansion and dedupe.
pub const MAX_EFFECTIVE_PACKAGES: usize = 256;

/// Maximum manifest references one trigger can name. Each manifest can fan out
/// into package refs, so this bounds expansion work before the first network read.
pub const MAX_MANIFEST_REFS: usize = 16;

/// Maximum package `fkst.toml` nodes visited while discovering transitive
/// `[event_deps]` work labels for one session.
pub const MAX_WORK_LABEL_NODES: usize = 256;

/// Maximum bytes accepted for one GitHub owner or repository name segment in a
/// package ref. GitHub's current repository-name ceiling is lower than this, but
/// the slightly wider bound keeps this validator provider-agnostic while still
/// preventing unbounded cache keys.
pub const MAX_GITHUB_REPO_SEGMENT_BYTES: usize = 100;

/// Maximum bytes accepted for the `@ref` portion of a package ref.
pub const MAX_PACKAGE_GIT_REF_BYTES: usize = 255;

/// Maximum bytes accepted for the repo-relative `:path` portion of a package ref.
pub const MAX_PACKAGE_PATH_BYTES: usize = 512;

/// Maximum bytes accepted for one `[event_deps].packages` basename.
pub const MAX_EVENT_DEP_PACKAGE_NAME_BYTES: usize = 128;

/// True when a package `@ref` is an immutable full Git commit SHA.
pub fn is_full_commit_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Full package identity for dedupe/cache purposes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageRefId {
    pub owner: String,
    pub repo: String,
    pub git_ref: String,
    pub path: String,
}

impl PackageRefId {
    pub fn new(owner: &str, repo: &str, git_ref: &str, path: &str) -> Self {
        Self {
            owner: owner.to_ascii_lowercase(),
            repo: repo.to_ascii_lowercase(),
            git_ref: git_ref.to_string(),
            path: path.to_string(),
        }
    }

    pub fn workspace_id(&self) -> WorkspaceId {
        WorkspaceId {
            owner: self.owner.clone(),
            repo: self.repo.clone(),
            git_ref: self.git_ref.clone(),
        }
    }
}

/// Clone workspace identity: one checkout per distinct repo/ref.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId {
    pub owner: String,
    pub repo: String,
    pub git_ref: String,
}

impl WorkspaceId {
    pub fn new(owner: &str, repo: &str, git_ref: &str) -> Self {
        PackageRefId::new(owner, repo, git_ref, "").workspace_id()
    }
}

/// Reject non-canonical package paths that would alias to the same checkout root
/// through filesystem or URL normalization (`packages//a`, `packages/./a`,
/// `packages/a/`). `..` is also rejected here so both parser surfaces can share
/// the same traversal guard.
pub fn validate_canonical_path_segments(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("the path must not be empty");
    }
    if path.starts_with('/') {
        return Err("the path must not start with `/`");
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err("the path must not contain empty path segments");
        }
        if segment == "." {
            return Err("the path must not contain `.` path segments");
        }
        if segment == ".." {
            return Err("the path must not contain a `..` path segment");
        }
    }
    Ok(())
}

/// Validate one GitHub owner/repo path segment before it is used in a Contents
/// API URL. GitHub repository identity is not a filesystem path; dot-only
/// segments are rejected because URL builders normalize `.` / `..` path
/// components instead of treating them as literal repository names.
pub fn validate_github_repo_segment(segment: &str) -> Result<(), &'static str> {
    if segment.is_empty() {
        return Err("the segment must not be empty");
    }
    if segment.len() > MAX_GITHUB_REPO_SEGMENT_BYTES {
        return Err("the segment is too long");
    }
    if segment == "." || segment == ".." {
        return Err("the segment must not be `.` or `..`");
    }
    if !segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err("the segment must match ^[A-Za-z0-9_.-]+$");
    }
    Ok(())
}

/// Validate an `[event_deps].packages` entry.
///
/// Event dependencies intentionally address sibling packages by directory
/// basename under `packages/<name>` in the SAME repo/ref as the declaring
/// package. They are not fully-qualified package refs and must not carry path,
/// URL, query, or fragment semantics.
pub fn validate_event_dep_package_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("the package name must not be empty");
    }
    if name.len() > MAX_EVENT_DEP_PACKAGE_NAME_BYTES {
        return Err("the package name is too long");
    }
    if name == "." || name == ".." {
        return Err("the package name must not be `.` or `..`");
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err("the package name must match ^[A-Za-z0-9_.-]+$");
    }
    Ok(())
}

pub fn workspace_count(ids: impl IntoIterator<Item = PackageRefId>) -> usize {
    ids.into_iter()
        .map(|id| id.workspace_id())
        .collect::<BTreeSet<_>>()
        .len()
}

pub fn validate_workspace_count(count: usize) -> Result<(), String> {
    if count > MAX_PACKAGE_WORKSPACES {
        return Err(format!(
            "effective package set touches {count} package workspaces, exceeding the maximum of {MAX_PACKAGE_WORKSPACES}"
        ));
    }
    Ok(())
}
