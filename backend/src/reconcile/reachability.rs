//! Package-ref reachability pre-flight (issue #359, "packages are FETCHED").
//!
//! Model B FETCHES a session's packages from GitHub at runtime
//! (`owner/repo@ref:path`) rather than from repo-local `.fkst/packages/`. Before
//! the reconciler spawns a session pod it verifies every referenced package is
//! actually reachable — a typo'd owner/repo, a non-existent ref, a wrong path, or
//! an inaccessible repo would otherwise fail deep inside the pod's clone step with
//! no feedback to the issue author. This pre-flight surfaces author-actionable
//! problems up front so the planner can flag the trigger issue instead of spawning
//! a doomed pod.
//!
//! It probes each ref with a `GET
//! /repos/{owner}/{repo}/contents/{path}/fkst.toml?ref={git_ref}`. A successful
//! contents read proves the repo, the ref, the path, AND that a package manifest
//! lives there. Missing/denied/invalid responses are collected so the author sees
//! every bad line at once rather than fixing them one redelivery at a time;
//! transient/rate-limited responses defer the pass.
//!
//! The probe is AUTHENTICATED with the target repo's installation token when one is
//! available. A 401/403/404 from the target repo is authoritative. For package repos
//! outside that credential scope, GitHub may hide public content from the scoped
//! token; those responses can retry anonymously through the shared contents reader.
//! Rate limits and server failures are returned as deferred errors so a transient
//! GitHub condition never turns into a durable invalid trigger or a killed live pod.
//!
//! Secret hygiene: package refs are non-secret public metadata; the token is a
//! standard bearer credential, sent only as an `Authorization` header, never logged.

use crate::goals::trigger_parse::PackageRef;
use crate::reconcile::github_contents::{json_accept_header, ContentsError, GitHubContentsReader};

/// The manifest file a valid package directory must contain. Its presence at
/// `{path}/fkst.toml` is what the `200` proves.
const PACKAGE_MANIFEST: &str = "fkst.toml";

/// Human-readable `owner/repo@ref:path` rendering of a ref, used in every failure
/// tuple + the flag comment so the author can match it to their `### Packages` line.
pub fn render_ref(r: &PackageRef) -> String {
    format!("{}/{}@{}:{}", r.owner, r.repo, r.git_ref, r.path)
}

/// Probe every package ref for reachability. `Ok(())` when all are reachable.
/// Author-actionable failures are collected as `(ref_display, reason)`; transient or
/// rate-limited reads return [`ReachabilityError::Deferred`] immediately.
pub async fn check_reachable(
    refs: &[PackageRef],
    reader: &mut GitHubContentsReader<'_>,
) -> Result<(), ReachabilityError> {
    let mut failures: Vec<(String, String)> = Vec::new();

    for r in refs {
        let display = render_ref(r);
        match probe_one(r, reader).await {
            Ok(()) => {}
            Err(ProbeFailure::Unreachable(reason)) => failures.push((display, reason)),
            Err(ProbeFailure::Deferred(reason)) => return Err(ReachabilityError::Deferred(reason)),
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(ReachabilityError::Unreachable(failures))
    }
}

/// Probe a single ref: `Ok(())` on a successful contents read; missing/denied/invalid
/// responses are author-actionable; transient/rate-limited reads are deferred.
async fn probe_one(
    r: &PackageRef,
    reader: &mut GitHubContentsReader<'_>,
) -> Result<(), ProbeFailure> {
    let path = format!("{}/{}", r.path, PACKAGE_MANIFEST);
    match reader.read_raw(r, &path, json_accept_header()).await {
        Ok(_) => Ok(()),
        Err(ContentsError::NotFound) => Err(ProbeFailure::Unreachable(format!(
            "not reachable ({PACKAGE_MANIFEST} not found at ref {:?} path {:?}); check the \
             owner/repo, the ref, the path, and repository access",
            r.git_ref, r.path
        ))),
        Err(ContentsError::AccessDenied) => Err(ProbeFailure::Unreachable(format!(
            "not reachable ({PACKAGE_MANIFEST} access denied at ref {:?} path {:?}); check \
             repository visibility and GitHub App installation access",
            r.git_ref, r.path
        ))),
        Err(ContentsError::InvalidBody(reason)) => Err(ProbeFailure::Unreachable(format!(
            "unexpected contents response probing {PACKAGE_MANIFEST}: {reason}"
        ))),
        Err(error) if error.is_deferred() => Err(ProbeFailure::Deferred(error.to_string())),
        Err(error) => Err(ProbeFailure::Unreachable(format!(
            "unexpected contents read failure: {error}"
        ))),
    }
}

enum ProbeFailure {
    Unreachable(String),
    Deferred(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReachabilityError {
    Unreachable(Vec<(String, String)>),
    Deferred(String),
}

#[cfg(test)]
#[path = "reachability_tests.rs"]
mod tests;
