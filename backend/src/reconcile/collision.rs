//! Work-label demotion backstops for the reconcile planner: two server-side guards that
//! demote an OPEN, otherwise-valid registration into the planner's `invalid` input
//! based purely on its EFFECTIVE work-label set (explicit `### Work Label` ∪
//! package-discovered, precomputed per session by the reconcile driver).
//!
//! 1. **Collision** (epic #572, R4a — [`detect_work_label_collisions`]): a
//!    `fkst-substrate-trigger` issue can be created directly on GitHub, so the
//!    one-work-label-per-trigger authoring rule cannot be enforced at authoring time
//!    alone. This is the AUTHORITATIVE guard that stops one creator from running two
//!    active sessions over the same work-label queue: among that creator's OPEN
//!    registrations it finds every group whose effective sets intersect and demotes
//!    the losers. Different creators may share a label because work issues are routed
//!    to session creators by sole assignee.
//! 2. **Missing label** (epic #594, I4 — [`detect_missing_work_labels`]): a session
//!    whose effective set is EMPTY (no explicit `### Work Label` AND no package-declared
//!    `[github].work_labels`) can never be woken by anything, so it is demoted — this is
//!    what lets `### Work Label` be omitted safely (a session with discoverable labels
//!    runs; one with none is rejected instead of spawning a pod that fails its in-pod
//!    work-label guard).
//!
//! Each guard's result is folded into the reconcile planner's `invalid` input
//! ([`crate::reconcile::desired::plan_repo`]), so a demoted loser flows through the
//! EXISTING invalid path — it is flagged with `fkst-substrate-invalid` + a comment and
//! AUTO-CLEARS the moment the cause is resolved (the winner is closed / the loser's work
//! label changes, or a work label finally appears), when it re-appears as a plain valid
//! registration.
//!
//! Tests live alongside the planner tests in `desired_collision_tests.rs` (registered
//! under the `desired` module) so they can reuse the shared fixtures.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::reconcile::desired::SessionRegistration;

/// The feedback detail a label-less session is demoted with (rendered into the
/// standard invalid-flag comment). Names both remedies: add the section, or use packages
/// that declare their own labels.
pub const MISSING_WORK_LABEL_DETAIL: &str =
    "no work label: add a `### Work Label` section or use packages that declare \
     `[github].work_labels`";

/// Detect registrations whose EFFECTIVE work-label set is EMPTY and return their demotion
/// markers `(trigger_issue, reason)` for the reconcile driver to fold into the planner's
/// `invalid` Vec — mirroring [`detect_work_label_collisions`].
///
/// A session with no explicit `### Work Label` AND no package-declared `[github].work_labels`
/// has nothing that could ever queue work for it, so spawning a pod would only produce one
/// that fails its own in-pod work-label guard. Demoting it here rejects it up front with a
/// clear, actionable reason instead. Markers are returned sorted ascending by trigger issue
/// (determinism); a session absent from `work_labels_by_session` is treated as label-less
/// (the driver fills every session, so this is only a defensive default).
pub fn detect_missing_work_labels(
    regs: &[SessionRegistration],
    work_labels_by_session: &HashMap<String, Vec<String>>,
) -> Vec<(i64, String)> {
    let mut missing: Vec<(i64, String)> = regs
        .iter()
        .filter(|reg| {
            work_labels_by_session
                .get(&reg.session_id)
                .map(|labels| labels.is_empty())
                .unwrap_or(true)
        })
        .map(|reg| (reg.trigger_issue, MISSING_WORK_LABEL_DETAIL.to_string()))
        .collect();
    missing.sort_by_key(|(issue, _)| *issue);
    missing
}

/// Detect work-label collisions among OPEN, otherwise-valid registrations and return
/// the loser markers `(trigger_issue, reason)` for the reconcile driver to fold into
/// the planner's `invalid` Vec.
///
/// ## Collision rule (per-label, lowest-issue-wins)
///
/// Two sessions collide when they have the same creator (ASCII case-insensitive) and
/// their effective label sets share at least one label — they would otherwise spawn
/// competing pods over the same creator's work queue. Grouping is per CREATOR and
/// INDIVIDUAL label: for each `(creator, label)` pair the registration with the LOWEST
/// trigger issue number OWNS the queue; every other holder LOSES on that label. A
/// registration that loses on ANY of its labels is demoted. Creator identity is keyed
/// by login because assignee-derived creators do not always have a numeric user ID. A
/// GitHub login rename can therefore stop a creator's open pre-rename and post-rename
/// triggers from colliding, matching the existing caveat for login-listed collaborators.
///
/// This stays simple and order-free even for one creator's pairwise-overlap chain:
/// with `A{x}#1`, `A{x,y}#2`, `A{y}#3`, label `x` is owned by #1 and label `y` by #2,
/// so #2 loses `x` and #3 loses `y` — both are demoted and only #1 survives. (A
/// demoted owner still owns its other labels for citation purposes, so #3's reason
/// cites #2 even though #2 is itself demoted.)
///
/// A session with an EMPTY effective label set shares no queue and never collides.
///
/// ## Determinism
///
/// The output depends only on the `(session, creator-login, label-set, issue-number)`
/// facts, never on the iteration order of `work_labels_by_session` or `regs`: ownership
/// is a `min()` reduction per `(creator, label)`, each loser cites its
/// lexicographically-lowest losing label, and the markers are returned sorted ascending
/// by trigger issue.
pub fn detect_work_label_collisions(
    regs: &[SessionRegistration],
    work_labels_by_session: &HashMap<String, Vec<String>>,
) -> Vec<(i64, String)> {
    // 1. Owner of each (creator, label) = the lowest trigger-issue number that holds it.
    //    Both the BTreeMap and the min() reduction are order-independent, so ownership
    //    never depends on the iteration order of `regs` or `work_labels_by_session`.
    let mut owner_by_label: BTreeMap<(String, String), i64> = BTreeMap::new();
    for reg in regs {
        let Some(labels) = work_labels_by_session.get(&reg.session_id) else {
            continue;
        };
        let creator_key = reg.creator_login.to_ascii_lowercase();
        for label in labels {
            let label_key = label.to_ascii_lowercase();
            owner_by_label
                .entry((creator_key.clone(), label_key))
                .and_modify(|owner| *owner = (*owner).min(reg.trigger_issue))
                .or_insert(reg.trigger_issue);
        }
    }

    // 2. A registration loses if any of its labels is owned by a lower trigger issue.
    //    Cite the lexicographically-lowest losing label (via the ordered BTreeSet) and
    //    that label's owner so the reason string is deterministic; a session losing on
    //    ANY label is demoted, so the first losing label is enough.
    let mut losers: Vec<(i64, String)> = Vec::new();
    for reg in regs {
        let Some(labels) = work_labels_by_session.get(&reg.session_id) else {
            continue;
        };
        let creator_key = reg.creator_login.to_ascii_lowercase();
        let sorted: BTreeSet<(String, &str)> = labels
            .iter()
            .map(|label| (label.to_ascii_lowercase(), label.as_str()))
            .collect();
        for (label_key, label) in sorted {
            match owner_by_label.get(&(creator_key.clone(), label_key)) {
                Some(&owner) if owner != reg.trigger_issue => {
                    losers.push((
                        reg.trigger_issue,
                        format!("work label '{label}' collides with your active session #{owner}"),
                    ));
                    break;
                }
                _ => {}
            }
        }
    }
    losers.sort_by_key(|(issue, _)| *issue);
    losers
}
