//! Tests for [`super`] (the `fkst-substrate-trigger` body parser). Split into a
//! sibling file to keep `trigger_parse.rs` under the 500-line limit; included via
//! `#[cfg(test)] #[path = "trigger_parse_tests.rs"] mod tests;`.

use super::*;

/// A valid, minimal package reference reused by tests whose focus is a DIFFERENT
/// section, so their `### Packages` block never fails first.
const VALID_PKG: &str = "o/r@dev:pkg";

/// Build a trigger body whose `### Packages` section is exactly `pkg`, with the
/// other required sections held valid — so a 422 can only come from `pkg`.
fn body_with_package(pkg: &str) -> String {
    format!("### Session Name\nsess\n### Packages\n{pkg}\n### Work Label\nlabel\n")
}

/// Parse a body carrying the single package line `pkg`, asserting exactly one
/// [`PackageRef`] parses, and return it.
fn parse_one_package(pkg: &str) -> PackageRef {
    let spec = parse_trigger_issue_body(&body_with_package(pkg)).expect("valid package ref parses");
    assert_eq!(spec.packages.len(), 1, "expected exactly one package");
    spec.packages.into_iter().next().expect("one package")
}

fn err_message(body: &str) -> String {
    match parse_trigger_issue_body(body) {
        Err(AppError::Unprocessable(msg)) => msg,
        other => panic!("expected Unprocessable (422), got {other:?}"),
    }
}

// ---- Happy paths ----

/// A fully-populated body parses to the documented [`TriggerSpec`], preserving the
/// package order and reading the optional environment.
#[test]
fn worked_example_parses_all_four_sections() {
    let body = "\
### Session Name

my-session

### Packages

ChronoAIProject/fkst-hosted@packages:packages/github-devloop
acme/tools@v1.0.0:pkg/thing

### Work Label

fkst-cloud

### Environment

prod-env
";
    let spec = parse_trigger_issue_body(body).expect("worked example parses");
    assert_eq!(
        spec,
        TriggerSpec {
            name: "my-session".to_string(),
            packages: vec![
                PackageRef {
                    owner: "ChronoAIProject".to_string(),
                    repo: "fkst-hosted".to_string(),
                    git_ref: "packages".to_string(),
                    path: "packages/github-devloop".to_string(),
                },
                PackageRef {
                    owner: "acme".to_string(),
                    repo: "tools".to_string(),
                    git_ref: "v1.0.0".to_string(),
                    path: "pkg/thing".to_string(),
                },
            ],
            manifest_refs: vec![],
            work_label: Some("fkst-cloud".to_string()),
            environment: Some("prod-env".to_string()),
            auto_merge: false,
            log_access: vec![],
            collaborators: vec![],
            output_lang: None,
            engine_config: std::collections::BTreeMap::new(),
            source_branch: None,
            target_branch: None,
            package_env: crate::goals::package_env::PackageEnv::new(),
        }
    );
}

/// The `@ref` accepts a branch, a semver tag, a bare SHA, and a `/`-namespaced
/// branch — each preserved verbatim in [`PackageRef::git_ref`].
#[test]
fn package_ref_accepts_branch_tag_and_sha_refs() {
    assert_eq!(parse_one_package("owner/repo@dev:pkg/dir").git_ref, "dev");
    assert_eq!(
        parse_one_package("owner/repo@v1.2.3:pkg/dir").git_ref,
        "v1.2.3"
    );
    assert_eq!(
        parse_one_package("owner/repo@a1b2c3d4e5f6:pkg/dir").git_ref,
        "a1b2c3d4e5f6"
    );
    assert_eq!(
        parse_one_package("owner/repo@feature/foo:pkg").git_ref,
        "feature/foo",
        "a `/`-namespaced branch ref is allowed"
    );
}

/// Build a body with the four required sections held valid plus an `### Auto-merge`
/// section carrying `val`, so a parse's `auto_merge` reflects only that value.
fn body_with_auto_merge(val: &str) -> String {
    format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### Auto-merge\n{val}\n"
    )
}

#[test]
fn auto_merge_true_variants() {
    for val in ["true", "YES", "On", "enabled", "1"] {
        let spec = parse_trigger_issue_body(&body_with_auto_merge(val)).expect("parses");
        assert!(spec.auto_merge, "{val:?} must enable auto-merge");
    }
}

#[test]
fn auto_merge_false_variants() {
    for val in ["false", "no", "off", "", "maybe"] {
        let spec = parse_trigger_issue_body(&body_with_auto_merge(val)).expect("parses");
        assert!(!spec.auto_merge, "{val:?} must leave auto-merge off");
    }
}

#[test]
fn auto_merge_absent_defaults_false() {
    // The minimal body carries no `### Auto-merge` section at all.
    let spec = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert!(!spec.auto_merge, "an absent section defaults off");
}

// ---- Log Access Allowlist (optional allow-list; lenient, never a 422) ----

/// Build a body with the four required sections held valid plus a `### Log Access Allowlist`
/// section carrying `val`, so a parse's `log_access` reflects only that value.
fn body_with_log_access(val: &str) -> String {
    format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### Log Access Allowlist\n{val}\n"
    )
}

#[test]
fn log_access_absent_defaults_empty() {
    let spec = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert!(
        spec.log_access.is_empty(),
        "an absent `### Log Access Allowlist` section defaults to an empty allow-list"
    );
}

#[test]
fn log_access_parses_comma_whitespace_and_newline_separated_tokens() {
    // A mix of commas, spaces, and newlines all separate tokens; a leading `@` is
    // stripped; numeric ids are kept verbatim.
    let spec = parse_trigger_issue_body(&body_with_log_access("@alice, bob   carol\n12345"))
        .expect("parses");
    assert_eq!(
        spec.log_access,
        vec![
            "alice".to_string(),
            "bob".to_string(),
            "carol".to_string(),
            "12345".to_string(),
        ]
    );
}

#[test]
fn log_access_blank_section_is_empty() {
    let spec = parse_trigger_issue_body(&body_with_log_access("   \n\n")).expect("parses");
    assert!(
        spec.log_access.is_empty(),
        "a blank `### Log Access Allowlist` section yields an empty allow-list"
    );
}

// ---- Session Collaborators (optional work-item authority list; lenient) ----

/// Build a body with the required sections held valid plus a
/// `### Session Collaborators` section carrying `val`, so a parse's
/// `collaborators` reflects only that value.
fn body_with_collaborators(val: &str) -> String {
    format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### Session Collaborators\n{val}\n"
    )
}

#[test]
fn collaborators_absent_defaults_empty() {
    let spec = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert!(
        spec.collaborators.is_empty(),
        "an absent `### Session Collaborators` section defaults to an empty list"
    );
}

#[test]
fn collaborators_parse_comma_whitespace_and_newline_separated_tokens() {
    // Commas, spaces, and newlines all separate tokens; a leading `@` is stripped.
    let spec = parse_trigger_issue_body(&body_with_collaborators("@alice, bob   carol\ndave"))
        .expect("parses");
    assert_eq!(
        spec.collaborators,
        vec![
            "alice".to_string(),
            "bob".to_string(),
            "carol".to_string(),
            "dave".to_string(),
        ]
    );
}

#[test]
fn collaborators_are_deduped_case_insensitively_first_spelling_wins() {
    let spec = parse_trigger_issue_body(&body_with_collaborators("Alice, alice, @ALICE, bob"))
        .expect("parses");
    assert_eq!(
        spec.collaborators,
        vec!["Alice".to_string(), "bob".to_string()],
        "case-insensitive dedupe keeps the first spelling"
    );
}

#[test]
fn collaborators_blank_section_is_empty() {
    let spec = parse_trigger_issue_body(&body_with_collaborators("   \n\n")).expect("parses");
    assert!(
        spec.collaborators.is_empty(),
        "a blank `### Session Collaborators` section yields an empty list"
    );
}

#[test]
fn collaborators_and_log_access_are_independent_lists() {
    // The two trusted-user lists are parsed separately and never bleed into each
    // other — collaborators come only from `### Session Collaborators`.
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n\
         ### FKST Contributors\nlogviewer\n### Session Collaborators\n@worker\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("both sections parse");
    assert_eq!(spec.log_access, vec!["logviewer".to_string()]);
    assert_eq!(spec.collaborators, vec!["worker".to_string()]);
}

#[test]
fn duplicate_collaborators_heading_is_422() {
    // Matches every other section: a duplicate `### ` heading is a 422 naming it.
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n\
         ### Session Collaborators\nx\n### Session Collaborators\ny\n"
    );
    let msg = err_message(&body);
    assert!(msg.contains("duplicate"), "must flag the duplicate: {msg}");
    assert!(
        msg.contains("Session Collaborators"),
        "must name the section: {msg}"
    );
}

#[test]
fn collaborators_comment_only_section_parses_to_empty() {
    // A PRISTINE section (comment-only, even one whose prose MENTIONS @logins) must
    // yield an EMPTY list: the HTML comment is stripped before tokenizing, so no
    // garbage/@-mention word-tokens leak into the frozen authority list.
    let spec = parse_trigger_issue_body(&body_with_collaborators(
        "<!--\nOptional. Add @alice, @bob — one per line. Delete to trust only yourself.\n-->",
    ))
    .expect("comment-only section parses");
    assert!(
        spec.collaborators.is_empty(),
        "a comment-only Session Collaborators section must parse to an empty list"
    );
}

#[test]
fn collaborators_comment_plus_value_parses_only_the_value() {
    // The comment (including its @mention prose) is stripped; only the real value
    // lines survive.
    let spec = parse_trigger_issue_body(&body_with_collaborators(
        "<!-- Optional. @ignored-in-comment -->\n@worker, @second",
    ))
    .expect("comment + value parses");
    assert_eq!(
        spec.collaborators,
        vec!["worker".to_string(), "second".to_string()]
    );
}

#[test]
fn absent_environment_section_yields_none() {
    let body =
        format!("### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n");
    let spec = parse_trigger_issue_body(&body).expect("parses without Environment");
    assert!(spec.environment.is_none());
}

#[test]
fn intro_before_first_heading_is_ignored() {
    let body = format!(
        "Form intro the user never edits\n\n### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("intro ignored");
    assert_eq!(spec.name, "sess");
}

// ---- Session Name (each names the offending section in the 422) ----

#[test]
fn missing_session_name_is_422_naming_the_section() {
    let msg = err_message(&format!(
        "### Packages\n{VALID_PKG}\n### Work Label\nlabel\n"
    ));
    assert!(msg.contains("Session Name"), "must name the section: {msg}");
}

#[test]
fn multiline_session_name_is_422_naming_the_section() {
    let body = format!(
        "### Session Name\nfirst\nsecond\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n"
    );
    let msg = err_message(&body);
    assert!(msg.contains("Session Name"), "must name the section: {msg}");
    assert!(msg.contains("exactly one"), "must flag the count: {msg}");
}

#[test]
fn invalid_session_name_chars_is_422_naming_the_value() {
    let body =
        format!("### Session Name\nMy_Session\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n");
    let msg = err_message(&body);
    assert!(msg.contains("Session Name"), "must name the section: {msg}");
    assert!(msg.contains("My_Session"), "must name the value: {msg}");
}

// ---- Packages (each names the section; malformed lines also name the value) ----

#[test]
fn empty_packages_and_no_manifest_is_422_naming_the_section() {
    // The `### Packages` heading is present but has zero non-empty lines, and there is no
    // `### Manifest` — so the trigger has no package source at all (I7 relaxed the
    // hard-require to "≥1 of `### Packages` / `### Manifest`").
    let body = "### Session Name\nsess\n### Packages\n\n### Work Label\nlabel\n";
    let msg = err_message(body);
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("at least one"),
        "must flag the missing package source: {msg}"
    );
}

#[test]
fn package_ref_missing_at_is_422_naming_the_value_and_form() {
    let msg = err_message(&body_with_package("owner/repo:dev:path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("owner/repo:dev:path"),
        "must echo the value: {msg}"
    );
    assert!(msg.contains('@'), "must flag the missing `@`: {msg}");
    assert!(
        msg.contains("owner/repo@ref:path"),
        "must recall the expected form: {msg}"
    );
}

#[test]
fn package_ref_missing_colon_is_422_naming_the_value_and_form() {
    let msg = err_message(&body_with_package("owner/repo@dev"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(msg.contains("owner/repo@dev"), "must echo the value: {msg}");
    assert!(
        msg.contains("owner/repo@ref:path"),
        "must recall the expected form: {msg}"
    );
}

#[test]
fn package_ref_empty_owner_is_422_naming_the_value() {
    let msg = err_message(&body_with_package("/repo@dev:path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(msg.contains("/repo@dev:path"), "must echo the value: {msg}");
    assert!(msg.contains("owner"), "must flag which part failed: {msg}");
}

#[test]
fn package_ref_two_slashes_before_at_is_422() {
    let msg = err_message(&body_with_package("a/b/c@dev:path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(msg.contains("a/b/c@dev:path"), "must echo the value: {msg}");
    assert!(
        msg.contains("single `/`"),
        "must flag the slash count: {msg}"
    );
}

#[test]
fn package_ref_zero_slashes_before_at_is_422() {
    let msg = err_message(&body_with_package("ownerrepo@dev:path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("ownerrepo@dev:path"),
        "must echo the value: {msg}"
    );
    assert!(
        msg.contains("single `/`"),
        "must flag the slash count: {msg}"
    );
}

#[test]
fn package_ref_dot_only_owner_or_repo_is_422() {
    for raw in ["./repo@dev:path", "../repo@dev:path", "owner/.@dev:path"] {
        let msg = err_message(&body_with_package(raw));
        assert!(msg.contains("Packages"), "must name the section: {msg}");
        assert!(msg.contains(raw), "must echo the value: {msg}");
        assert!(
            msg.contains("`.`") || msg.contains(".."),
            "must flag the dot-segment rule: {msg}"
        );
    }
}

#[test]
fn package_ref_dotdot_in_ref_is_422_naming_the_value() {
    let msg = err_message(&body_with_package("o/r@foo/../bar:path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("o/r@foo/../bar:path"),
        "must echo the value: {msg}"
    );
    assert!(msg.contains("ref"), "must flag the ref part: {msg}");
    assert!(msg.contains(".."), "must flag the traversal: {msg}");
}

#[test]
fn package_ref_dotdot_in_path_is_422_naming_the_value() {
    let msg = err_message(&body_with_package("o/r@dev:foo/../bar"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("o/r@dev:foo/../bar"),
        "must echo the value: {msg}"
    );
    assert!(msg.contains("path"), "must flag the path part: {msg}");
    assert!(msg.contains(".."), "must flag the traversal: {msg}");
}

#[test]
fn package_ref_leading_slash_in_path_is_422_naming_the_value() {
    let msg = err_message(&body_with_package("o/r@dev:/abs/path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("o/r@dev:/abs/path"),
        "must echo the value: {msg}"
    );
    assert!(msg.contains("path"), "must flag the path part: {msg}");
    assert!(
        msg.contains("start with `/`"),
        "must flag the absolute path: {msg}"
    );
}

#[test]
fn package_ref_path_aliases_are_422_naming_the_value() {
    for raw in [
        "o/r@dev:packages//a",
        "o/r@dev:packages/./a",
        "o/r@dev:packages/a/",
    ] {
        let msg = err_message(&body_with_package(raw));
        assert!(msg.contains("Packages"), "must name the section: {msg}");
        assert!(msg.contains(raw), "must echo the value: {msg}");
        assert!(
            msg.contains("path"),
            "must flag the path as non-canonical: {msg}"
        );
    }
}

#[test]
fn package_ref_illegal_space_char_is_422_naming_the_value() {
    let msg = err_message(&body_with_package("o/r@dev:bad path"));
    assert!(msg.contains("Packages"), "must name the section: {msg}");
    assert!(
        msg.contains("o/r@dev:bad path"),
        "must echo the value: {msg}"
    );
    assert!(msg.contains("path"), "must flag the path part: {msg}");
}

#[test]
fn package_ref_overlong_ref_and_path_are_422() {
    let long_ref = "r".repeat(crate::package_identity::MAX_PACKAGE_GIT_REF_BYTES + 1);
    let ref_msg = err_message(&body_with_package(&format!("o/r@{long_ref}:pkg")));
    assert!(
        ref_msg.contains("Packages"),
        "must name the section: {ref_msg}"
    );
    assert!(ref_msg.contains("ref"), "must flag the ref part: {ref_msg}");
    assert!(
        ref_msg.contains("too long"),
        "must flag the length limit: {ref_msg}"
    );

    let long_path = "p".repeat(crate::package_identity::MAX_PACKAGE_PATH_BYTES + 1);
    let path_msg = err_message(&body_with_package(&format!("o/r@dev:{long_path}")));
    assert!(
        path_msg.contains("Packages"),
        "must name the section: {path_msg}"
    );
    assert!(
        path_msg.contains("path"),
        "must flag the path part: {path_msg}"
    );
    assert!(
        path_msg.contains("too long"),
        "must flag the length limit: {path_msg}"
    );
}

// ---- Manifest (optional; reuses the `### Packages` grammar verbatim) ----

/// Build a body with the required sections held valid plus a `### Manifest`
/// section carrying `val`, so a parse's `manifest_refs` reflects only that value.
fn body_with_manifest(val: &str) -> String {
    format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Manifest\n{val}\n### Work Label\nlabel\n"
    )
}

#[test]
fn manifest_absent_defaults_empty() {
    let spec = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert!(
        spec.manifest_refs.is_empty(),
        "an absent `### Manifest` section defaults to an empty list"
    );
}

#[test]
fn manifest_single_ref_parses_with_the_package_grammar() {
    let spec = parse_trigger_issue_body(&body_with_manifest(
        "acme/manifests@main:manifests/team.json",
    ))
    .expect("a valid manifest ref parses");
    assert_eq!(
        spec.manifest_refs,
        vec![PackageRef {
            owner: "acme".to_string(),
            repo: "manifests".to_string(),
            git_ref: "main".to_string(),
            path: "manifests/team.json".to_string(),
        }],
        "the `### Manifest` ref uses the identical `owner/repo@ref:path` grammar"
    );
}

#[test]
fn manifest_multiple_refs_parse_in_author_order() {
    let body = body_with_manifest("acme/manifests@main:a.json\nacme/manifests@dev:b.json");
    let spec = parse_trigger_issue_body(&body).expect("parses");
    assert_eq!(spec.manifest_refs.len(), 2);
    assert_eq!(spec.manifest_refs[0].path, "a.json");
    assert_eq!(spec.manifest_refs[1].git_ref, "dev");
}

#[test]
fn manifest_malformed_ref_is_422_reusing_the_package_grammar() {
    // The manifest reuses `parse_package_ref` VERBATIM, so a malformed line is the
    // same 422 (path-safety and all) as a malformed `### Packages` line — here a ref
    // missing its `:` separator.
    let msg = err_message(&body_with_manifest("owner/repo@dev"));
    assert!(
        msg.contains("owner/repo@dev"),
        "must echo the offending value: {msg}"
    );
    // Path-traversal safety carries over identically.
    let traversal = err_message(&body_with_manifest("o/r@dev:foo/../bar"));
    assert!(
        traversal.contains(".."),
        "must reject a `..` traversal like `### Packages` does: {traversal}"
    );
}

#[test]
fn manifest_blank_or_comment_only_section_is_empty() {
    // Blank section.
    let spec = parse_trigger_issue_body(&body_with_manifest("   \n\n")).expect("parses");
    assert!(
        spec.manifest_refs.is_empty(),
        "a blank section yields empty"
    );
    // Comment-only (pristine template) section: the comment is stripped before
    // tokenizing, so no prose leaks in — an empty list, never a 422.
    let spec = parse_trigger_issue_body(&body_with_manifest(
        "<!--\nOptional. One owner/repo@ref:path per line.\n-->",
    ))
    .expect("comment-only section parses");
    assert!(
        spec.manifest_refs.is_empty(),
        "a comment-only `### Manifest` section parses to an empty list"
    );
}

#[test]
fn manifest_and_packages_are_independent_lists() {
    // A ref under `### Manifest` is a manifest; a ref under `### Packages` is a
    // package — they never bleed into each other (positional disambiguation).
    let body = "### Session Name\nsess\n### Packages\no/r@dev:pkg\n### Manifest\nacme/manifests@main:m.json\n### Work Label\nlabel\n";
    let spec = parse_trigger_issue_body(body).expect("both sections parse");
    assert_eq!(spec.packages.len(), 1);
    assert_eq!(spec.packages[0].path, "pkg");
    assert_eq!(spec.manifest_refs.len(), 1);
    assert_eq!(spec.manifest_refs[0].repo, "manifests");
}

#[test]
fn duplicate_manifest_heading_is_422() {
    // Matches every other section: a duplicate `### ` heading is a 422 naming it.
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Manifest\nacme/m@main:a.json\n### Manifest\nacme/m@main:b.json\n### Work Label\nlabel\n"
    );
    let msg = err_message(&body);
    assert!(msg.contains("duplicate"), "must flag the duplicate: {msg}");
    assert!(msg.contains("Manifest"), "must name the section: {msg}");
}

#[test]
fn manifest_only_trigger_is_valid_without_a_packages_section() {
    // Epic #594 I7: a `### Manifest` reference can now supply the session's packages, so a
    // body with a manifest but NO `### Packages` section is VALID at parse. The
    // post-expansion empty-union check (in the reconcile driver) is the real guard.
    let body = "### Session Name\nsess\n### Manifest\nacme/m@main:a.json\n### Work Label\nlabel\n";
    let spec = parse_trigger_issue_body(body).expect("a manifest-only trigger parses");
    assert!(
        spec.packages.is_empty(),
        "an absent `### Packages` section yields empty packages"
    );
    assert_eq!(
        spec.manifest_refs.len(),
        1,
        "the manifest reference is carried for the driver to expand"
    );
    assert_eq!(spec.manifest_refs[0].repo, "m");
}

#[test]
fn neither_packages_nor_manifest_is_422_naming_both_sources() {
    // A trigger declaring NEITHER a `### Packages` line NOR a `### Manifest` reference has
    // no package source at all — a 422 naming both remedies.
    let body = "### Session Name\nsess\n### Work Label\nlabel\n";
    let msg = err_message(body);
    assert!(
        msg.contains("at least one"),
        "must flag the missing package source: {msg}"
    );
    assert!(msg.contains("Packages"), "must name `### Packages`: {msg}");
    assert!(msg.contains("Manifest"), "must name `### Manifest`: {msg}");
}

// ---- Work Label (each names the offending section in the 422) ----

#[test]
fn missing_work_label_is_optional_and_parses_to_none() {
    // The `### Work Label` section is OPTIONAL since auto-discovery: absent → the
    // trigger parses with `work_label: None` (wake labels come from the packages'
    // `[github].work_labels`). (Previously this was a 422.)
    let spec = parse_trigger_issue_body(&format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n"
    ))
    .expect("a trigger with no Work Label section is valid");
    assert_eq!(spec.work_label, None);
}

#[test]
fn multiline_work_label_is_422_naming_the_section() {
    let body =
        format!("### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\none\ntwo\n");
    let msg = err_message(&body);
    assert!(msg.contains("Work Label"), "must name the section: {msg}");
    assert!(msg.contains("exactly one"), "must flag the count: {msg}");
}

#[test]
fn work_label_with_comma_is_422_naming_the_section() {
    let body =
        format!("### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nred, blue\n");
    let msg = err_message(&body);
    assert!(msg.contains("Work Label"), "must name the section: {msg}");
    assert!(msg.contains("comma"), "must flag the comma: {msg}");
}

#[test]
fn duplicate_work_label_heading_is_422() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nx\n### Work Label\ny\n"
    );
    let msg = err_message(&body);
    assert!(msg.contains("duplicate"), "must flag the duplicate: {msg}");
    assert!(msg.contains("Work Label"), "must name the section: {msg}");
}

// ---- Environment (optional; two names is ambiguous) ----

#[test]
fn environment_with_two_lines_is_422_naming_the_section() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### Environment\nfirst\nsecond\n"
    );
    let msg = err_message(&body);
    assert!(msg.contains("Environment"), "must name the section: {msg}");
    assert!(
        msg.contains("exactly one"),
        "must flag the ambiguity: {msg}"
    );
}

#[test]
fn exact_disposable_environment_marker_is_accepted_but_other_prose_is_not() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### Environment\n{}\n",
        crate::disposable_environment::DISPOSABLE_ENVIRONMENT_MARKER
    );
    let spec = parse_trigger_issue_body(&body).expect("fixed marker parses");
    assert_eq!(
        spec.environment.as_deref(),
        Some(crate::disposable_environment::DISPOSABLE_ENVIRONMENT_MARKER)
    );

    let prose = body.replace(
        crate::disposable_environment::DISPOSABLE_ENVIRONMENT_MARKER,
        "Disposable environment with TOKEN=secret",
    );
    assert!(matches!(
        parse_trigger_issue_body(&prose),
        Err(AppError::Unprocessable(_))
    ));
}

// ---- Output Language (optional but STRICT; comment-tolerant) ----

/// Build a body with the three required sections held valid plus a
/// `### Output Language` section carrying `val`.
fn body_with_output_language(val: &str) -> String {
    format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### Output Language\n{val}\n"
    )
}

#[test]
fn output_language_absent_defaults_none() {
    let spec = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert_eq!(spec.output_lang, None, "an absent section defaults to None");
}

#[test]
fn output_language_accepts_conservative_locale_tags() {
    for lang in ["en", "zh", "cmn", "zh-CN", "zh_TW", "pt-br20"] {
        let spec =
            parse_trigger_issue_body(&body_with_output_language(lang)).expect("valid locale");
        assert_eq!(spec.output_lang.as_deref(), Some(lang), "{lang}");
    }
}

#[test]
fn output_language_blank_or_comment_only_is_none() {
    // Blank section.
    let spec = parse_trigger_issue_body(&body_with_output_language("   \n")).expect("parses");
    assert_eq!(spec.output_lang, None);
    // The PRISTINE template shape: a multi-line explanatory HTML comment and no
    // value. Stripping the comment must leave nothing — not a 422.
    let spec = parse_trigger_issue_body(&body_with_output_language(
        "<!--\nOptional. One locale tag, e.g. zh.\n-->",
    ))
    .expect("pristine template section parses");
    assert_eq!(spec.output_lang, None);
}

#[test]
fn output_language_comment_plus_value_parses_the_value() {
    let spec = parse_trigger_issue_body(&body_with_output_language(
        "<!--\nOptional. One locale tag.\n-->\nzh",
    ))
    .expect("comment + value parses");
    assert_eq!(spec.output_lang.as_deref(), Some("zh"));
}

#[test]
fn output_language_invalid_locale_is_422_naming_the_section() {
    for bad in ["ZH", "zh cn", "zh/../x", "a", "toolong-abcdefghij"] {
        let msg = err_message(&body_with_output_language(bad));
        assert!(
            msg.contains("Output Language"),
            "{bad}: must name the section: {msg}"
        );
    }
}

#[test]
fn output_language_two_values_is_422() {
    let msg = err_message(&body_with_output_language("en\nzh"));
    assert!(msg.contains("Output Language"), "names the section: {msg}");
    assert!(msg.contains("at most one"), "flags the ambiguity: {msg}");
}

// ---- Engine Config (optional but STRICT; allowlisted; comment-tolerant) ----

#[test]
fn engine_config_absent_defaults_empty() {
    let spec = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert!(spec.engine_config.is_empty());
}

#[test]
fn engine_config_section_parses_allowlisted_pairs() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n\
         ### Engine Config\n<!--\nOne KEY=value per line.\n-->\nFKST_CODEX_PERMIT_SLOTS=8\nFKST_RATE_POOL_GH=10,10\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("parses");
    assert_eq!(spec.engine_config.len(), 2);
    assert_eq!(spec.engine_config["FKST_CODEX_PERMIT_SLOTS"], "8");
    assert_eq!(spec.engine_config["FKST_RATE_POOL_GH"], "10,10");
}

#[test]
fn engine_config_violations_are_422_from_the_whole_body_parse() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n\
         ### Engine Config\nFKST_RUNTIME_ROOT=/tmp/x\n"
    );
    let msg = err_message(&body);
    assert!(msg.contains("Engine Config"), "names the section: {msg}");
    assert!(msg.contains("FKST_RUNTIME_ROOT"), "names the key: {msg}");
}

#[test]
fn branch_sections_are_optional_and_parse_single_values() {
    let absent = parse_trigger_issue_body(&body_with_package(VALID_PKG)).expect("parses");
    assert_eq!(absent.source_branch, None);
    assert_eq!(absent.target_branch, None);

    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n\
         ### Source Branch\nrelease/v1.2\n### Target Branch\nfeature-x\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("branches parse");
    assert_eq!(spec.source_branch.as_deref(), Some("release/v1.2"));
    assert_eq!(spec.target_branch.as_deref(), Some("feature-x"));
}

#[test]
fn explicit_equal_source_and_target_is_allowed() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n\
         ### Source Branch\nmain\n### Target Branch\nmain\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("equal branches are valid");
    assert_eq!(spec.source_branch, spec.target_branch);
}

#[test]
fn branch_sections_reject_empty_or_multiple_values() {
    for (heading, value) in [
        ("Source Branch", ""),
        ("Target Branch", "<!-- no value -->"),
        ("Source Branch", "main\nnext"),
        ("Target Branch", "main\nnext"),
    ] {
        let body =
            format!("### Session Name\nsess\n### Packages\n{VALID_PKG}\n### {heading}\n{value}\n");
        let message = err_message(&body);
        assert!(message.contains(heading), "{heading}: {message}");
        assert!(message.contains("exactly one"), "{heading}: {message}");
    }
}

#[test]
fn invalid_branch_name_reports_the_section_and_rule() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Target Branch\nbad branch\n"
    );
    let message = err_message(&body);
    assert!(message.contains("Target Branch"), "{message}");
    assert!(message.contains("[A-Za-z0-9._/-]"), "{message}");
}

#[test]
fn the_full_pristine_bundled_template_parses_with_its_sample_values() {
    // The bug (#480): an author who fills the form values but KEEPS the
    // template's explanatory comments must never 422 — previously the strict
    // required sections counted their own template comment as a content line.
    let body = include_str!("../github_app/templates_assets/fkst-substrate-session.md");
    let spec = parse_trigger_issue_body(body).expect("the pristine template must parse");
    assert_eq!(spec.name, "my-first-session");
    // `### Work Label` is now an optional, comment-only section (no default
    // value) — a pristine template parses to `None`, and the session
    // auto-detects its wake labels from its packages' `[github].work_labels`.
    assert_eq!(spec.work_label, None, "comment-only Work Label is unset");
    // `### Manifest` is likewise optional and comment-only in the pristine
    // template, so no manifest references are carried.
    assert!(
        spec.manifest_refs.is_empty(),
        "comment-only Manifest section carries no references"
    );
    assert_eq!(spec.packages.len(), 1);
    assert_eq!(spec.packages[0].repo, "fkst-hosted");
    assert_eq!(spec.environment, None, "comment-only section is unset");
    assert!(!spec.auto_merge, "the template ships `false`");
    // The pristine `### Session Collaborators` section is comment-only; the parser
    // strips the comment before tokenizing, so it parses to an EMPTY list — no
    // comment prose (or its @mentions) leaks into the frozen authority list.
    assert!(
        spec.collaborators.is_empty(),
        "the template's comment-only Session Collaborators section must parse to empty"
    );
    assert_eq!(spec.output_lang, None);
    assert!(spec.engine_config.is_empty());
}

#[test]
fn strict_sections_parse_comment_plus_value() {
    // Comment + value in each previously-sharp strict section.
    let body = "### Session Name
<!-- one line -->
sess
### Packages
<!--
refs
-->
acme/tools@main:pkg/a
### Work Label
<!-- label -->
label
### Environment
<!-- optional -->
staging
";
    let spec = parse_trigger_issue_body(body).expect("comment + value parses");
    assert_eq!(spec.name, "sess");
    assert_eq!(spec.packages.len(), 1);
    assert_eq!(spec.work_label.as_deref(), Some("label"));
    assert_eq!(spec.environment.as_deref(), Some("staging"));
}

#[test]
fn the_bundled_templates_optional_sections_parse_unset_verbatim() {
    // The EXACT bundled text of every comment-only OPTIONAL section must parse to
    // "not set" — never a 422 that punishes an author who kept the template's
    // guidance comments. Sections are pulled BY NAME rather than by slicing the
    // template's tail, so reordering the form (as the session/package grouping
    // does) cannot silently stop this from testing what it claims to.
    let template = include_str!("../github_app/templates_assets/fkst-substrate-session.md");

    fn section(template: &str, heading: &str) -> String {
        let start = template
            .find(heading)
            .unwrap_or_else(|| panic!("the bundled template carries {heading}"));
        let rest = &template[start + heading.len()..];
        let end = rest.find("\n### ").map(|at| at + 1).unwrap_or(rest.len());
        format!("{heading}{}", &rest[..end])
    }

    let optional = [
        "### Output Language",
        "### Engine Config",
        "### Package Env",
    ]
    .into_iter()
    .map(|heading| section(template, heading))
    .collect::<Vec<_>>()
    .join("\n");

    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n{optional}"
    );
    let spec =
        parse_trigger_issue_body(&body).expect("the bundled optional-section text must parse");
    assert_eq!(spec.output_lang, None, "comment-only section is unset");
    assert!(
        spec.engine_config.is_empty(),
        "comment-only section is an empty map"
    );
    assert!(
        spec.package_env.is_empty(),
        "the Package Env example lives inside a comment, so it must configure nothing"
    );
}

#[test]
fn fkst_contributors_heading_parses_and_legacy_heading_stays_an_alias() {
    // New heading.
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n### FKST Contributors\n@alice, bob\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("parses");
    assert_eq!(
        spec.log_access,
        vec!["alice".to_string(), "bob".to_string()]
    );
    // Legacy heading parses BYTE-IDENTICALLY (load-bearing: live issue bodies
    // re-parse every tick — a changed result would flip their full hash).
    let spec = parse_trigger_issue_body(&body_with_log_access("@alice, bob")).expect("parses");
    assert_eq!(
        spec.log_access,
        vec!["alice".to_string(), "bob".to_string()]
    );
}

#[test]
fn fkst_contributors_and_legacy_sections_merge_deduped() {
    let body = format!(
        "### Session Name\nsess\n### Packages\n{VALID_PKG}\n### Work Label\nlabel\n\
         ### FKST Contributors\nalice\nBob\n### Log Access Allowlist\nbob, carol\n"
    );
    let spec = parse_trigger_issue_body(&body).expect("both headings parse");
    // Current heading first; `bob` deduped case-insensitively (first spelling wins).
    assert_eq!(
        spec.log_access,
        vec!["alice".to_string(), "Bob".to_string(), "carol".to_string()]
    );
}

#[test]
fn work_label_section_is_optional() {
    // Absent `### Work Label` → None (labels auto-discovered from packages).
    let body = "### Session Name\nsess\n### Packages\no/r@dev:pkg\n";
    let spec = parse_trigger_issue_body(body).expect("no Work Label section is valid");
    assert_eq!(spec.work_label, None);

    // Present-but-blank section is also None, not a 422.
    let blank = "### Session Name\nsess\n### Packages\no/r@dev:pkg\n### Work Label\n\n";
    let spec = parse_trigger_issue_body(blank).expect("blank Work Label is valid");
    assert_eq!(spec.work_label, None);

    // Present + named still parses to Some.
    let named = "### Session Name\nsess\n### Packages\no/r@dev:pkg\n### Work Label\nfkst-x\n";
    let spec = parse_trigger_issue_body(named).expect("named Work Label is valid");
    assert_eq!(spec.work_label.as_deref(), Some("fkst-x"));
}
