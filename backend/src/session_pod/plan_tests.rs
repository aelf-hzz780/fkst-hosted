//! Unit tests for the pure `run-substrate` planners ([`super`]). Split into their
//! own file so `plan.rs` stays well under the 500-line module cap.

use super::*;

fn full_env() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("FKST_GITHUB_REPO".to_string(), "acme/site".to_string()),
        (
            "FKST_SESSION_PACKAGE_ROOTS".to_string(),
            "org/pkgs@dev:packages/github-devloop org/pkgs@dev:packages/github-proxy".to_string(),
        ),
        ("FKST_SESSION_WORK_LABEL".to_string(), "audit".to_string()),
        ("FKST_GITHUB_BOT_LOGIN".to_string(), "fkst-bot".to_string()),
        ("FKST_LLM_MODEL".to_string(), "gpt-4.1".to_string()),
        (
            "FKST_LLM_BASE_URL".to_string(),
            "https://proxy/s/llm".to_string(),
        ),
        ("FKST_LLM_WIRE_API".to_string(), "chat".to_string()),
        (
            "FKST_DURABLE_ROOT".to_string(),
            "/var/run/fkst/durable".to_string(),
        ),
        (
            "FKST_RUNTIME_ROOT".to_string(),
            "/var/run/fkst/runtime".to_string(),
        ),
        (
            "FKST_SESSION_CREDS_DIR".to_string(),
            "/var/run/fkst/creds".to_string(),
        ),
        ("CODEX_HOME".to_string(), "/var/run/fkst/codex".to_string()),
        (
            "FKST_DEVLOOP_INTEGRATION_BRANCH".to_string(),
            "feature-x".to_string(),
        ),
    ])
}

fn lookup(map: &BTreeMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
    move |key| map.get(key).cloned()
}

#[test]
fn read_substrate_env_maps_a_full_env() {
    let map = full_env();
    let env = read_substrate_env_from(lookup(&map)).expect("full env parses");
    assert_eq!(env.repo, "acme/site");
    assert_eq!(env.package_refs.len(), 2);
    assert_eq!(env.package_refs[0].path, "packages/github-devloop");
    assert_eq!(env.package_refs[1].path, "packages/github-proxy");
    assert_eq!(env.work_label, "audit");
    assert_eq!(env.bot_login, "fkst-bot");
    assert_eq!(env.llm_model, "gpt-4.1");
    assert_eq!(env.llm_base_url, "https://proxy/s/llm");
    assert_eq!(env.llm_wire_api, "chat");
    assert_eq!(env.durable_root, "/var/run/fkst/durable");
    assert_eq!(env.runtime_root, "/var/run/fkst/runtime");
    assert_eq!(env.creds_dir, "/var/run/fkst/creds");
    assert_eq!(env.codex_home, "/var/run/fkst/codex");
    assert_eq!(env.target_branch.as_deref(), Some("feature-x"));
    assert!(env.delivery_grants.is_empty());
}

#[test]
fn source_branch_is_read_so_the_clone_can_fetch_the_upstream_ref() {
    // The shallow --single-branch clone leaves refs/remotes/origin/<source>
    // absent; the driver needs this value to fetch it, or the devloop's
    // rollup/sync scans fatal on every branch tick.
    let mut map = full_env();
    map.insert(
        "FKST_DEVLOOP_UPSTREAM_BRANCH".to_string(),
        "develop".to_string(),
    );
    let env = read_substrate_env_from(lookup(&map)).expect("env parses");
    assert_eq!(env.source_branch.as_deref(), Some("develop"));
    assert_eq!(env.target_branch.as_deref(), Some("feature-x"));
}

#[test]
fn source_branch_is_optional_and_blank_is_unset() {
    // A caller outside the hosted launcher sets no upstream; that must stay a
    // clean no-op rather than a parse failure.
    let mut map = full_env();
    assert_eq!(
        read_substrate_env_from(lookup(&map))
            .expect("unset source remains compatible")
            .source_branch,
        None
    );
    map.insert("FKST_DEVLOOP_UPSTREAM_BRANCH".to_string(), "  ".to_string());
    assert_eq!(
        read_substrate_env_from(lookup(&map))
            .expect("blank source is unset")
            .source_branch,
        None
    );
}

#[test]
fn read_substrate_env_parses_only_scoped_delivery_grants() {
    let mut map = full_env();
    map.insert(
        "FKST_SESSION_DELIVERY_GRANTS".to_string(),
        r#"[{"lifecycle_repo":"acme/site","lifecycle_issue":41,"implementation_repo":"acme/tools","implementation_branch":"release"}]"#.to_string(),
    );
    let env = read_substrate_env_from(lookup(&map)).expect("scoped grant parses");
    assert_eq!(env.delivery_grants.len(), 1);
    assert_eq!(env.delivery_grants[0].lifecycle_issue, 41);

    map.insert(
        "FKST_SESSION_DELIVERY_GRANTS".to_string(),
        r#"[{"lifecycle_repo":"acme/other","lifecycle_issue":41,"implementation_repo":"acme/tools","implementation_branch":"release"}]"#.to_string(),
    );
    let error = read_substrate_env_from(lookup(&map)).expect_err("wrong lifecycle scope fails");
    assert!(error.contains("expected only acme/site"), "{error}");
}

#[test]
fn target_branch_is_optional_and_blank_is_unset() {
    let mut map = full_env();
    map.remove("FKST_DEVLOOP_INTEGRATION_BRANCH");
    assert_eq!(
        read_substrate_env_from(lookup(&map))
            .expect("unset target remains compatible")
            .target_branch,
        None
    );
    map.insert(
        "FKST_DEVLOOP_INTEGRATION_BRANCH".to_string(),
        "   ".to_string(),
    );
    assert_eq!(
        read_substrate_env_from(lookup(&map))
            .expect("blank target remains compatible")
            .target_branch,
        None
    );
}

#[test]
fn read_substrate_env_defaults_the_llm_trio_when_absent() {
    let mut map = full_env();
    map.remove("FKST_LLM_MODEL");
    map.remove("FKST_LLM_BASE_URL");
    map.remove("FKST_LLM_WIRE_API");
    let env = read_substrate_env_from(lookup(&map)).expect("defaults apply");
    assert_eq!(env.llm_model, DEFAULT_LLM_MODEL);
    assert_eq!(env.llm_base_url, DEFAULT_LLM_BASE_URL);
    assert_eq!(env.llm_wire_api, "responses");
}

#[test]
fn read_substrate_env_errors_on_a_missing_required_var() {
    let mut map = full_env();
    map.remove("FKST_GITHUB_REPO");
    let err = read_substrate_env_from(lookup(&map)).expect_err("missing repo must fail");
    assert!(err.contains("FKST_GITHUB_REPO"), "{err}");
}

#[test]
fn read_substrate_env_errors_on_a_malformed_repo() {
    let mut map = full_env();
    map.insert("FKST_GITHUB_REPO".to_string(), "no-slash".to_string());
    let err = read_substrate_env_from(lookup(&map)).expect_err("bad repo must fail");
    assert!(err.contains("owner/name"), "{err}");
}

#[test]
fn read_substrate_env_errors_on_a_malformed_package_ref() {
    let mut map = full_env();
    map.insert(
        "FKST_SESSION_PACKAGE_ROOTS".to_string(),
        "not-a-valid-ref".to_string(),
    );
    let err = read_substrate_env_from(lookup(&map)).expect_err("bad ref must fail");
    assert!(err.contains("package ref"), "{err}");
}

fn refs(specs: &[&str]) -> Vec<PackageRef> {
    specs
        .iter()
        .map(|s| parse_package_ref(s).expect("valid ref fixture"))
        .collect()
}

#[test]
fn plan_clones_groups_one_workspace_and_keeps_paths() {
    let refs = refs(&[
        "org/pkgs@dev:packages/github-devloop",
        "org/pkgs@dev:packages/github-proxy",
    ]);
    let plan = plan_clones(&refs, Path::new("/runtime")).expect("single workspace plans");
    assert_eq!(plan.workspaces.len(), 1);
    assert_eq!(
        plan.workspaces[0].repo,
        WorkspaceRepo {
            owner: "org".to_string(),
            repo: "pkgs".to_string(),
            git_ref: "dev".to_string(),
        }
    );
    assert_eq!(plan.workspaces[0].root, PathBuf::from("/runtime/platform"));
    assert_eq!(
        plan.package_roots,
        vec![
            PathBuf::from("/runtime/platform/packages/github-devloop"),
            PathBuf::from("/runtime/platform/packages/github-proxy")
        ]
    );
}

#[test]
fn plan_clones_groups_refs_from_two_repos() {
    let refs = refs(&["org/pkgs@dev:packages/a", "org/other@dev:packages/b"]);
    let plan = plan_clones(&refs, Path::new("/runtime")).expect("multi-workspace plans");
    assert_eq!(plan.workspaces.len(), 2);
    assert_eq!(plan.workspaces[0].root, PathBuf::from("/runtime/platform"));
    assert!(plan.workspaces[1].root.starts_with("/runtime/platforms"));
    assert_eq!(
        plan.package_roots,
        vec![
            PathBuf::from("/runtime/platform/packages/a"),
            plan.workspaces[1].root.join("packages/b")
        ]
    );
}

#[test]
fn plan_clones_groups_refs_at_two_git_refs() {
    let refs = refs(&["org/pkgs@dev:packages/a", "org/pkgs@main:packages/b"]);
    let plan = plan_clones(&refs, Path::new("/runtime")).expect("multi-ref workspace plans");
    assert_eq!(plan.workspaces.len(), 2);
    assert_eq!(plan.workspaces[0].repo.git_ref, "dev");
    assert_eq!(plan.workspaces[1].repo.git_ref, "main");
}

#[test]
fn plan_clones_preserves_original_package_root_order_across_workspaces() {
    let refs = refs(&[
        "org/pkgs@dev:packages/a",
        "org/market@feat:packages/b",
        "org/pkgs@dev:packages/c",
    ]);
    let plan = plan_clones(&refs, Path::new("/runtime")).expect("multi-workspace plans");
    let secondary_root = plan.workspaces[1].root.clone();
    assert_eq!(
        plan.package_roots,
        vec![
            PathBuf::from("/runtime/platform/packages/a"),
            secondary_root.join("packages/b"),
            PathBuf::from("/runtime/platform/packages/c"),
        ]
    );
}

#[test]
fn plan_clones_rejects_more_than_the_workspace_limit() {
    let refs: Vec<PackageRef> = (0..=crate::package_identity::MAX_PACKAGE_WORKSPACES)
        .map(|i| PackageRef {
            owner: format!("org{i}"),
            repo: "pkgs".to_string(),
            git_ref: "main".to_string(),
            path: "packages/workflow".to_string(),
        })
        .collect();

    let err = plan_clones(&refs, Path::new("/runtime"))
        .expect_err("the pod planner must enforce the workspace cap");

    assert!(
        err.contains("package workspaces")
            && err.contains(&crate::package_identity::MAX_PACKAGE_WORKSPACES.to_string()),
        "error should name the workspace cap: {err}"
    );
}

#[test]
fn plan_clones_rejects_more_than_the_effective_package_limit() {
    let refs: Vec<PackageRef> = (0..=crate::package_identity::MAX_EFFECTIVE_PACKAGES)
        .map(|i| PackageRef {
            owner: "org".to_string(),
            repo: "pkgs".to_string(),
            git_ref: "main".to_string(),
            path: format!("packages/workflow-{i}"),
        })
        .collect();

    let err = plan_clones(&refs, Path::new("/runtime"))
        .expect_err("the pod planner must enforce the package cap");

    assert!(
        err.contains("package refs")
            && err.contains(&crate::package_identity::MAX_EFFECTIVE_PACKAGES.to_string()),
        "error should name the effective package cap: {err}"
    );
}

fn grant(issue: u64, implementation_repo: &str, implementation_branch: &str) -> DeliveryGrant {
    DeliveryGrant {
        lifecycle_repo: "acme/site".to_string(),
        lifecycle_issue: issue,
        implementation_repo: implementation_repo.to_string(),
        implementation_branch: implementation_branch.to_string(),
    }
}

fn workspace(owner: &str, repo: &str, git_ref: &str, root: &str) -> WorkspaceClone {
    WorkspaceClone {
        repo: WorkspaceRepo {
            owner: owner.to_string(),
            repo: repo.to_string(),
            git_ref: git_ref.to_string(),
        },
        root: PathBuf::from(root),
    }
}

#[test]
fn delivery_plan_reuses_the_exact_platform_checkout() {
    let plan = plan_delivery_checkouts(
        &[
            grant(41, "Acme/Packages", "fkst-hosted"),
            grant(43, "acme/packages", "fkst-hosted"),
        ],
        "acme/site",
        Some("main"),
        Path::new("/runtime/project"),
        &[workspace(
            "acme",
            "packages",
            "fkst-hosted",
            "/runtime/platform",
        )],
        Path::new("/runtime"),
    );

    assert!(plan.clones.is_empty());
    assert_eq!(plan.resolved_grants.len(), 2);
    assert!(plan
        .resolved_grants
        .iter()
        .all(|grant| grant.implementation_root == "/runtime/platform"));
}

#[test]
fn delivery_plan_deduplicates_deterministic_additional_checkouts() {
    let grants = [
        grant(41, "acme/tools", "release/v1"),
        grant(43, "ACME/TOOLS", "release/v1"),
    ];
    let first = plan_delivery_checkouts(
        &grants,
        "acme/site",
        Some("main"),
        Path::new("/runtime/project"),
        &[workspace(
            "acme",
            "packages",
            "fkst-hosted",
            "/runtime/platform",
        )],
        Path::new("/runtime"),
    );
    let second = plan_delivery_checkouts(
        &grants,
        "acme/site",
        Some("main"),
        Path::new("/runtime/project"),
        &[workspace(
            "acme",
            "packages",
            "fkst-hosted",
            "/runtime/platform",
        )],
        Path::new("/runtime"),
    );

    assert_eq!(first, second, "restart planning must be deterministic");
    assert_eq!(first.clones.len(), 1);
    assert_eq!(first.clones[0].repository, "acme/tools");
    assert_eq!(first.clones[0].branch, "release/v1");
    assert!(first.clones[0].root.starts_with("/runtime/delivery"));
    assert_eq!(
        first.resolved_grants[0].implementation_root,
        first.resolved_grants[1].implementation_root
    );
}

#[test]
fn delivery_plan_does_not_reuse_a_checkout_on_the_wrong_branch() {
    let plan = plan_delivery_checkouts(
        &[grant(41, "acme/packages", "other")],
        "acme/site",
        Some("main"),
        Path::new("/runtime/project"),
        &[workspace(
            "acme",
            "packages",
            "fkst-hosted",
            "/runtime/platform",
        )],
        Path::new("/runtime"),
    );
    assert_eq!(plan.clones.len(), 1);
    assert_ne!(
        plan.resolved_grants[0].implementation_root,
        "/runtime/platform"
    );
}

#[test]
fn delivery_plan_reuses_secondary_package_workspace() {
    let plan = plan_delivery_checkouts(
        &[grant(41, "acme/market", "main")],
        "acme/site",
        Some("main"),
        Path::new("/runtime/project"),
        &[
            workspace("chronoai", "fkst-hosted", "packages", "/runtime/platform"),
            workspace("acme", "market", "main", "/runtime/platforms/market"),
        ],
        Path::new("/runtime"),
    );

    assert!(plan.clones.is_empty());
    assert_eq!(
        plan.resolved_grants[0].implementation_root,
        "/runtime/platforms/market"
    );
}

#[test]
fn build_supervise_args_is_the_exact_vector() {
    let args = build_supervise_args(
        "/rt/project",
        &[
            PathBuf::from("/rt/platform/packages/github-devloop"),
            PathBuf::from("/rt/platforms/abc/packages/x-publisher"),
        ],
        "/usr/local/bin/fkst-framework",
    );
    assert_eq!(
        args,
        vec![
            "supervise",
            "--project-root",
            "/rt/project",
            "--package-root",
            "/rt/platform/packages/github-devloop",
            "--package-root",
            "/rt/platforms/abc/packages/x-publisher",
            "--framework-bin",
            "/usr/local/bin/fkst-framework",
        ]
    );
}

fn find<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

#[test]
fn substrate_child_env_wires_platform_vars_and_git_config() {
    let base = vec![("PATH".to_string(), "/usr/bin".to_string())];
    let entries = vec![
        GitConfigEntry {
            key: "credential.https://github.com.helper".to_string(),
            value: "!/rt/gitcred/git-credential-fkst".to_string(),
        },
        GitConfigEntry {
            key: "credential.https://github.com.useHttpPath".to_string(),
            value: "false".to_string(),
        },
    ];
    let env = substrate_child_env(
        base,
        &BTreeMap::new(),
        "sk-secret",
        &entries,
        "/rt/codex",
        "/var/run/fkst/durable",
        "/var/run/fkst/runtime",
    );
    assert_eq!(find(&env, "PATH"), Some("/usr/bin"));
    assert_eq!(find(&env, "LLM_API_KEY"), Some("sk-secret"));
    assert_eq!(find(&env, "CODEX_HOME"), Some("/rt/codex"));
    assert_eq!(
        find(&env, "FKST_DURABLE_ROOT"),
        Some("/var/run/fkst/durable")
    );
    assert_eq!(
        find(&env, "FKST_RUNTIME_ROOT"),
        Some("/var/run/fkst/runtime")
    );
    assert_eq!(find(&env, "GIT_CONFIG_COUNT"), Some("2"));
    assert_eq!(
        find(&env, "GIT_CONFIG_KEY_0"),
        Some("credential.https://github.com.helper")
    );
    assert_eq!(find(&env, "GIT_CONFIG_VALUE_1"), Some("false"));
}

#[test]
fn substrate_child_env_folds_user_env_but_drops_reserved_keys() {
    let user_env = BTreeMap::from([
        // Allowed: an ordinary user key survives.
        ("MY_TOOL_TOKEN".to_string(), "ok".to_string()),
        // Dropped: FKST_-prefixed (reserved by prefix).
        ("FKST_DURABLE_ROOT".to_string(), "/evil".to_string()),
        // Dropped: a git-cred var (reserved by name).
        ("GIT_CONFIG_COUNT".to_string(), "999".to_string()),
        // Dropped: LLM_API_KEY — not in the reserved table, but the platform
        // writes it LAST so a user value can never win.
        ("LLM_API_KEY".to_string(), "sk-attacker".to_string()),
        // Dropped: an allow-listed host var.
        ("PATH".to_string(), "/evil/bin".to_string()),
    ]);
    let base = vec![("PATH".to_string(), "/usr/bin".to_string())];
    let env = substrate_child_env(base, &user_env, "sk-real", &[], "/rt/codex", "/d", "/r");
    assert_eq!(find(&env, "MY_TOOL_TOKEN"), Some("ok"));
    // Platform values win / user values are dropped.
    assert_eq!(find(&env, "FKST_DURABLE_ROOT"), Some("/d"));
    assert_eq!(find(&env, "GIT_CONFIG_COUNT"), Some("0"));
    assert_eq!(find(&env, "LLM_API_KEY"), Some("sk-real"));
    assert_eq!(find(&env, "PATH"), Some("/usr/bin"));
}

#[test]
fn substrate_child_env_silences_git_and_gcm_tracing() {
    // Layer 0: every git/GCM trace toggle must be present and forced to "0" so a
    // rotating token can never trace-leak into the streamed pod log.
    let env = substrate_child_env(
        vec![("PATH".to_string(), "/usr/bin".to_string())],
        &BTreeMap::new(),
        "sk-secret",
        &[],
        "/rt/codex",
        "/d",
        "/r",
    );
    for (key, value) in crate::reserved_env::GIT_TRACE_SILENCING_ENV {
        assert_eq!(find(&env, key), Some(*value), "{key} must be silenced");
    }
}

#[test]
fn user_env_cannot_re_enable_git_tracing() {
    // A user `env_profile` that tries to turn tracing back on is overridden by the
    // platform's last-writer-wins write.
    let user_env = BTreeMap::from([
        ("GIT_TRACE".to_string(), "1".to_string()),
        ("GIT_CURL_VERBOSE".to_string(), "1".to_string()),
    ]);
    let env = substrate_child_env(vec![], &user_env, "sk-x", &[], "/c", "/d", "/r");
    assert_eq!(
        find(&env, "GIT_TRACE"),
        Some("0"),
        "platform forces trace off"
    );
    assert_eq!(
        find(&env, "GIT_CURL_VERBOSE"),
        Some("0"),
        "platform forces curl verbosity off"
    );
}

#[test]
fn exit_status_to_code_maps_dispositions() {
    assert_eq!(exit_status_to_code(Some(0)), 0);
    assert_eq!(exit_status_to_code(Some(1)), 1);
    assert_eq!(exit_status_to_code(Some(137)), 137);
    // A signal-kill (no code) is a failure.
    assert_eq!(exit_status_to_code(None), 1);
    // A non-zero code that truncates to a zero byte is forced to 1 so a
    // failure never surfaces as success.
    assert_eq!(exit_status_to_code(Some(256)), 1);
}

#[test]
fn read_substrate_env_defaults_the_reasoning_effort_to_max() {
    // Absent → the platform default (issue #3393); set → the injected value
    // (already validated launcher-side, read verbatim here).
    let mut map = full_env();
    map.remove("FKST_LLM_REASONING_EFFORT");
    let env = read_substrate_env_from(lookup(&map)).expect("default applies");
    assert_eq!(env.llm_reasoning_effort, "max");

    map.insert("FKST_LLM_REASONING_EFFORT".to_string(), "low".to_string());
    let env = read_substrate_env_from(lookup(&map)).expect("override applies");
    assert_eq!(env.llm_reasoning_effort, "low");
}

#[test]
fn llm_default_mirrors_match_the_http_config_defaults() {
    // plan.rs's DEFAULT_LLM_* constants MIRROR `config::defaults` ("never
    // diverge") — pin the invariant so a future default bump cannot update one
    // side only and leave env-less in-pod runs on a stale model/effort.
    let config = crate::config::PodConfig::default();
    let mut map = full_env();
    for key in [
        "FKST_LLM_MODEL",
        "FKST_LLM_BASE_URL",
        "FKST_LLM_WIRE_API",
        "FKST_LLM_REASONING_EFFORT",
    ] {
        map.remove(key);
    }
    let env = read_substrate_env_from(lookup(&map)).expect("defaults apply");
    assert_eq!(env.llm_model, config.llm_model);
    assert_eq!(env.llm_base_url, config.llm_base_url);
    assert_eq!(env.llm_wire_api, config.llm_wire_api);
    assert_eq!(env.llm_reasoning_effort, config.llm_reasoning_effort);
}
