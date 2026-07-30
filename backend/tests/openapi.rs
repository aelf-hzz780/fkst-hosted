//! `GET /openapi.json` integration tests against the REAL `build_router`.
//!
//! Assert the v1 contract: the spec is generated from the LIVE routes (no static
//! file), it documents only the trimmed v1 surface (sessions + the webhook +
//! health/metrics), it does NOT document the removed legacy API (goals / GitHub
//! proxy / catalog / admin / repo-scaffold), it registers NO security scheme
//! (the API is open, read-only, network-isolated — there is no NyxID auth), it
//! EXCLUDES any `/internal/*` path, and the conditionally-mounted webhook tracks
//! config.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use fkst_control_plane::config::Config;
use fkst_control_plane::router::build_router;
use fkst_control_plane::state::{empty_self_router, AppState};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

/// Build the real router. `webhook_secret` toggles the conditionally-mounted
/// GitHub App webhook so a test can assert the spec reflects live configuration.
fn app(webhook_secret: bool) -> axum::Router {
    app_with(webhook_secret, false)
}

/// [`app`] plus a toggle for the conditionally-mounted chat concierge, which tracks
/// live configuration the same way the webhook does.
fn app_with(webhook_secret: bool, chat: bool) -> axum::Router {
    let github_app_webhook_secret = webhook_secret
        .then(|| secrecy::SecretString::new("dummy-webhook-secret".to_string().into()));
    let chat = chat.then(|| {
        let chat_config = fkst_control_plane::chat::config::from_vars(&[
            ("FKST_CHAT_ENABLED".to_string(), "true".to_string()),
            (
                "FKST_LLM_BASE_URL".to_string(),
                "https://llm.example/v1".to_string(),
            ),
            ("FKST_LLM_API_KEY".to_string(), "dummy-chat-key".to_string()),
            ("FKST_LLM_MODEL".to_string(), "dummy-model".to_string()),
        ])
        .expect("chat config parses")
        .expect("chat config is enabled");
        std::sync::Arc::new(fkst_control_plane::chat::ChatRuntime::from_config(
            chat_config,
        ))
    });
    build_router(AppState {
        config: Config::default(),
        recovery: Default::default(),
        github_app: None,
        github_app_webhook_secret,
        reconciler: None,
        session_backend: None,
        storage: None,
        log_registry: Default::default(),
        log_bundle_cache: Default::default(),
        contents_cache: Default::default(),
        public_metadata_governor: fkst_control_plane::reconcile::new_public_metadata_governor(),
        disposable_environments: Default::default(),
        self_router: empty_self_router(),
        chat,
    })
    .expect("router builds")
}

async fn fetch_spec(router: axum::Router) -> Value {
    let response = router
        .oneshot(
            Request::get("/openapi.json")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("router responds");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "/openapi.json must be 200"
    );
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("body is valid JSON")
}

#[tokio::test]
async fn serves_a_valid_openapi3_document_with_metadata() {
    let spec = fetch_spec(app(false)).await;
    let version = spec["openapi"].as_str().expect("openapi version string");
    assert!(
        version.starts_with("3."),
        "must be OpenAPI 3.x, got {version}"
    );
    assert_eq!(spec["info"]["title"], "fkst-hosted control plane API");
    assert_eq!(spec["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        spec["components"]["securitySchemes"]
            .get("NyxIdIdentity")
            .is_none(),
        "NyxIdIdentity security scheme must be ABSENT (no application-level auth)"
    );
}

#[tokio::test]
async fn paths_are_the_trimmed_v1_surface() {
    let spec = fetch_spec(app(false)).await;
    let paths = &spec["paths"];

    // Present: the v1 surface — the named-environment REST API (collection +
    // item) plus the top-level system routes.
    for expected in [
        "/api/v1/users/me/environment-profiles",
        "/api/v1/users/me/environment-profiles/{name}",
        // The identity-gated log-download endpoint + its browser-OAuth callback.
        "/api/v1/logs/{session_id}",
        // The identity-gated engine observe read-model (issue #473).
        "/api/v1/sessions/{session_id}/observe",
        "/api/v1/logs/oauth/callback",
        // The frontend GitHub-OAuth login flow (login → callback → refresh).
        "/api/v1/auth/github/login",
        "/api/v1/auth/github/callback",
        "/api/v1/auth/github/refresh",
        // The broader-visibility classic-OAuth connect flow (issue #572).
        "/api/v1/auth/github/broader",
        "/api/v1/auth/github/broader/callback",
        // The canvas dashboard's live overview + per-repo session surface.
        "/api/v1/overview",
        "/api/v1/repos/{owner}/{name}/sessions",
        "/api/v1/repos/{owner}/{name}/sessions/{issue_number}",
        // Queue a work item on a session (opens a work-label-stamped issue).
        "/api/v1/repos/{owner}/{name}/sessions/{issue_number}/work-items",
        // A session's outcome files grouped by PR + the raw blob-stream.
        "/api/v1/repos/{owner}/{name}/sessions/{issue_number}/outcomes",
        "/api/v1/repos/{owner}/{name}/blob/{sha}",
        // The in-bundle log viewer (manifest + one decompressed file).
        "/api/v1/logs/{session_id}/manifest",
        "/api/v1/logs/{session_id}/file",
        // Per-run (per-pod-incarnation) log separation: the run listing.
        "/api/v1/logs/{session_id}/runs",
        "/health",
        "/ready",
        "/metrics",
    ] {
        assert!(
            paths.get(expected).is_some(),
            "spec must document {expected}; paths = {:?}",
            paths.as_object().map(|m| m.keys().collect::<Vec<_>>())
        );
    }

    // Per-operation guard for the multi-verb canvas paths: a path staying
    // present via one verb must not mask another verb silently dropping its
    // #[utoipa::path] annotation.
    for (path, verb) in [
        ("/api/v1/overview", "get"),
        ("/api/v1/repos/{owner}/{name}/sessions", "get"),
        ("/api/v1/repos/{owner}/{name}/sessions", "post"),
        (
            "/api/v1/repos/{owner}/{name}/sessions/{issue_number}",
            "delete",
        ),
        (
            "/api/v1/repos/{owner}/{name}/sessions/{issue_number}/work-items",
            "post",
        ),
    ] {
        assert!(
            paths[path].get(verb).is_some(),
            "spec must document {verb} {path}; operations = {:?}",
            paths[path]
                .as_object()
                .map(|m| m.keys().collect::<Vec<_>>())
        );
    }

    // Absent: the removed legacy API + the removed REST session query/stop
    // (a session is controlled solely through its GitHub issue).
    for gone in [
        // `/api/v1/health` collapsed into the single top-level `/health`.
        "/api/v1/health",
        // The UI-less legacy cached-dashboard + async pull surface (no frontend
        // consumer; the canvas /overview serves this data live).
        "/api/v1/dashboard",
        "/api/v1/dashboard/pull",
        "/api/v1/dashboard/pull/{job_id}",
        "/api/v1/sessions/{owner}/{repo}/{issue}",
        "/api/v1/sessions/{owner}/{repo}/{issue}/stop",
        // The flat per-user env store was replaced by named environments.
        "/api/v1/users/me/env",
        "/api/v1/users/me/secrets",
        "/api/v1/users/me/env/{key}",
        "/api/v1/users/me/secrets/{key}",
        "/api/v1/goals",
        "/api/v1/goals/{id}",
        "/api/v1/goals/submit",
        "/api/v1/catalog/skills",
        "/api/v1/github/accounts",
        "/api/v1/admin/state",
        "/api/v1/repos/{owner}/{name}/fkst-setup",
    ] {
        assert!(
            paths.get(gone).is_none(),
            "removed path {gone} must NOT be in the spec"
        );
    }
}

/// Per-run log separation (issue #568): the optional `?run=<run_id>` selector must
/// be documented as a query parameter on the three existing log operations (download,
/// manifest, file), so a client can target a specific pod incarnation's bundle.
#[tokio::test]
async fn run_query_param_is_documented_on_the_log_operations() {
    let spec = fetch_spec(app(false)).await;
    let paths = &spec["paths"];
    for path in [
        "/api/v1/logs/{session_id}",
        "/api/v1/logs/{session_id}/manifest",
        "/api/v1/logs/{session_id}/file",
    ] {
        let params = paths[path]["get"]["parameters"]
            .as_array()
            .unwrap_or_else(|| panic!("{path} get must document parameters"));
        assert!(
            params
                .iter()
                .any(|p| p["name"] == "run" && p["in"] == "query"),
            "{path} must document the ?run query param; params = {params:?}"
        );
    }
}

#[tokio::test]
async fn components_include_the_named_environment_schemas_and_not_the_removed_ones() {
    let spec = fetch_spec(app(false)).await;
    let schemas = &spec["components"]["schemas"];
    for expected in [
        "ErrorEnvelope",
        // The named-environment DTOs (issue #338 §2.2).
        "EnvironmentProfileSpec",
        "EnvironmentProfileView",
        "EnvironmentProfileList",
        "EnvironmentProfileSummary",
        "InstallValidationError",
        // Direct session-create DTOs, including the write-only disposable
        // environment request accepted by the existing POST route.
        "CreateSessionRequest",
        "DisposableEnvironmentRequest",
        "CreateSessionResponse",
        // The outcomes + log-viewer DTOs (dashboard surface feature).
        "SessionOutcomes",
        "PrOutcome",
        "OutcomeFile",
        "LogManifest",
        "LogFileEntry",
        "LogFileContent",
        // The per-run (per-pod-incarnation) log-separation DTO (issue #568).
        "LogRun",
        // Recovery readiness is distinct from the unchanged liveness body.
        "ReadinessResponse",
        "ReadinessStatus",
    ] {
        assert!(
            schemas.get(expected).is_some(),
            "spec must include {expected}; have {:?}",
            schemas.as_object().map(|m| m.keys().collect::<Vec<_>>())
        );
    }
    for gone in [
        // The cached-dashboard + pull-job DTOs went with the removed surface.
        "DashboardResponse",
        "PullJob",
        "DashboardView",
        "RepoView",
        "SessionGroup",
        "IssueView",
        // The read-side repo listing DTOs (GET /api/v1/repos) went with it; the
        // canvas /overview serves that data instead.
        "ReposResponse",
        "InstallationInfo",
        // The REST session DTOs went with the endpoints.
        "SessionView",
        "StopResponse",
        // The flat user-store DTOs were replaced by the named-environment ones.
        "EnvPatchRequest",
        "UserEnvView",
        "PutEnvRequest",
        "EnvVariablesResponse",
        "PutSecretsRequest",
        "SecretKeysResponse",
        "GoalView",
        "CatalogResponse",
        "AdminStateView",
        "SetupRepoRef",
    ] {
        assert!(
            schemas.get(gone).is_none(),
            "removed schema {gone} must be absent"
        );
    }
}

#[tokio::test]
async fn create_session_openapi_documents_disposable_input_but_never_echoes_it() {
    let spec = fetch_spec(app(false)).await;
    let post = &spec["paths"]["/api/v1/repos/{owner}/{name}/sessions"]["post"];
    assert_eq!(
        post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/CreateSessionRequest"
    );

    let schemas = &spec["components"]["schemas"];
    let disposable_property =
        &schemas["CreateSessionRequest"]["properties"]["disposable_environment"];
    assert!(
        serde_json::to_string(disposable_property)
            .expect("schema JSON")
            .contains("#/components/schemas/DisposableEnvironmentRequest"),
        "optional property must reference DisposableEnvironmentRequest: {disposable_property:?}"
    );
    let disposable = &schemas["DisposableEnvironmentRequest"]["properties"];
    for field in ["install", "variables", "secrets"] {
        assert!(
            disposable.get(field).is_some(),
            "disposable request must document {field}"
        );
    }
    assert_eq!(
        disposable["secrets"]["additionalProperties"]["writeOnly"], true,
        "disposable secret values must be explicitly write-only: {}",
        disposable["secrets"]
    );
    assert_eq!(
        disposable["secrets"]["propertyNames"]["writeOnly"], true,
        "disposable secret names must be explicitly write-only: {}",
        disposable["secrets"]
    );

    assert_eq!(
        post["responses"]["201"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/CreateSessionResponse"
    );
    let response = &schemas["CreateSessionResponse"]["properties"];
    assert!(response.get("disposable_environment").is_none());
    assert!(response.get("secrets").is_none());
}

#[tokio::test]
async fn overview_schema_exposes_the_required_global_admin_mode() {
    let spec = fetch_spec(app(false)).await;
    let overview = &spec["components"]["schemas"]["OverviewResponse"];
    assert_eq!(
        overview["properties"]["global_admin"]["type"], "boolean",
        "the admin projection discriminator must be a boolean"
    );
    let required = overview["required"]
        .as_array()
        .expect("OverviewResponse.required array");
    assert!(
        required.iter().any(|field| field == "global_admin"),
        "global_admin must not be optional in the public contract: {required:?}"
    );

    let repo = &spec["components"]["schemas"]["RepoOverview"];
    assert_eq!(
        repo["properties"]["viewer_visible"]["type"], "boolean",
        "the per-repository viewer-scope discriminator must be a boolean"
    );
    let repo_required = repo["required"]
        .as_array()
        .expect("RepoOverview.required array");
    assert!(
        repo_required.iter().any(|field| field == "viewer_visible"),
        "viewer_visible must not be optional in the public contract: {repo_required:?}"
    );
}

#[tokio::test]
async fn session_schema_exposes_typed_recovery_diagnostics() {
    let spec = fetch_spec(app(false)).await;
    let schemas = &spec["components"]["schemas"];
    assert_eq!(
        schemas["SessionDetail"]["properties"]["recovery"]["$ref"],
        "#/components/schemas/SessionRecoveryProjection"
    );
    assert_eq!(
        schemas["SessionRecoveryProjection"]["properties"]["state"]["$ref"],
        "#/components/schemas/SessionRecoveryState"
    );
    assert_eq!(
        schemas["SessionRecoveryProjection"]["properties"]["reason"]["$ref"],
        "#/components/schemas/SessionRecoveryReason"
    );
    assert_eq!(
        schemas["SessionRecoveryProjection"]["properties"]["runtime"]["$ref"],
        "#/components/schemas/SessionRuntimeState"
    );
    assert_eq!(
        schemas["SessionRecoveryState"]["enum"],
        serde_json::json!([
            "normal",
            "idle",
            "recovering",
            "degraded",
            "unknown",
            "retired",
            "invalid"
        ])
    );
    assert_eq!(
        schemas["SessionRuntimeState"]["enum"],
        serde_json::json!([
            "absent",
            "starting",
            "live",
            "terminating",
            "terminal",
            "unknown"
        ])
    );
}

#[tokio::test]
async fn session_detail_schema_exposes_creator_and_branch_topology() {
    let spec = fetch_spec(app(false)).await;
    let detail = &spec["components"]["schemas"]["SessionDetail"];
    let properties = &detail["properties"];
    assert_eq!(properties["creator"]["type"], "string");
    assert_eq!(properties["target_branch"]["type"], "string");

    let required = detail["required"]
        .as_array()
        .expect("SessionDetail.required array");
    assert!(
        required.iter().any(|field| field == "creator"),
        "{required:?}"
    );
    assert!(
        required.iter().any(|field| field == "target_branch"),
        "{required:?}"
    );
    assert!(
        !required.iter().any(|field| field == "source_branch"),
        "source_branch must remain optional: {required:?}"
    );

    let source = &properties["source_branch"];
    let nullable_string = source["type"].as_array().is_some_and(|types| {
        types.iter().any(|kind| kind == "string") && types.iter().any(|kind| kind == "null")
    }) || (source["type"] == "string" && source["nullable"] == true)
        || source["oneOf"].as_array().is_some_and(|variants| {
            variants.iter().any(|variant| variant["type"] == "string")
                && variants.iter().any(|variant| variant["type"] == "null")
        });
    assert!(
        nullable_string,
        "source_branch must be a nullable string: {source}"
    );
}

#[tokio::test]
async fn create_work_item_schema_keeps_the_label_optional() {
    let spec = fetch_spec(app(false)).await;
    let request = &spec["components"]["schemas"]["CreateWorkItemRequest"];
    let properties = request["properties"]
        .as_object()
        .expect("CreateWorkItemRequest.properties object");
    assert!(properties.contains_key("label"), "{properties:?}");
    assert!(
        !properties.contains_key("work_label"),
        "the legacy deserialize alias must not leak into OpenAPI: {properties:?}"
    );

    let required = request["required"]
        .as_array()
        .expect("CreateWorkItemRequest.required array");
    assert!(
        required.iter().any(|field| field == "title"),
        "{required:?}"
    );
    assert!(
        !required.iter().any(|field| field == "label"),
        "omitting label must retain the explicit-trigger-label fallback: {required:?}"
    );
}

#[tokio::test]
async fn no_operation_requires_security_the_whole_surface_is_open() {
    let spec = fetch_spec(app(true)).await;
    let paths = &spec["paths"];
    // The environment endpoints authenticate via the per-request GitHub token (the
    // `GithubUser` extractor), NOT a documented security scheme — so they carry
    // no `security` and no `NyxIdIdentity`.
    for (route, verb) in [
        ("/api/v1/users/me/environment-profiles", "get"),
        ("/api/v1/users/me/environment-profiles/{name}", "put"),
        ("/api/v1/users/me/environment-profiles/{name}", "get"),
        ("/api/v1/users/me/environment-profiles/{name}", "delete"),
    ] {
        assert!(
            paths[route][verb].get("security").is_none(),
            "environment {verb} {route} must NOT carry a security scheme"
        );
    }
    assert!(
        paths["/health"]["get"].get("security").is_none(),
        "/health must not require security"
    );
    assert!(
        paths["/ready"]["get"].get("security").is_none(),
        "/ready must not require security"
    );
    assert!(
        paths["/metrics"]["get"].get("security").is_none(),
        "/metrics must not require security"
    );
    // The log-download endpoint + callback self-authorize in-handler (GitHub token or
    // OAuth), so they carry NO documented security scheme (like the webhook).
    assert!(
        paths["/api/v1/logs/{session_id}"]["get"]
            .get("security")
            .is_none(),
        "the log-download endpoint must NOT carry a security scheme"
    );
    assert!(
        paths["/api/v1/logs/oauth/callback"]["get"]
            .get("security")
            .is_none(),
        "the log-download OAuth callback must NOT carry a security scheme"
    );
}

#[tokio::test]
async fn internal_worker_protocol_is_never_in_the_spec() {
    let spec = fetch_spec(app(true)).await;
    let paths = spec["paths"].as_object().expect("paths object");
    for key in paths.keys() {
        assert!(
            !key.starts_with("/internal/"),
            "internal route {key} leaked"
        );
    }
}

#[tokio::test]
async fn chat_path_tracks_configuration() {
    // A deployment with chat off must not DOCUMENT a chat endpoint it does not serve.
    let without = fetch_spec(app_with(true, false)).await;
    assert!(
        without["paths"].get("/api/v1/chat").is_none(),
        "chat must be absent when the feature is not configured"
    );

    let with = fetch_spec(app_with(true, true)).await;
    let operation = &with["paths"]["/api/v1/chat"]["post"];
    assert!(
        operation.is_object(),
        "chat must be documented when enabled"
    );
    assert!(
        operation.get("security").is_none(),
        "chat authenticates via the per-request GitHub token, not a documented scheme"
    );
    assert_eq!(operation["operationId"], "chat_turn");
    // The streaming content type is the contract the SPA's parser depends on.
    assert!(
        operation["responses"]["200"]["content"]
            .get("text/event-stream")
            .is_some(),
        "the 200 response must be documented as an SSE stream: {:?}",
        operation["responses"]["200"]
    );
    for status in ["401", "403", "413", "422", "429", "503"] {
        assert!(
            operation["responses"].get(status).is_some(),
            "chat must document its {status} response"
        );
    }

    let components = &with["components"]["schemas"];
    for schema in [
        "ChatRequest",
        "ChatClientMessage",
        "ChatClientRole",
        "ChatStreamEvent",
        "SessionRef",
        // The confirm-gated action-proposal payload the SPA renders and executes.
        "ActionProposal",
        "ActionTarget",
        "DraftSessionRequest",
    ] {
        assert!(
            components.get(schema).is_some(),
            "component schema {schema} must be present; got {:?}",
            components.as_object().map(|m| m.keys().collect::<Vec<_>>())
        );
    }
    // A session draft must never carry a field secrets could ride in — the whole reason
    // it is a dedicated DTO rather than the real create-session request.
    let draft_properties = components["DraftSessionRequest"]["properties"]
        .as_object()
        .expect("DraftSessionRequest properties");
    for forbidden in ["disposable_environment", "secrets", "variables", "install"] {
        assert!(
            !draft_properties.contains_key(forbidden),
            "DraftSessionRequest must not expose {forbidden}"
        );
    }

    // Still no application-level auth anywhere, chat included.
    assert!(
        with["components"]["securitySchemes"].as_object().is_none()
            || with["components"]["securitySchemes"]
                .as_object()
                .expect("object")
                .is_empty(),
        "the surface must register zero security schemes"
    );
}

#[tokio::test]
async fn webhook_path_tracks_configuration() {
    let without = fetch_spec(app(false)).await;
    assert!(
        without["paths"].get("/api/v1/github/app/webhook").is_none(),
        "webhook must be absent when no secret is configured"
    );
    let with = fetch_spec(app(true)).await;
    assert!(
        with["paths"]["/api/v1/github/app/webhook"]["post"].is_object(),
        "webhook must be documented when a secret is configured"
    );
}

/// The document-level `tags` must be exactly the live set — no phantom tag left
/// behind by a removed surface (the audit found stale `goals`/`catalog`/etc.;
/// dropping the REST session endpoints left a phantom `sessions` tag until this
/// guard). Guards against declared-but-unused tags in the served contract.
#[tokio::test]
async fn document_tags_are_exactly_the_live_surface() {
    let spec = fetch_spec(app(true)).await;
    let mut tags: Vec<String> = spec["tags"]
        .as_array()
        .expect("tags array")
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    tags.sort();
    assert_eq!(
        tags,
        vec![
            "auth".to_string(),
            "logs".to_string(),
            "system".to_string(),
            "users".to_string(),
            "webhooks".to_string()
        ],
        "root `tags` must equal the live operation tags (no phantom/removed tags)"
    );
}
