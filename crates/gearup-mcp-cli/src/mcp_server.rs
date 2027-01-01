use crate::{
    Error, Result, failure,
    local_engines::TOOLS,
    registry_sync::{Caller, execute, forward},
    session::{LANES, Role},
};
use axum::{
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::Response,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ErrorCode, GetPromptRequestParams,
        GetPromptResponse, GetPromptResult, Implementation, ListPromptsResult,
        ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
        ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, ServerCapabilities,
        ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
    transport::{
        stdio,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, net::SocketAddr};
use subtle::ConstantTimeEq;

/// Pinned to a role, or following the role of the current session.
#[derive(Clone)]
struct GearUp(Option<Role>);

/// What a client may expect of a tool. The specification calls these hints, not guarantees.
struct Hints {
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
}

const LOCAL_READ: Hints = Hints {
    read_only: true,
    destructive: false,
    idempotent: true,
    open_world: false,
};
const REMOTE_READ: Hints = Hints {
    open_world: true,
    ..LOCAL_READ
};
/// Replaces the cached session, which the same call can do again.
const SETTING: Hints = Hints {
    read_only: false,
    ..REMOTE_READ
};
const SESSION: Hints = Hints {
    idempotent: false,
    ..SETTING
};
/// Can replace an older file of the same name.
const DOWNLOAD: Hints = Hints {
    destructive: true,
    ..SETTING
};
const REMOTE_WRITE: Hints = Hints {
    destructive: true,
    ..SESSION
};

/// What a tool that only reads may do on its first call to a server without `--role`: sign in at the
/// gateway and save the session. A pinned server never does that.
fn reads(hints: Hints, pinned: Option<Role>) -> Hints {
    match pinned {
        Some(_) => hints,
        None => Hints {
            read_only: false,
            open_world: true,
            ..hints
        },
    }
}

/// The `PatchRequest` of gearup-ooxml.
fn patch_request() -> Value {
    let variant = |kind: &str, fields: Value| {
        let mut properties = json!({
            "kind":{"type":"string","const":kind},
            "part":{"type":"string","description":"Path of a part inside the document, as inspect lists it"},
        });
        let mut required = vec!["kind", "part"];
        for (name, schema) in fields.as_object().into_iter().flatten() {
            properties[name] = schema.clone();
            required.push(name);
        }
        json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
    };
    let text = variant(
        "text",
        json!({
            "run":{"type":"integer","minimum":0,"description":"Index into the runs of that part"},
            "text":{"type":"string","description":"The new text of the run"},
        }),
    );
    let media = variant(
        "media",
        json!({"bytes":{"type":"array","items":{"type":"integer","minimum":0,"maximum":255},
            "description":"The new picture, byte by byte, in the format that the name of the part says"}}),
    );
    json!({
        "type":"object",
        "properties":{
            "expected_revision_sha256":{"type":["string","null"],"pattern":"^[0-9a-f]{64}$",
                "description":"The revision_sha256 from inspect. Another revision is refused"},
            "patches":{"type":"array","minItems":1,"maxItems":4096,"items":{"oneOf":[text,media]}},
        },
        "required":["patches"],
        "additionalProperties":false,
    })
}

fn tool(
    name: &'static str,
    title: &str,
    description: &'static str,
    hints: Hints,
    fields: &str,
    required: &[&str],
) -> Tool {
    let mut properties = json!({});
    for f in fields.split_whitespace() {
        properties[f] = match f {
            "role" => json!({"type":"string","enum":["demand","supplier","supporter","admin"]}),
            "lane" => json!({"type":"string","enum":LANES}),
            "input" if name == "gearup.run_action" => json!({"type":"object"}),
            "input" => {
                json!({"type":"string","description":"Path of a file, relative to GEARUP_FILE_ROOT"})
            }
            "outDir" => {
                json!({"type":"string","description":"Path of a folder, relative to GEARUP_FILE_ROOT. Defaults to gearup-remote"})
            }
            "bytesBase64" | "bytes_base64" => json!({"type":"string","contentEncoding":"base64"}),
            "baseRevision" => json!({"type":["string","integer"]}),
            "width" | "height" | "expectedBytes" => json!({"type":"integer"}),
            "widthMm" | "depthMm" | "clearanceMm" => json!({"type":"number"}),
            "userApproved" | "user_approved" | "force" => json!({"type":"boolean"}),
            "changes" | "placements" | "plan" | "cutRatios" | "rowEnergies" => {
                json!({"type":"array"})
            }
            "request" => patch_request(),
            "crop" | "geometry" | "style" | "options" | "wallHeight" | "selection" => {
                json!({"type":"object"})
            }
            _ => json!({"type":"string"}),
        };
    }
    let mut schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
    if name == "floorplan.vectorize" {
        schema["dependentRequired"] = json!({"widthMm":["depthMm"],"depthMm":["widthMm"]});
    }
    Tool::new(name, description, schema.as_object().unwrap().clone()).with_annotations(
        ToolAnnotations::from_raw(
            Some(title.to_owned()),
            Some(hints.read_only),
            Some(hints.destructive),
            Some(hints.idempotent),
            Some(hints.open_world),
        ),
    )
}

/// The title and description of a local engine tool.
fn about(name: &str) -> (&'static str, &'static str) {
    match name {
        "media.split_plan" => (
            "Plan image cuts",
            "Plan where to cut a tall image into slices, from the row energies or at the given cutRatios. Returns the bounding boxes.",
        ),
        "media.slice" => (
            "Slice an image",
            "Cut an image into slices at cutRatios or along a plan from media.split_plan. Returns the slices as Base64.",
        ),
        "media.inspect_pdf" => (
            "Inspect a PDF",
            "Read the page count, page sizes and metadata of a PDF without rendering it.",
        ),
        "media.optimize_photo" => (
            "Optimize a photo",
            "Crop, resize and compress a photo for the web. Returns the new image as Base64.",
        ),
        "media.extract_seal" => (
            "Extract a seal",
            "Trim the picture of a company seal to its stamp. Returns the image as Base64.",
        ),
        "ooxml.pptx_inspect" => (
            "Inspect a PPTX",
            "List the slides, notes, text runs and media of a PPTX, and its revision SHA-256. Do this before ooxml.pptx_patch.",
        ),
        "ooxml.pptx_patch" => (
            "Change a PPTX",
            "Replace text runs or pictures in a PPTX and keep everything else. Returns the new file as Base64 and leaves the input file as it is.",
        ),
        "ooxml.hwpx_inspect" => (
            "Inspect a HWPX",
            "List the sections, text runs and pictures of a HWPX document, and its revision SHA-256. Do this before ooxml.hwpx_patch.",
        ),
        "ooxml.hwpx_patch" => (
            "Change a HWPX",
            "Replace text runs or pictures in a HWPX document and keep everything else. Returns the new file as Base64 and leaves the input file as it is.",
        ),
        "floorplan.validate" => (
            "Validate a floor plan",
            "Check the geometry of a floor plan against the v2 contract and return it in its normal form.",
        ),
        "floorplan.vectorize" => (
            "Trace a floor plan",
            "Trace the walls of a PNG or JPEG floor plan into an SVG. Give widthMm and depthMm together for a drawing in millimetres, or neither for one in pixels. unit says which one it is.",
        ),
        "floorplan.render_svg" => (
            "Draw a floor plan as SVG",
            "Draw a floor plan with its equipment placements as an SVG.",
        ),
        "floorplan.render_png" => (
            "Draw a floor plan as PNG",
            "Draw a floor plan with its equipment placements as a PNG in Base64.",
        ),
        "floorplan.collisions" => (
            "Check placements",
            "Find equipment placements that overlap, leave the room or have no footprint.",
        ),
        "landing.validate" => (
            "Validate a landing page",
            "Check the HTML file or ZIP bundle of a supplier landing page against the sandbox rules. Returns the findings.",
        ),
        _ => ("Local engine", "Run a local engine on this computer."),
    }
}

/// The tools of a server that is `pinned` to a role, or follows the session.
fn tools(pinned: Option<Role>) -> Vec<Tool> {
    let mut tools = vec![
        tool(
            "gearup.status",
            "Show session status",
            "Show the active role, company or lane, server, manifest SHA-256 and the local engines. Call this first to see whether the session is ready.",
            reads(LOCAL_READ, pinned),
            "",
            &[],
        ),
        tool(
            "gearup.whoami",
            "List roles and scopes",
            "List the account's roles, companies, access, supporter lanes and delegated workspaces, and which are active.",
            REMOTE_READ,
            "",
            &[],
        ),
        tool(
            "gearup.switch_context",
            "Switch role or scope",
            "Switch role, company, supplier, supporter lane or delegated workspace and refresh the manifest. Everything not named stays as it is. gearup.whoami lists the choices.",
            SETTING,
            "role company supplier lane laneId delegatedWorkspace",
            &[],
        ),
        tool(
            "gearup.sync",
            "Refresh the manifest",
            "Fetch the current action manifest again for the same server, role and scope. Use it if an action seems to be missing.",
            SETTING,
            "",
            &[],
        ),
        tool(
            "gearup.watch",
            "Wait for a change",
            "Wait up to 30 seconds for the next live reload event of the gateway, then return it.",
            reads(REMOTE_READ, pinned),
            "",
            &[],
        ),
        tool(
            "gearup.discover_actions",
            "Find actions",
            "List the registered actions that this role and scope can run, with their input schemas and risk. Filter by domain, editorKind or a text query.",
            reads(LOCAL_READ, pinned),
            "domain editorKind query",
            &[],
        ),
        tool(
            "gearup.run_action",
            "Run an action",
            "Run a registered action with an input that fits its schema from gearup.discover_actions. Irreversible actions require both approval fields: confirmToken, and userApproved after the user has agreed.",
            REMOTE_WRITE,
            "actionId input confirmToken userApproved user_approved",
            &["actionId", "input"],
        ),
        tool(
            "gearup.remote_info",
            "Show the Remote installer",
            "Show the GearUp Remote installer for the current role (Host or Controller), its version, SHA-256 and launch page.",
            reads(REMOTE_READ, pinned),
            "",
            &[],
        ),
        tool(
            "gearup.remote_download",
            "Download the Remote installer",
            "Download the role's GearUp Remote installer beneath GEARUP_FILE_ROOT and verify its SHA-256. Never starts it: the user runs it and accepts the session. force downloads again.",
            DOWNLOAD,
            "outDir force",
            &[],
        ),
        tool(
            "gearup.remote_launch_guide",
            "Show how to start Remote",
            "Show the launch page for the current role, whether the verified installer is present, and the next step. Opens and starts nothing.",
            reads(REMOTE_READ, pinned),
            "outDir",
            &[],
        ),
        tool(
            "catalog.list_taxonomies",
            "List taxonomy codes",
            "List the current codes and profiles of one taxonomy kind. Use these codes in action inputs instead of guessing them.",
            reads(REMOTE_READ, pinned),
            "kind",
            &["kind"],
        ),
        tool(
            "editor.open",
            "Open an editor",
            "Create an editor session for a resource, optionally at baseRevision, and return its sessionUrl for the user. Opens no browser.",
            SESSION,
            "editorKind resourceId baseRevision",
            &["editorKind", "resourceId"],
        ),
        tool(
            "editor.inspect",
            "Inspect an editor",
            "Read the current state and revision of an editor's resource. Do this before editor.patch.",
            reads(REMOTE_READ, pinned),
            "editorKind resourceId",
            &["editorKind", "resourceId"],
        ),
        tool(
            "editor.patch",
            "Change an editor",
            "Apply changes to the resource of an editor. Needs the baseRevision or etag from editor.inspect, and fails if somebody saved in the meantime.",
            REMOTE_WRITE,
            "editorKind resourceId baseRevision etag changes",
            &["editorKind", "resourceId", "changes"],
        ),
    ];
    for t in TOOLS {
        let fields = if t.name == "media.split_plan" {
            t.fields.to_owned()
        } else {
            format!("input {}", t.fields)
        };
        let required: &[&str] = match t.name {
            "landing.validate" => &["kind"],
            "ooxml.pptx_patch" | "ooxml.hwpx_patch" => &["request"],
            "floorplan.render_png" | "floorplan.render_svg" => &["style"],
            "floorplan.collisions" => &["placements"],
            _ => &[],
        };
        // The engines only compute. Each answer goes back to the caller and not to a file.
        let (title, description) = about(t.name);
        tools.push(tool(
            t.name,
            title,
            description,
            LOCAL_READ,
            &fields,
            required,
        ));
    }
    tools
}

/// An error for a request that is not a tool call, which has no result to put it in.
fn protocol_error(error: Error) -> ErrorData {
    let reason = match error {
        // A fault of the sign-in and not of the request, as with a refused GEARUP_TOKEN.
        Error::LoginRefused { .. } | Error::OAuth { .. } => {
            let reason = error.to_string();
            return ErrorData::new(ErrorCode::INTERNAL_ERROR, reason, Some(failure(error)));
        }
        Error::Gateway(e) => {
            let code = match i32::try_from(e.code).map(ErrorCode) {
                // Clients would take a refused sign-in for a method that does not exist.
                Ok(ErrorCode::METHOD_NOT_FOUND) if !e.lacks_method() => ErrorCode::INTERNAL_ERROR,
                code => code.unwrap_or(ErrorCode::INTERNAL_ERROR),
            };
            return ErrorData::new(code, e.message, e.data);
        }
        ref error => error.to_string(),
    };
    let code = match reason.as_str() {
        "SYNC_REQUIRED" | "LOGIN_REQUIRED" | "CROSS_ROLE_FORBIDDEN" => ErrorCode::INVALID_REQUEST,
        _ => ErrorCode::INTERNAL_ERROR,
    };
    ErrorData::new(code, reason, Some(failure(error)))
}

fn parsed<T: DeserializeOwned>(result: Result<Value>) -> std::result::Result<T, ErrorData> {
    serde_json::from_value(result.map_err(protocol_error)?)
        .map_err(|_| protocol_error("INVALID_RPC".into()))
}

impl GearUp {
    /// Asks the gateway of the current session and returns its answer as it is.
    async fn proxy<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> std::result::Result<T, ErrorData> {
        parsed(forward(method, params, self.0).await)
    }

    /// Like `proxy`, for a list. A gateway from before this method existed has nothing to list, which
    /// must not look like a fault to clients that ask as soon as they connect. Every other error,
    /// such as a refused token, stays one.
    async fn proxy_list<T: DeserializeOwned + Default>(
        &self,
        method: &str,
        page: Option<PaginatedRequestParams>,
    ) -> std::result::Result<T, ErrorData> {
        let params = match page.and_then(|page| page.cursor) {
            Some(cursor) => json!({"cursor":cursor}),
            None => json!({}),
        };
        match forward(method, params, self.0).await {
            Err(Error::Gateway(error)) if error.lacks_method() => Ok(T::default()),
            result => parsed(result),
        }
    }
}

impl ServerHandler for GearUp {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("gearup", env!("CARGO_PKG_VERSION")))
    }
    async fn list_resources(
        &self,
        page: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListResourcesResult, ErrorData> {
        self.proxy_list("resources/list", page).await
    }
    async fn list_resource_templates(
        &self,
        page: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListResourceTemplatesResult, ErrorData> {
        self.proxy_list("resources/templates/list", page).await
    }
    async fn read_resource(
        &self,
        req: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ReadResourceResponse, ErrorData> {
        let params = json!({"uri":req.uri});
        let result: ReadResourceResult = self.proxy("resources/read", params).await?;
        Ok(result.into())
    }
    async fn list_prompts(
        &self,
        page: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListPromptsResult, ErrorData> {
        self.proxy_list("prompts/list", page).await
    }
    async fn get_prompt(
        &self,
        req: GetPromptRequestParams,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<GetPromptResponse, ErrorData> {
        let mut params = json!({"name":req.name});
        if let Some(arguments) = req.arguments {
            params["arguments"] = Value::Object(arguments);
        }
        let result: GetPromptResult = self.proxy("prompts/get", params).await?;
        Ok(result.into())
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools(self.0)))
    }
    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools(self.0).into_iter().find(|t| t.name == name)
    }
    async fn call_tool(
        &self,
        req: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, ErrorData> {
        let args = Value::Object(req.arguments.unwrap_or_default());
        let result = execute(&req.name, args, Caller::Mcp { pinned: self.0 })
            .await
            .unwrap_or_else(failure);
        Ok(if result["ok"] == false {
            CallToolResult::structured_error(result)
        } else {
            CallToolResult::structured(result)
        }
        .into())
    }
}

async fn authenticate(
    State(expected): State<[u8; 32]>,
    mut request: Request,
    next: Next,
) -> std::result::Result<Response, StatusCode> {
    let mut headers = request.headers().get_all(AUTHORIZATION).iter();
    let secret = headers
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if headers.next().is_some() || !bool::from(expected.ct_eq(&Sha256::digest(secret))) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    request.headers_mut().remove(AUTHORIZATION);
    Ok(next.run(request).await)
}

fn http_secret() -> Result<(String, bool)> {
    match env::var("GEARUP_MCP_HTTP_SECRET") {
        Ok(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()) => Ok((s, false)),
        Err(env::VarError::NotPresent) => {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).map_err(|_| "HTTP_SECRET_GENERATION_FAILED")?;
            Ok((bytes.iter().map(|b| format!("{b:02x}")).collect(), true))
        }
        _ => Err("INVALID_HTTP_SECRET".into()),
    }
}

pub async fn serve(role: Option<Role>, http: bool, bind: SocketAddr) -> Result<()> {
    if !http {
        GearUp(role)
            .serve(stdio())
            .await
            .map_err(|_| "MCP_INITIALIZATION_FAILED")?
            .waiting()
            .await
            .map_err(|_| "MCP_STDIO_FAILED")?;
        return Ok(());
    }
    if !bind.ip().is_loopback() {
        return Err("LOOPBACK_REQUIRED".into());
    }
    let service: StreamableHttpService<GearUp, LocalSessionManager> = StreamableHttpService::new(
        move || Ok(GearUp(role)),
        Default::default(),
        StreamableHttpServerConfig::default()
            .enforce_origin_validation()
            .with_max_request_body_bytes(96 * 1024 * 1024),
    );
    let (secret, generated) = http_secret()?;
    let expected: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    let router = axum::Router::new()
        .route_service("/mcp", service)
        .route_layer(middleware::from_fn_with_state(expected, authenticate));
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|_| "BIND_FAILED")?;
    eprintln!(
        "http://{}/mcp",
        listener.local_addr().map_err(|_| "BIND_FAILED")?
    );
    if generated {
        eprintln!("Authorization: Bearer {secret}");
    }
    axum::serve(listener, router)
        .await
        .map_err(|_| "MCP_HTTP_FAILED".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(name: &str) -> Value {
        let tool = tools(None).into_iter().find(|t| t.name == name).unwrap();
        json!(tool.input_schema)
    }

    #[test]
    fn a_photo_crop_is_an_object() {
        let schema = schema("media.optimize_photo");
        assert_eq!(schema["properties"]["crop"]["type"], "object");
    }

    #[test]
    fn opening_an_editor_may_name_a_base_revision() {
        let schema = schema("editor.open");
        assert_eq!(
            schema["properties"]["baseRevision"]["type"],
            json!(["string", "integer"])
        );
        assert_eq!(schema["required"], json!(["editorKind", "resourceId"]));
        assert_eq!(schema["additionalProperties"], false);
    }

    #[test]
    fn every_tool_says_what_it_does() {
        let tools = tools(None);
        assert_eq!(tools.len(), 29);
        for tool in &tools {
            let description = tool.description.as_deref().unwrap();
            assert!(
                description.contains(' ') && description.ends_with('.'),
                "{description}"
            );
            assert_ne!(description, about("").1, "{}", tool.name);
            let hints = json!(tool.annotations);
            assert!(hints["title"].as_str().is_some_and(|t| !t.is_empty()));
            for hint in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(hints[hint].is_boolean(), "{} {hint}", tool.name);
            }
            assert!(hints["readOnlyHint"] == false || hints["destructiveHint"] == false);
        }
    }

    /// `execute` signs in on the first use of any of these tools, so a client must not run them as
    /// if nothing could change. With a pinned role it never does, and the plain hints are true.
    #[test]
    fn hints_tell_that_first_use_signs_in() {
        let named = |pinned, hint: &str, value: bool| {
            let tools = tools(pinned).into_iter();
            let found = tools.filter(|t| json!(t.annotations)[hint] == value);
            found.map(|t| t.name.into_owned()).collect::<Vec<_>>()
        };
        let writes = [
            "gearup.switch_context",
            "gearup.sync",
            "gearup.run_action",
            "gearup.remote_download",
            "editor.open",
            "editor.patch",
        ];
        let first_use = [
            "gearup.status",
            "gearup.watch",
            "gearup.discover_actions",
            "gearup.remote_info",
            "gearup.remote_launch_guide",
            "catalog.list_taxonomies",
            "editor.inspect",
        ];
        assert_eq!(named(Some(Role::Demand), "readOnlyHint", false), writes);
        let changing = named(None, "readOnlyHint", false);
        assert_eq!(changing.len(), writes.len() + first_use.len());
        for name in writes.iter().chain(&first_use) {
            assert!(changing.iter().any(|n| n == name), "{name}");
        }
        // Only the engines, which never sign in, stay on this computer.
        let local = named(None, "openWorldHint", false);
        assert!(
            TOOLS
                .iter()
                .map(|t| t.name)
                .eq(local.iter().map(String::as_str))
        );
        let local = named(Some(Role::Demand), "openWorldHint", false);
        assert_eq!(local[..2], ["gearup.status", "gearup.discover_actions"]);
        assert_eq!(local.len(), TOOLS.len() + 2);
    }

    /// The schema and the struct that reads the request have to name the same fields.
    #[test]
    fn the_patch_schema_fits_the_engine() {
        for name in ["ooxml.pptx_patch", "ooxml.hwpx_patch"] {
            let request = schema(name)["properties"]["request"].clone();
            let full = json!({"expected_revision_sha256":"0".repeat(64),"patches":[
                {"kind":"text","part":"p","run":0,"text":"t"},
                {"kind":"media","part":"p","bytes":[0,255]}]});
            let parsed: gearup_ooxml::PatchRequest = serde_json::from_value(full.clone()).unwrap();
            assert_eq!(json!(parsed), full);
            let keys = |value: &Value| {
                let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
                keys.sort();
                keys
            };
            assert_eq!(keys(&request["properties"]), keys(&full));
            assert_eq!(request["additionalProperties"], false);
            assert_eq!(request["required"], json!(["patches"]));
            let variants = &request["properties"]["patches"]["items"]["oneOf"];
            for (i, patch) in full["patches"].as_array().unwrap().iter().enumerate() {
                let variant = &variants[i];
                assert_eq!(variant["properties"]["kind"]["const"], patch["kind"]);
                assert_eq!(keys(&variant["properties"]), keys(patch));
                assert_eq!(
                    variant["required"].as_array().unwrap().len(),
                    keys(patch).len()
                );
                assert_eq!(variant["additionalProperties"], false);
            }
        }
    }

    #[test]
    fn a_floor_plan_size_is_optional_but_paired() {
        let schema = schema("floorplan.vectorize");
        assert_eq!(schema["required"], json!([]));
        assert_eq!(
            schema["dependentRequired"],
            json!({"widthMm":["depthMm"],"depthMm":["widthMm"]})
        );
    }
}
