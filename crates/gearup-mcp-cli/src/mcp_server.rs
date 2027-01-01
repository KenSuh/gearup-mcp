use crate::{
    Result, failure,
    local_engines::TOOLS,
    registry_sync::{Caller, execute},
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
        CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
    transport::{
        stdio,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, net::SocketAddr};
use subtle::ConstantTimeEq;

/// Pinned to a role, or following the role of the current session.
#[derive(Clone)]
struct GearUp(Option<Role>);

fn tool(name: &'static str, description: &'static str, fields: &str, required: &[&str]) -> Tool {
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
            "crop" | "geometry" | "style" | "options" | "request" | "wallHeight" | "selection" => {
                json!({"type":"object"})
            }
            _ => json!({"type":"string"}),
        };
    }
    let schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
    Tool::new(name, description, schema.as_object().unwrap().clone())
}

fn tools() -> Vec<Tool> {
    let mut tools = vec![
        tool(
            "gearup.status",
            "Show active role, scope, registry hash and local engines",
            "",
            &[],
        ),
        tool(
            "gearup.whoami",
            "List the account's roles, companies, access, supporter lanes and delegated workspaces",
            "",
            &[],
        ),
        tool(
            "gearup.switch_context",
            "Switch role, company, supplier, supporter lane or delegated workspace and refresh the manifest",
            "role company supplier lane laneId delegatedWorkspace",
            &[],
        ),
        tool(
            "gearup.sync",
            "Refresh the current server and role manifest",
            "",
            &[],
        ),
        tool(
            "gearup.watch",
            "Wait up to 30 seconds for the next live reload event",
            "",
            &[],
        ),
        tool(
            "gearup.discover_actions",
            "List visible registry actions and schemas",
            "domain editorKind query",
            &[],
        ),
        tool(
            "gearup.run_action",
            "Run a registered action. Irreversible actions require both approval fields.",
            "actionId input confirmToken userApproved user_approved",
            &["actionId", "input"],
        ),
        tool(
            "gearup.remote_info",
            "Show the GearUp Remote installer for the current role (Host or Controller), its version, SHA-256 and launch page",
            "",
            &[],
        ),
        tool(
            "gearup.remote_download",
            "Download the role's GearUp Remote installer beneath GEARUP_FILE_ROOT and verify its SHA-256. Never starts it: the user runs it and accepts the session. force downloads again.",
            "outDir force",
            &[],
        ),
        tool(
            "gearup.remote_launch_guide",
            "Show the launch page for the current role, whether the verified installer is present, and the next step. Opens and starts nothing.",
            "outDir",
            &[],
        ),
        tool(
            "catalog.list_taxonomies",
            "List current codes and profiles for a taxonomy",
            "kind",
            &["kind"],
        ),
        tool(
            "editor.open",
            "Open a role-bound editor, optionally at baseRevision",
            "editorKind resourceId baseRevision",
            &["editorKind", "resourceId"],
        ),
        tool(
            "editor.inspect",
            "Inspect editor state",
            "editorKind resourceId",
            &["editorKind", "resourceId"],
        ),
        tool(
            "editor.patch",
            "Apply changes with baseRevision or etag",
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
            "floorplan.vectorize" => &["widthMm", "depthMm"],
            "floorplan.collisions" => &["placements"],
            _ => &[],
        };
        tools.push(tool(t.name, t.fields, &fields, required));
    }
    tools
}

impl ServerHandler for GearUp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("gearup", env!("CARGO_PKG_VERSION")))
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools()))
    }
    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools().into_iter().find(|t| t.name == name)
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
        let tool = tools().into_iter().find(|t| t.name == name).unwrap();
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
}
