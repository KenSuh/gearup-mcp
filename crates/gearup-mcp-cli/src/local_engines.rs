use crate::{Result, field, read_file};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub struct EngineTool {
    pub name: &'static str,
    op: &'static str,
    pub fields: &'static str,
}

impl EngineTool {
    pub fn group(&self) -> &'static str {
        self.name.split_once('.').unwrap().0
    }
    pub fn command(&self) -> String {
        self.name.split_once('.').unwrap().1.replace('_', "-")
    }
}

const fn tool(name: &'static str, op: &'static str, fields: &'static str) -> EngineTool {
    EngineTool { name, op, fields }
}

pub const TOOLS: &[EngineTool] = &[
    tool(
        "media.split_plan",
        "plan_auto_split",
        "width height rowEnergies cutRatios",
    ),
    tool(
        "media.slice",
        "slice_image",
        "bytesBase64 cutRatios plan options",
    ),
    tool("media.inspect_pdf", "inspect_pdf", "bytesBase64 selection"),
    tool(
        "media.optimize_photo",
        "optimize_photo",
        "bytesBase64 crop options",
    ),
    tool("media.extract_seal", "extract_seal", "bytesBase64 options"),
    tool("ooxml.pptx_inspect", "pptx_inspect", "bytes_base64"),
    tool("ooxml.pptx_patch", "pptx_patch", "bytes_base64 request"),
    tool("ooxml.hwpx_inspect", "hwpx_inspect", "bytes_base64"),
    tool("ooxml.hwpx_patch", "hwpx_patch", "bytes_base64 request"),
    tool("floorplan.validate", "validate_geometry", "geometry"),
    tool(
        "floorplan.vectorize",
        "vectorize_raster",
        "bytes_base64 widthMm depthMm",
    ),
    tool(
        "floorplan.render_svg",
        "render_overlay_svg",
        "geometry placements style wallHeight clearanceMm",
    ),
    tool(
        "floorplan.render_png",
        "render_overlay_png",
        "geometry placements style wallHeight clearanceMm",
    ),
    tool(
        "floorplan.collisions",
        "check_collisions",
        "geometry placements",
    ),
    tool(
        "landing.validate",
        "",
        "kind bytesBase64 expectedBytes expectedSha256",
    ),
];

pub fn input_file(tool: &EngineTool, args: &mut Value, path: &Path) -> Result<()> {
    let (field, limit) = match tool.group() {
        "media" => ("bytesBase64", gearup_media::cutter::MAX_INPUT_BYTES),
        "landing" => (
            "bytesBase64",
            gearup_landing_validator::policy::UPLOAD_LIMIT_ZIP,
        ),
        "ooxml" => (
            "bytes_base64",
            gearup_ooxml::service::MAX_REQUEST_BYTES * 3 / 4,
        ),
        _ if tool.op == "vectorize_raster" => (
            "bytes_base64",
            gearup_floorplan::service::MAX_REQUEST_BYTES * 3 / 4,
        ),
        _ => ("geometry", gearup_floorplan::service::MAX_REQUEST_BYTES),
    };
    if args.get(field).is_some() {
        return Err("DUPLICATE_INPUT".into());
    }
    let bytes = read_file(path, limit)?;
    args[field] = if field == "geometry" {
        serde_json::from_slice(&bytes).map_err(|_| "INVALID_GEOMETRY_JSON")?
    } else {
        Value::String(STANDARD.encode(bytes))
    };
    Ok(())
}

pub fn run(tool: &EngineTool, mut args: Value) -> Result<Value> {
    if !args.is_object() || args.get("op").is_some() {
        return Err("INVALID_ENGINE_INPUT".into());
    }
    let handler = match tool.group() {
        "media" => gearup_media::handle_json_request,
        "ooxml" => gearup_ooxml::handle_json_request,
        "floorplan" => gearup_floorplan::handle_json_request,
        "landing" => gearup_landing_validator::handle_json_request,
        _ => return Err("UNKNOWN_ENGINE".into()),
    };
    if !tool.op.is_empty() {
        let op = if tool.name == "media.split_plan" && args.get("cutRatios").is_some() {
            "plan_manual_split"
        } else {
            tool.op
        };
        args["op"] = json!(op);
    }
    serde_json::from_str(&handler(&args.to_string())).map_err(|_| "INVALID_ENGINE_RESPONSE".into())
}

pub fn scoped_path(path: &str, mcp: bool) -> Result<PathBuf> {
    if !mcp {
        return Ok(path.into());
    }
    let root = std::env::var_os("GEARUP_FILE_ROOT").ok_or("FILE_ROOT_REQUIRED")?;
    let root = Path::new(&root)
        .canonicalize()
        .map_err(|_| "INVALID_FILE_ROOT")?;
    let target = root
        .join(path)
        .canonicalize()
        .map_err(|_| "INPUT_OPEN_FAILED")?;
    if !target.starts_with(root) {
        return Err("PATH_OUTSIDE_ROOT".into());
    }
    Ok(target)
}

pub fn validate_landing(input: &Value, mcp: bool) -> Result<Value> {
    let path = scoped_path(field(input, "bundlePath")?, mcp)?;
    let kind = match path.extension().and_then(|ext| ext.to_str()) {
        Some("zip") => "zip",
        Some("html" | "htm") => "html",
        _ => return Err("UNKNOWN_BUNDLE_KIND".into()),
    };
    let mut args = json!({"kind":kind});
    let tool = TOOLS.iter().find(|t| t.name == "landing.validate").unwrap();
    input_file(tool, &mut args, &path)?;
    let report = run(tool, args)?;
    let errors: Vec<_> = report["findings"]
        .as_array()
        .ok_or("INVALID_BUNDLE")?
        .iter()
        .map(|f| &f["code"])
        .collect();
    Ok(json!({"valid":report["ok"],"errors":errors}))
}
