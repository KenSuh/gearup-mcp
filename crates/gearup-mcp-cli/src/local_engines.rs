use crate::{Error, Result, field, read_file};
use base64::{Engine, engine::general_purpose::STANDARD};
use gearup_floorplan::{FloorPlanError, raster_size, vectorize_raster};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};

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

/// Like `scoped_path`, for a folder that may not exist yet. Nothing is created.
pub fn scoped_output_dir(path: &str, mcp: bool) -> Result<PathBuf> {
    let path = Path::new(path);
    if !mcp {
        return std::path::absolute(path).map_err(|_| "INVALID_PATH".into());
    }
    if path.components().any(|part| part == Component::ParentDir) {
        return Err("PATH_OUTSIDE_ROOT".into());
    }
    let root = PathBuf::from(std::env::var_os("GEARUP_FILE_ROOT").ok_or("FILE_ROOT_REQUIRED")?);
    // The missing part has no links to follow, so the part that exists decides.
    let existing = path
        .ancestors()
        .find(|part| root.join(part).exists())
        .and_then(Path::to_str)
        .ok_or("INVALID_FILE_ROOT")?;
    let missing = path.strip_prefix(existing).map_err(|_| "INVALID_PATH")?;
    Ok(scoped_path(existing, mcp)?.join(missing))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FloorplanInput {
    source_path: String,
    width_mm: Option<f64>,
    depth_mm: Option<f64>,
}

/// Traces the walls of a floor plan image. An image does not tell how large the room is, so without
/// that size the drawing is in pixels, and `unit` says which one it is.
pub fn vectorize_floorplan(input: &Value, mcp: bool) -> Result<Value> {
    let input = FloorplanInput::deserialize(input).map_err(|_| "INVALID_ACTION_INPUT")?;
    let path = scoped_path(&input.source_path, mcp)?;
    let bytes = read_file(&path, gearup_floorplan::service::MAX_REQUEST_BYTES * 3 / 4)?;
    let refused = |error: FloorPlanError| Error::Local(error.to_string());
    let (width, depth, unit) = match (input.width_mm, input.depth_mm) {
        (Some(width), Some(depth)) => (width, depth, "mm"),
        (None, None) => {
            let (width, height) = raster_size(&bytes).map_err(refused)?;
            (width.into(), height.into(), "px")
        }
        _ => return Err("FLOORPLAN_SIZE_INCOMPLETE".into()),
    };
    let svg = vectorize_raster(&bytes, width, depth).map_err(refused)?;
    Ok(json!({"ok":true,"result":{"svg":svg,"unit":unit}}))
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
