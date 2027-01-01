use crate::{Error, Result, field, read_file};
use base64::{Engine, engine::general_purpose::STANDARD};
use gearup_floorplan::{FloorPlanError, raster_size, vectorize_raster};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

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

/// The path of an input file. MCP callers name it relative to GEARUP_FILE_ROOT and cannot leave it.
pub fn scoped_path(path: &str, mcp: bool) -> Result<PathBuf> {
    if !mcp {
        return Ok(path.into());
    }
    let parts = relative_parts(path)?;
    input_beneath(&file_root()?, &parts)
}

/// Like `scoped_path`, for a folder that may not exist yet. Nothing is created.
pub fn scoped_output_dir(path: &str, mcp: bool) -> Result<PathBuf> {
    if !mcp {
        return std::path::absolute(path).map_err(|_| "INVALID_PATH".into());
    }
    let parts = relative_parts(path)?;
    output_beneath(&file_root()?, &parts)
}

fn file_root() -> Result<PathBuf> {
    let root = std::env::var_os("GEARUP_FILE_ROOT").ok_or("FILE_ROOT_REQUIRED")?;
    fs::canonicalize(root).map_err(|_| "INVALID_FILE_ROOT".into())
}

/// The names in a relative path. An absolute path, a Windows drive or `..` is refused from its text
/// alone, so the answer does not tell whether the file exists.
fn relative_parts(path: &str) -> Result<PathBuf> {
    let mut parts = PathBuf::new();
    for part in Path::new(path).components() {
        match part {
            Component::Normal(name) => parts.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("PATH_OUTSIDE_ROOT".into());
            }
        }
    }
    Ok(parts)
}

/// Links are followed as long as they stay in the root. One that leads out gets the same answer
/// whether or not there is something at its end.
fn input_beneath(root: &Path, parts: &Path) -> Result<PathBuf> {
    match root.join(parts).canonicalize() {
        Ok(target) if target.starts_with(root) => Ok(target),
        Ok(_) => Err("PATH_OUTSIDE_ROOT".into()),
        Err(_) => {
            output_beneath(root, parts)?;
            Err("INPUT_OPEN_FAILED".into())
        }
    }
}

/// Refuses every link, also one to a missing target, which `Path::exists` would call missing.
fn output_beneath(root: &Path, parts: &Path) -> Result<PathBuf> {
    let mut path = root.to_owned();
    for part in parts {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_symlink() => return Err("PATH_OUTSIDE_ROOT".into()),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(_) => return Err("INVALID_PATH".into()),
        }
    }
    Ok(path)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(result: Result<PathBuf>) -> String {
        match result {
            Err(Error::Local(reason)) => reason,
            other => panic!("{other:?}"),
        }
    }

    /// GEARUP_FILE_ROOT is not even read for these, so the text of the path decides on its own.
    #[test]
    fn a_path_that_is_not_relative_is_refused_unseen() {
        let mut paths = vec![
            "/",
            "/etc/passwd",
            "/definitely-nonexistent-host-file-xyz",
            "..",
            "../etc/passwd",
            "a/../../b",
            "a/..",
        ];
        if cfg!(windows) {
            paths.extend([
                "C:",
                "C:plan.png",
                r"C:\plan.png",
                r"\plan.png",
                r"\\host\share\a",
            ]);
        }
        for path in paths {
            assert_eq!(reason(scoped_path(path, true)), "PATH_OUTSIDE_ROOT");
            assert_eq!(reason(scoped_output_dir(path, true)), "PATH_OUTSIDE_ROOT");
        }
        assert_eq!(relative_parts("./a/./b/").unwrap(), Path::new("a/b"));
        assert_eq!(scoped_path("../a", false).unwrap(), Path::new("../a"));
    }

    #[test]
    fn a_path_beneath_the_root_need_not_exist_for_output() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::write(root.join("file"), "").unwrap();
        let file = Path::new("file");
        assert_eq!(input_beneath(&root, file).unwrap(), root.join("file"));
        for missing in ["missing", "a/b", "file/below"] {
            let missing = Path::new(missing);
            let output = output_beneath(&root, missing).unwrap();
            assert_eq!(output, root.join(missing));
            assert_eq!(reason(input_beneath(&root, missing)), "INPUT_OPEN_FAILED");
        }
        assert_eq!(output_beneath(&root, Path::new("")).unwrap(), root);
    }

    #[cfg(unix)]
    #[test]
    fn links_do_not_lead_out_of_the_root_or_tell_what_is_there() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (root, outside) = (base.join("root"), base.join("outside"));
        fs::create_dir_all(root.join("inside")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), "").unwrap();
        fs::write(root.join("inside/file"), "").unwrap();
        symlink("/tmp/nonexistent-outside-target", root.join("escape")).unwrap();
        symlink(&outside, root.join("outside")).unwrap();
        symlink("escape", root.join("chain")).unwrap();
        symlink("../escape", root.join("inside/up")).unwrap();
        symlink("inside", root.join("near")).unwrap();
        for path in [
            "escape",
            "escape/new",
            "chain",
            "inside/up/new",
            "outside",
            "outside/file",
            "outside/missing",
            "outside/file/below",
        ] {
            let parts = Path::new(path);
            assert_eq!(reason(input_beneath(&root, parts)), "PATH_OUTSIDE_ROOT");
            assert_eq!(reason(output_beneath(&root, parts)), "PATH_OUTSIDE_ROOT");
        }
        // Reading through a link that stays inside is fine. Writing through any link is not.
        let near = Path::new("near/file");
        let found = input_beneath(&root, near).unwrap();
        assert_eq!(found, root.join("inside/file"));
        assert_eq!(reason(output_beneath(&root, near)), "PATH_OUTSIDE_ROOT");
    }
}
