use crate::{
    Error, Result, field, read_opened,
    safe_file::{self, Fault, Folder},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use gearup_floorplan::{FloorPlanError, raster_size, service::given_number, vectorize_raster};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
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

pub fn input_file(tool: &EngineTool, args: &mut Value, file: File) -> Result<()> {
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
    let bytes = read_opened(file, limit)?;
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

/// Opens an input file. MCP callers name it relative to GEARUP_FILE_ROOT, without any link.
pub fn open_input(path: &str, mcp: bool) -> Result<File> {
    if !mcp {
        return File::open(path).map_err(|_| "INPUT_OPEN_FAILED".into());
    }
    safe_file::open_file(&beneath_root(path)?).map_err(|fault| {
        match fault {
            Fault::Link => "PATH_OUTSIDE_ROOT",
            Fault::WrongKind => "INVALID_FILE_OR_SIZE",
            Fault::Unanchored => "FOLDER_NOT_SUPPORTED",
            Fault::Missing | Fault::Failed => "INPUT_OPEN_FAILED",
        }
        .into()
    })
}

/// The path of an output folder that may not exist yet. Nothing is opened.
pub(crate) fn output_dir(path: &str, mcp: bool) -> Result<PathBuf> {
    if mcp {
        beneath_root(path)
    } else {
        std::path::absolute(path).map_err(|_| "INVALID_PATH".into())
    }
}

/// Opens an output folder, or returns `None` if there is none. MCP callers may not name a link. On
/// the command line a link is followed once, here, and no longer matters after that.
pub(crate) fn open_output_dir(path: &str, mcp: bool) -> Result<Option<Folder>> {
    let mut dir = output_dir(path, mcp)?;
    if !mcp {
        dir = match dir.canonicalize() {
            Ok(dir) => dir,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(None);
            }
            Err(_) => return Err("INVALID_PATH".into()),
        };
    }
    match Folder::open(&dir) {
        Ok(folder) => Ok(Some(folder)),
        Err(Fault::Missing | Fault::WrongKind) => Ok(None),
        Err(Fault::Link) => Err("PATH_OUTSIDE_ROOT".into()),
        Err(Fault::Unanchored) => Err("FOLDER_NOT_SUPPORTED".into()),
        Err(Fault::Failed) => Err("INVALID_PATH".into()),
    }
}

/// Like `open_output_dir`, and creates the folder if there is none.
pub(crate) fn create_output_dir(path: &str, mcp: bool) -> Result<Folder> {
    let dir = output_dir(path, mcp)?;
    if mcp {
        return Folder::create(&dir).map_err(|fault| match fault {
            Fault::Link => "PATH_OUTSIDE_ROOT".into(),
            Fault::Unanchored => "FOLDER_NOT_SUPPORTED".into(),
            _ => "OUTPUT_DIRECTORY_FAILED".into(),
        });
    }
    fs::create_dir_all(dir).map_err(|_| "OUTPUT_DIRECTORY_FAILED")?;
    open_output_dir(path, mcp)?.ok_or_else(|| "OUTPUT_DIRECTORY_FAILED".into())
}

/// Joins a relative path to GEARUP_FILE_ROOT. Only opening it through `safe_file` finds the links.
pub(crate) fn beneath_root(path: &str) -> Result<PathBuf> {
    let parts = relative_parts(path)?;
    Ok(file_root()?.join(parts))
}

pub(crate) fn file_root() -> Result<PathBuf> {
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FloorplanInput {
    source_path: String,
    #[serde(default, deserialize_with = "given_number")]
    width_mm: Option<f64>,
    #[serde(default, deserialize_with = "given_number")]
    depth_mm: Option<f64>,
}

/// Traces the walls of a floor plan image. An image does not tell how large the room is, so without
/// that size the drawing is in pixels, and `unit` says which one it is.
pub fn vectorize_floorplan(input: &Value, mcp: bool) -> Result<Value> {
    let input = FloorplanInput::deserialize(input).map_err(|_| "INVALID_ACTION_INPUT")?;
    let file = open_input(&input.source_path, mcp)?;
    let bytes = read_opened(file, gearup_floorplan::service::MAX_REQUEST_BYTES * 3 / 4)?;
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
    let path = field(input, "bundlePath")?;
    let file = open_input(path, mcp)?;
    let kind = match Path::new(path).extension().and_then(|ext| ext.to_str()) {
        Some("zip") => "zip",
        Some("html" | "htm") => "html",
        _ => return Err("UNKNOWN_BUNDLE_KIND".into()),
    };
    let mut args = json!({"kind":kind});
    let tool = TOOLS.iter().find(|t| t.name == "landing.validate").unwrap();
    input_file(tool, &mut args, file)?;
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

    fn reason<T>(result: Result<T>) -> String {
        match result {
            Err(Error::Local(reason)) => reason,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("accepted"),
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
            assert_eq!(reason(open_input(path, true)), "PATH_OUTSIDE_ROOT");
            assert_eq!(reason(open_output_dir(path, true)), "PATH_OUTSIDE_ROOT");
            assert_eq!(reason(create_output_dir(path, true)), "PATH_OUTSIDE_ROOT");
        }
        assert_eq!(relative_parts("./a/./b/").unwrap(), Path::new("a/b"));
    }

    #[test]
    fn a_floor_plan_size_of_null_is_not_a_missing_one() {
        let parse = |input: Value| FloorplanInput::deserialize(&input);
        let absent = parse(json!({"sourcePath":"a"})).unwrap();
        assert_eq!((absent.width_mm, absent.depth_mm), (None, None));
        let given = parse(json!({"sourcePath":"a","widthMm":8000,"depthMm":6000.5})).unwrap();
        assert_eq!(
            (given.width_mm, given.depth_mm),
            (Some(8000.), Some(6000.5))
        );
        for size in [
            json!({"widthMm":null}),
            json!({"depthMm":null}),
            json!({"widthMm":null,"depthMm":null}),
            json!({"widthMm":8000,"depthMm":null}),
            json!({"widthMm":"8000","depthMm":6000}),
        ] {
            let mut input = size;
            input["sourcePath"] = json!("a");
            assert!(parse(input.clone()).is_err(), "{input}");
        }
    }
}
