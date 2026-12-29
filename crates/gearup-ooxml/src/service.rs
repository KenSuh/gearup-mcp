use crate::{inspect_hwpx, inspect_pptx, patch_hwpx, patch_pptx, OoxmlError, PatchRequest, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

pub const MAX_REQUEST_BYTES: usize = 96 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    bytes_base64: String,
    request: Option<PatchRequest>,
}

fn dispatch(input: &str) -> Result<Value> {
    if input.len() > MAX_REQUEST_BYTES {
        return Err(OoxmlError::Limit);
    }
    let q: Request = serde_json::from_str(input).map_err(|_| OoxmlError::Request)?;
    let bytes = STANDARD
        .decode(q.bytes_base64)
        .map_err(|_| OoxmlError::Request)?;
    let result = match (q.op.as_str(), q.request) {
        ("pptx_inspect", None) => return Ok(json!(inspect_pptx(&bytes)?)),
        ("hwpx_inspect", None) => return Ok(json!(inspect_hwpx(&bytes)?)),
        ("pptx_patch", Some(req)) => patch_pptx(&bytes, &req)?,
        ("hwpx_patch", Some(req)) => patch_hwpx(&bytes, &req)?,
        _ => return Err(OoxmlError::Request),
    };
    Ok(json!({
        "bytes_base64": STANDARD.encode(result.bytes),
        "new_revision_sha256": result.new_revision_sha256,
        "applied_patches_count": result.applied_patches_count
    }))
}

pub fn handle_json_request(input: &str) -> String {
    match dispatch(input) {
        Ok(v) => json!({"ok": true, "result": v}),
        Err(e) => {
            let code = match e {
                OoxmlError::RevisionConflict => "RevisionConflict",
                OoxmlError::Limit => "Limit",
                _ => "InvalidRequest",
            };
            json!({"ok": false, "error": e.to_string(), "code": code})
        }
    }
    .to_string()
}
