use crate::{
    policy::UPLOAD_LIMIT_ZIP, validate_bundle, LandingValidatorError, UploadKind,
    ValidateBundleInput, ValidationReport,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    kind: UploadKind,
    bytes_base64: String,
    expected_bytes: Option<usize>,
    expected_sha256: Option<String>,
}

pub const REQUEST_LIMIT: usize = UPLOAD_LIMIT_ZIP / 3 * 4 + 4096;

fn dispatch(input: &str) -> Result<ValidationReport, LandingValidatorError> {
    let invalid = || LandingValidatorError::new("INVALID_REQUEST", "");
    if input.len() > REQUEST_LIMIT {
        return Err(invalid());
    }
    let req: Request = serde_json::from_str(input).map_err(|_| invalid())?;
    let bytes = STANDARD.decode(req.bytes_base64).map_err(|_| invalid())?;
    if req.expected_bytes.is_some_and(|size| size != bytes.len())
        || req
            .expected_sha256
            .is_some_and(|hash| hash != format!("{:x}", Sha256::digest(&bytes)))
    {
        return Err(LandingValidatorError::new("SOURCE_CHECKSUM", ""));
    }
    validate_bundle(ValidateBundleInput {
        kind: req.kind,
        bytes,
    })
}

pub fn handle_json_request(input: &str) -> String {
    match dispatch(input) {
        Ok(report) => json!(report),
        Err(e) => json!({"ok":false,"error":e}),
    }
    .to_string()
}
