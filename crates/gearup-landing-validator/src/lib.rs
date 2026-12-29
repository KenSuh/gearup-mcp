#![forbid(unsafe_code)]

pub mod error;
pub mod html_css;
pub mod policy;
pub mod service;
pub mod zip_scan;

pub use error::LandingValidatorError;
pub use policy::UploadKind;
use policy::{check_font, check_image, resource, text, INDEX, POLICY_VERSION, RUNTIME_ID};
use serde::Serialize;
pub use service::handle_json_request;
use sha2::{Digest, Sha256};
use std::time::Instant;
use zip_scan::{scan_zip, Files};

#[derive(Debug)]
pub struct ValidateBundleInput {
    pub kind: UploadKind,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationReport {
    pub ok: bool,
    pub runtime_id: &'static str,
    pub policy_version: &'static str,
    pub findings: Vec<LandingValidatorError>,
    pub assets: Vec<Asset>,
    pub total_bytes: usize,
    pub elapsed_us: u64,
}

#[derive(Debug, Serialize)]
pub struct Asset {
    pub path: String,
    pub mime: &'static str,
    pub sha256: String,
    pub bytes: usize,
}

fn inspect(input: ValidateBundleInput) -> Result<Vec<Asset>, LandingValidatorError> {
    if input.bytes.is_empty() || input.bytes.len() > input.kind.limit() {
        return Err(LandingValidatorError::new("UPLOAD_SIZE", ""));
    }
    let files = match input.kind {
        UploadKind::Html => Files::from([(INDEX.to_owned(), input.bytes)]),
        UploadKind::Zip => scan_zip(&input.bytes)?,
    };
    let index = files
        .get(INDEX)
        .ok_or_else(|| LandingValidatorError::new("MISSING_INDEX", INDEX))?;
    let mut assets = Vec::with_capacity(files.len());
    let mut pixels = 0;
    for (path, data) in &files {
        let (mime, _) = resource(path)?;
        let invalid = |code| LandingValidatorError::new(code, path);
        match mime {
            "application/json" => html_css::check_json(text(data, path)?, path)?,
            "application/javascript" | "text/plain" => {
                text(data, path)?;
            }
            "model/gltf-binary"
                if data.len() < 12
                    || !data.starts_with(b"glTF\x02\0\0\0")
                    || data[8..12] != (data.len() as u32).to_le_bytes() =>
            {
                return Err(invalid("GLB_FORMAT"))
            }
            "video/mp4" if data.get(4..8) != Some(b"ftyp") => return Err(invalid("VIDEO_MIME")),
            "video/webm" if !data.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) => {
                return Err(invalid("VIDEO_MIME"))
            }
            s if s.starts_with("image/") => check_image(data, mime, path, &mut pixels)?,
            s if s.starts_with("font/") => check_font(data, mime, path)?,
            "text/css" => html_css::scan_css(text(data, path)?, path, &files, true)?,
            _ => {}
        }
        assets.push(Asset {
            path: path.clone(),
            mime,
            bytes: data.len(),
            sha256: format!("{:x}", Sha256::digest(data)),
        });
    }
    html_css::scan_html(text(index, INDEX)?, &files, input.kind)?;
    Ok(assets)
}

pub fn validate_bundle(
    input: ValidateBundleInput,
) -> Result<ValidationReport, LandingValidatorError> {
    let start = Instant::now();
    let (assets, findings) = match inspect(input) {
        Ok(assets) => (assets, vec![]),
        Err(e) => (vec![], vec![e]),
    };
    Ok(ValidationReport {
        ok: findings.is_empty(),
        runtime_id: RUNTIME_ID,
        policy_version: POLICY_VERSION,
        findings,
        total_bytes: assets.iter().map(|a| a.bytes).sum(),
        assets,
        elapsed_us: start.elapsed().as_micros() as u64,
    })
}
