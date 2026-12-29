//! One JSON object per request. Binary inputs and outputs use standard padded base64.
use crate::{
    cutter::{self, EncodedImage, ImageOptions, MAX_INPUT_BYTES},
    pdf,
    photo_seal::{self, Crop, SealOptions},
    MediaError,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

pub const REQUEST_LIMIT: usize = 36 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(
    tag = "op",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Request {
    PlanAutoSplit {
        width: u32,
        height: u32,
        #[serde(default, alias = "rowScores")]
        row_energies: Vec<f64>,
    },
    PlanManualSplit {
        cut_ratios: Vec<f64>,
    },
    SliceImage {
        bytes_base64: String,
        cut_ratios: Option<Vec<f64>>,
        plan: Option<Vec<cutter::Segment>>,
        #[serde(default)]
        options: ImageOptions,
    },
    InspectPdf {
        bytes_base64: String,
        selection: Option<pdf::PageSelection>,
    },
    OptimizePhoto {
        bytes_base64: String,
        crop: Option<Crop>,
        #[serde(default)]
        options: ImageOptions,
    },
    ExtractSeal {
        bytes_base64: String,
        #[serde(default)]
        options: SealOptions,
    },
}

fn bytes(s: String) -> Result<Vec<u8>, MediaError> {
    let data = STANDARD.decode(s).map_err(|_| MediaError::Request)?;
    if data.len() > MAX_INPUT_BYTES {
        return Err(MediaError::Limit);
    }
    Ok(data)
}
fn encoded(image: EncodedImage) -> Value {
    json!({"width":image.width,"height":image.height,"format":image.format,"sha256":image.sha256,"bytesBase64":STANDARD.encode(image.bytes)})
}

fn dispatch(input: &str) -> Result<Value, MediaError> {
    if input.len() > REQUEST_LIMIT {
        return Err(MediaError::Request);
    }
    let req = serde_json::from_str(input).map_err(|_| MediaError::Request)?;
    Ok(match req {
        Request::PlanAutoSplit {
            width,
            height,
            row_energies,
        } => json!(cutter::plan_auto_split(width, height, &row_energies)?),
        Request::PlanManualSplit { cut_ratios } => {
            json!(cutter::plan_split_from_cut_ratios(&cut_ratios)?)
        }
        Request::SliceImage {
            bytes_base64,
            cut_ratios,
            plan,
            options,
        } => {
            let image = cutter::decode(&bytes(bytes_base64)?)?;
            let plan = match (plan, cut_ratios) {
                (Some(_), Some(_)) => return Err(MediaError::Request),
                (Some(plan), None) => plan,
                (None, Some(cuts)) => cutter::plan_split_from_cut_ratios(&cuts)?,
                (None, None) => {
                    let (width, scores) = cutter::analyze_rows(&image)?;
                    cutter::plan_auto_split(width, scores.len() as u32, &scores)?
                }
            };
            let segments = cutter::slice(&image, &plan, &options)?
                .into_iter()
                .map(encoded)
                .collect::<Vec<_>>();
            json!({"plan":plan,"segments":segments})
        }
        Request::InspectPdf {
            bytes_base64,
            selection,
        } => {
            let info = pdf::inspect_pdf(&bytes(bytes_base64)?)?;
            let mut value = json!(info);
            if let Some(sel) = selection {
                value["selectedPages"] =
                    json!(pdf::expand_pdf_page_selection(&sel, info.page_count)?);
            }
            value
        }
        Request::OptimizePhoto {
            bytes_base64,
            crop,
            options,
        } => encoded(photo_seal::optimize_photo(
            &bytes(bytes_base64)?,
            crop,
            &options,
        )?),
        Request::ExtractSeal {
            bytes_base64,
            options,
        } => encoded(photo_seal::extract_seal(&bytes(bytes_base64)?, &options)?),
    })
}

pub fn handle_json_request(input: &str) -> String {
    match dispatch(input) {
        Ok(result) => json!({"ok":true,"result":result}),
        Err(e) => json!({"ok":false,"error":{"code":e.to_string()}}),
    }
    .to_string()
}
