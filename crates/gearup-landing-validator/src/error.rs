use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error, Serialize)]
#[error("{code} ({path})")]
pub struct LandingValidatorError {
    pub code: &'static str,
    pub path: String,
}

impl LandingValidatorError {
    pub(crate) fn new(code: &'static str, path: &str) -> Self {
        Self {
            code,
            path: path.chars().take(180).collect(),
        }
    }
}

impl From<zip::result::ZipError> for LandingValidatorError {
    fn from(_: zip::result::ZipError) -> Self {
        Self::new("INVALID_ZIP", "")
    }
}
