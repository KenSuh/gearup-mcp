#[derive(Debug, thiserror::Error)]
pub enum FloorPlanError {
    #[error("invalid v2 input: {0}")]
    Invalid(&'static str),
    #[error("invalid JSON or geometry: {0}")]
    Json(#[from] serde_json::Error),
    #[error("image decode: {0}")]
    Image(#[from] image::ImageError),
    #[error("input or output exceeds safety limits")]
    Limit,
    #[error("SVG or PNG rendering failed")]
    Render,
}
