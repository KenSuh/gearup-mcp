use thiserror::Error;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("DETAIL_ASSET_SPLIT_CUTS_INVALID")]
    Cuts,
    #[error("DETAIL_ASSET_PDF_PAGE_RANGE_INVALID")]
    PageRange,
    #[error("INVALID_PDF")]
    Pdf,
    #[error("INVALID_IMAGE")]
    Image,
    #[error("IMAGE_LIMIT")]
    Limit,
    #[error("INVALID_CROP")]
    Crop,
    #[error("EMPTY_SEAL")]
    EmptySeal,
    #[error("INVALID_REQUEST")]
    Request,
}
