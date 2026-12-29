#[derive(Debug, thiserror::Error)]
pub enum OoxmlError {
    #[error("revision conflict")]
    RevisionConflict,
    #[error("archive or request exceeds safety limits")]
    Limit,
    #[error("unsafe or invalid package")]
    InvalidPackage,
    #[error("invalid XML")]
    InvalidXml,
    #[error("missing, duplicate or invalid patch target")]
    Target,
    #[error("image signature does not match the asset extension")]
    Image,
    #[error("invalid JSON request or base64 data")]
    Request,
    #[error("ZIP: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("export failed: {0}")]
    Export(String),
}
