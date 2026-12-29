use crate::{
    numbered, parse_part, patch, revision, unpack, InvalidPackage, Parts, PatchRequest,
    PatchResult, Result, XmlPart,
};
use serde::Serialize;

pub trait RhwpExportBridge {
    fn export_pdf(&self, hwpx: &[u8]) -> Result<Vec<u8>>;
}
pub type HwpxPatchRequest = PatchRequest;
pub type HwpxPatchResult = PatchResult;

#[derive(Debug, Serialize)]
pub struct HwpxSummary {
    pub sections: Vec<XmlPart>,
    pub images: Vec<String>,
    pub revision_sha256: String,
}

fn section(p: &str) -> Option<u32> {
    numbered(p, "Contents/section")
}
pub(crate) fn validate(parts: &Parts) -> Result<()> {
    if parts
        .get("mimetype")
        .is_none_or(|v| v != b"application/hwp+zip")
        || !parts.keys().any(|p| section(p).is_some())
    {
        return Err(InvalidPackage);
    }
    Ok(())
}
pub fn inspect_hwpx(bytes: &[u8]) -> Result<HwpxSummary> {
    let parts = unpack(bytes)?;
    validate(&parts)?;
    let mut paths: Vec<_> = parts.keys().filter(|p| section(p).is_some()).collect();
    paths.sort_by_key(|p| section(p));
    let mut budget = 1_000_000;
    let sections = paths
        .into_iter()
        .map(|p| parse_part(p, &parts[p], &mut budget))
        .collect::<Result<_>>()?;
    let images = parts
        .keys()
        .filter(|p| p.starts_with("BinData/") && !p.ends_with('/'))
        .cloned()
        .collect();
    Ok(HwpxSummary {
        sections,
        images,
        revision_sha256: revision(bytes),
    })
}
pub fn patch_hwpx(bytes: &[u8], request: &HwpxPatchRequest) -> Result<HwpxPatchResult> {
    patch(bytes, request, "BinData/", |p| section(p).is_some())
}
