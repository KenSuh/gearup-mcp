use crate::{
    numbered, parse_part, patch, revision, unpack, xml_source, InvalidPackage, InvalidXml, Limit,
    Parts, PatchRequest, PatchResult, Result, XmlPart,
};
use quick_xml::{escape::unescape, events::Event, Reader};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub type PptxPatchRequest = PatchRequest;
pub type PptxPatchResult = PatchResult;
#[derive(Debug, Serialize)]
pub struct Slide {
    pub slide: XmlPart,
    pub notes: Option<XmlPart>,
}
#[derive(Debug, Serialize)]
pub struct PptxSummary {
    pub slides: Vec<Slide>,
    pub media: Vec<String>,
    pub revision_sha256: String,
}

fn slide(p: &str) -> Option<u32> {
    numbered(p, "ppt/slides/slide")
}
fn note(p: &str) -> Option<u32> {
    numbered(p, "ppt/notesSlides/notesSlide")
}

fn elements(data: &[u8], name: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let mut reader = Reader::from_str(xml_source(data)?);
    let mut out = Vec::new();
    loop {
        match reader.read_event()? {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == name => {
                if out.len() >= 4096 {
                    return Err(Limit);
                }
                let mut attrs = BTreeMap::new();
                for item in e.attributes() {
                    let a = item.map_err(|_| InvalidXml)?;
                    attrs.insert(
                        a.key.0.into(),
                        unescape(&a.value).map_err(|_| InvalidXml)?.into_owned(),
                    );
                }
                out.push(attrs);
            }
            Event::DocType(_) => return Err(InvalidXml),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}
fn order(parts: &Parts) -> Result<Vec<String>> {
    let mut paths: Vec<_> = parts
        .keys()
        .filter(|p| slide(p).is_some())
        .cloned()
        .collect();
    if paths.is_empty() {
        return Err(InvalidPackage);
    }
    paths.sort_by_key(|p| slide(p));
    if let (Some(pres), Some(rels)) = (
        parts.get("ppt/presentation.xml"),
        parts.get("ppt/_rels/presentation.xml.rels"),
    ) {
        let mut positions = BTreeMap::new();
        for (i, attrs) in elements(pres, "sldId")?.into_iter().enumerate() {
            if let Some(id) = attrs.get("r:id") {
                positions.insert(id.clone(), i);
            }
        }
        let mut ranks = BTreeMap::new();
        for attrs in elements(rels, "Relationship")? {
            if let (Some(i), Some(target)) = (
                attrs.get("Id").and_then(|id| positions.get(id)),
                attrs.get("Target"),
            ) {
                let path = target
                    .strip_prefix('/')
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("ppt/{target}"));
                ranks.insert(path, *i);
            }
        }
        paths.sort_by_key(|p| ranks.get(p).copied().unwrap_or(usize::MAX));
    }
    Ok(paths)
}
fn notes_for(parts: &Parts, data: &[u8]) -> Result<Option<String>> {
    for attrs in elements(data, "Relationship")? {
        if attrs
            .get("Type")
            .is_some_and(|s| s.ends_with("/notesSlide"))
        {
            let target = attrs.get("Target").ok_or(InvalidPackage)?;
            let name = target
                .strip_prefix('/')
                .map(str::to_owned)
                .unwrap_or_else(|| format!("ppt/{}", target.trim_start_matches("../")));
            if note(&name).is_none() || !parts.contains_key(&name) {
                return Err(InvalidPackage);
            }
            return Ok(Some(name));
        }
    }
    Ok(None)
}
pub fn inspect_pptx(bytes: &[u8]) -> Result<PptxSummary> {
    let parts = unpack(bytes)?;
    let paths = order(&parts)?;
    let mut links = BTreeMap::new();
    let mut used = BTreeSet::new();
    for path in &paths {
        let file = path.rsplit('/').next().ok_or(InvalidPackage)?;
        if let Some(data) = parts.get(&format!("ppt/slides/_rels/{file}.rels")) {
            let note = notes_for(&parts, data)?;
            if note.as_ref().is_some_and(|n| !used.insert(n.clone())) {
                return Err(InvalidPackage);
            }
            links.insert(path, note);
        }
    }
    let mut budget = 1_000_000;
    let mut slides = Vec::new();
    for path in &paths {
        let fallback = format!(
            "ppt/notesSlides/notesSlide{}.xml",
            slide(path).ok_or(InvalidPackage)?
        );
        let linked = match links.get(path) {
            Some(note) => note.as_ref(),
            None => {
                (!used.contains(&fallback) && parts.contains_key(&fallback)).then_some(&fallback)
            }
        };
        let notes = linked
            .map(|n| parse_part(n, &parts[n], &mut budget))
            .transpose()?;
        slides.push(Slide {
            slide: parse_part(path, &parts[path], &mut budget)?,
            notes,
        });
    }
    let media = parts
        .keys()
        .filter(|p| p.starts_with("ppt/media/") && !p.ends_with('/'))
        .cloned()
        .collect();
    Ok(PptxSummary {
        slides,
        media,
        revision_sha256: revision(bytes),
    })
}
pub fn patch_pptx(bytes: &[u8], request: &PptxPatchRequest) -> Result<PptxPatchResult> {
    patch(bytes, request, "ppt/media/", |p| {
        slide(p).is_some() || note(p).is_some()
    })
}
