#![forbid(unsafe_code)]

pub mod error;
pub mod hwpx;
pub mod pptx;
pub mod service;
pub use error::OoxmlError;
pub use hwpx::*;
pub use pptx::*;
pub use service::handle_json_request;

use quick_xml::{
    escape::{escape, unescape},
    events::Event,
    Reader,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    io::{Cursor, Read, Write},
    ops::Range,
};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};
use OoxmlError::{InvalidPackage, InvalidXml, Limit, Target};

type Parts = BTreeMap<String, Vec<u8>>;
type Result<T> = std::result::Result<T, OoxmlError>;
const MIB: usize = 1024 * 1024;
const MAX_TOTAL: usize = 256 * MIB;
const MAX_ENTRY: usize = 128 * MIB;

fn revision(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn valid_path(name: &str) -> bool {
    let path = name.strip_suffix('/').unwrap_or(name);
    name.len() <= 1024
        && !name.contains(['\\', ':', '\0'])
        && path.split('/').all(|c| !matches!(c, "" | "." | ".."))
}

fn unpack(bytes: &[u8]) -> Result<Parts> {
    if bytes.len() > MAX_TOTAL {
        return Err(Limit);
    }
    // Cap the directory before the ZIP reader builds its index. Office packages here use classic ZIP.
    let tail = &bytes[bytes.len().saturating_sub(65557)..];
    let (_, end) = tail
        .windows(22)
        .enumerate()
        .rev()
        .find(|(i, w)| {
            w.starts_with(b"PK\x05\x06")
                && *i + 22 + usize::from(u16::from_le_bytes([w[20], w[21]])) == tail.len()
        })
        .ok_or(InvalidPackage)?;
    let count = u16::from_le_bytes([end[10], end[11]]) as usize;
    let directory_size = u32::from_le_bytes([end[12], end[13], end[14], end[15]]) as usize;
    if count > 2048 || directory_size > 8 * 1024 * 1024 {
        return Err(Limit);
    }
    let offset = u32::from_le_bytes([end[16], end[17], end[18], end[19]]) as usize;
    if offset.checked_add(directory_size)
        != Some(bytes.len() - 22 - usize::from(u16::from_le_bytes([end[20], end[21]])))
    {
        return Err(InvalidPackage);
    }
    let mut zip = ZipArchive::new(Cursor::new(bytes))?;
    if zip.len() != count || zip.has_duplicate_names() || zip.has_overlapping_entries()? {
        return Err(InvalidPackage);
    }
    zip.validate_header_consistency()?;
    let mut parts = Parts::new();
    let mut paths = HashSet::new();
    let mut remaining = MAX_TOTAL;
    for i in 0..zip.len() {
        // Checked before a decoder is made, whichever ones the ZIP library was built with.
        if !matches!(
            zip.by_index_data(i)?.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(InvalidPackage);
        }
        let mut entry = zip.by_index(i)?;
        let name = std::str::from_utf8(entry.name_raw())
            .map_err(|_| InvalidPackage)?
            .to_owned();
        // Office programs ignore case, so they would see two such entries as the same part.
        let path = name.strip_suffix('/').unwrap_or(&name);
        if !valid_path(&name)
            || !paths.insert(path.to_ascii_lowercase())
            || entry.is_symlink()
            || entry.encrypted()
        {
            return Err(InvalidPackage);
        }
        let size = entry.size();
        if size > remaining.min(MAX_ENTRY) as u64
            || size > entry.compressed_size().saturating_mul(200)
        {
            return Err(Limit);
        }
        let mut data = Vec::new();
        entry.by_ref().take(size + 1).read_to_end(&mut data)?;
        if data.len() as u64 != size {
            return Err(InvalidPackage);
        }
        remaining -= data.len();
        if parts.insert(name, data).is_some() {
            return Err(InvalidPackage);
        }
    }
    Ok(parts)
}

fn pack(parts: &Parts, method: CompressionMethod) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().last_modified_time(
        zip::DateTime::from_date_and_time(2026, 1, 1, 0, 0, 0).map_err(|_| InvalidPackage)?,
    );
    if let Some(data) = parts.get("mimetype") {
        zip.start_file(
            "mimetype",
            options.compression_method(CompressionMethod::Stored),
        )?;
        zip.write_all(data)?;
    }
    for (path, data) in parts {
        if path == "mimetype" {
            continue;
        } else if path.ends_with('/') {
            zip.add_directory(path, options)?;
        } else {
            zip.start_file(path, options.compression_method(method))?;
            zip.write_all(data)?;
        }
    }
    let out = zip.finish()?.into_inner();
    if out.len() > MAX_TOTAL {
        return Err(Limit);
    }
    if method == CompressionMethod::Deflated {
        let archive = ZipArchive::new(Cursor::new(&out))?;
        for i in 0..archive.len() {
            let entry = archive.by_index_data(i)?;
            if entry.size() > entry.compressed_size().saturating_mul(200) {
                return pack(parts, CompressionMethod::Stored);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Serialize)]
pub struct TextRun {
    pub text: String,
    #[serde(skip)]
    range: Range<usize>,
    #[serde(skip)]
    empty_element: Option<String>,
}
#[derive(Debug, Serialize, Default)]
pub struct Cell {
    pub row: usize,
    pub column: usize,
    pub runs: Vec<usize>,
}
#[derive(Debug, Serialize, Default)]
pub struct Table {
    pub cells: Vec<Cell>,
}
#[derive(Debug, Serialize, Default)]
pub struct XmlPart {
    pub part: String,
    pub runs: Vec<TextRun>,
    /// Zero-based run indexes in each paragraph, in document order.
    pub paragraphs: Vec<Vec<usize>>,
    pub tables: Vec<Table>,
    #[serde(skip)]
    line_layouts: Vec<(usize, Range<usize>)>,
}
#[derive(Default, Clone, Copy)]
struct Context {
    paragraph: Option<usize>,
    table: Option<usize>,
    cell: Option<usize>,
    text: bool,
    is_hp_paragraph: bool,
    layout_start: Option<usize>,
}

impl XmlPart {
    fn push_run(&mut self, ctx: Context, run: TextRun) {
        let index = self.runs.len();
        if let Some(p) = ctx.paragraph {
            self.paragraphs[p].push(index);
        }
        if let (Some(t), Some(c)) = (ctx.table, ctx.cell) {
            self.tables[t].cells[c].runs.push(index);
        }
        self.runs.push(run);
    }
}

fn xml_source(data: &[u8]) -> Result<&str> {
    std::str::from_utf8(data).map_err(|_| InvalidXml)
}

// Keep byte spans instead of reserializing XML. Inline HWP controls separate editable spans.
fn parse_part(path: &str, data: &[u8], budget: &mut usize) -> Result<XmlPart> {
    let xml = xml_source(data)?;
    let bom = if data.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    if xml[bom..].starts_with('\u{feff}') {
        return Err(InvalidXml);
    }
    let mut reader = Reader::from_str(&xml[bom..]);
    let mut part = XmlPart {
        part: path.into(),
        ..Default::default()
    };
    let mut stack = vec![Context::default()];
    let mut rows = Vec::<(usize, usize)>::new();
    let mut root = false;
    loop {
        let start = bom + reader.buffer_position() as usize;
        let event = reader.read_event()?;
        let end = bom + reader.buffer_position() as usize;
        let mut ctx = *stack.last().ok_or(InvalidXml)?;
        match &event {
            Event::Start(e) | Event::Empty(e) => {
                if stack.len() > 256 || *budget == 0 {
                    return Err(Limit);
                }
                *budget -= 1;
                if stack.len() == 1 {
                    if root {
                        return Err(InvalidXml);
                    }
                    root = true;
                }
                let local = e.local_name();
                let name = local.as_ref();
                ctx.layout_start = None;
                if ctx.is_hp_paragraph && e.name().0 == "hp:linesegarray" {
                    if matches!(event, Event::Empty(_)) {
                        part.line_layouts
                            .push((ctx.paragraph.ok_or(InvalidXml)?, start..end));
                    } else {
                        ctx.layout_start = Some(start);
                    }
                }
                ctx.is_hp_paragraph = e.name().0 == "hp:p";
                ctx.text = name == "t";
                if ctx.text {
                    let empty = matches!(event, Event::Empty(_));
                    let range = if empty { end - 2..end } else { end..end };
                    part.push_run(
                        ctx,
                        TextRun {
                            text: String::new(),
                            range,
                            empty_element: empty.then(|| e.name().0.to_owned()),
                        },
                    );
                }
                match name {
                    "p" => {
                        ctx.paragraph = Some(part.paragraphs.len());
                        part.paragraphs.push(Vec::new())
                    }
                    "tbl" => {
                        ctx.table = Some(part.tables.len());
                        ctx.cell = None;
                        part.tables.push(Table::default());
                        rows.push((0, 0))
                    }
                    "tr" => {
                        if let Some(t) = ctx.table {
                            rows[t] = (rows[t].0 + 1, 0);
                        }
                    }
                    "tc" => {
                        if let Some(t) = ctx.table {
                            let cells = &mut part.tables[t].cells;
                            ctx.cell = Some(cells.len());
                            cells.push(Cell {
                                row: rows[t].0.saturating_sub(1),
                                column: rows[t].1,
                                runs: vec![],
                            });
                            rows[t].1 += 1;
                        }
                    }
                    _ => {}
                }
                if matches!(event, Event::Start(_)) {
                    stack.push(ctx)
                }
            }
            Event::End(_) => {
                if stack.len() < 2 {
                    return Err(InvalidXml);
                }
                if let Some(start) = ctx.layout_start {
                    part.line_layouts
                        .push((ctx.paragraph.ok_or(InvalidXml)?, start..end));
                }
                stack.pop();
            }
            Event::Text(_) | Event::GeneralRef(_) | Event::CData(_) => {
                if stack.len() == 1 && !xml[start..end].trim().is_empty() {
                    return Err(InvalidXml);
                }
                if !ctx.text {
                    continue;
                }
                let text = match event {
                    Event::CData(c) => c.into_inner(),
                    Event::GeneralRef(_) => unescape(&xml[start..end]).map_err(|_| InvalidXml)?,
                    _ => std::borrow::Cow::Borrowed(&xml[start..end]),
                };
                if let Some(last) = part.runs.last_mut().filter(|r| r.range.end == start) {
                    last.text.push_str(&text);
                    last.range.end = end;
                } else {
                    if *budget == 0 {
                        return Err(Limit);
                    }
                    *budget -= 1;
                    part.push_run(
                        ctx,
                        TextRun {
                            text: text.into_owned(),
                            range: start..end,
                            empty_element: None,
                        },
                    );
                }
            }
            Event::DocType(_) => return Err(InvalidXml),
            Event::Eof => break,
            _ => {}
        }
    }
    if !root || stack.len() != 1 {
        return Err(InvalidXml);
    }
    Ok(part)
}

fn numbered(path: &str, prefix: &str) -> Option<u32> {
    let s = path.strip_prefix(prefix)?.strip_suffix(".xml")?;
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())
        .flatten()
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Patch {
    /// Index into the specified part's runs, including table cells.
    Text {
        part: String,
        run: usize,
        text: String,
    },
    Media {
        part: String,
        bytes: Vec<u8>,
    },
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRequest {
    pub expected_revision_sha256: Option<String>,
    pub patches: Vec<Patch>,
}
#[derive(Debug)]
pub struct PatchResult {
    pub bytes: Vec<u8>,
    pub new_revision_sha256: String,
    pub applied_patches_count: usize,
}

fn image_valid(path: &str, b: &[u8]) -> bool {
    match path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "png" => b.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => b.starts_with(b"\xff\xd8\xff"),
        "gif" => b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a"),
        "webp" => b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP"),
        "bmp" => b.starts_with(b"BM"),
        "tif" | "tiff" => b.starts_with(b"II*\0") || b.starts_with(b"MM\0*"),
        _ => false,
    }
}

fn patch(
    bytes: &[u8],
    request: &PatchRequest,
    media_prefix: &str,
    is_text: fn(&str) -> bool,
) -> Result<PatchResult> {
    if request
        .expected_revision_sha256
        .as_ref()
        .is_some_and(|v| *v != revision(bytes))
    {
        return Err(OoxmlError::RevisionConflict);
    }
    if request.patches.is_empty() || request.patches.len() > 4096 {
        return Err(Target);
    }
    let mut parts = unpack(bytes)?;
    if media_prefix == "BinData/" {
        hwpx::validate(&parts)?;
    }
    if !parts
        .keys()
        .any(|p| is_text(p) && !p.starts_with("ppt/notesSlides/"))
    {
        return Err(InvalidPackage);
    }
    let mut edits = BTreeMap::<&str, BTreeMap<usize, &str>>::new();
    let mut images = BTreeMap::new();
    for item in &request.patches {
        match item {
            Patch::Media { part, bytes } => {
                if !part.starts_with(media_prefix)
                    || !parts.contains_key(part)
                    || images.insert(part, bytes).is_some()
                {
                    return Err(Target);
                }
                if !image_valid(part, bytes) {
                    return Err(OoxmlError::Image);
                }
            }
            Patch::Text { part, run, text } => {
                if !is_text(part) || edits.entry(part).or_default().insert(*run, text).is_some() {
                    return Err(Target);
                }
                if text.chars().any(|c| {
                    (c < ' ' && !matches!(c, '\t' | '\n' | '\r'))
                        || matches!(c, '\u{fffe}' | '\u{ffff}')
                }) {
                    return Err(InvalidXml);
                }
            }
        }
    }
    let mut total: usize = parts.values().map(Vec::len).sum();
    let mut budget = 1_000_000;
    let mut output_budget = 1_000_000;
    for (path, changes) in edits {
        let data = parts.get_mut(path).ok_or(Target)?;
        let parsed = parse_part(path, data, &mut budget)?;
        total -= data.len();
        let mut out = Vec::new();
        let mut pos = 0;
        let mut spans = Vec::with_capacity(changes.len());
        if media_prefix == "BinData/" {
            let changed: Vec<_> = parsed
                .paragraphs
                .iter()
                .map(|runs| {
                    runs.iter()
                        .any(|i| changes.get(i).is_some_and(|t| *t != parsed.runs[*i].text))
                })
                .collect();
            for (paragraph, range) in &parsed.line_layouts {
                if changed[*paragraph] {
                    spans.push((range, "", None));
                }
            }
        }
        for (index, text) in changes {
            let run = parsed.runs.get(index).ok_or(Target)?;
            spans.push((&run.range, text, run.empty_element.as_deref()));
        }
        spans.sort_unstable_by_key(|(range, ..)| range.start);
        for (range, text, empty_element) in spans {
            if range.start < pos || range.end > data.len() {
                return Err(InvalidXml);
            }
            if text.len() > MAX_ENTRY {
                return Err(Limit);
            }
            let escaped = escape(text);
            if out.len() + range.start - pos + escaped.len() > MAX_ENTRY {
                return Err(Limit);
            }
            out.extend_from_slice(&data[pos..range.start]);
            if let Some(name) = empty_element {
                write!(out, ">{escaped}</{name}>")?;
            } else {
                out.extend_from_slice(escaped.as_bytes());
            }
            pos = range.end;
        }
        out.extend_from_slice(&data[pos..]);
        total += out.len();
        if out.len() > MAX_ENTRY || total > MAX_TOTAL {
            return Err(Limit);
        }
        parse_part(path, &out, &mut output_budget)?;
        *data = out;
    }
    for (path, image) in images {
        let data = parts.get_mut(path).ok_or(Target)?;
        total -= data.len();
        if image.len() > MAX_ENTRY || image.len() > MAX_TOTAL - total {
            return Err(Limit);
        }
        total += image.len();
        data.clone_from(image);
    }
    let bytes = pack(&parts, CompressionMethod::Deflated)?;
    Ok(PatchResult {
        new_revision_sha256: revision(&bytes),
        bytes,
        applied_patches_count: request.patches.len(),
    })
}
