use crate::MediaError;
mod stream;
mod syntax;
mod xref;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use syntax::{get, Dict, Id, Parser, Value};
use xref::{Entry, Index};
use MediaError::Pdf;

pub const MAX_PDF_PAGE_SELECTION: usize = 24;
const MAX_PAGES: usize = 4096;
const MAX_MEMBERS: usize = 16_384;
const MAX_MEMBER_BYTES: usize = 256 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageSelection {
    pub pdf_page_numbers: Option<Vec<u32>>,
    pub page_start: Option<u32>,
    pub page_end: Option<u32>,
}

pub fn expand_pdf_page_selection(
    selection: &PageSelection,
    page_count: u32,
) -> Result<Vec<u32>, MediaError> {
    if let Some(pages) = selection
        .pdf_page_numbers
        .as_ref()
        .filter(|v| !v.is_empty())
    {
        if pages.len() > MAX_PDF_PAGE_SELECTION || pages.iter().any(|&p| p == 0 || p > page_count) {
            return Err(MediaError::PageRange);
        }
        return Ok(pages.clone());
    }
    let (start, end) = match (selection.page_start, selection.page_end) {
        (None, None) => (1, 1),
        (Some(a), Some(b)) => (a, b),
        _ => return Err(MediaError::PageRange),
    };
    if start == 0 || end > page_count || end < start || end - start >= MAX_PDF_PAGE_SELECTION as u32
    {
        return Err(MediaError::PageRange);
    }
    Ok((start..=end).collect())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfInfo {
    pub page_count: u32,
    pub pages: Vec<PageInfo>,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageInfo {
    pub page_number: u32,
    pub media_box: [f64; 4],
    pub crop_box: Option<[f64; 4]>,
    pub width: f64,
    pub height: f64,
}

type PdfResult<T> = Result<T, MediaError>;
const MAX_XREF_ENTRIES: usize = 100_000;
const MAX_TOTAL_COMPRESSED_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOKENS: usize = 200_000;
const MAX_CONTAINERS: usize = 50_000;

struct Budget {
    rows: usize,
    compressed: usize,
    decoded: usize,
    members: usize,
    tokens: usize,
    containers: usize,
    syntax_bytes: usize,
}
impl Budget {
    fn new() -> Self {
        Self {
            rows: MAX_XREF_ENTRIES,
            compressed: MAX_TOTAL_COMPRESSED_BYTES,
            decoded: MAX_TOTAL_DECOMPRESSED_BYTES,
            members: MAX_MEMBERS,
            tokens: MAX_TOKENS,
            containers: MAX_CONTAINERS,
            syntax_bytes: 32 * 1024 * 1024,
        }
    }
    fn charge_rows(&mut self, n: usize) -> PdfResult<()> {
        self.rows = self.rows.checked_sub(n).ok_or(Pdf)?;
        Ok(())
    }
}

struct Members {
    data: Vec<u8>,
    slots: Vec<(usize, usize)>,
}

impl Members {
    fn index(dict: &Dict, data: Vec<u8>, budget: &mut Budget) -> PdfResult<Self> {
        let n = get(dict, b"N")?.number()?;
        let first = get(dict, b"First")?.number()?;
        if n == 0 || first > budget.syntax_bytes {
            return Err(Pdf);
        }
        budget.members = budget.members.checked_sub(n).ok_or(Pdf)?;
        let mut p = Parser::new(data.get(..first).ok_or(Pdf)?, budget);
        let mut slots = Vec::with_capacity(n);
        let mut ids = HashSet::new();
        for _ in 0..n {
            let id = p.uint()?;
            let start = first.checked_add(p.uint()?).ok_or(Pdf)?;
            if id == 0
                || !ids.insert(id)
                || start >= data.len()
                || slots
                    .last()
                    .is_some_and(|&(_, prev)| start <= prev || start - prev > MAX_MEMBER_BYTES)
            {
                return Err(Pdf);
            }
            slots.push((id, start));
        }
        if !p.done() || data.len() - slots[n - 1].1 > MAX_MEMBER_BYTES {
            return Err(Pdf);
        }
        drop(p);
        Ok(Self { data, slots })
    }

    fn read(&self, index: usize, id: usize, budget: &mut Budget) -> PdfResult<Value> {
        let &(member, start) = self.slots.get(index).ok_or(Pdf)?;
        let end = self
            .slots
            .get(index + 1)
            .map_or(self.data.len(), |&(_, offset)| offset);
        if member != id || end - start > budget.syntax_bytes {
            return Err(Pdf);
        }
        let mut p = Parser::new(&self.data[start..end], budget);
        let value = p.value(0)?;
        if !p.done() {
            return Err(Pdf);
        }
        Ok(value)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    budget: Budget,
    index: Index,
    objects: HashMap<Id, Value>,
    streams: HashMap<usize, Members>,
}

impl Reader<'_> {
    fn direct(&mut self, id: Id) -> PdfResult<Parser<'_, '_>> {
        let Some(&Entry::Direct(offset, generation)) = self.index.get(&id.0) else {
            return Err(Pdf);
        };
        if generation != id.1 {
            return Err(Pdf);
        }
        let mut p = Parser::new(self.bytes.get(offset..).ok_or(Pdf)?, &mut self.budget);
        if p.header()? != id {
            return Err(Pdf);
        }
        Ok(p)
    }

    fn container(&mut self, id: usize) -> PdfResult<Members> {
        let Some(&Entry::Direct(offset, 0)) = self.index.get(&id) else {
            return Err(Pdf);
        };
        let (value, start) = {
            let mut p = self.direct((id, 0))?;
            (p.value(0)?, p.stream_start()?)
        };
        let dict = value.dict()?;
        if get(dict, b"Type")?.name()? != b"ObjStm" {
            return Err(Pdf);
        }
        let length = get(dict, b"Length")?;
        let len = match length {
            Value::Ref(target) => {
                if !matches!(self.index.get(&target.0), Some(Entry::Direct(..))) {
                    return Err(Pdf);
                }
                self.object(*target)?.number()?
            }
            _ => length.number()?,
        };
        let data = stream::decode(
            &self.bytes[offset + start..],
            dict,
            Some(len),
            None,
            &mut self.budget,
        )?;
        Members::index(dict, data, &mut self.budget)
    }

    fn object(&mut self, id: Id) -> PdfResult<Value> {
        if let Some(value) = self.objects.get(&id) {
            return Ok(value.clone());
        }
        let value = match self.index.get(&id.0).copied() {
            Some(Entry::Direct(..)) => {
                let mut p = self.direct(id)?;
                let value = p.value(0)?;
                p.require(b"endobj")?;
                value
            }
            Some(Entry::Packed(container, index)) if id.1 == 0 => {
                if !self.streams.contains_key(&container) {
                    let members = self.container(container)?;
                    self.streams.insert(container, members);
                }
                self.streams[&container].read(index, id.0, &mut self.budget)?
            }
            _ => return Err(Pdf),
        };
        self.objects.insert(id, value.clone());
        Ok(value)
    }

    fn resolve(&mut self, value: &Value) -> PdfResult<Value> {
        let mut v = value.clone();
        for _ in 0..64 {
            let Value::Ref(id) = v else {
                return Ok(v);
            };
            v = self.object(id)?;
        }
        Err(Pdf)
    }

    fn page_box(
        &mut self,
        node: &Dict,
        key: &[u8],
        inherited: Option<[f64; 4]>,
    ) -> PdfResult<Option<[f64; 4]>> {
        let Some(value) = node.get(key) else {
            return Ok(inherited);
        };
        let values = self.resolve(value)?;
        let values = values.array()?;
        if values.len() != 4 {
            return Err(Pdf);
        }
        let mut result = [0.; 4];
        for (slot, value) in result.iter_mut().zip(values) {
            let v = match self.resolve(value)? {
                Value::Int(n) => n as f64,
                Value::Real(v) => v,
                _ => return Err(Pdf),
            };
            if !v.is_finite() || v.abs() > 1_000_000. {
                return Err(Pdf);
            }
            *slot = v;
        }
        if result[2] <= result[0] || result[3] <= result[1] {
            return Err(Pdf);
        }
        Ok(Some(result))
    }
}

#[test]
fn parser_rejects_encryption_and_overlapping_strings() {
    for key in ["/Encrypt", "/E#6ecrypt", "/#45n#63ry#70t"] {
        let file=format!("%PDF-1.7\nxref\n0 1\n0000000000 65535 f \ntrailer <<{key} 2 0 R/Root 1 0 R>>\nstartxref\n9\n%%EOF");
        assert!(xref::read(file.as_bytes(), &mut Budget::new()).is_err());
    }
    let nested = format!("{}x{}", "(4 0 obj\n".repeat(90), ")\nendobj\n".repeat(90));
    assert!(Parser::new(nested.as_bytes(), &mut Budget::new())
        .value(0)
        .is_err());
}

#[test]
fn indirect_xref_length_is_bounded_without_loading_its_target() {
    let raw=b"%PDF-1.7\n4 0 obj<</Type/XRef/Size 1/W[1 1 1]/Root 1 0 R/L#65ngth 5%comment\n0 R>>stream\n123\nendstream\nendobj\nstartxref\n9\n%%EOF";
    assert!(xref::read(raw, &mut Budget::new()).is_ok());
}

/// Inspect the page tree only. Content, fonts and embedded images are never rendered.
pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInfo, MediaError> {
    if !bytes.starts_with(b"%PDF-") || bytes.len() > 16 * 1024 * 1024 {
        return Err(Pdf);
    }
    let mut budget = Budget::new();
    let (catalog, index) = xref::read(bytes, &mut budget)?;
    let mut doc = Reader {
        bytes,
        budget,
        index,
        objects: HashMap::new(),
        streams: HashMap::new(),
    };
    let catalog = doc.object(catalog)?;
    let catalog = catalog.dict()?;
    if get(catalog, b"Type")?.name()? != b"Catalog" {
        return Err(Pdf);
    }
    let root = get(catalog, b"Pages")?.id()?;
    let tree = doc.object(root)?;
    let declared = doc.resolve(get(tree.dict()?, b"Count")?)?.number()?;
    if !(1..=MAX_PAGES).contains(&declared) {
        return Err(Pdf);
    }
    let mut stack = vec![(root, None, None, 0)];
    let mut seen = HashSet::new();
    let mut pages = Vec::new();
    while let Some((id, media, crop, depth)) = stack.pop() {
        if depth > 64 || !seen.insert(id) {
            return Err(MediaError::Pdf);
        }
        let value = doc.object(id)?;
        let node = value.dict()?;
        let media = doc.page_box(node, b"MediaBox", media)?;
        let crop = doc.page_box(node, b"CropBox", crop)?;
        match get(node, b"Type")?.name()? {
            b"Pages" => {
                let kids = doc.resolve(get(node, b"Kids")?)?;
                let kids = kids.array()?;
                if kids.len() + stack.len() + seen.len() > 2 * MAX_PAGES {
                    return Err(MediaError::Pdf);
                }
                for child in kids.iter().rev() {
                    stack.push((child.id()?, media, crop, depth + 1));
                }
            }
            b"Page" if depth > 0 && pages.len() < declared => {
                let media = media.ok_or(MediaError::Pdf)?;
                let view = crop.unwrap_or(media);
                let width = view[2].min(media[2]) - view[0].max(media[0]);
                let height = view[3].min(media[3]) - view[1].max(media[1]);
                if width <= 0. || height <= 0. {
                    return Err(MediaError::Pdf);
                }
                pages.push(PageInfo {
                    page_number: pages.len() as u32 + 1,
                    media_box: media,
                    crop_box: crop,
                    width,
                    height,
                });
            }
            _ => return Err(MediaError::Pdf),
        }
    }
    if pages.len() != declared {
        return Err(MediaError::Pdf);
    }
    Ok(PdfInfo {
        page_count: pages.len() as u32,
        pages,
    })
}
