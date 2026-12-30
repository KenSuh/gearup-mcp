use super::{
    stream,
    syntax::{get, space, Dict, Id, Parser, Value},
    Budget, Pdf, PdfResult,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
pub(super) enum Entry {
    Free,
    Direct(usize, usize),
    Packed(usize, usize),
}
pub(super) type Index = HashMap<usize, Entry>;

struct Section {
    entries: Vec<(usize, Entry)>,
    root: Option<Id>,
    prev: Option<usize>,
    hybrid: Option<usize>,
}

fn classic(p: &mut Parser<'_, '_>) -> PdfResult<(Value, Vec<(usize, Entry)>)> {
    let mut entries = Vec::new();
    while !p.keyword(b"trailer")? {
        let first = p.uint()?;
        let count = p.uint()?;
        p.charge_rows(count)?;
        for id in first..first.checked_add(count).ok_or(Pdf)? {
            let offset = p.uint()?;
            let generation = p.uint()?;
            let entry = if p.keyword(b"n")? {
                Entry::Direct(offset, generation)
            } else {
                p.require(b"f")?;
                Entry::Free
            };
            entries.push((id, entry));
        }
    }
    Ok((p.trailer()?, entries))
}

fn rows(dict: &Dict, source: &[u8], budget: &mut Budget) -> PdfResult<Vec<(usize, Entry)>> {
    if get(dict, b"Type")?.name()? != b"XRef" {
        return Err(Pdf);
    }
    let [a, b, c] = get(dict, b"W")?.array()? else {
        return Err(Pdf);
    };
    let widths = [a.number()?, b.number()?, c.number()?];
    if widths.iter().any(|&w| w > std::mem::size_of::<usize>()) {
        return Err(Pdf);
    }
    let width = widths.iter().sum::<usize>();
    if width == 0 {
        return Err(Pdf);
    }
    let size = get(dict, b"Size")?;
    let defaults = [Value::Int(0), size.clone()];
    let index = match dict.get(b"Index".as_slice()) {
        Some(v) => v.array()?,
        None => &defaults,
    };
    if !index.len().is_multiple_of(2) {
        return Err(Pdf);
    }
    let mut count = 0;
    for pair in index.as_chunks::<2>().0 {
        let n = pair[1].number()?;
        budget.charge_rows(n)?;
        count += n;
        if pair[0].number()?.checked_add(n).ok_or(Pdf)? > size.number()? {
            return Err(Pdf);
        }
    }
    let data = stream::decode(
        source,
        dict,
        stream::xref_length(dict)?,
        Some(width * count),
        budget,
    )?;
    let mut bytes = data.as_slice();
    let mut entries = Vec::with_capacity(count);
    for pair in index.as_chunks::<2>().0 {
        let first = pair[0].number()?;
        for id in first..first + pair[1].number()? {
            let mut fields = [1, 0, 0];
            for (field, w) in fields.iter_mut().zip(widths) {
                if w != 0 {
                    let (raw, tail) = bytes.split_at(w);
                    *field = raw.iter().fold(0, |n, &v| (n << 8) | usize::from(v));
                    bytes = tail;
                }
            }
            let [kind, x, y] = fields;
            entries.push((
                id,
                match kind {
                    1 => Entry::Direct(x, y),
                    2 => Entry::Packed(x, y),
                    _ => Entry::Free,
                },
            ));
        }
    }
    Ok(entries)
}

fn section(bytes: &[u8], offset: usize, budget: &mut Budget) -> PdfResult<Section> {
    let source = bytes.get(offset..).ok_or(Pdf)?;
    let mut parser = Parser::new(source, budget);
    let (value, table) = if parser.keyword(b"xref")? {
        let (value, entries) = classic(&mut parser)?;
        (value, Some(entries))
    } else {
        parser.header()?;
        (parser.trailer()?, None)
    };
    let dict = value.dict()?;
    let entries = match table {
        Some(v) => v,
        None => {
            let start = parser.stream_start()?;
            drop(parser);
            rows(dict, &source[start..], budget)?
        }
    };
    Ok(Section {
        entries,
        root: dict.get(b"Root".as_slice()).map(Value::id).transpose()?,
        prev: dict
            .get(b"Prev".as_slice())
            .map(Value::number)
            .transpose()?,
        hybrid: dict
            .get(b"XRefStm".as_slice())
            .map(Value::number)
            .transpose()?,
    })
}

#[derive(Default)]
struct Chain {
    visited: HashSet<usize>,
    active: HashSet<usize>,
    root: Option<Id>,
    index: Index,
}

impl Chain {
    fn visit(&mut self, bytes: &[u8], offset: usize, budget: &mut Budget) -> PdfResult<()> {
        if self.active.contains(&offset) {
            return Err(Pdf);
        }
        if !self.visited.insert(offset) {
            return Ok(());
        }
        if self.visited.len() > 64 {
            return Err(Pdf);
        }
        self.active.insert(offset);
        let current = section(bytes, offset, budget)?;
        self.root = self.root.or(current.root);
        let mut older = None;
        if let Some(hybrid) = current.hybrid {
            if !self.visited.insert(hybrid) || self.visited.len() > 64 {
                return Err(Pdf);
            }
            self.active.insert(hybrid);
            let supplement = section(bytes, hybrid, budget)?;
            if supplement.hybrid.is_some() {
                return Err(Pdf);
            }
            self.root = self.root.or(supplement.root);
            older = supplement.prev;
            for (id, entry) in supplement.entries {
                self.index.entry(id).or_insert(entry);
            }
        }
        for (id, entry) in current.entries {
            self.index.entry(id).or_insert(entry);
        }
        for prev in [current.prev, older].into_iter().flatten() {
            self.visit(bytes, prev, budget)?;
        }
        if let Some(hybrid) = current.hybrid {
            self.active.remove(&hybrid);
        }
        self.active.remove(&offset);
        Ok(())
    }
}

pub(super) fn read(bytes: &[u8], budget: &mut Budget) -> PdfResult<(Id, Index)> {
    let end = bytes.iter().rposition(|&c| !space(c)).ok_or(Pdf)? + 1;
    let tail = &bytes[end.saturating_sub(4096)..end];
    let pos = tail
        .windows(9)
        .rposition(|w| w == b"startxref")
        .ok_or(Pdf)?;
    let offset = Parser::new(&tail[pos + 9..], budget).uint()?;
    let mut chain = Chain::default();
    chain.visit(bytes, offset, budget)?;
    Ok((chain.root.ok_or(Pdf)?, chain.index))
}
