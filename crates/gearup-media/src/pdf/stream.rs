use super::{
    syntax::{get, Dict, Value},
    Budget, Pdf, PdfResult,
};
use flate2::read::ZlibDecoder;
use std::{borrow::Cow, io::Read};

const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;

fn field(d: &Dict, key: &[u8], default: usize) -> PdfResult<usize> {
    d.get(key).map_or(Ok(default), Value::number)
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i32::from(a) + i32::from(b) - i32::from(c);
    let (x, y, z) = (
        (p - i32::from(a)).abs(),
        (p - i32::from(b)).abs(),
        (p - i32::from(c)).abs(),
    );
    if x <= y && x <= z {
        a
    } else if y <= z {
        b
    } else {
        c
    }
}

fn tiff(row: &mut [u8], samples: usize, colors: usize, bits: usize) {
    if bits == 16 {
        for i in (2 * colors..row.len()).step_by(2) {
            let j = i - 2 * colors;
            let prev = u16::from_be_bytes([row[j], row[j + 1]]);
            let current = u16::from_be_bytes([row[i], row[i + 1]]);
            row[i..i + 2].copy_from_slice(&prev.wrapping_add(current).to_be_bytes());
        }
    } else {
        let mask = (255u8) >> (8 - bits);
        for i in colors..samples {
            let j = i * bits;
            let prev = j - colors * bits;
            let left = row[prev / 8] >> (8 - bits - prev % 8);
            let shift = 8 - bits - j % 8;
            let byte = &mut row[j / 8];
            let value = (*byte >> shift).wrapping_add(left) & mask;
            *byte = (*byte & !(mask << shift)) | (value << shift);
        }
    }
}

fn predict(data: &mut Vec<u8>, params: &Dict) -> PdfResult<()> {
    let predictor = field(params, b"Predictor", 1)?;
    if predictor == 1 {
        return Ok(());
    }
    let cols = field(params, b"Columns", 1)?;
    let colors = field(params, b"Colors", 1)?;
    let bits = field(params, b"BitsPerComponent", 8)?;
    if !matches!(bits, 1 | 2 | 4 | 8 | 16) || !(1..=32).contains(&colors) || cols == 0 {
        return Err(Pdf);
    }
    let samples = cols.checked_mul(colors).ok_or(Pdf)?;
    let width = samples.checked_mul(bits).ok_or(Pdf)?.div_ceil(8);
    if width > data.len() {
        return Err(Pdf);
    }
    if predictor == 2 {
        if !data.len().is_multiple_of(width) {
            return Err(Pdf);
        }
        for row in data.chunks_exact_mut(width) {
            tiff(row, samples, colors, bits);
        }
        return Ok(());
    }
    if !(10..=15).contains(&predictor) || !data.len().is_multiple_of(width + 1) {
        return Err(Pdf);
    }
    let stride = (bits * colors).div_ceil(8);
    let mut out = 0;
    for start in (0..data.len()).step_by(width + 1) {
        let filter = data[start];
        for x in 0..width {
            let a = if x >= stride { data[out - stride] } else { 0 };
            let b = if out >= width { data[out - width] } else { 0 };
            let c = if x >= stride && out >= width {
                data[out - width - stride]
            } else {
                0
            };
            let add = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                4 => paeth(a, b, c),
                _ => return Err(Pdf),
            };
            data[out] = data[start + 1 + x].wrapping_add(add);
            out += 1;
        }
    }
    data.truncate(out);
    Ok(())
}

pub(super) fn decode(
    source: &[u8],
    dict: &Dict,
    length: Option<usize>,
    expected: Option<usize>,
    budget: &mut Budget,
) -> PdfResult<Vec<u8>> {
    let filters = match dict.get(b"Filter".as_slice()) {
        None | Some(Value::Null) => &[][..],
        Some(v @ Value::Name(_)) => std::slice::from_ref(v),
        Some(v) => v.array()?,
    };
    let params = match dict.get(b"DecodeParms".as_slice()) {
        None | Some(Value::Null) => &[][..],
        Some(v @ Value::Dict(_)) => std::slice::from_ref(v),
        Some(v) => v.array()?,
    };
    if filters.len() > 8 || (!params.is_empty() && params.len() != filters.len()) {
        return Err(Pdf);
    }
    let mut consumed = length;
    let result = if filters.is_empty() {
        let len = length.or(expected).ok_or(Pdf)?;
        if len > MAX_STREAM_BYTES {
            return Err(Pdf);
        }
        budget.decoded = budget.decoded.checked_sub(len).ok_or(Pdf)?;
        consumed = Some(len);
        source.get(..len).ok_or(Pdf)?.to_vec()
    } else {
        let encoded = match length {
            Some(n) if n <= MAX_STREAM_BYTES => source.get(..n).ok_or(Pdf)?,
            Some(_) => return Err(Pdf),
            None => &source[..source.len().min(MAX_STREAM_BYTES)],
        };
        let mut input = Cow::Borrowed(encoded);
        let mut remaining = MAX_STREAM_BYTES;
        for (i, filter) in filters.iter().enumerate() {
            if !matches!(filter.name()?, b"FlateDecode" | b"Fl") {
                return Err(Pdf);
            }
            let reader = input.as_ref().take((budget.compressed + 1) as u64);
            let mut decoder = ZlibDecoder::new(reader);
            let limit = budget.decoded.min(remaining);
            let mut data = Vec::new();
            decoder
                .by_ref()
                .take(limit as u64 + 1)
                .read_to_end(&mut data)
                .map_err(|_| Pdf)?;
            if data.len() > limit {
                return Err(Pdf);
            }
            let total_in = decoder.total_in() as usize;
            budget.compressed = budget.compressed.checked_sub(total_in).ok_or(Pdf)?;
            budget.decoded -= data.len();
            remaining -= data.len();
            if i == 0 && length.is_none() {
                consumed = Some(total_in);
            }
            if let Some(param) = params.get(i) {
                if !matches!(param, Value::Null) {
                    predict(&mut data, param.dict()?)?;
                }
            }
            input = Cow::Owned(data);
        }
        input.into_owned()
    };
    let suffix = source.get(consumed.ok_or(Pdf)?..).ok_or(Pdf)?;
    let suffix = suffix
        .strip_prefix(b"\r\n")
        .or_else(|| suffix.strip_prefix(b"\n"))
        .or_else(|| suffix.strip_prefix(b"\r"))
        .unwrap_or(suffix);
    if !suffix.starts_with(b"endstream") || expected.is_some_and(|n| n != result.len()) {
        return Err(Pdf);
    }
    Ok(result)
}

pub(super) fn xref_length(dict: &Dict) -> PdfResult<Option<usize>> {
    match get(dict, b"Length")? {
        Value::Ref(_) => Ok(None),
        n => Ok(Some(n.number()?)),
    }
}
