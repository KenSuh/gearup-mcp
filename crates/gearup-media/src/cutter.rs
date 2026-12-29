use crate::MediaError;
use fast_image_resize::{FilterType, ResizeAlg, ResizeOptions, Resizer};
use image::{DynamicImage, GenericImageView, ImageFormat, ImageReader, Limits, RgbaImage};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Cursor;

pub const AUTO_SPLIT_RATIO_THRESHOLD: f64 = 2.7;
pub const AUTO_SPLIT_TARGET_SEGMENT_RATIO: f64 = 1.9;
pub const AUTO_SPLIT_MAX_SEGMENTS: usize = 4;
pub const AUTO_SPLIT_MIN_SEGMENT_RATIO: f64 = 0.18;
pub const MANUAL_SPLIT_MIN_SEGMENT_RATIO: f64 = 0.05;
pub const MAX_SPLIT_CUT_RATIOS: usize = 3;
pub const MAX_INPUT_BYTES: usize = 25 * 1024 * 1024;
const MAX_SIDE: u32 = 32768;
const MAX_PIXELS: u64 = 50_000_000;
const ANALYSIS_WIDTH: u32 = 320;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Bbox {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    pub bbox: Bbox,
    pub segment_index: usize,
    pub segment_count: usize,
}

fn ratio(n: f64) -> f64 {
    (n * 10000.).round() / 10000.
}
fn segment(index: usize, count: usize, y: f64, h: f64) -> Segment {
    Segment {
        bbox: Bbox {
            x: 0.,
            y: ratio(y),
            w: 1.,
            h: ratio(h),
        },
        segment_index: index + 1,
        segment_count: count,
    }
}

pub fn plan_split_from_cut_ratios(cuts: &[f64]) -> Result<Vec<Segment>, MediaError> {
    if cuts.len() > MAX_SPLIT_CUT_RATIOS {
        return Err(MediaError::Cuts);
    }
    let mut top = 0.;
    let mut result = Vec::new();
    for &bottom in cuts.iter().chain([&1.]) {
        if !bottom.is_finite() || bottom > 1. || bottom - top < MANUAL_SPLIT_MIN_SEGMENT_RATIO {
            return Err(MediaError::Cuts);
        }
        result.push(segment(result.len(), cuts.len() + 1, top, bottom - top));
        top = bottom;
    }
    Ok(result)
}

fn bonuses(scores: &[f64]) -> Vec<f64> {
    let mut result = vec![0.; scores.len()];
    let mut start = 0;
    for end in 0..=scores.len() {
        if end < scores.len() && scores[end] <= 0.02 {
            continue;
        }
        let len = (end - start) as f64;
        for (i, v) in result[start..end].iter_mut().enumerate() {
            let closeness = 1. - (i as f64 - (len - 1.) / 2.).abs() / (len / 2.).max(1.);
            *v = (len / 6.).min(1.) * (0.12 + 0.03 * closeness);
        }
        start = end + 1;
    }
    result
}

pub fn plan_auto_split(
    width: u32,
    height: u32,
    scores: &[f64],
) -> Result<Vec<Segment>, MediaError> {
    let height = height.max(1);
    let aspect = height as f64 / width.max(1) as f64;
    if aspect <= AUTO_SPLIT_RATIO_THRESHOLD {
        return Ok(vec![segment(0, 1, 0., 1.)]);
    }
    let count = ((aspect / AUTO_SPLIT_TARGET_SEGMENT_RATIO).ceil() as usize)
        .clamp(2, AUTO_SPLIT_MAX_SEGMENTS);
    if scores.len() > MAX_SIDE as usize || scores.iter().any(|v| !v.is_finite()) {
        return Err(MediaError::Cuts);
    }
    let n = if scores.is_empty() {
        height as usize
    } else {
        scores.len()
    };
    if n < count {
        return Err(MediaError::Cuts);
    }
    let step = n as f64 / count as f64;
    let gap = ((n as f64 * AUTO_SPLIT_MIN_SEGMENT_RATIO) as usize).max(1);
    let window = (step * 0.28).round() as usize;
    let bonus = bonuses(scores);
    let mut top = 0;
    let mut result = Vec::with_capacity(count);
    for i in 1..=count {
        let target = (step * i as f64).round() as usize;
        let mut cut = target;
        if i < count && !scores.is_empty() {
            let mut best = f64::INFINITY;
            let lo = (top + gap).max(target.saturating_sub(window));
            let hi = (n - gap * (count - i)).min(target + window);
            for row in lo..=hi {
                let cost = scores[row] + row.abs_diff(target) as f64 / n as f64 * 0.35 - bonus[row];
                if cost < best {
                    cut = row;
                    best = cost;
                }
            }
        }
        result.push(segment(
            i - 1,
            count,
            top as f64 / n as f64,
            (cut - top) as f64 / n as f64,
        ));
        top = cut;
    }
    Ok(result)
}

pub fn compute_row_energies(image: &DynamicImage) -> Result<Vec<f64>, MediaError> {
    analyze_rows(image).map(|(_, scores)| scores)
}

pub(crate) fn analyze_rows(image: &DynamicImage) -> Result<(u32, Vec<f64>), MediaError> {
    let (w, h) = image.dimensions();
    dimensions(w, h)?;
    let gray = if w > ANALYSIS_WIDTH {
        image
            .resize_exact(
                ANALYSIS_WIDTH,
                (h as f64 * ANALYSIS_WIDTH as f64 / w as f64)
                    .round()
                    .max(1.) as u32,
                image::imageops::FilterType::Triangle,
            )
            .to_luma8()
    } else {
        image.to_luma8()
    };
    let stride = gray.width() as usize;
    let mut scores = vec![1.];
    for row in gray.as_raw()[stride..]
        .chunks_exact(stride)
        .zip(gray.as_raw().chunks_exact(stride))
    {
        let sum: u32 = row
            .0
            .iter()
            .zip(row.1)
            .map(|(a, b)| u32::from(a.abs_diff(*b)))
            .sum();
        scores.push(sum as f64 / (stride as f64 * 255.));
    }
    Ok((gray.width(), scores))
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Png,
    #[default]
    Webp,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ImageOptions {
    pub format: OutputFormat,
    pub max_width: Option<u32>,
    pub max_height: Option<u32>,
}
#[derive(Debug)]
pub struct EncodedImage {
    pub bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub format: OutputFormat,
    pub sha256: String,
}

fn dimensions(w: u32, h: u32) -> Result<(), MediaError> {
    if w == 0 || h == 0 || w.max(h) > MAX_SIDE || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(MediaError::Limit);
    }
    Ok(())
}

pub(crate) fn decode(bytes: &[u8]) -> Result<DynamicImage, MediaError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(MediaError::Limit);
    }
    let format = image::guess_format(bytes).map_err(|_| MediaError::Image)?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return Err(MediaError::Image);
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(|_| MediaError::Image)?;
    let (w, h) = image::ImageDecoder::dimensions(&decoder);
    dimensions(w, h)?;
    let orientation =
        image::ImageDecoder::orientation(&mut decoder).map_err(|_| MediaError::Image)?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(|_| MediaError::Image)?;
    image.apply_orientation(orientation);
    Ok(image)
}

fn output_size(w: u32, h: u32, opts: &ImageOptions) -> Result<(u32, u32), MediaError> {
    let max_w = opts.max_width.unwrap_or(16383);
    let max_h = opts.max_height.unwrap_or(16383);
    if max_w == 0 || max_h == 0 || max_w.max(max_h) > 16383 {
        return Err(MediaError::Limit);
    }
    let factor = if opts.max_width.is_some() || opts.max_height.is_some() {
        2.0_f64
    } else {
        1.
    };
    let scale = factor
        .min(max_w as f64 / w as f64)
        .min(max_h as f64 / h as f64);
    let width = (w as f64 * scale).round().max(1.) as u32;
    let height = (h as f64 * scale).round().max(1.) as u32;
    dimensions(width, height)?;
    Ok((width, height))
}

pub(crate) fn encode(mut rgba: RgbaImage, opts: &ImageOptions) -> Result<EncodedImage, MediaError> {
    let (width, height) = output_size(rgba.width(), rgba.height(), opts)?;
    if rgba.dimensions() != (width, height) {
        let mut target = RgbaImage::new(width, height);
        let options = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(FilterType::Lanczos3));
        Resizer::new()
            .resize(&rgba, &mut target, &options)
            .map_err(|_| MediaError::Image)?;
        rgba = target;
    }
    let mut sink = Cursor::new(Vec::new());
    let format = match opts.format {
        OutputFormat::Png => ImageFormat::Png,
        OutputFormat::Webp => ImageFormat::WebP,
    };
    rgba.write_to(&mut sink, format)
        .map_err(|_| MediaError::Image)?;
    let bytes = sink.into_inner();
    Ok(EncodedImage {
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes,
        width,
        height,
        format: opts.format,
    })
}

pub fn slice_and_encode_segments(
    bytes: &[u8],
    plan: &[Segment],
    options: &ImageOptions,
) -> Result<Vec<EncodedImage>, MediaError> {
    slice(&decode(bytes)?, plan, options)
}

fn check_slice_budget(w: u32, bounds: &[u32], options: &ImageOptions) -> Result<(), MediaError> {
    let mut remaining = MAX_PIXELS;
    for rows in bounds.windows(2) {
        let (width, height) = output_size(w, rows[1] - rows[0], options)?;
        remaining = remaining
            .checked_sub(u64::from(width) * u64::from(height))
            .ok_or(MediaError::Limit)?;
    }
    Ok(())
}

#[test]
fn parallel_slices_share_one_output_pixel_budget() {
    let opts = ImageOptions {
        max_width: Some(8000),
        ..Default::default()
    };
    assert!(check_slice_budget(4000, &[0, 3000], &opts).is_ok());
    assert!(matches!(
        check_slice_budget(4000, &[0, 3000, 6000, 9000, 12000], &opts),
        Err(MediaError::Limit)
    ));
    assert!(check_slice_budget(2500, &[0, 2500, 5000], &opts).is_ok());
    assert!(check_slice_budget(2500, &[0, 2500, 5001], &opts).is_err());
    let image = DynamicImage::new_luma8(2500, 5001);
    let plan = plan_split_from_cut_ratios(&[0.5]).unwrap();
    assert!(matches!(
        slice(&image, &plan, &opts),
        Err(MediaError::Limit)
    ));
}

pub(crate) fn slice(
    image: &DynamicImage,
    plan: &[Segment],
    options: &ImageOptions,
) -> Result<Vec<EncodedImage>, MediaError> {
    let (w, h) = image.dimensions();
    if plan.is_empty() || plan.len() > AUTO_SPLIT_MAX_SEGMENTS || plan.len() > h as usize {
        return Err(MediaError::Cuts);
    }
    let mut bounds = vec![0];
    for (i, s) in plan.iter().enumerate() {
        let b = s.bbox;
        let next = plan.get(i + 1).map_or(1., |s| s.bbox.y);
        if s.segment_index != i + 1
            || s.segment_count != plan.len()
            || b.x != 0.
            || b.w != 1.
            || !b.y.is_finite()
            || !b.h.is_finite()
            || (i == 0 && b.y != 0.)
            || next - b.y + f64::EPSILON < MANUAL_SPLIT_MIN_SEGMENT_RATIO
            || (b.y + b.h - next).abs() > 0.000101
        {
            return Err(MediaError::Cuts);
        }
        let bottom = (next * h as f64).round() as u32;
        bounds.push(bottom.clamp(bounds[i] + 1, h - (plan.len() - i - 1) as u32));
    }
    check_slice_budget(w, &bounds, options)?;
    bounds
        .par_windows(2)
        .map(|rows| {
            let crop = image
                .crop_imm(0, rows[0], w, rows[1] - rows[0])
                .into_rgba8();
            encode(crop, options)
        })
        .collect()
}
