use crate::{
    cutter::{decode, encode, EncodedImage, ImageOptions, OutputFormat},
    MediaError,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crop {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

pub fn optimize_photo(
    bytes: &[u8],
    crop: Option<Crop>,
    options: &ImageOptions,
) -> Result<EncodedImage, MediaError> {
    let mut image = decode(bytes)?;
    if let Some(c) = crop {
        if c.width == 0
            || c.height == 0
            || c.width > image.width().saturating_sub(c.x)
            || c.height > image.height().saturating_sub(c.y)
        {
            return Err(MediaError::Crop);
        }
        image = image.crop_imm(c.x, c.y, c.width, c.height);
    }
    encode(image.into_rgba8(), options)
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SealOptions {
    pub threshold: u8,
    pub feather: u8,
    pub padding: u32,
    pub dominant: Option<[u8; 3]>,
    pub format: OutputFormat,
}
impl Default for SealOptions {
    fn default() -> Self {
        Self {
            threshold: 238,
            feather: 0,
            padding: 2,
            dominant: None,
            format: OutputFormat::Png,
        }
    }
}

pub fn extract_seal(bytes: &[u8], options: &SealOptions) -> Result<EncodedImage, MediaError> {
    let mut image = decode(bytes)?.into_rgba8();
    let (w, h) = image.dimensions();
    let (mut left, mut top, mut right, mut bottom) = (w, h, 0, 0);
    for (x, y, pixel) in image.enumerate_pixels_mut() {
        let [r, g, b, a] = pixel.0;
        let chroma = options.dominant.is_some_and(|color| {
            let distance: i32 = [r, g, b]
                .into_iter()
                .zip(color)
                .map(|(a, b)| i32::from(a.abs_diff(b)).pow(2))
                .sum();
            u16::from(r) + u16::from(g) + u16::from(b) >= 330 && distance <= 48 * 48
        });
        let delta = options.threshold.saturating_sub(r.min(g).min(b));
        if chroma || delta == 0 {
            pixel[3] = 0;
        } else if delta < options.feather {
            pixel[3] = (u16::from(a) * u16::from(delta) / u16::from(options.feather)) as u8;
        }
        if pixel[3] > 0 {
            left = left.min(x);
            top = top.min(y);
            right = right.max(x + 1);
            bottom = bottom.max(y + 1);
        }
    }
    if left == w {
        return Err(MediaError::EmptySeal);
    }
    left = left.saturating_sub(options.padding);
    top = top.saturating_sub(options.padding);
    right = right.saturating_add(options.padding).min(w);
    bottom = bottom.saturating_add(options.padding).min(h);
    let trimmed =
        image::imageops::crop_imm(&image, left, top, right - left, bottom - top).to_image();
    encode(
        trimmed,
        &ImageOptions {
            format: options.format,
            ..Default::default()
        },
    )
}
