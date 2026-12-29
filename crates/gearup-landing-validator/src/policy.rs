use crate::LandingValidatorError as Error;
use serde::Deserialize;

pub const MIB: usize = 1024 * 1024;
pub const UPLOAD_LIMIT_HTML: usize = 8 * MIB;
pub const UPLOAD_LIMIT_ZIP: usize = 48 * MIB;
pub const RELEASE_LIMIT: usize = 96 * MIB;
pub const FILE_LIMIT: usize = 256;
pub const CSS_LIMIT: usize = 6 * MIB;
pub const PUBLIC_HTML_LIMIT: usize = 7 * MIB;
pub const JS_LIMIT: usize = 4 * MIB;
pub const FONT_LIMIT: usize = 4 * MIB;
pub const JSON_LIMIT: usize = 4 * MIB;
pub const GLB_LIMIT: usize = 16 * MIB;
pub const IMAGE_LIMIT: usize = 4 * MIB;
pub const VIDEO_LIMIT: usize = 24 * MIB;
pub const NOTICE_LIMIT: usize = 256 * 1024;
pub const SCRIPT_COUNT_LIMIT: usize = 64;
pub const RUNTIME_ID: &str = "gearup-sandbox-v2";
pub const POLICY_VERSION: &str = "supplier-landing-v2";
pub const INDEX: &str = "index.html";
pub const POSTER: &str = "assets/poster.webp";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UploadKind {
    #[serde(alias = "HTML")]
    Html,
    #[serde(alias = "ZIP")]
    Zip,
}

impl UploadKind {
    pub fn limit(self) -> usize {
        match self {
            Self::Html => UPLOAD_LIMIT_HTML,
            Self::Zip => UPLOAD_LIMIT_ZIP,
        }
    }
}

pub fn safe_path(path: &str) -> bool {
    path.len() <= 180
        && path.split('/').count() <= 4
        && path.split(['/', '.']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}

pub(crate) fn resource(path: &str) -> Result<(&'static str, usize), Error> {
    let invalid = || Error::new("PACKAGE_PATH_OR_EXTENSION", path);
    if path == INDEX {
        return Ok(("text/html", MIB));
    }
    if !safe_path(path) || !path.starts_with("assets/") {
        return Err(invalid());
    }
    Ok(match path.rsplit_once('.').ok_or_else(invalid)?.1 {
        "css" => ("text/css", CSS_LIMIT),
        "js" => ("application/javascript", JS_LIMIT),
        "txt" => ("text/plain", NOTICE_LIMIT),
        "json" => ("application/json", JSON_LIMIT),
        "glb" => ("model/gltf-binary", GLB_LIMIT),
        "woff" => ("font/woff", FONT_LIMIT),
        "woff2" => ("font/woff2", FONT_LIMIT),
        "ttf" => ("font/ttf", FONT_LIMIT),
        "webp" => ("image/webp", IMAGE_LIMIT),
        "jpg" | "jpeg" => ("image/jpeg", IMAGE_LIMIT),
        "png" => ("image/png", IMAGE_LIMIT),
        "mp4" => ("video/mp4", VIDEO_LIMIT),
        "webm" => ("video/webm", VIDEO_LIMIT),
        _ => return Err(invalid()),
    })
}

pub fn entry_limit(path: &str) -> Result<usize, Error> {
    Ok(resource(path)?.1)
}

pub fn check_font(data: &[u8], mime: &str, path: &str) -> Result<(), Error> {
    let ok = (12..=FONT_LIMIT).contains(&data.len())
        && match mime {
            "font/ttf" => {
                let tables = u16::from_be_bytes([data[4], data[5]]) as usize;
                data[..4] == [0, 1, 0, 0] && tables != 0 && data.len() >= 12 + 16 * tables
            }
            "font/woff" | "font/woff2" => {
                let (size, magic) = if mime == "font/woff2" {
                    (48, b"wOF2")
                } else {
                    (44, b"wOFF")
                };
                data.len() >= size
                    && data.starts_with(magic)
                    && data[8..12] == (data.len() as u32).to_be_bytes()
            }
            _ => false,
        };
    if ok {
        Ok(())
    } else {
        Err(Error::new("FONT_FORMAT", path))
    }
}

pub(crate) fn text<'a>(data: &'a [u8], path: &str) -> Result<&'a str, Error> {
    std::str::from_utf8(data)
        .ok()
        .filter(|s| !s.contains('\0'))
        .ok_or_else(|| Error::new("INVALID_TEXT", path))
}

pub(crate) fn check_image(
    bytes: &[u8],
    mime: &str,
    path: &str,
    pixels: &mut u64,
) -> Result<(), Error> {
    use image::{ImageDecoder, ImageFormat, ImageReader, Limits};
    let invalid = || Error::new("IMAGE_FORMAT", path);
    let format = match mime {
        "image/jpeg" => ImageFormat::Jpeg,
        "image/webp" => ImageFormat::WebP,
        "image/png" => ImageFormat::Png,
        _ => return Err(invalid()),
    };
    if bytes.len() > IMAGE_LIMIT || image::guess_format(bytes).ok() != Some(format) {
        return Err(Error::new("IMAGE_MIME", path));
    }
    let source = std::io::Cursor::new(bytes);
    let mut limits = Limits::default();
    limits.max_alloc = Some(128 * MIB as u64);
    limits.max_image_width = Some(16384);
    limits.max_image_height = Some(16384);
    let decoder: Box<dyn ImageDecoder + '_> = match format {
        ImageFormat::Png => {
            let png = image::codecs::png::PngDecoder::with_limits(source, limits)
                .map_err(|_| invalid())?;
            if png.is_apng().map_err(|_| invalid())? {
                return Err(invalid());
            }
            Box::new(png)
        }
        ImageFormat::WebP => {
            let mut webp = image::codecs::webp::WebPDecoder::new(source).map_err(|_| invalid())?;
            if webp.has_animation() {
                return Err(invalid());
            }
            webp.set_limits(limits).map_err(|_| invalid())?;
            Box::new(webp)
        }
        _ => {
            let mut reader = ImageReader::with_format(source, format);
            reader.limits(limits);
            Box::new(reader.into_decoder().map_err(|_| invalid())?)
        }
    };
    let (w, h) = decoder.dimensions();
    let count = u64::from(w) * u64::from(h);
    if count == 0 || count > 16_000_000 {
        return Err(invalid());
    }
    *pixels += count;
    if *pixels > 64_000_000 {
        return Err(Error::new("PACKAGE_PIXEL_LIMIT", path));
    }
    image::DynamicImage::from_decoder(decoder).map_err(|_| Error::new("IMAGE_DECODE", path))?;
    Ok(())
}
