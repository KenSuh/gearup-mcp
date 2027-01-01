use crate::{
    contract::Result,
    detect_placement_collisions, raster_size,
    render::{rasterize, KOREAN_FONTS},
    render_overlay_svg, validate_geometry, validate_placements_in_boundary, vectorize_raster,
    FloorPlanError::{Invalid, Limit},
    Placement, Sourced, Style,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use resvg::usvg;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

pub const MAX_REQUEST_BYTES: usize = 48 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RenderRequest {
    geometry: Value,
    #[serde(default)]
    placements: Vec<Placement>,
    style: Style,
    wall_height: Option<Sourced<f64>>,
    #[serde(default)]
    clearance_mm: f64,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    ValidateGeometry {
        geometry: Value,
    },
    CheckCollisions {
        geometry: Value,
        placements: Vec<Placement>,
    },
    VectorizeRaster {
        bytes_base64: String,
        #[serde(rename = "widthMm")]
        width_mm: Option<f64>,
        #[serde(rename = "depthMm")]
        depth_mm: Option<f64>,
    },
    RenderOverlaySvg(RenderRequest),
    RenderOverlayPng(RenderRequest),
}

fn cache_drawing_fonts(db: &mut usvg::fontdb::Database, family: &str) {
    use usvg::fontdb::{Family, Query, Source, Weight};
    let mut remaining = 128 * 1024 * 1024_u64;
    for weight in [500, 600, 700] {
        let query = Query {
            families: &[Family::Name(family)],
            weight: Weight(weight),
            ..Query::default()
        };
        let Some((Source::File(path), _)) = db.query(&query).and_then(|id| db.face_source(id))
        else {
            continue;
        };
        if !std::fs::metadata(&path).is_ok_and(|m| m.len() <= remaining) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        remaining = remaining.saturating_sub(bytes.len() as u64);
        let ids: Vec<_> = db
            .faces()
            .filter(|face| matches!(&face.source, Source::File(p) if *p == path))
            .map(|face| face.id)
            .collect();
        db.load_font_data(bytes);
        for id in ids {
            db.remove_face(id);
        }
    }
}

fn options() -> &'static usvg::Options<'static> {
    static OPTIONS: OnceLock<usvg::Options<'static>> = OnceLock::new();
    OPTIONS.get_or_init(|| {
        let mut opt = usvg::Options::default();
        opt.fontdb_mut().load_system_fonts();
        if let Some(family) = KOREAN_FONTS.iter().find(|name| {
            opt.fontdb
                .faces()
                .any(|face| face.families.iter().any(|(family, _)| family == **name))
        }) {
            opt.font_family = (*family).into();
            cache_drawing_fonts(opt.fontdb_mut(), family);
        }
        opt
    })
}

fn dispatch(input: &str) -> Result<Value> {
    if input.len() > MAX_REQUEST_BYTES {
        return Err(Limit);
    }
    let req: Request = serde_json::from_str(input)?;
    let png = matches!(req, Request::RenderOverlayPng(_));
    match req {
        Request::ValidateGeometry { geometry } => Ok(json!(validate_geometry(&geometry)?)),
        Request::CheckCollisions {
            geometry,
            placements,
        } => {
            let plan = validate_geometry(&geometry)?;
            Ok(json!({
                "collisions": detect_placement_collisions(&placements)?,
                "outside": validate_placements_in_boundary(&plan.geometry,&placements)?,
                "missing_footprints": placements.iter().filter(|p|p.footprint_mm.is_none()).map(Placement::key).collect::<Vec<_>>()
            }))
        }
        Request::VectorizeRaster {
            bytes_base64,
            width_mm,
            depth_mm,
        } => {
            let data = STANDARD
                .decode(bytes_base64)
                .map_err(|_| Invalid("base64"))?;
            // An image does not tell how large the room is, so without that size it stays in pixels.
            let (width, depth, unit) = match (width_mm, depth_mm) {
                (Some(width), Some(depth)) => (width, depth, "mm"),
                (None, None) => {
                    let (width, height) = raster_size(&data)?;
                    (width.into(), height.into(), "px")
                }
                _ => return Err(Invalid("widthMm and depthMm must be given together")),
            };
            Ok(json!({"svg":vectorize_raster(&data, width, depth)?,"unit":unit}))
        }
        Request::RenderOverlaySvg(q) | Request::RenderOverlayPng(q) => {
            let plan = validate_geometry(&q.geometry)?;
            let svg = render_overlay_svg(
                &plan,
                &q.placements,
                &q.style,
                q.wall_height.as_ref(),
                q.clearance_mm,
            )?;
            if png {
                let data = rasterize(&svg, &q.style, options)?;
                Ok(json!({"bytes_base64":STANDARD.encode(data)}))
            } else {
                Ok(json!({"svg":svg}))
            }
        }
    }
}
pub fn handle_json_request(input: &str) -> String {
    match dispatch(input) {
        Ok(v) => json!({"ok":true,"result":v}),
        Err(e) => json!({"ok":false,"error":e.to_string()}),
    }
    .to_string()
}
