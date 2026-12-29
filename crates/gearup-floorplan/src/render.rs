use crate::{
    contract::{mm, validate_units, Result},
    BaseObject,
    FloorPlanError::{Invalid, Limit, Render},
    FloorPlanStyleId, Placement, Point, SourceKind, Sourced, Style, Usage, ValidatedGeometry,
};
use resvg::{tiny_skia, usvg, usvg::fontdb};
use std::{collections::HashMap, fmt::Write};
struct Paint {
    paper: &'static str,
    floor: &'static str,
    outline: &'static str,
    outline_width: f64,
    zone_stroke: &'static str,
    text: &'static str,
    passage_fill: &'static str,
    passage_stroke: &'static str,
    wall: &'static str,
    door: &'static str,
    window_stroke: &'static str,
    dimension: &'static str,
    footprint_fill: &'static str,
    footprint_opacity: f64,
    footprint_stroke: &'static str,
    marker_card: &'static str,
    marker_ink: &'static str,
    outsource_stroke: &'static str,
    annotation_text: &'static str,
    label_weight: f64,
    zone_opacity: f64,
    zone_stroke_width: f64,
    door_width: f64,
    dimension_width: f64,
}
fn paint(id: FloorPlanStyleId) -> Paint {
    use FloorPlanStyleId::*;
    match id {
        ColorZoned => Paint {
            paper: "#ffffff",
            floor: "#fafaf9",
            outline: "#0a0e0c",
            outline_width: 3.,
            zone_stroke: "#334155",
            text: "#0a0e0c",
            passage_fill: "#fff3c4",
            passage_stroke: "#b45309",
            wall: "#1f2937",
            door: "#0a0e0c",
            window_stroke: "#0369a1",
            dimension: "#334155",
            footprint_fill: "#22c55e",
            footprint_opacity: 0.2,
            footprint_stroke: "#166534",
            marker_card: "#ffffff",
            marker_ink: "#0a0e0c",
            outsource_stroke: "#475569",
            annotation_text: "#0c4a6e",
            label_weight: 700.,
            zone_opacity: 1.,
            zone_stroke_width: 1.2,
            door_width: 1.4,
            dimension_width: 0.9,
        },
        ClassicDrafting => Paint {
            paper: "#fbf8ef",
            floor: "#fbf8ef",
            outline: "#111111",
            outline_width: 4.2,
            zone_stroke: "#111111",
            text: "#111111",
            passage_fill: "#fbf8ef",
            passage_stroke: "#111111",
            wall: "#111111",
            door: "#111111",
            window_stroke: "#111111",
            dimension: "#111111",
            footprint_fill: "#fbf8ef",
            footprint_opacity: 1.,
            footprint_stroke: "#111111",
            marker_card: "#fbf8ef",
            marker_ink: "#111111",
            outsource_stroke: "#111111",
            annotation_text: "#111111",
            label_weight: 600.,
            zone_opacity: 1.,
            zone_stroke_width: 1.1,
            door_width: 1.2,
            dimension_width: 0.8,
        },
        CleanVector => Paint {
            paper: "#ffffff",
            floor: "#ffffff",
            outline: "#1f2937",
            outline_width: 1.4,
            zone_stroke: "#6b7280",
            text: "#111827",
            passage_fill: "#ffffff",
            passage_stroke: "#9ca3af",
            wall: "#374151",
            door: "#1f2937",
            window_stroke: "#374151",
            dimension: "#6b7280",
            footprint_fill: "#ffffff",
            footprint_opacity: 1.,
            footprint_stroke: "#374151",
            marker_card: "#ffffff",
            marker_ink: "#111827",
            outsource_stroke: "#6b7280",
            annotation_text: "#374151",
            label_weight: 500.,
            zone_opacity: 1.,
            zone_stroke_width: 0.5,
            door_width: 0.6,
            dimension_width: 0.45,
        },
        Schematic => Paint {
            paper: "#f8fafc",
            floor: "#f1f5f9",
            outline: "#374151",
            outline_width: 1.8,
            zone_stroke: "#475569",
            text: "#1e293b",
            passage_fill: "#f8fafc",
            passage_stroke: "#fdba74",
            wall: "#374151",
            door: "#ea580c",
            window_stroke: "#ea580c",
            dimension: "#64748b",
            footprint_fill: "#f97316",
            footprint_opacity: 0.18,
            footprint_stroke: "#c2410c",
            marker_card: "#ffffff",
            marker_ink: "#1e293b",
            outsource_stroke: "#64748b",
            annotation_text: "#334155",
            label_weight: 700.,
            zone_opacity: 0.85,
            zone_stroke_width: 0.9,
            door_width: 2.,
            dimension_width: 0.8,
        },
        Blueprint => Paint {
            paper: "#102a43",
            floor: "#123355",
            outline: "#f0f8ff",
            outline_width: 2.4,
            zone_stroke: "#dbeafe",
            text: "#ffffff",
            passage_fill: "#123355",
            passage_stroke: "#dbeafe",
            wall: "#f0f8ff",
            door: "#f0f8ff",
            window_stroke: "#f0f8ff",
            dimension: "#bfdbfe",
            footprint_fill: "#ff5a36",
            footprint_opacity: 0.28,
            footprint_stroke: "#ff5a36",
            marker_card: "#0b2036",
            marker_ink: "#ffffff",
            outsource_stroke: "#dbeafe",
            annotation_text: "#e0f0ff",
            label_weight: 600.,
            zone_opacity: 0.55,
            zone_stroke_width: 0.8,
            door_width: 1.1,
            dimension_width: 0.8,
        },
        DarkTechnical => Paint {
            paper: "#151a1e",
            floor: "#1a2127",
            outline: "#22d3ee",
            outline_width: 2.2,
            zone_stroke: "#0e9fb8",
            text: "#e6f7fb",
            passage_fill: "#1a2127",
            passage_stroke: "#f5b942",
            wall: "#22d3ee",
            door: "#f5b942",
            window_stroke: "#22d3ee",
            dimension: "#f5b942",
            footprint_fill: "#f5b942",
            footprint_opacity: 0.22,
            footprint_stroke: "#f5b942",
            marker_card: "#10161a",
            marker_ink: "#e6f7fb",
            outsource_stroke: "#0e9fb8",
            annotation_text: "#f8d27a",
            label_weight: 600.,
            zone_opacity: 0.8,
            zone_stroke_width: 0.9,
            door_width: 1.2,
            dimension_width: 0.8,
        },
        Isometric3d => Paint {
            paper: "#f8fafc",
            floor: "#eef2f7",
            outline: "#334155",
            outline_width: 1.6,
            zone_stroke: "#475569",
            text: "#0f172a",
            passage_fill: "#fff3c4",
            passage_stroke: "#b45309",
            wall: "#475569",
            door: "#0f172a",
            window_stroke: "#0369a1",
            dimension: "#334155",
            footprint_fill: "#22c55e",
            footprint_opacity: 0.22,
            footprint_stroke: "#166534",
            marker_card: "#ffffff",
            marker_ink: "#0f172a",
            outsource_stroke: "#475569",
            annotation_text: "#0c4a6e",
            label_weight: 700.,
            zone_opacity: 1.,
            zone_stroke_width: 1.,
            door_width: 1.2,
            dimension_width: 0.9,
        },
    }
}

fn zone_color(style: FloorPlanStyleId, usage: Usage, token: Option<&str>) -> &str {
    use FloorPlanStyleId::*;
    match style {
        ClassicDrafting => "#fbf8ef",
        CleanVector => "#ffffff",
        Schematic => "#e2e8f0",
        Blueprint => "#16406b",
        DarkTechnical => "#1f2b33",
        ColorZoned | Isometric3d => token
            .filter(|s| {
                s.len() == 7
                    && s.starts_with('#')
                    && s.bytes().skip(1).all(|c| c.is_ascii_hexdigit())
            })
            .unwrap_or(
                [
                    "#cfe2ff", "#ffd5d5", "#ffe1c4", "#d2f4dc", "#e8f6c9", "#ffdcc4", "#e1e4ea",
                    "#fff1b3", "#d4effa", "#ececea",
                ][usage as usize],
            ),
    }
}

fn escape(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}'))
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
const MAX_TEXT_CHARS: usize = 10_000;
const MAX_OTHER_SCRIPT_LETTERS: usize = 4096;
const MAX_FALLBACK_CHARS: usize = 256;
const MAX_PROJECTED_PX: f64 = 16384.;
pub(crate) const KOREAN_FONTS: &[&str] = &[
    "Pretendard",
    "Apple SD Gothic Neo",
    "Noto Sans CJK KR",
    "Noto Sans KR",
    "NanumGothic",
    "Malgun Gothic",
];

fn bounds(points: impl Iterator<Item = Point>) -> [f64; 4] {
    points.fold(
        [
            f64::INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NEG_INFINITY,
        ],
        |[a, b, c, d], [x, y]| [a.min(x), b.min(y), c.max(x), d.max(y)],
    )
}

fn projection([x, y]: Point, z: f64, iso: bool) -> Point {
    if iso {
        [(x - y) * 3f64.sqrt() / 2., (x + y) * 0.5 - z]
    } else {
        [x, y]
    }
}
pub fn render_overlay_svg(
    plan: &ValidatedGeometry,
    units: &[Placement],
    style: &Style,
    height: Option<&Sourced<f64>>,
    clearance_mm: f64,
) -> Result<String> {
    validate_units(units)?;
    if !mm(clearance_mm) || style.version != 2 {
        return Err(Invalid("clearance or style version"));
    }
    let iso = style.id == FloorPlanStyleId::Isometric3d;
    let z = if iso {
        height
            .filter(|s| s.unit == "mm" && s.source_kind != SourceKind::Missing)
            .and_then(|s| s.value)
            .filter(|v| mm(*v) && *v > 0.)
            .ok_or(Invalid("wall height"))?
    } else {
        0.
    };
    let g = &plan.geometry;
    let ring = &g.boundary.polygon_mm;
    let [x0, y0, x1, y1] = bounds(ring.iter().copied());
    if x1 - x0 < 10. || y1 - y0 < 10. {
        return Err(Invalid("boundary below 10 mm"));
    }
    let [left, top, right, bottom] = bounds(ring.iter().map(|p| projection(*p, 0., iso)));
    let w = right - left;
    let h = bottom - top + z;
    if w < 0.001 || h < 0.001 {
        return Err(Invalid("empty boundary"));
    }
    let k = (1312. / w).min(840. / h);
    let project = |p: Point| {
        let [x, y] = projection(p, 0., iso);
        [
            700. + (x - left - w / 2.) * k,
            488. + (y - top + z - h / 2.) * k,
        ]
    };
    let xy = |p: Point| {
        let projected = project(p);
        if projected.iter().all(|n| n.abs() <= MAX_PROJECTED_PX) {
            Ok(projected)
        } else {
            Err(Limit)
        }
    };
    let points = |ps: &[Point]| -> Result<String> {
        let mut s = String::new();
        for &p in ps {
            let [x, y] = xy(p)?;
            write!(s, "{x:.3},{y:.3} ").unwrap();
        }
        Ok(s)
    };
    let mut remaining = MAX_TEXT_CHARS;
    let mut label = |out: &mut String, [x, y]: Point, text: &str, ink: &str| -> Result<()> {
        remaining = remaining
            .checked_sub(text.chars().take(remaining + 1).count())
            .ok_or(Limit)?;
        write!(out,r#"<text x="{x:.3}" y="{y:.3}" fill="{ink}" text-anchor="middle" dominant-baseline="central">{}</text>"#,escape(text)).unwrap();
        Ok(())
    };
    let p = paint(style.id);
    let id = serde_json::to_string(&style.id)?;
    let canvas = 1000 + units.len().div_ceil(6) * 32;
    let mut out = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="1400" height="{canvas}" viewBox="0 0 1400 {canvas}" data-style={id} font-family="{}, Arial, sans-serif" font-size="16" font-weight="{}"><rect width="100%" height="100%" fill="{}"/><polygon data-kind="boundary" points="{}" fill="{}" stroke="{}" stroke-width="{}"/>"#,
        KOREAN_FONTS.join(", "),
        p.label_weight,
        p.paper,
        points(ring)?,
        p.floor,
        p.outline,
        p.outline_width
    );
    label(&mut out, [700., 30.], &g.floor_label, p.text)?;
    if matches!(
        style.id,
        FloorPlanStyleId::Blueprint | FloorPlanStyleId::DarkTechnical
    ) {
        write!(
            out,
            r#"<g opacity="0.12" stroke="{}" stroke-width="0.7">"#,
            p.outline
        )
        .unwrap();
        for x in (40..1380).step_by(40) {
            write!(out, r#"<path d="M{x} 60v860"/>"#).unwrap();
        }
        for y in (60..920).step_by(40) {
            write!(out, r#"<path d="M40 {y}h1320"/>"#).unwrap();
        }
        out.push_str("</g>");
    }
    let faces = |out: &mut String, path: &[Point], fill: &str| -> Result<()> {
        for pair in path.windows(2) {
            let [a, b] = xy(pair[0])?;
            let [c, d] = xy(pair[1])?;
            let dy = z * k;
            write!(out,r##"<path d="M{a} {b}L{c} {d}v-{}L{a} {}Z" fill="{fill}" fill-opacity="0.45" stroke="#1e293b"/>"##,dy,b-dy).unwrap();
        }
        Ok(())
    };
    if iso {
        faces(&mut out, ring, "#cbd5e1")?;
    }
    use BaseObject::*;
    for obj in &g.objects {
        let (poly, fill, stroke, name, opacity) = match obj {
            Zone {
                polygon_mm,
                label,
                usage,
                color_token,
                ..
            } => (
                polygon_mm,
                zone_color(style.id, *usage, color_token.as_deref()),
                p.zone_stroke,
                label.as_str(),
                p.zone_opacity,
            ),
            OutsourceZone {
                polygon_mm, label, ..
            } => (polygon_mm, "none", p.outsource_stroke, label.as_str(), 1.),
            Passage { polygon_mm, .. } => (polygon_mm, p.passage_fill, p.passage_stroke, "", 1.),
            _ => continue,
        };
        let dash = if matches!(obj, OutsourceZone { .. }) {
            "6 4"
        } else {
            "none"
        };
        write!(out,r#"<polygon points="{}" fill="{fill}" fill-opacity="{opacity}" stroke="{stroke}" stroke-dasharray="{dash}" stroke-width="{}"/>"#,points(poly)?,p.zone_stroke_width).unwrap();
        if let Passage {
            centerline_mm: Some(line),
            ..
        } = obj
        {
            write!(
                out,
                r#"<polyline points="{}" fill="none" stroke="{stroke}" stroke-dasharray="5 4"/>"#,
                points(line)?
            )
            .unwrap();
        }
        let [a, b, c, d] = bounds(poly.iter().copied().map(project));
        if !name.is_empty() {
            label(&mut out, [(a + c) / 2., (b + d) / 2.], name, p.text)?;
        }
    }
    for obj in &g.objects {
        match obj {
            Wall {
                polyline_mm,
                thickness_mm,
                ..
            } => {
                if iso {
                    faces(&mut out, polyline_mm, "#b6c2d1")?;
                }
                let width = if style.id == FloorPlanStyleId::Schematic {
                    1.6
                } else {
                    thickness_mm.map_or(3., |v| (v * k).max(1.))
                };
                if width > MAX_PROJECTED_PX {
                    return Err(Limit);
                }
                write!(
                    out,
                    r#"<polyline points="{}" stroke="{}" stroke-width="{width}" fill="none"/>"#,
                    points(polyline_mm)?,
                    p.wall
                )
                .unwrap();
            }
            Door {
                anchor_mm,
                leaf_width_mm,
                hinge_mm,
                swing_angle_deg,
                ..
            } => {
                let hinge = hinge_mm.unwrap_or(*anchor_mm);
                let len = leaf_width_mm.unwrap_or(900.);
                let angle = swing_angle_deg.unwrap_or(90.).rem_euclid(360.).to_radians();
                let arc: Vec<_> = (0..=16)
                    .map(|i| {
                        let (s, c) = (angle * i as f64 / 16.).sin_cos();
                        [hinge[0] + len * c, hinge[1] - len * s]
                    })
                    .collect();
                write!(
                    out,
                    r#"<polyline points="{}{}" fill="none" stroke="{}" stroke-width="{}"/>"#,
                    points(&arc)?,
                    points(&[hinge])?,
                    p.door,
                    p.door_width
                )
                .unwrap();
            }
            Window {
                anchor_mm: [x, y],
                width_mm,
                ..
            } => {
                let half = width_mm.unwrap_or(1200.) / 2.;
                write!(
                    out,
                    r#"<polyline points="{}" stroke="{}" stroke-width="5"/>"#,
                    points(&[[x - half, *y], [x + half, *y]])?,
                    p.window_stroke
                )
                .unwrap();
            }
            Dimension {
                anchor_points_mm: pts,
                value_mm,
                ..
            } => {
                write!(
                    out,
                    r#"<polyline points="{}" stroke="{}" stroke-width="{}"/>"#,
                    points(pts)?,
                    p.dimension,
                    p.dimension_width
                )
                .unwrap();
                let [x, y] = xy(pts[0])?;
                let [u, v] = xy(pts[1])?;
                if let Some(n) = value_mm {
                    label(
                        &mut out,
                        [(x + u) / 2., (y + v) / 2. - 12.],
                        &format!("{n} mm"),
                        p.dimension,
                    )?;
                }
            }
            Annotation { point_mm, text, .. } => {
                label(&mut out, xy(*point_mm)?, text, p.annotation_text)?;
            }
            _ => {}
        }
    }
    out.push_str(r#"<g id="equipment">"#);
    for (i, u) in units.iter().enumerate() {
        let [x, y] = xy([u.x_mm, u.y_mm])?;
        if u.selection_id.len() > MAX_TEXT_CHARS {
            return Err(Limit);
        }
        if u.footprint_mm.is_some() {
            if clearance_mm > 0. {
                write!(out,r#"<polygon class="clearance" points="{}" stroke="{}" stroke-dasharray="6 4" fill="none"/>"#,points(&u.corners(clearance_mm))?,p.footprint_stroke).unwrap();
            }
            write!(out,r#"<polygon data-placement-key="{}" points="{}" fill="{}" fill-opacity="{}" stroke="{}" stroke-width="2"/>"#,u.key(),points(&u.corners(0.))?,p.footprint_fill,p.footprint_opacity,p.footprint_stroke).unwrap();
        }
        write!(
            out,
            r#"<circle cx="{x}" cy="{y}" r="17" fill="{}" stroke="{}"/>"#,
            p.marker_card, p.footprint_stroke
        )
        .unwrap();
        label(&mut out, [x, y], &(i + 1).to_string(), p.marker_ink)?;
    }
    out.push_str(r#"</g><g id="legend">"#);
    for (i, u) in units.iter().enumerate() {
        label(
            &mut out,
            [115. + (i % 6) as f64 * 232., 996. + (i / 6) as f64 * 32.],
            &format!("{}   {}", i + 1, u.key()),
            p.text,
        )?;
    }
    let mm = 10f64.powf((240. / k).log10().floor());
    let length = mm * k;
    write!(out,r#"</g><g id="scale-bar"><path d="M48 952v8h{length}v-8" stroke="{}" stroke-width="2" fill="none"/>"#,p.text).unwrap();
    label(
        &mut out,
        [48. + length / 2., 940.],
        &format!("{mm} mm"),
        p.text,
    )?;
    out.push_str("</g></svg>");
    Ok(out)
}

pub fn render_overlay_png(
    plan: &ValidatedGeometry,
    units: &[Placement],
    style: &Style,
    height: Option<&Sourced<f64>>,
    clearance_mm: f64,
    options: &usvg::Options<'_>,
) -> Result<Vec<u8>> {
    let svg = render_overlay_svg(plan, units, style, height, clearance_mm)?;
    rasterize(&svg, style, || options)
}

fn hangul(c: char) -> bool {
    matches!(c, '\u{ac00}'..='\u{d7a3}' | '\u{1100}'..='\u{11ff}' | '\u{3130}'..='\u{318f}')
}

// UAX #15: each leading consonant has 21 vowels and 28 possible final states.
fn compose_hangul_jamo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let mut code = c as u32;
        if (0x1100..=0x1112).contains(&code) {
            if let Some(v) = chars.next_if(|v| ('\u{1161}'..='\u{1175}').contains(v)) {
                code = 0xac00 + ((code - 0x1100) * 21 + (v as u32 - 0x1161)) * 28;
            }
        }
        if (0xac00..=0xd7a3).contains(&code) && (code - 0xac00).is_multiple_of(28) {
            if let Some(t) = chars.next_if(|t| ('\u{11a8}'..='\u{11c2}').contains(t)) {
                code += t as u32 - 0x11a7;
            }
        }
        out.push(char::from_u32(code).expect("original scalar or modern Hangul syllable"));
    }
    out
}

fn remove_supported(missing: &mut HashMap<char, usize>, db: &fontdb::Database, id: fontdb::ID) {
    db.with_face_data(id, |bytes, index| {
        if let Ok(face) = ttf_parser::Face::parse(bytes, index) {
            missing.retain(|&c, _| face.glyph_index(c).is_none());
        }
    });
}

fn primary_face(style: &Style, db: &fontdb::Database) -> Option<fontdb::ID> {
    use fontdb::{Family, Query, Weight};
    let mut families: Vec<_> = KOREAN_FONTS.iter().map(|name| Family::Name(name)).collect();
    families.extend([Family::Name("Arial"), Family::SansSerif, Family::Serif]);
    db.query(&Query {
        families: &families,
        weight: Weight(paint(style.id).label_weight as u16),
        ..Query::default()
    })
}

fn check_label_fonts(
    mut missing: HashMap<char, usize>,
    primary: Option<fontdb::ID>,
    db: &fontdb::Database,
) -> Result<()> {
    if let Some(id) = primary.filter(|_| !missing.is_empty()) {
        remove_supported(&mut missing, db, id);
    }
    if missing.values().sum::<usize>() > MAX_FALLBACK_CHARS {
        return Err(Limit);
    }
    missing.retain(|&c, _| hangul(c));
    for face in db.faces() {
        if missing.is_empty() {
            break;
        }
        if Some(face.id) != primary {
            remove_supported(&mut missing, db, face.id);
        }
    }
    if db.is_empty() || !missing.is_empty() {
        return Err(Render);
    }
    Ok(())
}

fn cached_primary<'a>(
    options: &'a usvg::Options<'_>,
    primary: fontdb::ID,
) -> Option<usvg::Options<'a>> {
    let mut face = options.fontdb.face(primary)?.clone();
    let fontdb::Source::File(path) = &face.source else {
        return None;
    };
    if std::fs::metadata(path).ok()?.len() > 128 * 1024 * 1024 {
        return None;
    }
    face.source = fontdb::Source::Binary(std::sync::Arc::new(std::fs::read(path).ok()?));
    let mut db = options.fontdb.clone();
    let cached = std::sync::Arc::make_mut(&mut db).push_face_info(face);
    let resolver = &options.font_resolver;
    Some(usvg::Options {
        fontdb: db,
        font_resolver: usvg::FontResolver {
            select_font: Box::new(move |font, db| {
                (resolver.select_font)(font, db).map(|id| if id == primary { cached } else { id })
            }),
            select_fallback: Box::new(|c, ids, db| (resolver.select_fallback)(c, ids, db)),
        },
        dpi: options.dpi,
        font_family: options.font_family.clone(),
        font_size: options.font_size,
        languages: options.languages.clone(),
        shape_rendering: options.shape_rendering,
        text_rendering: options.text_rendering,
        style_sheet: options.style_sheet.clone(),
        ..usvg::Options::default()
    })
}

pub(crate) fn rasterize<'a, 'b: 'a>(
    svg: &str,
    style: &Style,
    load_options: impl FnOnce() -> &'a usvg::Options<'b>,
) -> Result<Vec<u8>> {
    let composed = svg
        .contains(|c| ('\u{1100}'..='\u{11ff}').contains(&c))
        .then(|| compose_hangul_jamo(svg));
    let svg = composed.as_deref().unwrap_or(svg);
    let mut counts = HashMap::new();
    let mut other_letters = 0;
    for c in svg.chars().filter(|c| !c.is_ascii() && !c.is_whitespace()) {
        if !hangul(c) && c.is_alphabetic() {
            other_letters += 1;
            if other_letters > MAX_OTHER_SCRIPT_LETTERS {
                return Err(Limit);
            }
        }
        *counts.entry(c).or_insert(0) += 1;
    }
    let options = load_options();
    let primary = primary_face(style, &options.fontdb);
    check_label_fonts(counts, primary, &options.fontdb)?;
    let cached = primary.and_then(|id| cached_primary(options, id));
    let options = cached.as_ref().unwrap_or(options);
    let tree = usvg::Tree::from_str(svg, options).map_err(|_| Render)?;
    let size = tree.size().to_int_size();
    let mut pixmap = tiny_skia::Pixmap::new(size.width(), size.height()).ok_or(Render)?;
    resvg::render(
        &tree,
        tiny_skia::Transform::identity(),
        &mut pixmap.as_mut(),
    );
    pixmap.encode_png().map_err(|_| Render)
}
