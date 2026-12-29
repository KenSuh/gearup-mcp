use crate::FloorPlanError::{self, Invalid};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub type Point = [f64; 2];
pub(crate) type Result<T> = std::result::Result<T, FloorPlanError>;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FloorPlanStyleId {
    ColorZoned,
    ClassicDrafting,
    CleanVector,
    Schematic,
    Blueprint,
    DarkTechnical,
    #[serde(rename = "isometric_3d")]
    Isometric3d,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Style {
    pub id: FloorPlanStyleId,
    pub version: u32,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Measured,
    DrawingExtracted,
    Estimated,
    Missing,
}

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(
    rename_all = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>")
)]
pub struct Sourced<T> {
    #[serde(deserialize_with = "nullable")]
    pub value: Option<T>,
    pub unit: String,
    pub source_kind: SourceKind,
    #[serde(deserialize_with = "nullable")]
    pub source_ref: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Attributes {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub floor_load_ton_per_sqm: Option<Sourced<f64>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub exhaust_duct: Option<Sourced<bool>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub dust_hood: Option<Sourced<bool>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pallet_cells: Option<Sourced<f64>>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Usage {
    Production,
    Welding,
    Grinding,
    Inspection,
    InspectionWaiting,
    Shipping,
    MachineRoom,
    Office,
    Toilet,
    Other,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Axis {
    X,
    Y,
    Free,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Boundary {
    pub logical_id: String,
    pub polygon_mm: Vec<Point>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum BaseObject {
    Wall {
        logical_id: String,
        polyline_mm: Vec<Point>,
        #[serde(deserialize_with = "nullable")]
        thickness_mm: Option<f64>,
    },
    Door {
        logical_id: String,
        anchor_mm: Point,
        #[serde(deserialize_with = "nullable")]
        leaf_width_mm: Option<f64>,
        #[serde(deserialize_with = "nullable")]
        hinge_mm: Option<Point>,
        #[serde(deserialize_with = "nullable")]
        swing_angle_deg: Option<f64>,
        #[serde(deserialize_with = "nullable")]
        opens_to: Option<String>,
    },
    Window {
        logical_id: String,
        anchor_mm: Point,
        #[serde(deserialize_with = "nullable")]
        width_mm: Option<f64>,
    },
    Zone {
        logical_id: String,
        polygon_mm: Vec<Point>,
        label: String,
        usage: Usage,
        #[serde(deserialize_with = "nullable")]
        color_token: Option<String>,
        #[serde(deserialize_with = "nullable")]
        description: Option<String>,
        attributes: Box<Attributes>,
    },
    OutsourceZone {
        logical_id: String,
        polygon_mm: Vec<Point>,
        label: String,
        description: String,
    },
    Passage {
        logical_id: String,
        polygon_mm: Vec<Point>,
        #[serde(deserialize_with = "nullable")]
        centerline_mm: Option<Vec<Point>>,
        #[serde(deserialize_with = "nullable")]
        measured_width_mm: Option<Sourced<f64>>,
        #[serde(deserialize_with = "nullable")]
        role: Option<String>,
        linked_door_ids: Vec<String>,
    },
    Dimension {
        logical_id: String,
        target_ids: Vec<String>,
        anchor_points_mm: [Point; 2],
        axis: Axis,
        #[serde(deserialize_with = "nullable")]
        value_mm: Option<f64>,
        source_kind: SourceKind,
        #[serde(deserialize_with = "nullable")]
        source_ref: Option<String>,
    },
    Annotation {
        logical_id: String,
        point_mm: Point,
        text: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BaseGeometryV2 {
    pub(crate) schema_version: u8,
    pub(crate) floor_level: String,
    pub(crate) floor_label: String,
    pub(crate) unit: String,
    pub(crate) boundary: Boundary,
    pub(crate) objects: Vec<BaseObject>,
}
#[derive(Debug, Serialize)]
pub struct ValidatedGeometry {
    pub geometry: BaseGeometryV2,
    pub geometry_sha256: String,
}

pub(crate) fn mm(x: f64) -> bool {
    (0.0..=1_000_000.0).contains(&x)
}
fn point(p: &Point) -> bool {
    p.iter().copied().all(mm)
}
fn line(p: &[Point]) -> bool {
    (2..=256).contains(&p.len()) && p.iter().all(point)
}
fn polygon(p: &mut Vec<Point>) -> bool {
    if p.len() < 4 || !line(p) {
        return false;
    }
    if p.first() != p.last() && p.len() < 256 {
        p.push(p[0])
    }
    true
}
fn trim(s: &mut String, max: usize) -> bool {
    *s = s.trim().to_owned();
    !s.is_empty() && s.encode_utf16().count() <= max
}
fn sourced<T>(s: &Option<Sourced<T>>) -> bool {
    s.as_ref().is_none_or(|v| !v.unit.is_empty())
}
impl BaseObject {
    fn normalize(&mut self) -> bool {
        use BaseObject::*;
        match self {
            Wall {
                logical_id,
                polyline_mm,
                thickness_mm,
            } => trim(logical_id, 64) && line(polyline_mm) && thickness_mm.is_none_or(mm),
            Door {
                logical_id,
                anchor_mm,
                leaf_width_mm,
                hinge_mm,
                ..
            } => {
                trim(logical_id, 64)
                    && point(anchor_mm)
                    && leaf_width_mm.is_none_or(mm)
                    && hinge_mm.as_ref().is_none_or(point)
            }
            Window {
                logical_id,
                anchor_mm,
                width_mm,
            } => trim(logical_id, 64) && point(anchor_mm) && width_mm.is_none_or(mm),
            Zone {
                logical_id,
                polygon_mm,
                label,
                attributes: a,
                ..
            } => {
                trim(logical_id, 64)
                    && polygon(polygon_mm)
                    && trim(label, usize::MAX)
                    && sourced(&a.floor_load_ton_per_sqm)
                    && sourced(&a.exhaust_duct)
                    && sourced(&a.dust_hood)
                    && sourced(&a.pallet_cells)
            }
            OutsourceZone {
                logical_id,
                polygon_mm,
                label,
                ..
            } => trim(logical_id, 64) && polygon(polygon_mm) && trim(label, usize::MAX),
            Passage {
                logical_id,
                polygon_mm,
                centerline_mm,
                measured_width_mm,
                linked_door_ids,
                ..
            } => {
                trim(logical_id, 64)
                    && polygon(polygon_mm)
                    && centerline_mm.as_ref().is_none_or(|v| line(v))
                    && sourced(measured_width_mm)
                    && measured_width_mm
                        .as_ref()
                        .and_then(|v| v.value)
                        .is_none_or(mm)
                    && linked_door_ids.iter_mut().all(|s| trim(s, 64))
            }
            Dimension {
                logical_id,
                target_ids,
                anchor_points_mm,
                value_mm,
                ..
            } => {
                trim(logical_id, 64)
                    && target_ids.iter_mut().all(|s| trim(s, 64))
                    && line(anchor_points_mm)
                    && value_mm.is_none_or(mm)
            }
            Annotation {
                logical_id,
                point_mm,
                text,
            } => trim(logical_id, 64) && point(point_mm) && trim(text, usize::MAX),
        }
    }
}

fn normalize_zero(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(normalize_zero),
        Value::Object(fields) => fields.values_mut().for_each(normalize_zero),
        Value::Number(n) if n.is_f64() && n.as_f64() == Some(0.) => *value = Value::from(0.0),
        _ => {}
    }
}

pub fn validate_geometry(raw: &Value) -> Result<ValidatedGeometry> {
    let mut canonical = raw.clone();
    normalize_zero(&mut canonical);
    let mut g: BaseGeometryV2 = serde_json::from_value(canonical)?;
    if g.schema_version != 2
        || g.unit != "mm"
        || !trim(&mut g.floor_level, 32)
        || !trim(&mut g.floor_label, 40)
        || !trim(&mut g.boundary.logical_id, 64)
        || !polygon(&mut g.boundary.polygon_mm)
        || g.objects.len() > 255
        || !g.objects.iter_mut().all(BaseObject::normalize)
    {
        return Err(Invalid("geometry"));
    }
    let geometry_sha256 = format!("{:x}", Sha256::digest(serde_json::to_vec(&g)?));
    Ok(ValidatedGeometry {
        geometry: g,
        geometry_sha256,
    })
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Footprint {
    pub w: f64,
    pub d: f64,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Placement {
    pub selection_id: String,
    pub ordinal: u32,
    pub x_mm: f64,
    pub y_mm: f64,
    pub rotation_deg: f64,
    pub footprint_mm: Option<Footprint>,
}

impl Placement {
    pub fn key(&self) -> String {
        format!("{}:{}", self.selection_id, self.ordinal)
    }
    pub(crate) fn corners(&self, margin: f64) -> [Point; 4] {
        let f = self.footprint_mm.unwrap_or(Footprint { w: 0., d: 0. });
        let (s, c) = match self.rotation_deg.rem_euclid(360.) {
            0. => (0., 1.),
            90. => (1., 0.),
            180. => (0., -1.),
            270. => (-1., 0.),
            angle => angle.to_radians().sin_cos(),
        };
        [[-1., -1.], [1., -1.], [1., 1.], [-1., 1.]].map(|[i, j]| {
            let x = (f.w / 2. + margin) * i;
            let y = (f.d / 2. + margin) * j;
            [self.x_mm + x * c - y * s, self.y_mm + x * s + y * c]
        })
    }
}
pub(crate) fn validate_units(units: &[Placement]) -> Result<()> {
    if units.len() > 255 {
        return Err(FloorPlanError::Limit);
    }
    let mut keys = BTreeSet::new();
    for u in units {
        if u.selection_id.is_empty()
            || u.selection_id.starts_with('0')
            || !u.selection_id.bytes().all(|b| b.is_ascii_digit())
            || u.ordinal == 0
            || !keys.insert(u.key())
            || !mm(u.x_mm)
            || !mm(u.y_mm)
            || !u.rotation_deg.is_finite()
            || u.footprint_mm.is_some_and(|f| !mm(f.w) || !mm(f.d))
        {
            return Err(Invalid("placement"));
        }
    }
    Ok(())
}

fn edges(p: &[Point]) -> impl Iterator<Item = (Point, Point)> + '_ {
    p.iter().copied().zip(p.iter().copied().cycle().skip(1))
}
fn overlap(a: &[Point; 4], b: &[Point; 4]) -> bool {
    edges(a).chain(edges(b)).all(|([x, y], [u, v])| {
        let projection = |poly: &[Point; 4]| {
            poly.iter()
                .map(|[px, py]| px * (v - y) - py * (u - x))
                .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), n| {
                    (lo.min(n), hi.max(n))
                })
        };
        let (lo, hi) = projection(a);
        let (l, h) = projection(b);
        hi.min(h) - lo.max(l) > 1e-8 * (v - y).hypot(u - x)
    })
}

pub fn detect_placement_collisions(units: &[Placement]) -> Result<Vec<[String; 2]>> {
    validate_units(units)?;
    let boxes: Vec<_> = units.iter().map(|u| u.corners(0.)).collect();
    let mut pairs = Vec::new();
    for (i, a) in boxes.iter().enumerate() {
        for (j, b) in boxes.iter().enumerate().skip(i + 1) {
            if overlap(a, b) {
                pairs.push([units[i].key(), units[j].key()])
            }
        }
    }
    Ok(pairs)
}

fn cross([x, y]: Point, [u, v]: Point, [a, b]: Point) -> f64 {
    (u - x) * (b - y) - (v - y) * (a - x)
}
const TOLERANCE_MM: f64 = 0.001;

fn length(a: Point, b: Point) -> f64 {
    (b[0] - a[0]).hypot(b[1] - a[1])
}

fn inside(p: Point, ring: &[Point]) -> bool {
    let [x, y] = p;
    let mut inside = false;
    for (a, b) in edges(ring) {
        if cross(a, b, p).abs() <= TOLERANCE_MM * length(a, b)
            && x >= a[0].min(b[0]) - TOLERANCE_MM
            && x <= a[0].max(b[0]) + TOLERANCE_MM
            && y >= a[1].min(b[1]) - TOLERANCE_MM
            && y <= a[1].max(b[1]) + TOLERANCE_MM
        {
            return true;
        }
        if (a[1] > y) != (b[1] > y) && x < a[0] + (y - a[1]) * (b[0] - a[0]) / (b[1] - a[1]) {
            inside = !inside
        }
    }
    inside
}

// Clip the ring segment to the four open half-planes of the rotated footprint.
// The cross product is signed distance times edge length.
fn cuts_interior(a: Point, b: Point, corners: &[Point; 4]) -> bool {
    if a == b {
        return false;
    }
    let (mut enter, mut leave) = (0_f64, 1_f64);
    for (u, v) in edges(corners) {
        let margin = TOLERANCE_MM * length(u, v);
        let start = cross(u, v, a) - margin;
        let end = cross(u, v, b) - margin;
        if start <= 0. && end <= 0. {
            return false;
        }
        if start <= 0. {
            enter = enter.max(start / (start - end));
        } else if end <= 0. {
            leave = leave.min(start / (start - end));
        }
    }
    enter < leave
}

fn segment_leaves_room(a: Point, b: Point, ring: &[Point]) -> bool {
    let (dx, dy) = (b[0] - a[0], b[1] - a[1]);
    let len_sq = dx * dx + dy * dy;
    if len_sq <= TOLERANCE_MM.powi(2) {
        return false;
    }
    let project = |p: Point| ((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / len_sq;
    let mut cuts = vec![0., 1.];
    for (u, v) in edges(ring) {
        let (s, t) = (cross(a, b, u), cross(a, b, v));
        if s == 0. {
            cuts.push(project(u).clamp(0., 1.));
        } else if (s < 0.) != (t < 0.) {
            let at = project(u) + (project(v) - project(u)) * s / (s - t);
            cuts.push(at.clamp(0., 1.));
        }
    }
    cuts.sort_unstable_by(f64::total_cmp);
    cuts.windows(2).any(|pair| {
        let mid = (pair[0] + pair[1]) / 2.;
        !inside([a[0] + mid * dx, a[1] + mid * dy], ring)
    })
}

pub fn validate_placements_in_boundary(
    g: &BaseGeometryV2,
    units: &[Placement],
) -> Result<Vec<String>> {
    validate_units(units)?;
    let ring = &g.boundary.polygon_mm;
    let mut outside = Vec::new();
    for u in units {
        let corners = u.corners(0.);
        let thin = u
            .footprint_mm
            .is_some_and(|f| f.w.min(f.d) <= 2. * TOLERANCE_MM);
        if !inside([u.x_mm, u.y_mm], ring)
            || corners.iter().any(|p| !inside(*p, ring))
            || if thin {
                edges(&corners).any(|(a, b)| segment_leaves_room(a, b, ring))
            } else {
                edges(ring).any(|(a, b)| cuts_interior(a, b, &corners))
            }
        {
            outside.push(u.key())
        }
    }
    Ok(outside)
}
