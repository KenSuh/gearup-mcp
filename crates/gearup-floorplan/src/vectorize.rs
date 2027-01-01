use crate::{
    contract::{mm, Result},
    FloorPlanError::{Invalid, Limit},
};
use image::{ImageFormat, ImageReader, Limits};
use std::{fmt::Write, io::Cursor};

const MAX_SIDE: u32 = 4096;
const MAX_EDGES: usize = 250_000;
const MAX_POINTS: usize = 50_000;
const MAX_CONTOUR_POINTS: usize = 256;

fn rdp(path: &[usize], stride: usize, tolerance: f64) -> Option<Vec<usize>> {
    let xy = |i: usize| ((i % stride) as f64, (i / stride) as f64);
    let mut pending = vec![(0, path.len() - 1)];
    let mut simplified = vec![path[0]];
    while let Some((start, end)) = pending.pop() {
        let (x, y) = xy(path[start]);
        let (u, v) = xy(path[end]);
        let (dx, dy) = (u - x, v - y);
        let len_sq = dx * dx + dy * dy;
        let mut max_distance_sq = tolerance * tolerance;
        let mut split = None;
        for (offset, &index) in path[start + 1..end].iter().enumerate() {
            let (px, py) = xy(index);
            let t = if len_sq == 0. {
                0.
            } else {
                (((px - x) * dx + (py - y) * dy) / len_sq).clamp(0., 1.)
            };
            let distance_sq = (px - x - t * dx).powi(2) + (py - y - t * dy).powi(2);
            if distance_sq > max_distance_sq {
                max_distance_sq = distance_sq;
                split = Some(start + 1 + offset);
            }
        }
        if let Some(mid) = split {
            pending.push((mid, end));
            pending.push((start, mid));
        } else {
            simplified.push(path[end]);
        }
        if simplified.len() + pending.len() > MAX_CONTOUR_POINTS {
            return None;
        }
    }
    Some(simplified)
}

fn simplify_contour(path: Vec<usize>, stride: usize) -> Option<Vec<usize>> {
    let mut distinct = Vec::with_capacity(4);
    for &point in &path {
        if !distinct.contains(&point) {
            distinct.push(point);
            if distinct.len() == 4 {
                break;
            }
        }
    }
    if distinct.len() < 4 {
        return None;
    }
    if path.len() <= MAX_CONTOUR_POINTS {
        return Some(path);
    }

    let mut tolerance = 1.5;
    while tolerance <= f64::from(MAX_SIDE) * 2. {
        if let Some(points) = rdp(&path, stride, tolerance) {
            if points.len() >= 4 {
                return Some(points);
            }
            for finer in [0.75, 0.25, 0.] {
                match rdp(&path, stride, finer) {
                    Some(points) if points.len() >= 4 => return Some(points),
                    None => break,
                    _ => {}
                }
            }
            break;
        }
        tolerance *= 2.;
    }

    // A thin staircase can jump directly from two endpoints to hundreds of turns.
    let mut sampled = Vec::with_capacity(MAX_CONTOUR_POINTS);
    for i in 0..MAX_CONTOUR_POINTS - 1 {
        let point = path[i * (path.len() - 1) / (MAX_CONTOUR_POINTS - 1)];
        if sampled.last() != Some(&point) {
            sampled.push(point);
        }
    }
    if sampled.len() < 4 {
        sampled = distinct;
    }
    if sampled.last() != Some(&path[0]) {
        sampled.push(path[0]);
    }
    Some(sampled)
}

fn raster_format(bytes: &[u8]) -> Result<ImageFormat> {
    match image::guess_format(bytes)? {
        format @ (ImageFormat::Png | ImageFormat::Jpeg) => Ok(format),
        _ => Err(Invalid("PNG or JPEG required")),
    }
}

/// The width and height in pixels, from the header of a PNG or JPEG.
pub fn raster_size(bytes: &[u8]) -> Result<(u32, u32)> {
    let format = raster_format(bytes)?;
    Ok(ImageReader::with_format(Cursor::new(bytes), format).into_dimensions()?)
}

pub fn vectorize_raster(bytes: &[u8], width_mm: f64, depth_mm: f64) -> Result<String> {
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(Limit);
    }
    if !mm(width_mm) || !mm(depth_mm) || width_mm == 0. || depth_mm == 0. {
        return Err(Invalid("dimensions"));
    }
    let format = raster_format(bytes)?;
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(128 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode()?.into_luma_alpha8();
    let (w, h) = (image.width() as usize, image.height() as usize);
    let stride = w + 1;
    let ink = |x: usize, y: usize| {
        let [gray, alpha] = image.get_pixel(x as u32, y as u32).0;
        u16::from(255 - gray) * u16::from(alpha) > 127 * 255
    };
    let mut edges = vec![0u8; stride * (h + 1)];
    for y in 0..h {
        for x in 0..w {
            if !ink(x, y) {
                continue;
            }
            let i = y * stride + x;
            if y == 0 || !ink(x, y - 1) {
                edges[i] |= 1;
            }
            if x + 1 == w || !ink(x + 1, y) {
                edges[i + 1] |= 2;
            }
            if y + 1 == h || !ink(x, y + 1) {
                edges[i + 1 + stride] |= 4;
            }
            if x == 0 || !ink(x - 1, y) {
                edges[i + stride] |= 8;
            }
        }
    }
    let mut contours = Vec::new();
    let mut points = 0;
    let mut retained_edges = 0;
    for start in 0..edges.len() {
        while edges[start] != 0 {
            let mut at = start;
            let mut dir = edges[start].trailing_zeros();
            let mut path = vec![start];
            let mut area = 0i64;
            let mut edge_count = 0;
            loop {
                edge_count += 1;
                if edge_count > MAX_EDGES {
                    return Err(Limit);
                }
                edges[at] &= !(1 << dir);
                let next = match dir {
                    0 => at + 1,
                    1 => at + stride,
                    2 => at - 1,
                    _ => at - stride,
                };
                area += ((at % stride) * (next / stride)) as i64
                    - ((next % stride) * (at / stride)) as i64;
                at = next;
                if at == start {
                    break;
                }
                let next_dir = [(dir + 1) % 4, dir, (dir + 3) % 4]
                    .into_iter()
                    .find(|d| edges[at] & (1 << d) != 0)
                    .ok_or(Invalid("contour"))?;
                if next_dir != dir {
                    path.push(at)
                }
                dir = next_dir;
            }
            if area.abs() < 6 {
                continue;
            }
            retained_edges += edge_count;
            if retained_edges > MAX_EDGES {
                return Err(Limit);
            }
            path.push(start);
            let Some(path) = simplify_contour(path, stride) else {
                continue;
            };
            points += path.len();
            if points > MAX_POINTS || contours.len() >= 4096 {
                return Err(Limit);
            }
            contours.push((area.abs(), path));
        }
    }
    if contours.is_empty() {
        return Err(Invalid("no wall contours"));
    }
    contours.sort_by_key(|(area, _)| std::cmp::Reverse(*area));
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width_mm} {depth_mm}" fill="none" stroke="black" stroke-width="{}">"#,
        (width_mm / w as f64).min(depth_mm / h as f64)
    );
    let scale =
        |x: usize, max: usize, mm: f64| ((x as f64 / max as f64) * mm * 1000.).round() / 1000.;
    for (i, (_, path)) in contours.into_iter().enumerate() {
        let kind = if i == 0 { "boundary" } else { "wall" };
        write!(svg, r#"<polyline data-kind="{kind}" points=""#).unwrap();
        for idx in path {
            write!(
                svg,
                "{},{} ",
                scale(idx % stride, w, width_mm),
                scale(idx / stride, h, depth_mm)
            )
            .unwrap();
        }
        svg.push_str("\"/>");
    }
    svg.push_str("</svg>");
    Ok(svg)
}
