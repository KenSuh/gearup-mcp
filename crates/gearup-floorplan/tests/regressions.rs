use gearup_floorplan::*;
use image::{imageops, GrayImage, ImageFormat, Luma};
use resvg::usvg;
use serde_json::json;
use std::{io::Cursor, path::Path, time::Instant};

fn drawing(text: &str) -> ValidatedGeometry {
    validate_geometry(&json!({
        "schemaVersion":2, "floorLevel":"1F", "floorLabel":"Factory", "unit":"mm",
        "boundary":{"logicalId":"room","polygonMm":[
            [0,0],[5000,0],[5000,4000],[3000,4000],[3000,1500],[2000,1500],[2000,4000],[0,4000]
        ]},
        "objects":[{"kind":"annotation","logicalId":"a","pointMm":[500,500],"text":text}]
    }))
    .unwrap()
}

#[test]
fn thin_footprints_crossing_a_notch_are_outside() {
    let g = drawing("A").geometry;
    for (w, d, rotation) in [(3000., 0., 0.), (0., 3000., 90.), (3000., 0.001, 0.)] {
        let unit = |id: &str, y| Placement {
            selection_id: id.into(),
            ordinal: 1,
            x_mm: 1900.,
            y_mm: y,
            rotation_deg: rotation,
            footprint_mm: Some(Footprint { w, d }),
        };
        let units = [
            unit("1", 3000.),
            unit("2", 1000.),
            unit("3", 1500.),
            unit("4", 4000.),
        ];
        assert_eq!(
            validate_placements_in_boundary(&g, &units).unwrap(),
            ["1:1", "4:1"]
        );
    }
}

fn render(text: &str, options: &usvg::Options<'_>) -> Result<Vec<u8>, FloorPlanError> {
    let style = Style {
        id: FloorPlanStyleId::Blueprint,
        version: 2,
    };
    render_overlay_png(&drawing(text), &[], &style, None, 0., options)
}

fn latin_only() -> usvg::Options<'static> {
    let mut system = usvg::fontdb::Database::new();
    system.load_system_fonts();
    let face = system
        .faces()
        .find(|face| {
            system.with_face_data(face.id, |bytes, index| {
                ttf_parser::Face::parse(bytes, index).is_ok_and(|font| {
                    "Factory 123".chars().all(|c| font.glyph_index(c).is_some())
                        && "용접작장가ㄱᄀع𠀀क"
                            .chars()
                            .all(|c| font.glyph_index(c).is_none())
                })
            }) == Some(true)
        })
        .expect("system Latin font");
    let mut options = usvg::Options::default();
    options
        .fontdb_mut()
        .set_sans_serif_family(face.families[0].0.clone());
    options.fontdb_mut().push_face_info(face.clone());
    options
}

const NFD_WELDING: &str = "\u{110b}\u{116d}\u{11bc}\u{110c}\u{1165}\u{11b8}";

fn pretendard_only() -> usvg::Options<'static> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let local = manifest_dir.join("tests/fixtures/Pretendard-Regular.ttf");
    let path = if local.is_file() {
        local
    } else {
        manifest_dir.join("../../apps/gearup/public/fonts/Pretendard-Regular.ttf")
    };
    let bytes = std::fs::read(path).unwrap();
    let face = ttf_parser::Face::parse(&bytes, 0).unwrap();
    assert!(('\u{ac00}'..='\u{d7a3}').all(|c| face.glyph_index(c).is_some()));
    assert!(('\u{1100}'..='\u{11ff}').all(|c| face.glyph_index(c).is_none()));
    let mut options = usvg::Options::default();
    options.fontdb_mut().load_font_data(bytes);
    options
}

#[test]
fn hangul_composition_matches_precomposed_png() {
    let options = pretendard_only();
    let expected = render("용접", &options).unwrap();
    for text in [NFD_WELDING, "요\u{11bc}저\u{11b8}"] {
        assert!(render(text, &options).unwrap() == expected);
    }
    let extremes = "\u{1100}\u{1161}\u{1112}\u{1175}\u{11c2}";
    assert!(render(extremes, &options).unwrap() == render("가힣", &options).unwrap());
    assert!(matches!(
        render("용\u{11bc}", &options),
        Err(FloorPlanError::Render)
    ));
}

#[test]
fn hangul_composition_precedes_fallback_budget() {
    let options = pretendard_only();
    render(&NFD_WELDING.repeat(100), &options).unwrap();
}

#[test]
fn latin_only_database_rejects_hangul_but_renders_ascii() {
    let options = match std::fs::read("/System/Library/Fonts/Supplemental/Arial.ttf") {
        Ok(bytes) => {
            let mut options = usvg::Options::default();
            options.fontdb_mut().load_font_data(bytes);
            options
        }
        Err(_) => latin_only(),
    };
    for text in ["용접", NFD_WELDING, "용접 작업장", "Aㄱ", "ᄀ"] {
        assert!(matches!(
            render(text, &options),
            Err(FloorPlanError::Render)
        ));
    }
    let at_limit = NFD_WELDING.repeat(128);
    assert!(matches!(
        render(&at_limit, &options),
        Err(FloorPlanError::Render)
    ));
    assert!(matches!(
        render(&format!("{at_limit}가"), &options),
        Err(FloorPlanError::Limit)
    ));
    assert!(render("Workshop #12", &options).is_ok());
}

#[test]
fn fallback_budget_counts_occurrences_before_layout() {
    let options = latin_only();
    assert!(matches!(
        render(&"𠀀".repeat(257), &options),
        Err(FloorPlanError::Limit)
    ));
    for text in ["\u{20000}", "ع", "क"] {
        let input = text.repeat(8000);
        let start = Instant::now();
        assert!(matches!(
            render(&input, &options),
            Err(FloorPlanError::Limit)
        ));
        let elapsed = start.elapsed();
        eprintln!("{text} x8000 rejected in {elapsed:?}");
        assert!(elapsed.as_millis() < 500, "{elapsed:?}");
    }
}

#[test]
fn long_primary_labels_do_not_spend_the_fallback_budget() {
    let mut options = usvg::Options::default();
    options.fontdb_mut().load_system_fonts();
    let mut text = "A-01, 42! ".repeat(998);
    if options.fontdb.faces().any(|face| {
        face.families.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "Apple SD Gothic Neo" | "Noto Sans CJK KR" | "Malgun Gothic"
            )
        })
    }) {
        text = "용접 A-01,  ".repeat(998);
    }
    assert!(render(&text, &options).is_ok());
    assert!(matches!(
        render(&"A".repeat(10_000), &options),
        Err(FloorPlanError::Limit)
    ));
}

fn check_contours(img: &GrayImage) -> usize {
    let mut bytes = Cursor::new(Vec::new());
    img.write_to(&mut bytes, ImageFormat::Png).unwrap();
    let svg = vectorize_raster(bytes.get_ref(), 20000., 15000.).unwrap();
    let mut count = 0;
    for line in svg.split("<polyline ").skip(1) {
        let points = line
            .split_once("points=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        let points: Vec<_> = points.split_whitespace().collect();
        assert!((4..=256).contains(&points.len()), "{} points", points.len());
        assert_eq!(points.first(), points.last());
        count += 1;
    }
    count
}

#[test]
fn detailed_wall_with_hundreds_of_turns_is_retained() {
    let img = GrayImage::from_fn(2400, 160, |x, y| {
        let wall = (10..2390).contains(&x) && (40..120).contains(&y) && (y > 80 || x % 12 < 6);
        Luma([if wall { 0 } else { 255 }])
    });
    assert_eq!(check_contours(&img), 1);
}

#[test]
fn phone_photo_enlarged_and_rotated_fits_contour_budget() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/gearup/test/fixtures");
    let path = fixtures.join("floor-plan-realvlm-phone-photo.jpg");
    if !fixtures.exists() && !path.exists() {
        eprintln!("standalone crate without repository fixtures");
        return;
    }
    assert!(path.is_file(), "missing fixture {}", path.display());
    let photo = image::open(path).unwrap().into_luma8();
    for width in [4032, 3600] {
        let height = width * photo.height() / photo.width();
        let img = imageops::resize(&photo, width, height, imageops::FilterType::Triangle);
        let img = if width == 3600 {
            let (s, c) = 5_f64.to_radians().sin_cos();
            let (cx, cy) = (width as f64 / 2., height as f64 / 2.);
            GrayImage::from_fn(width, height, |x, y| {
                let (x, y) = (x as f64 - cx, y as f64 - cy);
                let u = (cx + c * x + s * y).round() as i32;
                let v = (cy - s * x + c * y).round() as i32;
                img.get_pixel_checked(u as u32, v as u32)
                    .copied()
                    .unwrap_or(Luma([255]))
            })
        } else {
            img
        };
        assert!(check_contours(&img) > 1);
    }
}

#[test]
fn thin_leader_lines_survive_beside_a_room_frame() {
    for width in [1.5, 2.] {
        for (angle, length, offset) in [100., 128., 150., 300.]
            .map(|n| (45., n, 0.))
            .into_iter()
            .chain(
                (1..90)
                    .step_by(4)
                    .flat_map(|a| [0., 0.25, 0.5].map(move |delta| (a as f64, 300., delta))),
            )
        {
            let (s, c) = angle.to_radians().sin_cos();
            let img = GrayImage::from_fn(336, 336, |x, y| {
                let frame = !(4..332).contains(&x) || !(4..332).contains(&y);
                let (u, v) = (x as f64 - 16., y as f64 - 16. - offset);
                let line = (0.0..=length).contains(&(u * c + v * s))
                    && (v * c - u * s).abs() <= width / 2.;
                Luma([if frame || line { 0 } else { 255 }])
            });
            assert!(
                check_contours(&img) >= 3,
                "{width} {angle} {length} {offset}"
            );
        }
    }
}
