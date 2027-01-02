use base64::{engine::general_purpose::STANDARD, Engine};
use gearup_floorplan::*;
use image::{ImageFormat, Rgb, RgbImage};
use serde_json::{json, Value};
use std::io::Cursor;

fn plan() -> Value {
    let ring = json!([[0, 0], [10000, 0], [10000, 6000], [0, 6000], [0, 0]]);
    json!({"schemaVersion":2,"floorLevel":"1F","floorLabel":" Factory ","unit":"mm","boundary":{"logicalId":"b","polygonMm":ring},"objects":[
 {"kind":"wall","logicalId":"w","polylineMm":[[2000,0],[2000,3000]],"thicknessMm":150},
 {"kind":"door","logicalId":"d","anchorMm":[500,0],"leafWidthMm":800,"hingeMm":null,"swingAngleDeg":90,"opensTo":null},
 {"kind":"window","logicalId":"gl","anchorMm":[4000,0],"widthMm":1000},
 {"kind":"zone","logicalId":"z","label":"Welding","usage":"welding","polygonMm":[[100,100],[1800,100],[1800,1800],[100,1800]],"colorToken":null,"description":null,"attributes":{"exhaustDuct":{"value":true,"unit":"flag","sourceKind":"measured","sourceRef":null}}},
 {"kind":"outsource_zone","logicalId":"oz","polygonMm":[[5000,4000],[9000,4000],[9000,5000],[5000,5000]],"label":"Outside","description":"vendor"},
 {"kind":"passage","logicalId":"p","polygonMm":[[0,3000],[9000,3000],[9000,4000],[0,4000]],"centerlineMm":null,"measuredWidthMm":null,"role":null,"linkedDoorIds":["d"]},
 {"kind":"dimension","logicalId":"m","targetIds":["w"],"anchorPointsMm":[[0,0],[10000,0]],"axis":"x","valueMm":10000,"sourceKind":"measured","sourceRef":null},
 {"kind":"annotation","logicalId":"a","pointMm":[7000,1800],"text":"A<&>"}]})
}
fn unit(id: u32, x: f64, y: f64, deg: f64) -> Value {
    json!({"selectionId":id.to_string(),"ordinal":1,"xMm":x,"yMm":y,"rotationDeg":deg,"footprintMm":{"w":2000,"d":600}})
}
fn request(op: &str) -> Value {
    json!({"op":op,"geometry":plan(),"style":{"id":"blueprint","version":2},"placements":[unit(1,3500.,2000.,30.)],"clearanceMm":200})
}
fn call(q: Value) -> Value {
    serde_json::from_str(&handle_json_request(&q.to_string())).unwrap()
}
fn success(q: Value) -> Value {
    let v = call(q);
    assert_eq!(v["ok"], true, "{v}");
    v["result"].clone()
}

#[test]
fn v2_canonical_hash_and_closed_rings() {
    let mut g = plan();
    let a = validate_geometry(&g).unwrap();
    assert_eq!(a.geometry_sha256.len(), 64);
    g["floorLabel"] = json!("Factory");
    g["objects"][3]["polygonMm"]
        .as_array_mut()
        .unwrap()
        .push(json!([100, 100]));
    assert_eq!(
        validate_geometry(&g).unwrap().geometry_sha256,
        a.geometry_sha256
    );
    g["objects"][0]["thicknessMm"] = json!(149.5);
    assert_ne!(
        validate_geometry(&g).unwrap().geometry_sha256,
        a.geometry_sha256
    );
    let r = success(json!({"op":"validate_geometry","geometry":plan()}));
    assert_eq!(r["geometry_sha256"], a.geometry_sha256);
}
#[test]
fn signed_zero_is_canonical_in_boundary_and_object_numbers() {
    let mut g = plan();
    g["objects"][1]["swingAngleDeg"] = json!(0.0);
    let digest = validate_geometry(&g).unwrap().geometry_sha256;
    g["boundary"]["polygonMm"][0][0] = json!(-0.0);
    g["objects"][1]["swingAngleDeg"] = json!(-0.0);
    assert_eq!(validate_geometry(&g).unwrap().geometry_sha256, digest);
}

#[test]
fn strict_schema_guards() {
    for n in [4, 256] {
        let mut g = plan();
        g["boundary"]["polygonMm"] = json!((0..n).map(|i| [i, 1_000_000]).collect::<Vec<_>>());
        assert!(validate_geometry(&g).is_ok());
    }
    for (pointer, bad) in [
        ("/schemaVersion", json!(1)),
        ("/unit", json!("px")),
        ("/boundary/polygonMm", json!([[0, 1], [1, 2], [2, 3]])),
        ("/boundary/polygonMm", json!(vec![[0, 0]; 257])),
        ("/objects/0/polylineMm/0/0", json!(-1)),
        ("/objects/2/widthMm", json!(1000001)),
        ("/objects/3/usage", json!("unknown")),
        ("/objects/3/attributes/exhaustDuct/value", json!(1)),
        ("/objects/7/text", json!(" ")),
        ("/objects/5/linkedDoorIds", json!([" "])),
    ] {
        let mut g = plan();
        *g.pointer_mut(pointer).unwrap() = bad;
        assert!(validate_geometry(&g).is_err(), "{pointer}");
    }
    let mut g = plan();
    g["objects"][0]
        .as_object_mut()
        .unwrap()
        .remove("thicknessMm");
    assert!(validate_geometry(&g).is_err());
    let mut g = plan();
    g["objects"][0]["selectionId"] = json!("1");
    assert!(validate_geometry(&g).is_err());
    assert!(handle_json_request("NaN").contains("\"ok\":false"));
}
#[test]
fn rotated_collisions_touch_and_boundary() {
    let mut unknown = unit(2, 100., 100., 0.);
    unknown["footprintMm"] = Value::Null;
    let report = success(
        json!({"op":"check_collisions","geometry":plan(),"placements":[unit(1,300.,1000.,-270.),unknown]}),
    );
    assert_eq!(report["outside"], json!([]));
    assert_eq!(report["missing_footprints"], json!(["2:1"]));
    let check =
        |p: Value| success(json!({"op":"check_collisions","geometry":plan(),"placements":p}));
    assert_eq!(
        check(json!([
            unit(1, 2000., 2000., 0.),
            unit(2, 4000., 2000., 0.)
        ]))["collisions"],
        json!([])
    );
    let v = check(json!([
        unit(1, 2000., 2000., 90.),
        unit(2, 2000., 3000., -90.),
        unit(3, 500., 500., 45.)
    ]));
    assert_eq!(v["collisions"], json!([["1:1", "2:1"]]));
    assert_eq!(v["outside"], json!(["3:1"]));
    let mut bad = unit(1, 1., 1., 0.);
    bad["selectionId"] = json!("01");
    assert_eq!(
        call(json!({"op":"check_collisions","geometry":plan(),"placements":[bad]}))["ok"],
        false
    );
}
#[test]
fn concave_notch_crossed_despite_inside_corners() {
    let mut g = plan();
    g["boundary"]["polygonMm"] = json!([
        [0, 0],
        [5000, 0],
        [5000, 4000],
        [3000, 4000],
        [3000, 1500],
        [2000, 1500],
        [2000, 4000],
        [0, 4000]
    ]);
    let v = success(
        json!({"op":"check_collisions","geometry":g,"placements":[unit(1,2500.,2000.,0.)]}),
    );
    assert_eq!(v["outside"], json!(["1:1"]));
    for (x, w) in [(2500, 2000), (2500, 1000), (1900, 3000)] {
        let mut u = unit(1, x as f64, 2750., 0.);
        u["footprintMm"] = json!({"w":w,"d":2500});
        let r = success(json!({"op":"check_collisions","geometry":g,"placements":[u]}));
        assert_eq!(r["outside"], json!(["1:1"]), "x={x} width={w}");
    }
}

#[test]
fn flush_corner_in_rotated_room_uses_mm_tolerance() {
    for angle in 0..360 {
        let (s, c) = (angle as f64).to_radians().sin_cos();
        let q = |x: f64, y: f64| [300000. + x * c - y * s, 300000. + x * s + y * c];
        let mut g = plan();
        g["boundary"]["polygonMm"] =
            json!([q(0., 0.), q(10000., 0.), q(10000., 6000.), q(0., 6000.)]);
        let [x, y] = q(1000., 500.);
        let mut u = unit(1, x, y, angle as f64);
        u["footprintMm"]["d"] = json!(1000);
        let r = success(json!({"op":"check_collisions","geometry":g,"placements":[u]}));
        assert_eq!(r["outside"], json!([]), "angle={angle}");
    }
}

#[test]
fn inward_door_arc_is_above_bottom_wall() {
    let mut q = request("render_overlay_svg");
    q["geometry"]["objects"] = json!([{"kind":"door","logicalId":"d","anchorMm":[4000,6000],"leafWidthMm":900,"hingeMm":null,"swingAngleDeg":90,"opensTo":"안쪽"}]);
    let r = success(q);
    let svg = r["svg"].as_str().unwrap();
    let points = svg
        .split_once("<polyline points=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let ys: Vec<f64> = points
        .split_whitespace()
        .map(|p| p.split_once(',').unwrap().1.parse().unwrap())
        .collect();
    assert_eq!(ys.len(), 18);
    assert_eq!(ys[0], ys[17]);
    assert!(ys[1..17].iter().all(|&y| y > 94.4 && y < ys[0]));
}

#[test]
fn png_rejects_empty_fonts_and_limits_total_text_before_rasterizing() {
    let options = resvg::usvg::Options::default();
    assert!(options.fontdb.is_empty());
    let style = Style {
        id: FloorPlanStyleId::Blueprint,
        version: 2,
    };
    let render = |g: &Value| {
        render_overlay_png(
            &validate_geometry(g).unwrap(),
            &[],
            &style,
            None,
            0.,
            &options,
        )
    };
    assert!(matches!(render(&plan()), Err(FloorPlanError::Render)));
    let mut g = plan();
    g["objects"][7]["text"] = json!("한".repeat(100_000));
    assert!(matches!(render(&g), Err(FloorPlanError::Limit)));
    g["objects"][7]["text"] = json!("가".repeat(4000));
    g["objects"][3]["label"] = json!("나".repeat(3000));
    g["objects"][4]["label"] = json!("다".repeat(2000));
    assert!(matches!(render(&g), Err(FloorPlanError::Limit)));
    let mut q = request("render_overlay_png");
    q["placements"][0]["selectionId"] = json!("1".repeat(100_000));
    assert_eq!(call(q)["error"], FloorPlanError::Limit.to_string());
}

#[test]
fn extreme_scale_is_rejected_before_tiny_skia() {
    for side in [0.1, 10.] {
        let mut q = request("render_overlay_png");
        q["geometry"]["objects"] = json!([]);
        q["geometry"]["boundary"]["polygonMm"] =
            json!([[0, 0], [side, 0], [side, side], [0, side]]);
        q["placements"][0] = unit(1, 1., 1., 33.);
        q["placements"][0]["footprintMm"] = json!({"w":1000000,"d":1000000});
        q["clearanceMm"] = json!(1000000);
        assert_eq!(call(q)["ok"], false);
    }
}
#[test]
fn all_styles_escape_labels_and_require_iso_height() {
    for (id, paper) in [
        ("blueprint", "#102a43"),
        ("color_zoned", "#ffffff"),
        ("classic_drafting", "#fbf8ef"),
        ("dark_technical", "#151a1e"),
        ("clean_vector", "#ffffff"),
        ("schematic", "#f8fafc"),
        ("isometric_3d", "#f8fafc"),
    ] {
        let mut q = request("render_overlay_svg");
        q["style"]["id"] = json!(id);
        if id == "isometric_3d" {
            assert_eq!(call(q.clone())["ok"], false);
            q["wallHeight"] =
                json!({"value":2000,"unit":"mm","sourceKind":"estimated","sourceRef":null});
        }
        let v = success(q);
        let svg = v["svg"].as_str().unwrap();
        for token in [
            paper,
            id,
            "A&lt;&amp;&gt;",
            "font-family=\"Pretendard, Apple SD Gothic Neo, Noto Sans CJK KR",
            "legend",
            "scale-bar",
            "clearance",
            "1:1",
            "Welding",
            "<svg",
        ] {
            assert!(svg.contains(token), "{id}: {token}");
        }
    }
}
#[test]
fn png_is_rgba_and_nonblank() {
    let r = success(request("render_overlay_png"));
    let b = STANDARD
        .decode(r["bytes_base64"].as_str().unwrap())
        .unwrap();
    assert!(b.starts_with(b"\x89PNG\r\n\x1a\n"));
    let img = image::load_from_memory(&b).unwrap();
    assert_eq!(img.color(), image::ColorType::Rgba8);
    let img = img.into_rgba8();
    assert!(img.pixels().filter(|p| p != &img.get_pixel(0, 0)).count() > 1000);
}
#[test]
fn noisy_scan_and_sloped_wall_fit_v2_contour_budget() {
    let img = image::GrayImage::from_fn(2000, 2000, |x, y| {
        let wall = (3 * x as i64 - 2 * y as i64).abs() < 20 && x > 50 && y > 50;
        let speck = x % 3 == 0 && y % 3 == 0 && x > 1500;
        image::Luma([if wall || speck { 0 } else { 255 }])
    });
    let mut b = Cursor::new(Vec::new());
    img.write_to(&mut b, ImageFormat::Png).unwrap();
    let svg = vectorize_raster(b.get_ref(), 20000., 20000.).unwrap();
    assert_eq!(svg.matches("<polyline").count(), 1);
    assert!((4..=256).contains(&svg.matches(',').count()));
}

#[test]
fn l_shape_contours_for_png_and_jpeg() {
    for format in [ImageFormat::Png, ImageFormat::Jpeg] {
        let img = RgbImage::from_fn(80, 60, |x, y| {
            if (10..70).contains(&x) && (10..50).contains(&y) && (x < 15 || y >= 45) {
                Rgb([0, 0, 0])
            } else {
                Rgb([255, 255, 255])
            }
        });
        let mut b = Cursor::new(Vec::new());
        img.write_to(&mut b, format).unwrap();
        let q = json!({"op":"vectorize_raster","bytes_base64":STANDARD.encode(b.get_ref()),"widthMm":8000,"depthMm":6000});
        let r = success(q.clone());
        assert_eq!(r, success(q));
        let svg = r["svg"].as_str().unwrap();
        for token in [
            "viewBox=\"0 0 8000 6000\"",
            "polyline",
            "1500,4500",
            "1000,1000",
        ] {
            assert!(svg.contains(token), "{svg}");
        }
    }
    assert!(vectorize_raster(b"bad", 1., 1.).is_err());
}

/// Without the size of the room the drawing is in pixels. Half a size is a mistake.
#[test]
fn a_raster_needs_both_sizes_or_none() {
    let mut png = Cursor::new(Vec::new());
    let wall = |x: u32, y: u32| (10..70).contains(&x) && (10..15).contains(&y);
    RgbImage::from_fn(80, 60, |x, y| Rgb([if wall(x, y) { 0 } else { 255 }; 3]))
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    let request = |size: Value| {
        let mut request =
            json!({"op":"vectorize_raster","bytes_base64":STANDARD.encode(png.get_ref())});
        for (key, value) in size.as_object().unwrap() {
            request[key] = value.clone();
        }
        request
    };
    for (size, unit, view_box) in [
        (json!({}), "px", "0 0 80 60"),
        (
            json!({"widthMm":8000,"depthMm":6000}),
            "mm",
            "0 0 8000 6000",
        ),
    ] {
        let result = success(request(size));
        assert_eq!(result["unit"], unit);
        let svg = result["svg"].as_str().unwrap();
        assert!(svg.contains(&format!("viewBox=\"{view_box}\"")), "{svg}");
    }
    for size in [json!({"widthMm":8000}), json!({"depthMm":6000})] {
        let reply = handle_json_request(&request(size).to_string());
        assert!(
            reply.contains("widthMm and depthMm must be given together"),
            "{reply}"
        );
    }
}
