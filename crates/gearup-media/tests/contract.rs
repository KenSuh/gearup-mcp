#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::{write::ZlibEncoder, Compression};
use gearup_media::MediaError;
use gearup_media::{cutter::*, handle_json_request, pdf::*, photo_seal::*};
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::{io::Write, time::Instant};

fn png(image: RgbaImage) -> Vec<u8> {
    let mut bytes = Cursor::new(Vec::new());
    image.write_to(&mut bytes, ImageFormat::Png).unwrap();
    bytes.into_inner()
}

#[test]
fn jpeg_orientation_is_applied_before_cropping_and_slicing() {
    let image =
        image::RgbImage::from_fn(40, 20, |x, _| image::Rgb([if x < 20 { 0 } else { 255 }; 3]));
    let mut jpeg = Cursor::new(Vec::new());
    image.write_to(&mut jpeg, ImageFormat::Jpeg).unwrap();
    let mut bytes = jpeg.into_inner();
    // APP1, little-endian TIFF, one SHORT tag 0x0112 = 6 (90 degrees clockwise).
    let exif = b"\xff\xe1\x00\x22Exif\0\0II\x2a\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0";
    bytes.splice(2..2, exif.iter().copied());
    let options = ImageOptions::default();
    let out = optimize_photo(&bytes, None, &options).unwrap();
    assert_eq!((out.width, out.height), (20, 40));
    let plan = plan_split_from_cut_ratios(&[0.5]).unwrap();
    let slices = slice_and_encode_segments(&bytes, &plan, &options).unwrap();
    assert_eq!((slices[0].width, slices[0].height), (20, 20));
    let pixel = |i: usize| {
        image::load_from_memory(&slices[i].bytes)
            .unwrap()
            .to_luma8()[(5, 5)][0]
    };
    assert!(pixel(0) < 10 && pixel(1) > 245);
}

#[test]
fn automatic_slice_uses_analysis_dimensions_at_threshold() {
    let bytes = png(RgbaImage::new(1000, 2701));
    let request =
        json!({"op":"slice_image","bytesBase64":STANDARD.encode(bytes),"options":{"maxWidth":20}});
    let response: Value = serde_json::from_str(&handle_json_request(&request.to_string())).unwrap();
    assert_eq!(response["result"]["plan"][0]["segmentCount"], 1);
}

#[test]
fn split_threshold_rounding_and_whitespace() {
    assert_eq!(plan_auto_split(100, 270, &[]).unwrap().len(), 1);
    assert_eq!(plan_auto_split(100, 271, &[]).unwrap()[0].bbox.h, 0.5018);
    assert_eq!(plan_auto_split(100, 400, &[]).unwrap().len(), 3);
    assert_eq!(plan_auto_split(10, 1000, &[]).unwrap().len(), 4);
    let mut scores = vec![0.35; 1000];
    scores[500] = 0.;
    scores[540..560].fill(0.);
    assert_eq!(
        plan_auto_split(320, 1000, &scores).unwrap()[1].bbox.y,
        0.549
    );
}

#[test]
fn row_energy_matches_luminance_gradient() {
    let img = DynamicImage::ImageLuma8(
        image::GrayImage::from_raw(2, 3, vec![0, 0, 0, 0, 255, 255]).unwrap(),
    );
    assert_eq!(compute_row_energies(&img).unwrap(), [1., 0., 1.]);
}

#[test]
fn manual_is_fail_closed() {
    for cuts in [
        &[0.0][..],
        &[1.],
        &[-1.],
        &[1.1],
        &[f64::NAN],
        &[0.25, 0.2],
        &[0.5, 0.52],
        &[0.2, 0.4, 0.6, 0.8],
    ] {
        assert!(plan_split_from_cut_ratios(cuts).is_err());
    }
    assert_eq!(plan_split_from_cut_ratios(&[]).unwrap().len(), 1);
    assert_eq!(
        plan_split_from_cut_ratios(&[0.05, 0.5, 0.75]).unwrap()[3].segment_index,
        4
    );
}

#[test]
fn odd_height_segments_partition_exactly_and_digest_encoded_bytes() {
    let bytes = png(RgbaImage::from_fn(8, 101, |_, y| {
        Rgba([y as u8, 0, 0, 255])
    }));
    let mut plan = plan_split_from_cut_ratios(&[0.5]).unwrap();
    for format in [OutputFormat::Png, OutputFormat::Webp] {
        let out = slice_and_encode_segments(
            &bytes,
            &plan,
            &ImageOptions {
                format,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!((out[0].height, out[1].height), (51, 50));
        for (part, first) in out.iter().zip([0, 51]) {
            assert_eq!(part.sha256, format!("{:x}", Sha256::digest(&part.bytes)));
            assert_eq!(
                image::load_from_memory(&part.bytes).unwrap().to_rgba8()[(0, 0)][0],
                first
            );
        }
    }
    plan[0].bbox.h = 0.9;
    assert!(slice_and_encode_segments(&bytes, &plan, &ImageOptions::default()).is_err());
}

#[test]
fn crop_and_resize_cap_upscale() {
    let bytes = png(RgbaImage::new(30, 20));
    let options = ImageOptions {
        max_width: Some(4096),
        max_height: Some(4096),
        ..Default::default()
    };
    let out = optimize_photo(
        &bytes,
        Some(Crop {
            x: 2,
            y: 1,
            width: 9,
            height: 5,
        }),
        &options,
    )
    .unwrap();
    assert_eq!((out.width, out.height), (18, 10));
    assert!(optimize_photo(
        &bytes,
        Some(Crop {
            x: u32::MAX,
            y: 1,
            width: 9,
            height: 5
        }),
        &options
    )
    .is_err());
    assert!(optimize_photo(b"junk", None, &options).is_err());
}

#[test]
fn seal_trims_feathers_and_preserves_ink_alpha() {
    let mut img = RgbaImage::from_pixel(12, 12, Rgba([238, 238, 255, 99]));
    img.put_pixel(5, 6, Rgba([196, 0, 0, 190]));
    img.put_pixel(6, 6, Rgba([233, 233, 233, 200]));
    for format in [OutputFormat::Png, OutputFormat::Webp] {
        let seal = extract_seal(
            &png(img.clone()),
            &SealOptions {
                padding: 1,
                feather: 10,
                format,
                ..Default::default()
            },
        )
        .unwrap();
        let decoded = image::load_from_memory(&seal.bytes).unwrap().to_rgba8();
        assert_eq!(decoded.dimensions(), (4, 3));
        assert_eq!(
            [decoded[(0, 0)][3], decoded[(1, 1)][3], decoded[(2, 1)][3]],
            [0, 190, 100]
        );
    }
    assert!(extract_seal(&png(RgbaImage::new(3, 3)), &SealOptions::default()).is_err());
}

#[test]
fn selection_preserves_explicit_order_and_bounds() {
    let pages = |items: &[u32], start, end| {
        expand_pdf_page_selection(
            &PageSelection {
                pdf_page_numbers: Some(items.to_vec()),
                page_start: start,
                page_end: end,
            },
            30,
        )
    };
    assert_eq!(pages(&[], None, None).unwrap(), [1]);
    assert_eq!(pages(&[3, 1, 3], None, None).unwrap(), [3, 1, 3]);
    assert_eq!(pages(&[], Some(2), Some(25)).unwrap().len(), 24);
    for items in [&[1, 0][..], &[31], &[1; 25]] {
        assert!(pages(items, None, None).is_err());
    }
    for (start, end) in [(0, 1), (4, 3), (1, 25), (29, 31)] {
        assert!(pages(&[], Some(start), Some(end)).is_err());
    }
    assert!(pages(&[], Some(1), None).is_err());
}

const CATALOG: &str = "<</Type/Catalog/Pages 1 0 R>>";
const PAGES: &str = "<</Type/Pages/Count 1/Kids[2 0 R]/MediaBox[0 0 612 792]>>";
const PAGE: &str = "<</Type/Page/Parent 1 0 R/CropBox[10 15 210 315]/Contents 4 0 R>>";

fn flate(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

struct Pdf {
    bytes: Vec<u8>,
    rows: Vec<(usize, u8, usize, usize)>,
}

impl Pdf {
    fn new() -> Self {
        Self {
            bytes: b"%PDF-1.7\n".to_vec(),
            rows: vec![],
        }
    }
    fn ordinary() -> Self {
        let mut pdf = Self::new();
        pdf.object(1, PAGES);
        pdf.object(2, PAGE);
        pdf.object(3, CATALOG);
        pdf
    }
    fn object(&mut self, id: usize, value: &str) {
        self.rows.push((id, 1, self.bytes.len(), 0));
        writeln!(self.bytes, "{id} 0 obj\n{value}\nendobj").unwrap();
    }
    fn stream(&mut self, id: usize, dict: &str, data: &[u8]) -> usize {
        let pos = self.bytes.len();
        self.rows.push((id, 1, pos, 0));
        let len = if dict.contains("/Length") {
            String::new()
        } else {
            format!("/Length {}", data.len())
        };
        writeln!(self.bytes, "{id} 0 obj\n<<{dict}{len}>>stream").unwrap();
        self.bytes.extend(data);
        self.bytes.extend(b"\nendstream\nendobj\n");
        pos
    }
    fn finish(mut self, pos: usize) -> Vec<u8> {
        writeln!(self.bytes, "startxref\n{pos}\n%%EOF").unwrap();
        self.bytes
    }
    fn table(&mut self, root: usize, trailer: &str) -> usize {
        let pos = self.bytes.len();
        self.bytes.extend(b"xref\n0 1\n0000000000 65535 f \n");
        for &(id, kind, offset, generation) in &self.rows {
            let (offset, mode) = if kind == 1 { (offset, 'n') } else { (0, 'f') };
            writeln!(self.bytes, "{id} 1\n{offset:010} {generation:05} {mode} ").unwrap();
        }
        writeln!(
            self.bytes,
            "trailer\n<</Size 100000/Root {root} 0 R{trailer}>>"
        )
        .unwrap();
        pos
    }
    fn classic(mut self) -> Vec<u8> {
        let pos = self.table(3, "");
        self.finish(pos)
    }
    fn xref(&mut self, extra: &str, predictor: usize) -> usize {
        self.rows.sort_unstable();
        let mut index = String::new();
        let mut rows = Vec::new();
        let mut last = [0; 7];
        for &(id, kind, a, b) in &self.rows {
            index += &format!("{id} 1 ");
            let mut row = [0; 7];
            row[0] = kind;
            row[1..5].copy_from_slice(&(a as u32).to_be_bytes());
            row[5..].copy_from_slice(&(b as u16).to_be_bytes());
            match predictor {
                2 => {
                    rows.push(row[0]);
                    rows.extend(row.windows(2).map(|p| p[1].wrapping_sub(p[0])));
                }
                10..=15 => {
                    rows.push(2);
                    rows.extend(row.iter().zip(last).map(|(a, b)| a.wrapping_sub(b)));
                }
                _ => rows.extend(row),
            }
            last = row;
        }
        let dict = format!(
            "/Type/XRef/Size 100000/W[1 4 2]/Index[{index}]/Root 3 0 R{extra}\
             /Filter/FlateDecode/DecodeParms<</Columns 7/Predictor {predictor}>>"
        );
        self.stream(99999, &dict, &flate(&rows))
    }
    fn modern(mut self) -> Vec<u8> {
        let pos = self.xref("", 1);
        self.finish(pos)
    }
    fn packed(&mut self, id: usize, index: &str, count: usize, body: &str, extra: &str) {
        let data = flate(&[index.as_bytes(), body.as_bytes()].concat());
        self.stream(
            id,
            &format!(
                "/Type/ObjStm/N {count}/First {}/Filter/FlateDecode{extra}",
                index.len()
            ),
            &data,
        );
    }
}

fn pdf() -> Vec<u8> {
    Pdf::ordinary().classic()
}

fn check_page(bytes: &[u8]) {
    let doc = inspect_pdf(bytes).unwrap();
    assert_eq!(doc.page_count, 1);
    let p = &doc.pages[0];
    assert_eq!(p.media_box, [0., 0., 612., 792.]);
    assert_eq!(p.crop_box, Some([10., 15., 210., 315.]));
    assert_eq!((p.width, p.height), (200., 300.));
}

fn compressed_tree(count: usize) -> Pdf {
    let mut pdf = Pdf::new();
    let kids = (10..10 + count)
        .map(|i| format!("{i} 0 R "))
        .collect::<String>();
    let mut body = format!("{CATALOG} ");
    let mut index = format!("3 0 1 {} ", body.len());
    body += &format!("<</Type/Pages/Count {count}/Kids[{kids}]/MediaBox[0 0 612 792]>> ");
    pdf.rows.extend([(3, 2, 4, 0), (1, 2, 4, 1)]);
    for n in 0..count {
        index += &format!("{} {} ", 10 + n, body.len());
        body += PAGE;
        body += " ";
        pdf.rows.push((10 + n, 2, 4, 2 + n));
    }
    pdf.packed(4, &index, count + 2, &body, "");
    pdf
}

#[test]
fn compressed_pdf_page_tree_preserves_metadata() {
    check_page(&compressed_tree(1).modern());
}

// Make every stream reachable so aggregate limits exercise real metadata reads.
fn packed_pages(streams: &[(String, usize, String)]) -> Vec<u8> {
    let mut pdf = Pdf::new();
    pdf.object(3, CATALOG);
    let mut kids = String::new();
    for (n, (index, count, body)) in streams.iter().enumerate() {
        let id = index.split_whitespace().next().unwrap().parse().unwrap();
        kids += &format!("{id} 0 R ");
        pdf.rows.push((id, 2, 4 + n, 0));
        pdf.packed(4 + n, index, *count, body, "");
    }
    pdf.object(
        1,
        &format!(
            "<</Type/Pages/Count {}/Kids[{kids}]/MediaBox[0 0 612 792]>>",
            streams.len()
        ),
    );
    pdf.modern()
}

#[test]
fn repeated_offsets_are_rejected_before_expanding_a_million_element_array() {
    let index = (10..22).map(|id| format!("{id} 0 ")).collect();
    let bytes = packed_pages(&[(index, 12, format!("[{}]", "0 ".repeat(1_000_000)))]);
    assert!((2_000..3_000).contains(&bytes.len()), "{}", bytes.len());
    assert!(bytes.windows(7).any(|p| p == b"/ObjStm"));
    assert!(inspect_pdf(&bytes).is_err());
}

#[test]
fn object_stream_indexes_and_document_budgets_are_checked_before_expansion() {
    for (index, count) in [
        ("10 2 11 0 ", 2),
        ("10 0 11 99 ", 2),
        ("10 0 11 2 ", 1),
        ("10 0 11 1 ", 2),
    ] {
        assert!(inspect_pdf(&packed_pages(&[(index.into(), count, PAGE.into())])).is_err());
    }
    let group = |start: usize, n: usize, member: &str| {
        let mut body = format!("{PAGE} ");
        let mut index = format!("{start} 0 ");
        for i in 1..n {
            index += &format!("{} {} ", start + i, body.len());
            body += member;
        }
        (index, n, body)
    };
    let member = format!("({}) ", "x".repeat(250_000));
    check_page(&packed_pages(&[group(10, 2, &"[".repeat(50_001))]));
    let streams: Vec<_> = (0..3).map(|i| group(10 + i * 13, 13, &member)).collect();
    assert!(inspect_pdf(&packed_pages(&streams[..2])).is_ok());
    assert!(inspect_pdf(&packed_pages(&streams)).is_err());
    assert!(inspect_pdf(&packed_pages(&[group(
        10,
        2,
        &format!("({})", "x".repeat(256 * 1024))
    )]))
    .is_err());
    let many = [group(10, 9000, "1 "), group(9010, 9000, "1 ")];
    assert!(inspect_pdf(&packed_pages(&many[..1])).is_ok());
    assert!(inspect_pdf(&packed_pages(&many)).is_err());
    let mut pdf = Pdf::new();
    pdf.object(1, PAGES);
    pdf.object(3, CATALOG);
    pdf.rows.push((2, 2, 4, 0));
    let mut data = flate(format!("2 0 {PAGE}").as_bytes());
    data.resize(4 * 1024 * 1024 + 1, 0);
    pdf.stream(4, "/Type/ObjStm/N 1/First 4/Filter/FlateDecode", &data);
    assert!(inspect_pdf(&pdf.modern()).is_err());
}

#[test]
fn r3_decoded_bytes_are_shared_between_xrefs_and_object_streams() {
    let mut pdf = Pdf::new();
    pdf.object(3, CATALOG);
    pdf.object(
        1,
        &PAGES.replace("Count 1/Kids[2 0 R]", "Count 2/Kids[10 0 R 30 0 R]"),
    );
    let member = " ".repeat(250_000);
    for (id, container) in [(10, 4), (30, 5)] {
        let mut body = PAGE.to_owned();
        let mut index = format!("{id} 0 ");
        for i in 1..=16 {
            index += &format!("{} {} ", id + i, body.len());
            body += &member;
        }
        pdf.packed(container, &index, 17, &body, "");
        pdf.rows.push((id, 2, container, 0));
    }
    let mut ok = Pdf {
        bytes: pdf.bytes.clone(),
        rows: pdf.rows.clone(),
    };
    let pos = ok.xref("", 1);
    assert_eq!(inspect_pdf(&ok.finish(pos)).unwrap().page_count, 2);
    let prev = pdf.stream(
        99,
        "/Type/XRef/Size 90000/W[1 4 2]/Index[1000 80000]/Filter/FlateDecode",
        &flate(&vec![0; 560_000]),
    );
    let pos = pdf.xref(&format!("/Prev {prev}"), 1);
    assert!(matches!(
        inspect_pdf(&pdf.finish(pos)),
        Err(MediaError::Pdf)
    ));
}

#[test]
fn encrypted_object_stream_is_refused_before_loading() {
    let bytes = STANDARD
        .decode(include_str!("fixtures/empty-password-objstm.pdf.b64").trim())
        .unwrap();
    assert_eq!(bytes.len(), 2736);
    assert!(matches!(inspect_pdf(&bytes), Err(MediaError::Pdf)));
}

#[test]
fn parsed_values_are_bounded_across_raw_and_compressed_objects() {
    let packed = |id, count, unit: &str, copies| {
        let member = format!("<</Type/Page/Extra[{}]>> ", unit.repeat(count));
        let index = (0..copies)
            .map(|i| format!("{} {} ", id + i, i * member.len()))
            .collect();
        (index, copies, member.repeat(copies))
    };
    let bytes = packed_pages(&[
        packed(100, 131_050, "[]", 15),
        packed(115, 131_050, "[]", 15),
    ]);
    assert!(bytes.len() < 10_000);
    assert!(inspect_pdf(&bytes).is_err());
    for (count, unit) in [(26_000, "[]"), (101_000, "0 ")] {
        let both = [packed(10, count, unit, 1), packed(11, count, unit, 1)];
        assert!(inspect_pdf(&packed_pages(&both[..1])).is_ok());
        assert!(inspect_pdf(&packed_pages(&both)).is_err());
    }
    let mut pdf = Pdf::new();
    pdf.object(1, PAGES);
    pdf.object(3, CATALOG);
    pdf.object(
        2,
        &format!("<</Type/Page/Extra[{}]>>", "[]".repeat(200_000)),
    );
    assert!(inspect_pdf(&pdf.classic()).is_err());
}

#[test]
fn object_stream_length_must_resolve_before_member_expansion() {
    for (target, valid) in [(5, true), (10, false)] {
        let mut pdf = Pdf::new();
        pdf.object(3, CATALOG);
        pdf.object(2, PAGE);
        pdf.object(1, &PAGES.replace("Count 1", "Count 10 0 R"));
        pdf.rows.push((10, 2, 4, 0));
        pdf.stream(
            4,
            &format!("/Type/ObjStm/N 1/First 5/Length {target} 0 R"),
            b"10 0 1",
        );
        pdf.object(5, "6");
        assert_eq!(inspect_pdf(&pdf.modern()).is_ok(), valid);
    }
}

#[test]
fn ordinary_multipage_tree_fits_the_document_budget() {
    assert_eq!(
        inspect_pdf(&compressed_tree(512).modern())
            .unwrap()
            .page_count,
        512
    );
}

#[test]
fn page_inspection_skips_image_filters_and_resolves_indirect_lengths() {
    let mut pdf = Pdf::ordinary();
    let payload = b"q Q\n% /Encrypt /Length 8 0 R []\n";
    pdf.stream(4, "/Length 5 0 R", payload);
    pdf.object(5, &payload.len().to_string());
    check_page(&pdf.classic());
    let mut jpeg = Cursor::new(Vec::new());
    image::RgbImage::new(1000, 1000)
        .write_to(&mut jpeg, ImageFormat::Jpeg)
        .unwrap();
    for (w, h, count, data, filter) in [
        (1600, 1200, 1, vec![0; 5_760_000], "/FlateDecode"),
        (1000, 1000, 3, vec![0; 3_000_000], "/FlateDecode"),
        (1000, 1000, 1, jpeg.into_inner(), "[/FlateDecode/DCTDecode]"),
    ] {
        let mut pdf = Pdf::ordinary();
        for i in 0..count {
            let dict = format!(
                "/Type/XObject/Subtype/Image/Width {w}/Height {h}\
                 /ColorSpace/DeviceRGB/BitsPerComponent 8/Filter{filter}"
            );
            pdf.stream(4 + i, &dict, &flate(&data));
        }
        check_page(&pdf.classic());
    }
}

fn timed(bytes: &[u8], millis: u128, ok: bool) {
    let start = Instant::now();
    let result = inspect_pdf(bytes);
    let elapsed = start.elapsed();
    eprintln!("{} bytes in {elapsed:?}", bytes.len());
    if ok {
        assert_eq!(result.unwrap().page_count, 1);
    } else {
        assert!(matches!(result, Err(MediaError::Pdf)));
    }
    assert!(elapsed.as_millis() < millis, "{elapsed:?}");
}

fn padded_flate(data: &[u8], blocks: usize) -> Vec<u8> {
    let mut encoded = flate(data);
    // Empty, non-final stored blocks after the zlib header leave the checksum intact.
    encoded.splice(2..2, [0, 0, 0, 255, 255].repeat(blocks));
    encoded
}

#[test]
fn r4_shared_object_streams_charge_each_decode() {
    fn shared(blocks: usize) -> Vec<u8> {
        let mut pdf = Pdf::new();
        pdf.object(3, CATALOG);
        let mut kids = String::new();
        let mut index = String::new();
        let mut body = String::new();
        for i in 0..120 {
            let page = 200 + i;
            kids += &format!("{page} 0 R ");
            index += &format!("{page} {} ", body.len());
            body += PAGE;
            pdf.rows.push((page, 2, 10 + i, i));
        }
        pdf.object(
            1,
            &format!("<</Type/Pages/Count 120/Kids[{kids}]/MediaBox[0 0 612 792]>>"),
        );
        // Each indexed header comments out its successors up to the common dictionary.
        for id in 10..129 {
            pdf.rows.push((id, 1, pdf.bytes.len(), 0));
            write!(pdf.bytes, "{id} 0 obj %").unwrap();
        }
        pdf.stream(
            129,
            &format!(
                "/Type/ObjStm/N 120/First {}/Filter/FlateDecode",
                index.len()
            ),
            &padded_flate((index + &body).as_bytes(), blocks),
        );
        pdf.modern()
    }
    assert_eq!(inspect_pdf(&shared(1)).unwrap().page_count, 120);
    timed(&shared(50_000), 500, false);
}

#[test]
fn r4_shared_xref_streams_charge_each_prev_section() {
    fn shared(blocks: usize) -> Vec<u8> {
        let mut pdf = Pdf::ordinary();
        let mut prev = pdf.table(3, "");
        for id in 100..162 {
            let pos = pdf.bytes.len();
            write!(pdf.bytes, "{id} 0 obj<</Prev {prev} %").unwrap();
            prev = pos;
        }
        let data = padded_flate(&[0; 3], blocks);
        writeln!(
            pdf.bytes,
            "\n/Type/XRef/Size 1/W[1 1 1]/Filter/FlateDecode/Length {}>>stream",
            data.len()
        )
        .unwrap();
        pdf.bytes.extend(data);
        pdf.bytes.extend(b"\nendstream\nendobj\n");
        pdf.finish(prev)
    }
    check_page(&shared(1));
    timed(&shared(50_000), 500, false);
}

#[test]
fn r4_inner_filter_and_object_stream_share_compressed_budget() {
    fn mixed(blocks: usize) -> Vec<u8> {
        let mut pdf = Pdf::new();
        pdf.object(1, PAGES);
        pdf.object(3, CATALOG);
        pdf.stream(
            4,
            "/Type/ObjStm/N 1/First 4/Filter/FlateDecode",
            &padded_flate(format!("2 0 {PAGE}").as_bytes(), 100_000),
        );
        pdf.rows.push((2, 2, 4, 0));
        let prev = pdf.stream(
            5,
            "/Type/XRef/Size 1/W[1 1 1]/Filter[/FlateDecode/FlateDecode]",
            &flate(&padded_flate(&[0; 3], blocks)),
        );
        let pos = pdf.xref(&format!("/Prev {prev}"), 1);
        pdf.finish(pos)
    }
    check_page(&mixed(100_000));
    assert!(matches!(inspect_pdf(&mixed(110_000)), Err(MediaError::Pdf)));
}

#[test]
fn r4_indirect_xref_length_excludes_unrelated_tail() {
    let mut pdf = Pdf::ordinary();
    let data = flate(&[0; 3]);
    pdf.object(5, &data.len().to_string());
    let prev = pdf.table(3, "");
    let pos = pdf.stream(
        6,
        &format!(
            "/Type/XRef/Size 8/Index[0 1]/W[1 1 1]/Prev {prev}/Length 5 0 R/Filter/FlateDecode"
        ),
        &data,
    );
    pdf.stream(7, "", &vec![0; 1024 * 1024]);
    check_page(&pdf.finish(pos));
}

#[test]
fn r4_duplicate_keys_keep_last_value_but_never_mask_encryption() {
    let mut pdf = Pdf::new();
    pdf.object(1, PAGES);
    pdf.object(2, PAGE);
    pdf.object(
        3,
        "<</Type/Catalog/PageMode/UseNone/Pages 9 0 R/PageMode/UseOutlines/Pages 1 0 R>>",
    );
    pdf.object(5, "<<>>");
    pdf.object(6, "<<>>");
    let pos = pdf.table(3, "/Info 5 0 R/Info 6 0 R");
    check_page(&pdf.finish(pos));
    for keys in [
        "/Encrypt 5 0 R",
        "/Encrypt 5 0 R/Encrypt null",
        "/Encrypt null/E#6ecrypt 5 0 R",
    ] {
        let mut pdf = Pdf::ordinary();
        let pos = pdf.table(3, keys);
        assert!(matches!(
            inspect_pdf(&pdf.finish(pos)),
            Err(MediaError::Pdf)
        ));
    }
}

#[test]
fn r4_empty_branch_preserves_declared_page_count() {
    fn tree(count: usize, kids: &str) -> Vec<u8> {
        let mut pdf = Pdf::new();
        pdf.object(
            1,
            &format!("<</Type/Pages/Count {count}/Kids[{kids}]/MediaBox[0 0 612 792]>>"),
        );
        pdf.object(2, PAGE);
        pdf.object(3, CATALOG);
        pdf.object(5, "<</Type/Pages/Parent 1 0 R/Count 0/Kids[]>>");
        pdf.classic()
    }
    check_page(&tree(1, "5 0 R 2 0 R"));
    for bytes in [tree(0, "5 0 R"), tree(1, "5 0 R"), tree(2, "5 0 R 2 0 R")] {
        assert!(matches!(inspect_pdf(&bytes), Err(MediaError::Pdf)));
    }
}

fn chain(n: usize, count: usize) -> Vec<u8> {
    let mut pdf = Pdf::ordinary();
    let data = flate(&flate(&vec![0; count * 3]));
    let base = pdf.rows.clone();
    let mut prev = String::new();
    for i in 0..n {
        let start = 1000 + i * count;
        let dict = format!(
            "/Type/XRef/Size {}/W[1 1 1]/Index[{start} {count}]\
             /Filter[/FlateDecode/FlateDecode]{prev}",
            start + count
        );
        let pos = pdf.stream(100 + i, &dict, &data);
        prev = format!("/Prev {pos}");
    }
    pdf.rows = base;
    let pos = pdf.xref(&prev, 1);
    pdf.finish(pos)
}

#[test]
fn r3_chained_xref_streams_charge_free_entries_before_decode() {
    let bytes = chain(60, 1_390_000);
    assert!(bytes.len() < 16_000);
    timed(&bytes, 100, false);
    check_page(&chain(2, 49_000));
    assert!(inspect_pdf(&chain(2, 50_000)).is_err());
    assert!(inspect_pdf(&chain(64, 1)).is_err());
    let mut pdf = Pdf::ordinary();
    let pos = pdf.table(3, &format!("/Prev {}", pdf.bytes.len()));
    assert!(inspect_pdf(&pdf.finish(pos)).is_err());
}

#[test]
fn r3_embedded_arrays_are_charged_only_when_reachable() {
    for comment in [false, true] {
        let mut pdf = Pdf::ordinary();
        let pairs = 15 * 512 * 1024;
        if comment {
            pdf.bytes.extend(b"%%EOF ");
        } else {
            writeln!(
                pdf.bytes,
                "4 0 obj\n<</Type/XRef/Length {}>>stream",
                pairs * 2 + b"5 0 obj [] endobj\n".len()
            )
            .unwrap();
        }
        pdf.rows.push((5, 1, pdf.bytes.len(), 0));
        pdf.bytes.extend(b"5 0 obj [");
        pdf.bytes.extend(b"[]".repeat(pairs));
        pdf.bytes.extend(b"] endobj\n");
        if !comment {
            pdf.bytes.extend(b"endstream\nendobj\n");
        }
        let mut bytes = pdf.classic();
        timed(&bytes, 50, true);
        for needle in [b"/Root 3".as_slice(), b"/Pages 1"] {
            let idx = bytes
                .windows(needle.len())
                .position(|s| s == needle)
                .unwrap()
                + needle.len()
                - 1;
            let old = bytes[idx];
            bytes[idx] = b'5';
            timed(&bytes, 50, false);
            bytes[idx] = old;
        }
        let needle = b"[0 0 612 792]";
        let start = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        bytes[start..start + needle.len()].copy_from_slice(b" 5 0 R       ");
        timed(&bytes, 50, false);
    }
}

#[test]
fn r3_rejects_encryption_in_wrapped_xref_and_previous_trailers() {
    for name in ["/Encrypt", "/E#6ecrypt", "/#45n#63ry#70t"] {
        let mut pdf = Pdf::ordinary();
        let prev = pdf.table(3, &format!("{name} 6 0 R"));
        let pos = pdf.table(3, &format!("/Prev {prev}"));
        assert!(matches!(
            inspect_pdf(&pdf.finish(pos)),
            Err(MediaError::Pdf)
        ));
        for encrypted in [false, true] {
            let mut pdf = Pdf::ordinary();
            pdf.bytes
                .extend(b"9 0 obj <</Type/XRef/Length 0000000000>>stream\n");
            let start = pdf.bytes.len();
            let extra = if encrypted {
                format!("{name} 6 0 R")
            } else {
                String::new()
            };
            let pos = pdf.xref(&extra, 1);
            let len = pdf.bytes.len() - start;
            pdf.bytes[start - 19..start - 9].copy_from_slice(format!("{len:010}").as_bytes());
            pdf.bytes.extend(b"endstream\nendobj\n");
            assert_eq!(inspect_pdf(&pdf.finish(pos)).is_ok(), !encrypted);
        }
    }
}

#[test]
fn r3_opaque_content_needs_no_end_search_or_endobj() {
    let mut pdf = Pdf::ordinary();
    pdf.rows.push((4, 1, pdf.bytes.len(), 0));
    pdf.bytes.extend(b"4 0 obj <<>>stream\n");
    pdf.bytes.extend(b"endstream%".repeat(104_858));
    pdf.bytes.extend(b"\nendstream\nendobj\n");
    timed(&pdf.classic(), 50, true);
    let mut pdf = Pdf::ordinary();
    pdf.rows.push((4, 1, pdf.bytes.len(), 0));
    pdf.bytes
        .extend(b"4 0 obj <</Length 4>>stream\nq Q\nendstream\n");
    check_page(&pdf.classic());
}

#[test]
fn r3_hybrid_and_predictor_xrefs_resolve_compressed_pages() {
    for predictor in [2, 12, 15] {
        let mut pdf = compressed_tree(1);
        let pos = pdf.xref("", predictor);
        check_page(&pdf.finish(pos));
    }
    let mut pdf = compressed_tree(1);
    let hybrid = pdf.xref("", 12);
    let pos = pdf.table(3, &format!("/XRefStm {hybrid}"));
    check_page(&pdf.finish(pos));
    let mut pdf = Pdf::ordinary();
    let hybrid = pdf.xref("/E#6Ecrypt null", 1);
    let pos = pdf.table(3, &format!("/XRefStm {hybrid}"));
    assert!(inspect_pdf(&pdf.finish(pos)).is_err());
}

#[test]
fn indirect_inherited_page_fields_and_tree_cycles() {
    for (depth, valid) in [(31, true), (32, false)] {
        let mut pdf = Pdf::new();
        pdf.object(1, PAGES);
        pdf.object(
            2,
            &format!(
                "<</Type/Page/Extra{}{}>>",
                "[".repeat(depth),
                "]".repeat(depth)
            ),
        );
        pdf.object(3, CATALOG);
        assert_eq!(inspect_pdf(&pdf.classic()).is_ok(), valid);
    }
    let mut pdf = Pdf::new();
    for (i, body) in [
        "<</Type/Pages/Count 4 0 R/Kids 5 0 R/MediaBox 6 0 R/CropBox 7 0 R>>",
        "<</Type/Page/Parent 1 0 R>>",
        CATALOG,
        "1",
        "[2 0 R]",
        "[0 0 612 8 0 R]",
        "[10 15 210 315]",
        "792",
    ]
    .iter()
    .enumerate()
    {
        pdf.object(i + 1, body);
    }
    check_page(&pdf.classic());
    for body in [
        "<</Type/Pages/Kids[1 0 R]/Count 1>>",
        "<</Type/Pages/Kids 1 0 R/Count 1>>",
    ] {
        let mut pdf = Pdf::new();
        pdf.object(3, CATALOG);
        pdf.object(1, body);
        assert!(inspect_pdf(&pdf.classic()).is_err());
    }
}

#[test]
fn pdf_inspects_inherited_media_and_crop() {
    let info = inspect_pdf(&pdf()).unwrap();
    assert_eq!(info.page_count, 1);
    assert_eq!(info.pages[0].media_box, [0., 0., 612., 792.]);
    assert_eq!((info.pages[0].width, info.pages[0].height), (200., 300.));
    for bad in [b"no".as_slice(), b"%PDF-1.7\n%%EOF"] {
        assert!(inspect_pdf(bad).is_err());
    }
}

#[test]
fn planned_segments_round_trip_through_json() {
    let plan: Value = serde_json::from_str(&handle_json_request(
        r#"{"op":"plan_manual_split","cutRatios":[0.3,0.7]}"#,
    ))
    .unwrap();
    let mut request = json!({"op":"slice_image","plan":plan["result"],"bytesBase64":STANDARD.encode(png(RgbaImage::new(10,10)))});
    let response: Value = serde_json::from_str(&handle_json_request(&request.to_string())).unwrap();
    assert_eq!(response["result"]["segments"][1]["height"], 4);
    request["cutRatios"] = json!([0.6]);
    let conflict: Value = serde_json::from_str(&handle_json_request(&request.to_string())).unwrap();
    assert_eq!(conflict["ok"], false);
}

#[test]
fn oversized_input_and_invalid_pdf_metadata_are_rejected() {
    let mut raw = vec![0; 16 * 1024 * 1024 + 1];
    raw[..5].copy_from_slice(b"%PDF-");
    assert!(inspect_pdf(&raw).is_err());
    let mut pdf = Pdf::new();
    pdf.object(1, &PAGES.replace("Count 1", "Count 4097"));
    pdf.object(2, PAGE);
    pdf.object(3, CATALOG);
    assert!(inspect_pdf(&pdf.classic()).is_err());
}

#[test]
fn service_dispatches_all_operations() {
    let bytes = STANDARD.encode(png(RgbaImage::from_pixel(4, 4, Rgba([0, 0, 0, 255]))));
    for request in [
        json!({"op":"plan_auto_split","width":10,"height":50}),
        json!({"op":"plan_manual_split","cutRatios":[0.5]}),
        json!({"op":"inspect_pdf","bytesBase64":STANDARD.encode(pdf())}),
        json!({"op":"slice_image","bytesBase64":bytes,"cutRatios":[0.5]}),
        json!({"op":"optimize_photo","bytesBase64":bytes}),
        json!({"op":"extract_seal","bytesBase64":bytes}),
    ] {
        let response: Value =
            serde_json::from_str(&handle_json_request(&request.to_string())).unwrap();
        assert_eq!(response["ok"], true, "{response}");
    }
    for request in [
        "{",
        r#"{"op":"plan_manual_split","cutRatios":[0]}"#,
        r#"{"op":"inspect_pdf","bytesBase64":"?!"}"#,
    ] {
        assert_eq!(
            serde_json::from_str::<Value>(&handle_json_request(request)).unwrap()["ok"],
            false
        );
    }
}
