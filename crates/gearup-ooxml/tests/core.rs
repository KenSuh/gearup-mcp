use base64::{engine::general_purpose::STANDARD, Engine};
use gearup_ooxml::*;
use serde_json::{json, Value};
use std::io::{Cursor, Read, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

#[test]
fn empty_and_cdata_runs_remain_addressable() {
    let input = archive(&[(
        SLIDE,
        br#"<a:p><a:t xml:space="preserve" /><a:t></a:t><a:t><![CDATA[<&]]>&amp;&#38;</a:t></a:p>"#,
    )]);
    let s = inspect_pptx(&input).unwrap();
    assert_eq!(s.slides[0].slide.runs[2].text, "<&&&");
    let out = patch_pptx(
        &input,
        &req(vec![
            replace(SLIDE, 0, " <"),
            replace(SLIDE, 1, "B"),
            replace(SLIDE, 2, ""),
        ]),
    )
    .unwrap();
    let s = inspect_pptx(&out.bytes).unwrap();
    let runs = &s.slides[0].slide.runs;
    assert_eq!(runs[0].text, " <");
    assert_eq!(runs[1].text, "B");
    assert_eq!(runs[2].text, "");
}

#[test]
fn count_and_byte_caps_and_compressible_replacement() {
    let mut input = ppt();
    let end = input.len() - 22;
    input[end + 10..end + 12].copy_from_slice(&2049u16.to_le_bytes());
    assert!(matches!(inspect_pptx(&input), Err(OoxmlError::Limit)));
    let text = "a".repeat(1 << 20);
    let out = patch_pptx(&ppt(), &req(vec![replace(SLIDE, 0, &text)])).unwrap();
    assert_eq!(
        inspect_pptx(&out.bytes).unwrap().slides[0].slide.runs[0].text,
        text
    );
}

fn archive(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, data) in parts {
        w.start_file(*path, SimpleFileOptions::default()).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}
fn member(bytes: &[u8], name: &str) -> Vec<u8> {
    let mut z = ZipArchive::new(Cursor::new(bytes)).unwrap();
    let mut data = Vec::new();
    z.by_name(name).unwrap().read_to_end(&mut data).unwrap();
    data
}
const SLIDE: &str = "ppt/slides/slide2.xml";
const NOTE: &str = "ppt/notesSlides/notesSlide2.xml";
const SEC: &str = "Contents/section0.xml";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\nnew";
fn ppt() -> Vec<u8> {
    archive(&[("ppt/slides/slide10.xml",b"<p:sld/>"),(SLIDE,br#"<p:sld><a:p><a:r><a:rPr b="1"/><a:t> A &amp; B </a:t></a:r></a:p><a:tbl><a:tr><a:tc><a:p><a:t>cell</a:t></a:p></a:tc><a:tc/></a:tr></a:tbl></p:sld>"#),(NOTE,b"<a:p><a:t>notes</a:t></a:p>"),("ppt/media/i.png",b"old"),("ppt/theme/theme1.xml",b"<theme/>")])
}
fn hwp() -> Vec<u8> {
    archive(&[(SEC,b"<hs:sec><hp:p><hp:t>Hi<hp:tab/>there</hp:t><hp:tbl><hp:tr><hp:tc><hp:p><hp:t>cell</hp:t></hp:p></hp:tc></hp:tr></hp:tbl></hp:p></hs:sec>"),("BinData/a.png",b"old"),("mimetype",b"application/hwp+zip")])
}
fn replace(part: &str, run: usize, text: &str) -> Patch {
    Patch::Text {
        part: part.into(),
        run,
        text: text.into(),
    }
}
fn media(part: &str, bytes: &[u8]) -> Patch {
    Patch::Media {
        part: part.into(),
        bytes: bytes.to_vec(),
    }
}
fn req(patches: Vec<Patch>) -> PatchRequest {
    PatchRequest {
        expected_revision_sha256: None,
        patches,
    }
}
#[test]
fn bom_offsets_survive_inspect_patch_and_reopen_in_both_formats() {
    let slide = "\u{feff}<a:p><a:t>한글 &amp; A</a:t><a:t/></a:p>";
    let input = archive(&[(SLIDE, slide.as_bytes())]);
    assert_eq!(
        inspect_pptx(&input).unwrap().slides[0].slide.runs[0].text,
        "한글 & A"
    );
    let out = patch_pptx(
        &input,
        &req(vec![replace(SLIDE, 0, "B"), replace(SLIDE, 1, "끝")]),
    )
    .unwrap();
    assert_eq!(
        member(&out.bytes, SLIDE),
        "\u{feff}<a:p><a:t>B</a:t><a:t>끝</a:t></a:p>".as_bytes()
    );
    assert_eq!(
        inspect_pptx(&out.bytes).unwrap().slides[0].slide.runs[1].text,
        "끝"
    );

    let section = "\u{feff}<hs:sec><hp:p><hp:t>hello</hp:t></hp:p></hs:sec>";
    let input = archive(&[
        (SEC, section.as_bytes()),
        ("mimetype", b"application/hwp+zip"),
    ]);
    assert_eq!(
        inspect_hwpx(&input).unwrap().sections[0].runs[0].text,
        "hello"
    );
    let out = patch_hwpx(&input, &req(vec![replace(SEC, 0, "새 글")])).unwrap();
    assert_eq!(
        member(&out.bytes, SEC),
        section.replace("hello", "새 글").as_bytes()
    );
    assert_eq!(
        inspect_hwpx(&out.bytes).unwrap().sections[0].runs[0].text,
        "새 글"
    );
}

#[test]
fn only_changed_hwpx_paragraphs_lose_direct_line_layout() {
    let stale = "<hp:linesegarray><hp:lineseg/></hp:linesegarray>";
    let section = format!("\u{feff}<hs:sec><hp:p><hp:run><hp:t>old</hp:t><hp:linesegarray/></hp:run>{stale}</hp:p><hp:p><hp:t>next</hp:t>{stale}</hp:p></hs:sec>");
    let input = archive(&[
        (SEC, section.as_bytes()),
        ("mimetype", b"application/hwp+zip"),
    ]);
    let out = patch_hwpx(&input, &req(vec![replace(SEC, 0, "longer")])).unwrap();
    assert_eq!(
        member(&out.bytes, SEC),
        section
            .replace("old", "longer")
            .replacen(stale, "", 1)
            .as_bytes()
    );
}

#[test]
fn slide_with_relationships_does_not_claim_orphan_notes() {
    let bytes = archive(&[
        (SLIDE, b"<s/>"),
        (NOTE, b"<a:t>N</a:t>"),
        ("ppt/slides/_rels/slide2.xml.rels", b"<Relationships/>"),
    ]);
    assert!(inspect_pptx(&bytes).unwrap().slides[0].notes.is_none());
}

#[test]
fn slide_order_cells_notes_and_whitespace() {
    let p = inspect_pptx(&ppt()).unwrap();
    assert_eq!(p.slides[0].slide.part, SLIDE);
    let slide = &p.slides[0];
    assert_eq!(slide.slide.runs[0].text, " A & B ");
    assert_eq!(slide.slide.tables[0].cells.len(), 2);
    assert_eq!(slide.slide.tables[0].cells[0].runs, [1]);
    assert_eq!(slide.notes.as_ref().unwrap().runs[0].text, "notes");
    assert_eq!(p.media, ["ppt/media/i.png"]);
}
#[test]
fn relationships_override_numeric_order_and_note_suffix() {
    let bytes=archive(&[("ppt/presentation.xml",br#"<p:presentation><p:sldIdLst><p:sldId id="20" r:id="rId1"/><p:sldId id="21" r:id="rId2"/></p:sldIdLst></p:presentation>"#),
 ("ppt/_rels/presentation.xml.rels",br#"<Relationships><Relationship Id="rId1" Target="slides/slide3.xml"/><Relationship Id="rId2" Target="slides/slide2.xml"/></Relationships>"#),
 ("ppt/slides/slide3.xml",b"<s/>"),(SLIDE,b"<s/>"),("ppt/slides/_rels/slide3.xml.rels",br#"<Relationships><Relationship Id="rN" Target="../notesSlides/notesSlide2.xml" Type="urn:example/notesSlide"/></Relationships>"#),(NOTE,b"<a:t>N</a:t>")]);
    let s = inspect_pptx(&bytes).unwrap();
    assert_eq!(s.slides[0].slide.part, "ppt/slides/slide3.xml");
    assert_eq!(s.slides[0].notes.as_ref().unwrap().part, NOTE);
    assert!(s.slides[1].notes.is_none());
}
#[test]
fn surgical_pptx_and_repeatability() {
    let input = ppt();
    let text = "<x> & \"한글\"";
    let mut r = req(vec![
        replace(SLIDE, 0, text),
        replace(SLIDE, 1, "new"),
        replace(NOTE, 0, "n"),
        media("ppt/media/i.png", PNG),
    ]);
    r.expected_revision_sha256 = Some(inspect_pptx(&input).unwrap().revision_sha256);
    let out = patch_pptx(&input, &r).unwrap();
    assert_eq!(out.bytes, patch_pptx(&input, &r).unwrap().bytes);
    assert_eq!(out.applied_patches_count, 4);
    let s = inspect_pptx(&out.bytes).unwrap();
    assert_eq!(s.revision_sha256, out.new_revision_sha256);
    assert_eq!(s.slides[0].slide.runs[0].text, text);
    assert_eq!(s.slides[0].slide.runs[1].text, "new");
    assert_eq!(s.slides[0].notes.as_ref().unwrap().runs[0].text, "n");
    assert_eq!(member(&out.bytes, "ppt/theme/theme1.xml"), b"<theme/>");
    assert_eq!(member(&out.bytes, "ppt/media/i.png"), PNG);
    assert!(String::from_utf8(member(&out.bytes, SLIDE))
        .unwrap()
        .contains("<a:rPr b=\"1\"/><a:t>&lt;x&gt; &amp;"));
    assert!(matches!(
        patch_pptx(&out.bytes, &r),
        Err(OoxmlError::RevisionConflict)
    ));
}
#[test]
fn hwpx_preserves_controls_and_stores_mimetype_first() {
    let input = hwp();
    let s = inspect_hwpx(&input).unwrap();
    assert_eq!(s.sections[0].paragraphs.len(), 2);
    assert_eq!(s.sections[0].tables[0].cells[0].runs, [2]);
    assert_eq!(s.images, ["BinData/a.png"]);
    let mut r = req(vec![replace(SEC, 1, "<&>"), media("BinData/a.png", PNG)]);
    r.expected_revision_sha256 = Some(s.revision_sha256);
    let out = patch_hwpx(&input, &r).unwrap();
    let mut z = ZipArchive::new(Cursor::new(&out.bytes)).unwrap();
    let first = z.by_index(0).unwrap();
    assert_eq!(first.name_raw(), b"mimetype");
    assert_eq!(first.compression(), CompressionMethod::Stored);
    assert!(String::from_utf8(member(&out.bytes, SEC))
        .unwrap()
        .contains("Hi<hp:tab/>&lt;&amp;&gt;"));
    assert_eq!(member(&out.bytes, "BinData/a.png"), PNG);
    assert_eq!(
        inspect_hwpx(&out.bytes).unwrap().revision_sha256,
        out.new_revision_sha256
    );
    assert!(matches!(
        patch_hwpx(&out.bytes, &r),
        Err(OoxmlError::RevisionConflict)
    ));
}
#[test]
fn rejects_bad_targets_and_payloads() {
    for patch in [
        media("ppt/media/i.png", b"GIF89a"),
        media("ppt/theme/theme1.xml", PNG),
        replace(SLIDE, 88, "a"),
        replace(NOTE, 0, "\0"),
        replace("ppt/theme/theme1.xml", 0, "b"),
    ] {
        assert!(patch_pptx(&ppt(), &req(vec![patch])).is_err());
    }
    assert!(patch_hwpx(&hwp(), &req(vec![media("BinData/a.png", b"junk")])).is_err());
}
#[test]
fn rejects_bombs_traversal_and_malformed_xml() {
    let data = vec![0; 1 << 20];
    let bomb = archive(&[("mimetype", b"application/hwp+zip"), (SEC, &data)]);
    assert!(matches!(inspect_hwpx(&bomb), Err(OoxmlError::Limit)));
    for path in ["../bad", "/abs", "C:/bad", "a\\b", "x/../bad"] {
        assert!(inspect_pptx(&archive(&[(SLIDE, b"<s/>"), (path, b"x")])).is_err());
    }
    for xml in ["<root>", "<!DOCTYPE x><s/>", "<a:t>&fake;</a:t>"] {
        assert!(inspect_pptx(&archive(&[(SLIDE, xml.as_bytes())])).is_err());
    }
}
#[test]
fn rejects_paths_that_differ_only_in_case() {
    for path in [
        "PPT/Slides/Slide2.xml",
        "ppt/media/I.PNG",
        "ppt/media/i.png/",
    ] {
        let parts: [(&str, &[u8]); 3] = [(SLIDE, b"<s/>"), ("ppt/media/i.png", PNG), (path, b"")];
        let input = archive(&parts);
        assert!(
            matches!(inspect_pptx(&input), Err(OoxmlError::InvalidPackage)),
            "{path}"
        );
        assert!(inspect_pptx(&archive(&parts[..2])).is_ok());
    }
    let input = archive(&[
        ("mimetype", b"application/hwp+zip"),
        (SEC, b"<s/>"),
        ("contents/SECTION0.xml", b"<s/>"),
    ]);
    assert!(matches!(
        inspect_hwpx(&input),
        Err(OoxmlError::InvalidPackage)
    ));
}
#[test]
fn rejects_compression_other_than_stored_and_deflated() {
    let with_method = |method: u16| {
        let mut input = archive(&[(SLIDE, b"<s/>")]);
        // The method is 8 bytes into the local header and 10 into the one of the directory.
        for (signature, offset) in [(b"PK\x03\x04", 8), (b"PK\x01\x02", 10)] {
            let at = input.windows(4).position(|w| w == signature).unwrap() + offset;
            assert_eq!(input[at..at + 2], 8u16.to_le_bytes());
            input[at..at + 2].copy_from_slice(&method.to_le_bytes());
        }
        input
    };
    assert!(inspect_pptx(&with_method(8)).is_ok());
    // Deflate64, BZIP2, LZMA, Zstandard, XZ, PPMd and a number that means nothing.
    for method in [9, 12, 14, 93, 95, 98, 1234] {
        assert!(
            matches!(
                inspect_pptx(&with_method(method)),
                Err(OoxmlError::InvalidPackage)
            ),
            "{method}"
        );
    }
}
#[test]
fn service_all_operations() {
    for (family, data, part) in [("pptx", ppt(), SLIDE), ("hwpx", hwp(), SEC)] {
        for action in ["inspect", "patch"] {
            let mut q =
                json!({"op":format!("{family}_{action}"),"bytes_base64":STANDARD.encode(&data)});
            if action == "patch" {
                q["request"] = json!({"patches":[{"kind":"text","part":part,"run":0,"text":"ok"}]});
            }
            let answer: Value = serde_json::from_str(&handle_json_request(&q.to_string())).unwrap();
            assert_eq!(answer["ok"], true, "{answer}");
            if action == "patch" {
                assert!(answer["result"]["bytes_base64"].is_string());
            }
        }
    }
    assert!(handle_json_request("{}").contains("\"ok\":false"));
}
