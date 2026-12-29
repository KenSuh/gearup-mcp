#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};
use gearup_landing_validator::{
    handle_json_request, validate_bundle, UploadKind, ValidateBundleInput, ValidationReport,
};
use image::{ImageFormat, RgbaImage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

fn poster() -> Vec<u8> {
    let mut bytes = Cursor::new(Vec::new());
    RgbaImage::new(4, 4)
        .write_to(&mut bytes, ImageFormat::WebP)
        .unwrap();
    bytes.into_inner()
}
fn validate(kind: UploadKind, bytes: Vec<u8>) -> ValidationReport {
    validate_bundle(ValidateBundleInput { kind, bytes }).unwrap()
}
fn bundle(html: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    bundle_document(&format!("<!doctype html>{html}"), extra)
}
fn bundle_document(html: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let poster = poster();
    for &(path, bytes) in [
        ("index.html", html.as_bytes()),
        ("assets/poster.webp", &poster[..]),
    ]
    .iter()
    .chain(extra)
    {
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        if path == "assets/link.webp" {
            zip.add_symlink(path, "poster.webp", opts).unwrap();
        } else {
            zip.start_file(path, opts).unwrap();
            zip.write_all(bytes).unwrap();
        }
    }
    zip.finish().unwrap().into_inner()
}
fn reject(bytes: Vec<u8>, code: &str) {
    let r = validate(UploadKind::Zip, bytes);
    assert!(!r.ok && r.assets.is_empty());
    assert_eq!(r.findings[0].code, code);
}

#[test]
fn noscript_raw_text_cannot_end_in_attributes_or_comments() {
    for inner in [
        r#"<p><img src="assets/poster.webp" alt="</noscript><iframe src='https://evil.example/'></iframe>"></p>"#,
        "<!-- </NoScRiPt ><img src='https://evil.example/'> -->",
    ] {
        reject(
            bundle(&format!("<noscript>{inner}</noscript>"), &[]),
            "HTML_FALLBACK",
        );
    }
    assert!(
        validate(
            UploadKind::Zip,
            bundle("<noscript><!-- ok --><p>fallback</p></noscript>", &[])
        )
        .ok
    );
}

#[test]
fn css_punctuation_and_video_autoplay_match_supplier_policy() {
    let html = r#"<style>.md\:flex{display:flex}.w-1\/2{width:50%}.a\,\.\:\'\%\#\(\)\[\]\/{color:red}p{content:'it\'s'}</style><video src="assets/demo.mp4" autoplay></video>"#;
    let files = [("assets/demo.mp4", &b"\0\0\0\x18ftypisom"[..])];
    assert!(validate(UploadKind::Zip, bundle(html, &files)).ok);
    reject(bundle("<p autoplay></p>", &[]), "HTML_ATTRIBUTE");
    reject(bundle("<video autoplay></video>", &[]), "HTML_ATTRIBUTE");
    reject(
        bundle(
            r#"<video autoplay><source src="assets/demo.mp4"></video>"#,
            &files,
        ),
        "HTML_ATTRIBUTE",
    );
    assert!(
        validate(
            UploadKind::Zip,
            bundle(
                r#"<video autoplay poster="assets/poster.webp"></video>"#,
                &[]
            )
        )
        .ok
    );
    for css in [
        r"@im\70ort 'a.css';",
        r"p{background:u\rl(x)}",
        r"p{x:e\78pression(x)}",
        r".x\{color:red}",
        r".x\",
    ] {
        reject(bundle(&format!("<style>{css}</style>"), &[]), "CSS_SYNTAX");
    }
    reject(
        bundle(
            r"<style>.a\'{background:url(https://evil.example/)}</style>",
            &[],
        ),
        "ASSET_REFERENCE",
    );
}

#[test]
fn doctype_and_layer_forms_match_supplier_policy() {
    assert!(
        validate(
            UploadKind::Zip,
            bundle_document("\u{feff}<!doctype html><p>ok</p>", &[])
        )
        .ok
    );
    for doc in [
        "\u{feff}\u{feff}<!doctype html>",
        "<p>x</p>",
        "<!doctype svg><p>x</p>",
        "<p>x</p><!doctype html>",
        "<!doctype html><!doctype html>",
    ] {
        reject(bundle_document(doc, &[]), "INVALID_HTML");
    }
    for css in [
        "@layer a,b;",
        "@layer;",
        "@layer a.b;",
        "@layer a b;",
        "@layer a/*{*/,b;",
        "@layer 'a'{}",
    ] {
        reject(bundle(&format!("<style>{css}</style>"), &[]), "CSS_AT_RULE");
    }
    for css in [
        "@layer a-b_1;",
        "@layer /* theme */ top;",
        "@layer theme.base{p{color:red}}",
        "@layer {p{color:red}}",
    ] {
        assert!(
            validate(
                UploadKind::Zip,
                bundle_document(&format!(" \n<!DOCTYPE HTML><style>{css}</style>"), &[])
            )
            .ok
        );
    }
}

#[test]
fn archive_starts_with_first_local_header_and_ends_after_comment() {
    let zip = bundle("<p>x</p>", &[]);
    for prefix in [b"not a zip prefix".as_slice(), b"PK\x03\x04fake"] {
        reject([prefix, &zip].concat(), "INVALID_ZIP");
    }
    let mut extra = zip.clone();
    extra.extend_from_slice(b"junk");
    reject(extra, "INVALID_ZIP");
    let mut repeated_end = zip.clone();
    repeated_end.extend_from_slice(&zip[zip.len() - 22..]);
    reject(repeated_end, "INVALID_ZIP");
    let mut commented = zip;
    let len = commented.len();
    commented[len - 2..].copy_from_slice(&4u16.to_le_bytes());
    commented.extend_from_slice(b"note");
    assert!(validate(UploadKind::Zip, commented.clone()).ok);
    commented.push(0);
    reject(commented, "INVALID_ZIP");
}

#[test]
fn single_html_poster_and_service_contract() {
    let html = format!(
        r#"<!doctype html><html lang="ko"><head><title>Title</title></head><body><main><img src="data:image/webp;base64,{}" alt=""></main></body></html>"#,
        STANDARD.encode(poster())
    );
    let request = json!({"kind":"html","bytesBase64":STANDARD.encode(&html)});
    let result: Value = serde_json::from_str(&handle_json_request(&request.to_string())).unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["runtimeId"], "gearup-sandbox-v2");
    assert_eq!(result["policyVersion"], "supplier-landing-v2");
    assert_eq!(
        result["assets"][0]["sha256"],
        format!("{:x}", Sha256::digest(html.as_bytes()))
    );
    assert_eq!(result["totalBytes"], html.len());
    assert!(result["elapsedUs"].is_number());
    assert_eq!(
        serde_json::from_str::<Value>(&handle_json_request("{}")).unwrap()["ok"],
        false
    );
    assert!(!validate(UploadKind::Html, b"<p>no poster</p>".to_vec()).ok);
}

#[test]
fn source_checksums_and_upload_size_are_enforced() {
    let archive = bundle("<p>ok</p>", &[]);
    let mut request = json!({"kind":"ZIP","bytesBase64":STANDARD.encode(&archive),"expectedBytes":archive.len(),"expectedSha256":format!("{:x}",Sha256::digest(&archive))});
    let response = |request: &Value| {
        serde_json::from_str::<Value>(&handle_json_request(&request.to_string())).unwrap()
    };
    assert_eq!(response(&request)["ok"], true);
    request["expectedSha256"] = json!("0".repeat(64));
    assert_eq!(response(&request)["error"]["code"], "SOURCE_CHECKSUM");
    assert_eq!(
        validate(UploadKind::Html, vec![32; 8 * 1024 * 1024 + 1]).findings[0].code,
        "UPLOAD_SIZE"
    );
}

#[test]
fn script_and_structure_boundaries_are_inclusive() {
    assert!(
        validate(
            UploadKind::Zip,
            bundle(&"<script></script>".repeat(64), &[])
        )
        .ok
    );
    let deep = format!("{}{}", "<div>".repeat(66), "</div>".repeat(66));
    reject(bundle(&deep, &[]), "HTML_STRUCTURE_LIMIT");
    reject(
        bundle("<img alt='' src='assets/none.png'>", &[]),
        "ASSET_REFERENCE",
    );
    reject(
        bundle(
            "<link rel='stylesheet' href='https://untrusted.example/a.css'>",
            &[],
        ),
        "STYLESHEET_REFERENCE",
    );
    reject(
        bundle("<style>a{width:expression (1)}</style>", &[]),
        "CSS_FUNCTION",
    );
}

#[test]
fn duplicate_and_nul_paths_survive_no_normalization() {
    let original = bundle(
        "<p>x</p>",
        &[("assets/a.txt", b"a"), ("assets/b.txt", b"b")],
    );
    for replacement in [b'a', 0] {
        let mut archive = original.clone();
        let offsets = original
            .windows(12)
            .enumerate()
            .filter(|(_, v)| *v == b"assets/b.txt")
            .map(|(i, _)| i + 7);
        for offset in offsets {
            archive[offset] = replacement
        }
        assert!(!validate(UploadKind::Zip, archive).ok);
    }
}

#[test]
fn static_zip_checks_stylesheet_relative_urls_and_sorts_assets() {
    let html = r#"<link rel="stylesheet" href="assets/style.css"><picture><source srcset="assets/poster.webp 1x" type="image/webp"><img src="assets/poster.webp" alt=""></picture>"#;
    let r = validate(
        UploadKind::Zip,
        bundle(
            html,
            &[("assets/style.css", b"main{background:url(poster.webp)}")],
        ),
    );
    assert!(r.ok, "{r:?}");
    assert_eq!(r.assets.len(), 3);
    assert_eq!(r.assets[0].path, "assets/poster.webp");
    assert_eq!(
        r.total_bytes,
        r.assets.iter().map(|a| a.bytes).sum::<usize>()
    );
}

#[test]
fn zip_path_type_and_case_rules() {
    for path in [
        "../a.txt",
        "/assets/a.txt",
        "C:/a.txt",
        r"assets\a.txt",
        "assets/x/../a.txt",
        "assets/POSTER.webp",
        "assets/x/y/z/a.txt",
        "assets/%20.txt",
    ] {
        reject(bundle("<p>x</p>", &[(path, b"x")]), "ZIP_PATH");
    }
    reject(
        bundle("<p>x</p>", &[("assets/link.webp", b"x")]),
        "ZIP_SPECIAL_FILE",
    );
    reject(
        bundle("<p>x</p>", &[("assets/x.svg", b"x")]),
        "PACKAGE_PATH_OR_EXTENSION",
    );
}

#[test]
fn zip_limits_and_integrity() {
    reject(
        bundle("<p>x</p>", &[("assets/x.css", &vec![32; 60_000])]),
        "ZIP_COMPRESSION_RATIO",
    );
    reject(
        bundle("<p>x</p>", &[("assets/x.txt", &vec![32; 262145])]),
        "ZIP_EXPANDED_LIMIT",
    );
    let names = (0..255)
        .map(|i| format!("assets/{i}.txt"))
        .collect::<Vec<_>>();
    let files = names
        .iter()
        .map(|p| (p.as_str(), &b"x"[..]))
        .collect::<Vec<_>>();
    reject(bundle("<p>x</p>", &files), "ZIP_ENTRY_LIMIT");
    let mut corrupt = bundle("<p>x</p>", &[]);
    let pos = corrupt.windows(4).position(|b| b == b"PK\x01\x02").unwrap();
    corrupt[pos + 16] ^= 1;
    assert!(!validate(UploadKind::Zip, corrupt).ok);
    reject(b"not zip".to_vec(), "INVALID_ZIP");
}

#[test]
fn html_denies_active_attributes_navigation_and_remote_loads() {
    for fragment in [
        r#"<img src="assets/poster.webp" alt="" onerror="x">"#,
        "<a href='java&#x73;cript:x'>click</a>",
        "<a href='vbscript:x'>x</a>",
        "<img src='data:text/html,hi' alt=''>",
        "<iframe src='http://example.org'></iframe>",
        "<object></object>",
        "<embed>",
        "<applet></applet>",
        "<base href='/'>",
        "<form action='https://example.org'></form>",
        "<meta http-equiv='refresh' content='2'>",
        "<img srcset='//example.org/x.png 1x' alt=''>",
        "<script src='https://example.org/a.js'></script>",
        "<script type='module'>x</script>",
        "<script type='application/json' id='x'>{</script>",
        "<button onclick='x'>x</button>",
    ] {
        assert!(
            !validate(UploadKind::Zip, bundle(fragment, &[])).ok,
            "{fragment}"
        );
    }
}

#[test]
fn css_checks_inline_and_even_unreferenced_files() {
    for css in [
        "@import url(https://bad.example/a.css);",
        "a{width:expression(x)}",
        "a{background:URL(//bad.example)}",
        r"a{background:u\72l(x)}",
        "a{background:image-set('https://bad.example')}",
        "@font-face{src:url(https://bad.example/font.woff)}",
    ] {
        assert!(
            !validate(
                UploadKind::Zip,
                bundle(&format!("<style>{css}</style>"), &[])
            )
            .ok,
            "{css}"
        );
        assert!(
            !validate(
                UploadKind::Zip,
                bundle("<p>ok</p>", &[("assets/a.css", css.as_bytes())])
            )
            .ok,
            "{css}"
        );
    }
}

#[test]
fn font_magic_lengths_and_resource_formats() {
    for (name, magic, size) in [
        ("assets/a.woff2", b"wOF2", 48),
        ("assets/a.woff", b"wOFF", 44),
        ("assets/a.ttf", b"\x00\x01\x00\x00", 28),
    ] {
        let mut data = vec![0; size];
        data[..4].copy_from_slice(magic);
        data[5] = 1;
        data[8..12].copy_from_slice(&(size as u32).to_be_bytes());
        assert!(validate(UploadKind::Zip, bundle("<p>x</p>", &[(name, &data)])).ok);
        data.pop();
        reject(bundle("<p>x</p>", &[(name, &data)]), "FONT_FORMAT");
    }
    reject(
        bundle("<p>x</p>", &[("assets/a.json", b"{")]),
        "INVALID_JSON",
    );
    reject(
        bundle("<p>x</p>", &[("assets/a.glb", &[0; 12])]),
        "GLB_FORMAT",
    );
}

#[test]
fn scripts_are_zip_only_counted_and_local() {
    let html = r#"<script type="application/json" id="scene">{"title":"a<b"}</script><script defer src="assets/demo.js"></script><script>let x = 1;</script>"#;
    let files = [("assets/demo.js", &b"window.demo=true;"[..])];
    let r = validate(UploadKind::Zip, bundle(html, &files));
    assert!(r.ok, "{r:?}");
    reject(bundle(html, &[]), "SCRIPT_REFERENCE");
    reject(
        bundle("<script src='assets/demo.js'>x</script>", &files),
        "HTML_SCRIPT",
    );
    reject(bundle(&"<script></script>".repeat(65), &[]), "HTML_SCRIPT");
    assert_eq!(
        validate(
            UploadKind::Html,
            format!("<!doctype html>{html}").into_bytes()
        )
        .findings[0]
            .code,
        "HTML_SCRIPT"
    );
}
