//! 엔진 실행 파일의 종료 코드와 끊긴 표준 출력 처리를 검사한다.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

const PAGE: &str = r#"<!doctype html><html lang="ko"><head><title>T</title></head><body><main><img src="data:image/webp;base64,UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEM1VICICEREJAA==" alt=""></main></body></html>"#;

fn run(request: &str, reader: bool) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gearup-landing-validator"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !reader {
        drop(child.stdout.take());
    }
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(request.as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn the_exit_code_follows_ok() {
    let good = json!({"kind":"html","bytesBase64":STANDARD.encode(PAGE)}).to_string();
    for (request, ok, code) in [(good.as_str(), true, 0), ("{}", false, 1)] {
        let output = run(request, true);
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["ok"], ok, "{reply}");
        assert_eq!(output.status.code(), Some(code), "{output:?}");
    }
}

#[test]
fn a_reader_that_is_gone_is_not_a_failure() {
    let output = run("{}", false);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

/// A report with findings is a refusal too, also for a file named on the command line.
#[test]
fn a_refused_file_exits_with_a_failure() {
    let path = std::env::temp_dir().join(format!("gearup-landing-{}.html", std::process::id()));
    for (page, code) in [(PAGE, 0), ("<script>alert(1)</script>", 1)] {
        std::fs::write(&path, page).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_gearup-landing-validator"))
            .args(["--json", "--kind", "html", "--input"])
            .arg(&path)
            .output()
            .unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["ok"], code == 0, "{reply}");
        assert_eq!(output.status.code(), Some(code), "{output:?}");
    }
    std::fs::remove_file(path).unwrap();
}
