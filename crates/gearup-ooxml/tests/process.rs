//! 엔진 실행 파일의 종료 코드와 끊긴 표준 출력 처리를 검사한다.
#![forbid(unsafe_code)]

use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

/// A ZIP file with one slide that says "Hi".
const PPTX: &str = "UEsDBBQAAAAAAAAAIQCkTDhaGAAAABgAAAAVAAAAcHB0L3NsaWRlcy9zbGlkZTEueG1sPGE6cD48YTp0PkhpPC9hOnQ+PC9hOnA+UEsBAhQDFAAAAAAAAAAhAKRMOFoYAAAAGAAAABUAAAAAAAAAAAAAAIABAAAAAHBwdC9zbGlkZXMvc2xpZGUxLnhtbFBLBQYAAAAAAQABAEMAAABLAAAAAAA=";

fn run(request: &str, reader: bool) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gearup-ooxml"))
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
    let good = json!({"op":"pptx_inspect","bytes_base64":PPTX}).to_string();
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
