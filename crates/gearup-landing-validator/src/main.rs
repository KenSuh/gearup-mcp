#![forbid(unsafe_code)]

use gearup_landing_validator::{
    service::{handle_json_request, REQUEST_LIMIT},
    validate_bundle, UploadKind, ValidateBundleInput,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
};

#[derive(Deserialize)]
struct Reply {
    ok: bool,
}

/// Prints the response. The exit code follows its `ok`. A reader that is gone is not a failure.
fn respond(response: &str) -> io::Result<ExitCode> {
    let mut out = io::stdout().lock();
    match writeln!(out, "{response}").and_then(|()| out.flush()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(ExitCode::SUCCESS),
        written => written?,
    }
    let ok = serde_json::from_str::<Reply>(response).is_ok_and(|reply| reply.ok);
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run() -> Result<String, &'static str> {
    let mut args = env::args().skip(1).peekable();
    if args.peek().is_none() {
        let mut input = String::new();
        io::stdin()
            .take(REQUEST_LIMIT as u64 + 1)
            .read_to_string(&mut input)
            .map_err(|_| "INVALID_INPUT")?;
        return Ok(handle_json_request(&input));
    }
    let mut kind = None;
    let mut path = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => {}
            "--input" if path.is_none() => path = Some(args.next().ok_or("INVALID_ARGUMENTS")?),
            "--kind" if kind.is_none() => {
                kind = Some(match args.next().as_deref() {
                    Some("zip") => UploadKind::Zip,
                    Some("html") => UploadKind::Html,
                    _ => return Err("INVALID_ARGUMENTS"),
                })
            }
            _ => return Err("INVALID_ARGUMENTS"),
        }
    }
    let kind = kind.ok_or("INVALID_ARGUMENTS")?;
    let file = File::open(path.ok_or("INVALID_ARGUMENTS")?).map_err(|_| "INPUT_READ")?;
    let mut bytes = Vec::new();
    file.take(kind.limit() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT_READ")?;
    let result = validate_bundle(ValidateBundleInput { kind, bytes }).map_err(|e| e.code)?;
    Ok(json!(result).to_string())
}

fn main() -> io::Result<ExitCode> {
    respond(&run().unwrap_or_else(|code| json!({"ok":false,"error":{"code":code}}).to_string()))
}
