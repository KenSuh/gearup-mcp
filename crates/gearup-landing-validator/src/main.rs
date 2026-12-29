#![forbid(unsafe_code)]

use gearup_landing_validator::{
    service::{handle_json_request, REQUEST_LIMIT},
    validate_bundle, UploadKind, ValidateBundleInput,
};
use serde_json::json;
use std::{
    env,
    fs::File,
    io::{self, Read},
    process::ExitCode,
};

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

fn main() -> ExitCode {
    match run() {
        Ok(response) => {
            println!("{response}");
            ExitCode::SUCCESS
        }
        Err(code) => {
            println!("{}", json!({"ok":false,"error":{"code":code}}));
            ExitCode::FAILURE
        }
    }
}
