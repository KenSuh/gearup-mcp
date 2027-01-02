#![forbid(unsafe_code)]

use serde::Deserialize;
use std::{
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

fn main() -> io::Result<ExitCode> {
    let mut input = String::new();
    io::stdin()
        .take(gearup_floorplan::service::MAX_REQUEST_BYTES as u64 + 1)
        .read_to_string(&mut input)?;
    respond(&gearup_floorplan::handle_json_request(&input))
}
