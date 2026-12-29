#![forbid(unsafe_code)]

use gearup_media::service::{handle_json_request, REQUEST_LIMIT};
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut input = String::new();
    io::stdin()
        .take(REQUEST_LIMIT as u64 + 1)
        .read_to_string(&mut input)?;
    println!("{}", handle_json_request(&input));
    Ok(())
}
