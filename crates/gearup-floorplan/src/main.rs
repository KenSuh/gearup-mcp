#![forbid(unsafe_code)]

use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut input = String::new();
    io::stdin()
        .take(gearup_floorplan::service::MAX_REQUEST_BYTES as u64 + 1)
        .read_to_string(&mut input)?;
    println!("{}", gearup_floorplan::handle_json_request(&input));
    Ok(())
}
