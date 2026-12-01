//! Upper-cases stdin to stdout, prints its arguments to stderr, exits with code 3.
use std::io::{Read, Write};

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    std::io::stdout()
        .write_all(input.to_uppercase().as_bytes())
        .unwrap();
    eprint!("{}", std::env::args().collect::<Vec<_>>().join(" "));
    std::process::exit(3);
}
