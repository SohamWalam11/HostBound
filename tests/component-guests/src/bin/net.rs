//! Connects to the address in argv[1]; prints "connected" or "refused: <error>".
use std::io::Write;

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:9".into());
    match std::net::TcpStream::connect(&addr) {
        Ok(mut s) => {
            let _ = s.write_all(b"hi");
            println!("connected");
        }
        Err(e) => println!("refused: {e}"),
    }
}
