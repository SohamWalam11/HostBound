//! Blocks in a host call (wasi:clocks + wasi:io/poll) for an hour.
fn main() {
    std::thread::sleep(std::time::Duration::from_secs(3600));
    println!("woke up");
}
