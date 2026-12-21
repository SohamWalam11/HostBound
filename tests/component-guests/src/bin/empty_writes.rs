//! GHSA-5m8g-xhq4-4h93: ten million zero-length writes to stdout. A host that
//! queues a buffer per write without charging it grows without bound.
//! Exits 0 when done, or as soon as the host refuses a write.

fn main() {
    let stdout = wasip2::cli::stdout::get_stdout();
    for _ in 0..10_000_000 {
        if stdout.write(&[]).is_err() {
            break;
        }
    }
}
