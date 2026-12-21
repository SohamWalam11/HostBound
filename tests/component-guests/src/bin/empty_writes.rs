//! GHSA-5m8g-xhq4-4h93: 20,000 zero-length writes to stdout. A host that
//! queues a buffer per write without charging it grows with every one.
//! Exits 0 when done, or as soon as the host refuses a write.

fn main() {
    let stdout = wasip2::cli::stdout::get_stdout();
    for _ in 0..20_000 {
        if stdout.write(&[]).is_err() {
            break;
        }
    }
}
