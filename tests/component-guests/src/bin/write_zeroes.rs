//! CVE-2026-115381 (GHSA-gqmc-89g8-p25r): asks stdout to write 1 TiB of
//! zeroes in one call, without checking `check-write` first. Exits 1 if the
//! host accepts it, 0 if the host refuses.

fn main() {
    let stdout = wasip2::cli::stdout::get_stdout();
    let accepted = stdout.write_zeroes(1 << 40).is_ok();
    std::process::exit(i32::from(accepted));
}
