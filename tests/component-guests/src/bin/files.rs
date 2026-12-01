//! Tries to read files it has not been given; exits 0 if every read fails.
fn main() {
    let tries = ["/etc/passwd", "C:\\Windows\\win.ini", "../secret.txt", "secret.txt"];
    for p in tries {
        if std::fs::read(p).is_ok() {
            println!("read {p}");
            std::process::exit(1);
        }
    }
    println!("all reads refused");
}
