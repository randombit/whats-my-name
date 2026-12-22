//! `ascii2der` work-alike built on chaingen's der-ascii evaluator: reads
//! der-ascii on stdin, writes DER to stdout. For differential testing
//! against github.com/google/der-ascii.

use std::io::{Read, Write};

fn main() {
    let mut src = String::new();
    std::io::stdin().read_to_string(&mut src).expect("stdin is UTF-8");
    match chaingen::ascii::compile(&src) {
        Ok(der) => std::io::stdout().write_all(&der).expect("write stdout"),
        Err(e) => {
            eprintln!("{}: {}", e.pos, e.msg);
            std::process::exit(1);
        }
    }
}
