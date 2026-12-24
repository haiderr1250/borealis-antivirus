//! Compiles the detection rules once, at build time. They are stored compressed, so that scanners,
//! this one included, do not find the search words in the program itself.
use std::io::Write;

fn main() {
    // The rule compiler needs more than the 1 MB of stack Windows gives a program.
    std::thread::Builder::new().stack_size(64 << 20).spawn(build).unwrap().join().unwrap();
}

fn build() {
    let mut c = yara_x::Compiler::new();
    for f in ["../../rules/builtin.yar", "../../rules/reversinglabs.yar"] {
        println!("cargo:rerun-if-changed={f}");
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{f}: {e}"));
        c.add_source(text.as_str()).unwrap_or_else(|e| panic!("{f}: {e}"));
    }
    println!("cargo:rerun-if-changed=build.rs");
    let bytes = c.build().serialize().expect("rules can be stored");
    let mut z = flate2::write::DeflateEncoder::new(vec![], flate2::Compression::best());
    z.write_all(&bytes).unwrap();
    std::fs::write(std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("rules.bin"), z.finish().unwrap()).unwrap();
}
