fn main() {
    cc::Build::new().file("csrc/hash.c").compile("hash");
    println!("cargo:rerun-if-changed=csrc/hash.c");
}
