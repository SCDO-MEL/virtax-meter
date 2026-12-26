fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let ebpf_dir = std::path::Path::new(&manifest_dir).join("../../ebpf");
    if ebpf_dir.join("libvirtax_meter_bpf.a").exists() {
        println!("cargo:rustc-link-search=native={}", ebpf_dir.display());
        println!("cargo:rustc-link-lib=static=virtax_meter_bpf");
        println!("cargo:rustc-link-lib=bpf");
        println!("cargo:rustc-link-lib=elf");
        println!("cargo:rustc-link-lib=z");
    }
    println!("cargo:rerun-if-changed=../../ebpf/libvirtax_meter_bpf.a");
}
