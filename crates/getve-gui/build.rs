fn main() {
    println!("cargo:rerun-if-changed=../../packaging/desktop/getve.svg");
    println!("cargo:rerun-if-changed=../../packaging/desktop/getve-256.png");
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/main.slint", config).expect("failed to compile Slint UI");
}
