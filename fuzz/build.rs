//! On Windows, link in where the coverage sections begin and end (see
//! sancov_sections.cpp).

fn main() {
    println!("cargo:rerun-if-changed=sancov_sections.cpp");
    let windows_msvc = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if windows_msvc {
        // Linked whole: nothing refers to the object by name, only to its symbols.
        cc::Build::new()
            .cpp(true)
            .file("sancov_sections.cpp")
            .link_lib_modifier("+whole-archive")
            .compile("sancov_sections");
    }
}
