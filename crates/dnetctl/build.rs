// SPDX-License-Identifier: GPL-3.0-or-later
//! T245 — the program's name and version in the Windows file properties, which code-signing services require and which lets a
//! person see what a file is. Nothing is done for other targets.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut resource = winresource::WindowsResource::new();
    resource
        .set("ProductName", "DNet Engine")
        .set("FileDescription", "DNet Engine command line")
        .set("CompanyName", "DNet Engine contributors")
        .set("LegalCopyright", "GPL-3.0-or-later");
    resource
        .compile()
        .expect("the Windows version resource could not be built");
}
