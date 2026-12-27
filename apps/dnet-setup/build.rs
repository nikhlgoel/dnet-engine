// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — the program's manifest and permissions, and its payload.
//!
//! The payload is the NSIS installer, kept as the resource `DNETPAYLOAD`. Without one the program is the uninstaller.
//! It gets there either at build time, from the file `DNET_SETUP_PAYLOAD` names, or afterwards and before signing
//! (installer/Add-SetupPayload.ps1, which the release uses so that the job holding the signing key compiles nothing).

/// The page may give these commands and no others; each is a permission capabilities/default.json grants by name.
const COMMANDS: &[&str] = &[
    "setup_state",
    "setup_install",
    "setup_remove",
    "setup_open_app",
    "setup_open_log",
    "window_ready",
    "window_minimize",
    "window_start_drag",
    "window_close",
];

fn main() {
    let mut windows =
        tauri_build::WindowsAttributes::new().app_manifest(include_str!("setup.manifest"));

    println!("cargo:rerun-if-env-changed=DNET_SETUP_PAYLOAD");
    if let Ok(payload) = std::env::var("DNET_SETUP_PAYLOAD") {
        if !payload.is_empty() {
            println!("cargo:rerun-if-changed={payload}");
            let path = std::fs::canonicalize(&payload)
                .unwrap_or_else(|e| panic!("DNET_SETUP_PAYLOAD {payload}: {e}"));
            let start = std::fs::read(&path).map(|bytes| bytes.starts_with(b"MZ"));
            assert!(
                matches!(start, Ok(true)),
                "DNET_SETUP_PAYLOAD {payload} is not a program"
            );
            // The resource compiler takes neither the \\?\ form nor single backslashes.
            let path = path.to_string_lossy();
            let path = path
                .strip_prefix(r"\\?\")
                .unwrap_or(&path)
                .replace('\\', "/");
            windows = windows.append_rc_content(format!("DNETPAYLOAD RCDATA \"{path}\""));
        }
    }

    // Static imports are looked for in System32 only: this program is started elevated from wherever it was
    // downloaded to, and a library planted beside it must not be loaded.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }

    let attributes = tauri_build::Attributes::new()
        .windows_attributes(windows)
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    tauri_build::try_build(attributes).expect("could not generate the program's permissions");
}
