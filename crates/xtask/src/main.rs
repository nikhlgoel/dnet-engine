// SPDX-License-Identifier: GPL-3.0-or-later
//! DNet Engine build tooling.
//!
//! `verify-vendor` and `lint-branding` enforce the two binding licence obligations
//! recorded in `THIRD-PARTY-NOTICES.md` and ADR-0004. They run in CI and fail the build.

use anyhow::{bail, Result};
use std::path::PathBuf;

mod embedded;
mod feed_tool;
mod fetch_vendor;
mod import_harness;
mod lint_branding;
#[cfg(test)]
mod log_hygiene;
mod notices;
mod nsis_template;
mod pins;
#[cfg(test)]
mod release_facts;
mod server_cores;
mod site_facts;
mod spdx;
mod stage_installer;
mod static_runtime;
mod verify_vendor;

fn main() -> Result<()> {
    let task = std::env::args().nth(1);
    let root = repo_root()?;

    match task.as_deref() {
        Some("fetch-vendor") => fetch_vendor::run(&root),
        Some("verify-vendor") => verify_vendor::run(&root),
        Some("lint-branding") => lint_branding::run(&root),
        Some("stage-installer") => stage_installer::run(&root),
        Some("nsis-template") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            nsis_template::run(&root, &rest)
        }
        Some("third-party-notices") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            notices::run(&root, &rest)
        }
        Some("android-notices") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            notices::run_android(&root, &rest)
        }
        Some("check-static-runtime") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            static_runtime::run(&rest)
        }
        Some("build-server-cores") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            server_cores::run(&root, &rest)
        }
        Some("import-harness-endpoint") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            import_harness::run(&root, &rest)
        }
        Some("feed-keygen") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            feed_tool::run_keygen(&root, &rest)
        }
        Some("feed-sign") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            feed_tool::run_sign(&root, &rest)
        }
        Some(other) => {
            eprintln!("unknown task: {other}");
            print_help();
            bail!("unknown task")
        }
        None => {
            print_help();
            Ok(())
        }
    }
}

fn print_help() {
    eprintln!("usage: cargo xtask <task>");
    eprintln!();
    eprintln!("  fetch-vendor    download and hash-verify pinned third-party binaries");
    eprintln!("  verify-vendor   assert signed Wintun DLL; reject its source and embedded copies");
    eprintln!("  lint-branding   assert the primary core vendor name stays in attribution files");
    eprintln!(
        "  stage-installer verify, build and stage what the installer ships in target/payload"
    );
    eprintln!("  third-party-notices <folder>");
    eprintln!("                  write the licence texts of everything built in, as the installer ships them");
    eprintln!("  nsis-template [--check]");
    eprintln!("                  write, or compare, the installer's NSIS template (Tauri's own plus one change)");
    eprintln!("  check-static-runtime <file>...");
    eprintln!("                  fail if a program needs a C++ runtime library Windows does not ship (T197)");
    eprintln!("  feed-keygen --out <file>");
    eprintln!(
        "                  make a feed key outside the repository; prints only the public key"
    );
    eprintln!(
        "  feed-sign --document keys|feed --payload <file> --key <file>... --root-public <key> x3"
    );
    eprintln!("            [--min-keys-version N] [--keys-envelope <file>] --out <file>");
    eprintln!("                  sign a feed document; writes nothing a client would refuse (ADR-0002 §8)");
    eprintln!("  import-harness-endpoint --host <ip> [--dry-run] [--replace] [--label <name>]");
    eprintln!(
        "                  put the simulated harness endpoint into the saved configuration and"
    );
    eprintln!("                  the secret store (developer tooling; a real run needs an elevated shell)");
}

/// The workspace root, resolved from this crate's manifest directory.
fn repo_root() -> Result<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(2)
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("could not resolve repository root"))
}
