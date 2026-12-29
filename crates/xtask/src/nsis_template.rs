// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — `cargo xtask nsis-template [--check]`: the installer's NSIS template is Tauri's own, with one change.
//!
//! Tauri's page for an install that is already there preselects "Uninstall before installing" on an upgrade, which runs
//! the old uninstaller, and that one offers to delete the saved servers. Only the new installer can change this, and a
//! hook cannot: the page is declared in the template. So the template is kept in `installer/nsis/installer.nsi`: the
//! exact text the pinned Tauri CLI carries, taken from its program file, plus [`CHANGE`]. An upgrade then installs over
//! the top, as a silent or `winget` upgrade always has (`dnetd install` updates the service that is there).
//!
//! When the Tauri CLI is updated, set [`CLI_VERSION`], run this without `--check` and read the difference.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// The CLI the committed template was taken from. `pnpm-lock.yaml` must pin the same one.
const CLI_VERSION: &str = "2.13.0";

const TEMPLATE: &str = "installer/nsis/installer.nsi";

const HEADER: &str = "\
; Tauri's NSIS installer template, from @tauri-apps/cli {version}, with one DNet Engine change (marked T247).
; Template: Copyright the Tauri Programme within The Commons Conservancy. SPDX-License-Identifier: Apache-2.0 OR MIT
; Do not edit by hand: `cargo xtask nsis-template` writes this file and `--check` compares it.
";

/// The first and the last lines of the template inside the program file.
const START: &str = "Target {{installer_target}}";
const LAST_FUNCTION: &str = "Function un.SkipIfPassive";
const END: &str = "\nFunctionEnd\n";

const UPSTREAM_PAGE: &str = "Page custom PageReinstall PageLeaveReinstall\n";

const CHANGE: &str = "\
; DNet Engine T247: an upgrade installs over the top. The page is skipped, so the old uninstaller, which offers to
; delete the saved servers, is never run on the way to a newer version. Reinstalling the same version and going back
; to an older one still show the page.
Page custom PageReinstallUnlessUpgrade PageLeaveReinstall
Function PageReinstallUnlessUpgrade
  ReadRegStr $R0 SHCTX \"${UNINSTKEY}\" \"DisplayVersion\"
  ${If} $R0 != \"\"
    nsis_tauri_utils::SemverCompare \"${VERSION}\" $R0
    Pop $R1
    ${If} $R1 = 1
      Abort
    ${EndIf}
  ${EndIf}
  Call PageReinstall
FunctionEnd
";

/// Tauri's template out of the CLI's program file, with plain line ends.
fn upstream(program: &[u8]) -> Result<String> {
    let find = |needle: &[u8], from: usize| {
        program[from..]
            .windows(needle.len())
            .position(|window| window == needle)
            .map(|at| at + from)
    };
    let start = find(START.as_bytes(), 0).context("the template's first line is not there")?;
    let last = find(LAST_FUNCTION.as_bytes(), start).context("the last function is not there")?;
    let end_of_block = [END.replace('\n', "\r\n"), END.to_string()]
        .iter()
        .filter_map(|end| find(end.as_bytes(), last).map(|at| at + end.len()))
        .min()
        .context("the last function does not end")?;
    let text = std::str::from_utf8(&program[start..end_of_block]).context("not text")?;
    Ok(text.replace("\r\n", "\n"))
}

/// The committed file: the header, and `upstream` with the change.
fn ours(upstream: &str) -> Result<String> {
    if upstream.matches(UPSTREAM_PAGE).count() != 1 {
        bail!("the template no longer declares the reinstall page as before; read it and adjust the change");
    }
    Ok(format!(
        "{}{}",
        HEADER.replace("{version}", CLI_VERSION),
        upstream.replace(UPSTREAM_PAGE, CHANGE)
    ))
}

/// The Windows program of the CLI that `apps/dnet-tray` has installed.
fn cli_program(repo_root: &Path) -> Result<PathBuf> {
    let cli = crate::notices::resolve(&repo_root.join("apps/dnet-tray"), "@tauri-apps/cli")
        .context("the Tauri CLI is not installed (run `pnpm install` in apps/dnet-tray)")?;
    let native = crate::notices::resolve(&cli, "@tauri-apps/cli-win32-x64-msvc")
        .context("the Tauri CLI's Windows program is not installed")?;
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(native.join("package.json"))?)?;
    let installed = json["version"].as_str().unwrap_or_default();
    if installed != CLI_VERSION {
        bail!("the Tauri CLI is {installed}, the template was taken from {CLI_VERSION}: set CLI_VERSION and write it again");
    }
    Ok(native.join("cli.win32-x64-msvc.node"))
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<()> {
    let check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => bail!("usage: cargo xtask nsis-template [--check]"),
    };
    let program = cli_program(repo_root)?;
    let wanted = ours(&upstream(
        &std::fs::read(&program).with_context(|| program.display().to_string())?,
    )?)?;
    let path = repo_root.join(TEMPLATE);
    if check {
        let committed = std::fs::read_to_string(&path)?.replace("\r\n", "\n");
        if committed != wanted {
            bail!("{TEMPLATE} is not the Tauri CLI {CLI_VERSION} template plus our change");
        }
        println!(
            "nsis-template: OK - the Tauri CLI {CLI_VERSION} template with one change, as committed"
        );
    } else {
        std::fs::create_dir_all(path.parent().context("a folder")?)?;
        std::fs::write(&path, wanted)?;
        println!("nsis-template: wrote {TEMPLATE}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn read(relative: &str) -> String {
        std::fs::read_to_string(root().join(relative))
            .unwrap_or_else(|e| panic!("{relative}: {e}"))
            .replace("\r\n", "\n")
    }

    #[test]
    fn the_template_is_cut_out_of_a_program_file_whole() {
        let program = b"\x00junkTarget {{installer_target}}\r\nPage custom PageReinstall PageLeaveReinstall\r\n\
                        Function un.SkipIfPassive\r\n  Abort\r\nFunctionEnd\r\n\x00\x00FileAssociation.nsh FunctionEnd";
        let text = upstream(program).unwrap();
        assert_eq!(
            text,
            "Target {{installer_target}}\nPage custom PageReinstall PageLeaveReinstall\n\
             Function un.SkipIfPassive\n  Abort\nFunctionEnd\n"
        );
        let changed = ours(&text).unwrap();
        assert!(changed.contains("Page custom PageReinstallUnlessUpgrade"));
        assert!(!changed.contains("\nPage custom PageReinstall PageLeaveReinstall\n"));
        assert!(upstream(b"nothing here").is_err());
        assert!(ours("a template that moved on").is_err());
    }

    /// The installer uses the committed template, and the change in it is the one above.
    #[test]
    fn the_installer_uses_the_committed_template_with_the_change() {
        let config: serde_json::Value =
            serde_json::from_str(&read("installer/tauri.installer.json")).unwrap();
        // Relative to the folder with tauri.conf.json, like the hooks.
        assert_eq!(
            config["bundle"]["windows"]["nsis"]["template"],
            "../../../installer/nsis/installer.nsi"
        );
        let template = read(TEMPLATE);
        assert!(template.starts_with(&HEADER.replace("{version}", CLI_VERSION)));
        assert!(template.contains(CHANGE));
        assert!(!template.contains(&format!("\n{UPSTREAM_PAGE}")));
    }

    /// A lock file that moves the CLI moves the template it carries, so the committed one must be taken again.
    #[test]
    fn the_lock_file_pins_the_cli_the_template_was_taken_from() {
        let lock = read("apps/dnet-tray/pnpm-lock.yaml");
        assert!(lock.contains(&format!("'@tauri-apps/cli-win32-x64-msvc@{CLI_VERSION}'")));
    }

    /// Where the CLI is installed, compare for real; CI's Rust job has no `node_modules`, the release build does this
    /// with `--check`.
    #[test]
    fn the_committed_template_is_the_clis_own_plus_the_change() {
        if !root()
            .join("apps/dnet-tray/node_modules/@tauri-apps/cli")
            .exists()
            || !cfg!(windows)
        {
            eprintln!("SKIPPED: the Tauri CLI for Windows is not installed here");
            return;
        }
        run(&root(), &["--check".to_string()]).unwrap();
    }
}
