// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — DNet Engine setup: the window that installs, updates and removes DNet Engine. The NSIS
//! installer and uninstaller stay the engine underneath. With an installer inside it, this program installs; without
//! one it is `dnet-uninstall.exe`.
//!
//! It runs as administrator throughout. What it decides is in `dnet-setup-core`, tested without Windows; here are the
//! effects (`win`) and the window (`shell`).

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
compile_error!("DNet Engine setup is Windows-only");

#[cfg(windows)]
mod shell;
#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() {
    use dnet_setup_core::command::{role, Role};

    // First of all: nothing the person's unelevated programs can set may steer this one.
    win::harden();
    match role(&win::command_line(), win::payload().is_some()) {
        Role::Nsis(request) => std::process::exit(win::hand_to_uninstaller(&request)),
        Role::FromCopy { parent } => {
            win::wait_for_exit(parent);
            // A copy stands in the folder made for it; anything else is not a copy this program made.
            match win::Staging::beside_self() {
                Ok(staging) => shell::run(staging),
                Err(error) => std::process::exit(win::failed(&error.to_string())),
            }
        }
        Role::Window => {
            let staging = match win::Staging::create() {
                Ok(staging) => staging,
                Err(error) => std::process::exit(win::failed(&error.to_string())),
            };
            // The uninstaller stands in the folder it is to remove: it goes on from a copy elsewhere.
            if win::payload().is_none() && win::in_install_dir() {
                match win::relaunch_from_copy(&staging) {
                    Ok(()) => return,
                    Err(error) => std::process::exit(win::failed(&error.to_string())),
                }
            }
            shell::run(staging);
        }
    }
}
