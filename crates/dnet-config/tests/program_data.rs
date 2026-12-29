// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — where the service keeps its data is asked of Windows. The `ProgramData` variable of the program that runs
//! `dnetd install` comes from the person who approved it, and an unelevated program of theirs can set it. This is the
//! only test in its file, because it changes the process's environment.
#![cfg(windows)]

#[test]
fn a_variable_does_not_move_the_data_folder() {
    let honest = dnet_config::write::default_run_dir();
    let kept = std::env::var_os("ProgramData");
    std::env::set_var("ProgramData", r"C:\Users\Public\decoy");
    let asked = dnet_config::write::default_run_dir();
    if let Some(value) = kept {
        std::env::set_var("ProgramData", value);
    }
    assert_eq!(asked, honest);
}
