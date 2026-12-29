// SPDX-License-Identifier: GPL-3.0-or-later
//! The window may give these commands and no others (ADR-0007 R4). Declaring them here makes each one a
//! permission the capability file must grant by name, so a command added to `main.rs` and forgotten here is
//! refused by the framework instead of being quietly available to the web view.

const COMMANDS: &[&str] = &[
    "capabilities",
    "app_version",
    "snapshot",
    "activity_backlog",
    "stabilize",
    "list_endpoints",
    "add_endpoint",
    "remove_endpoint",
    "prepare_server",
    "finish_server",
    "accept_invite",
    "list_ssh_keys",
    "create_join_code",
    "list_members",
    "remove_member",
    "set_member_invite",
    "leave_server",
    "turn_on_join_codes",
    "set_endpoint_enabled",
    "list_profiles",
    "list_components",
    "list_signals",
    "get_notice_level",
    "set_notice_level",
    "set_brutal",
    "list_rules",
    "add_rule",
    "remove_rule",
    "list_pending",
    "reject_change",
    "approve_change",
    "set_encrypted_dns",
    "set_ad_blocking",
    "get_guard",
    "set_kill_switch",
    "release_guard",
    "check_updates",
    "app_update",
    "check_app_update",
    "install_app_update",
    "set_automatic_updates",
    "open_login_page",
    "window_minimize",
    "window_toggle_maximize",
    "window_start_drag",
    "window_close",
    "window_ready",
    "start_service",
    "quit_completely",
    "open_page",
    "problem_report",
    "acknowledged",
    "get_autostart",
    "set_autostart",
];

fn main() {
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    tauri_build::try_build(attributes).expect("could not generate the application's permissions");
}
