// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — the window: one fixed frame the page draws, the nine commands it may give (build.rs), and what
//! happens when there can be no window, which is that the NSIS installer or uninstaller shows its own.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::win::{self, Staging, WinSystem};
use dnet_setup_core::flow;
use dnet_setup_core::own::sweep_leftovers;
use dnet_setup_core::screen::first_screen;
use dnet_setup_core::system::System;
use dnet_setup_core::wire::{FailureCode, Options, Outcome, Stage, State as View};
use dnet_setup_engine::{environment, let_own_account_write};
use serde_json::{json, Value};
use tauri::{
    AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    WindowEvent,
};

const WINDOW: &str = "main";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// How long the page may take to say it is up before the NSIS window is shown instead.
const PAGE_DEADLINE: Duration = Duration::from_secs(20);

struct Shell {
    staging: Staging,
    /// A job is running: the window is not closed and no second job is started.
    busy: AtomicBool,
    /// The page has said it is up, or it was given up on. Whichever comes first decides which window is shown.
    ready: AtomicBool,
}

/// An elevated web view goes nowhere but its own built-in page.
fn built_in_page_only(url: &tauri::Url) -> bool {
    url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost")
}

/// Show the window until it is closed. Does not return.
pub fn run(staging: Staging) -> ! {
    if !win::only_one() {
        staging.discard();
        std::process::exit(win::failed("It is already open."));
    }
    // With the lock held no other window is running, so what else is here was left by a run that was cut off.
    if let Some(folder) = staging.dir.parent() {
        sweep_leftovers(folder, &staging.dir);
    }
    // Not `tauri::webview_version`: that asks the loader, which also looks at what this account has installed.
    let Some(engine) = win::web_engine() else {
        finish_without_window(
            &staging,
            "no web view engine is installed for the whole computer",
        );
    };
    let shell = Shell {
        staging: staging.clone(),
        busy: AtomicBool::new(false),
        ready: AtomicBool::new(false),
    };
    let web = staging.web();
    let built = tauri::Builder::default()
        .manage(shell)
        .invoke_handler(tauri::generate_handler![
            setup_state,
            setup_install,
            setup_remove,
            setup_open_app,
            setup_open_log,
            window_ready,
            window_minimize,
            window_start_drag,
            window_close,
        ])
        .setup(move |app| {
            let ready = std::fs::create_dir_all(&web)
                .map_err(|error| error.to_string())
                // The engine runs with the person's ordinary rights: it needs this one folder and no other.
                .and_then(|()| let_own_account_write(&web))
                .and_then(|()| environment(&engine, &web));
            let environment = match ready {
                Ok(environment) => environment,
                Err(error) => finish_without_window(
                    &app.state::<Shell>().staging,
                    &format!("the web view could not be started: {error}"),
                ),
            };
            let page = WebviewUrl::App("setup.html".into());
            let window = WebviewWindowBuilder::new(app, WINDOW, page)
                .with_environment(environment)
                .title("DNet Engine setup")
                // The web view's own files stay out of the person's profile, which unelevated programs can change.
                .data_directory(web.clone())
                .decorations(false)
                .inner_size(760.0, 520.0)
                .resizable(false)
                .maximizable(false)
                .center()
                // Shown when the page says it is up, so there is no blank frame.
                .visible(false)
                .on_navigation(built_in_page_only)
                .build();
            // An error returned from here would end the program with nothing shown.
            if let Err(error) = &window {
                finish_without_window(
                    &app.state::<Shell>().staging,
                    &format!("the window could not be made: {error}"),
                );
            }
            watch_page(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.state::<Shell>().busy.load(Ordering::SeqCst) {
                    api.prevent_close();
                }
            }
        })
        .build(tauri::generate_context!());
    let app = match built {
        Ok(app) => app,
        Err(error) => finish_without_window(
            &staging,
            &format!("the window program could not start: {error}"),
        ),
    };
    app.run(move |_app, event| {
        if let RunEvent::Exit = event {
            staging.discard();
        }
    });
    std::process::exit(0);
}

fn finish_without_window(staging: &Staging, why: &str) -> ! {
    // The fallback works well enough to hide a fault in our own window, so the reason is written down.
    WinSystem.log(&format!("showing the plain installer instead: {why}"));
    let code = win::show_nsis(staging);
    // The NSIS uninstaller goes on from the temporary folder in there after its first process ends.
    staging.discard_at_restart();
    std::process::exit(code);
}

/// A page that never comes up (a damaged or blocked web view) must not leave a person with nothing.
fn watch_page(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(PAGE_DEADLINE);
        let shell = app.state::<Shell>();
        // The window stays hidden: destroying the last one would end the program before the NSIS window is done.
        if !shell.ready.swap(true, Ordering::SeqCst) {
            finish_without_window(&shell.staging, "the page did not answer in time");
        }
    });
}

#[tauri::command]
fn setup_state() -> Value {
    let installed = win::installed().map(|i| i.version);
    let view = View {
        screen: first_screen(win::payload().is_some(), installed.as_deref(), VERSION),
        version: VERSION.to_string(),
        installed,
    };
    serde_json::to_value(view).unwrap_or(Value::Null)
}

/// Run one job off the window's thread, with the window held open while it runs.
async fn job(
    app: AppHandle,
    work: impl FnOnce(&Staging, &mut dyn FnMut(Stage)) -> Outcome + Send + 'static,
) -> Value {
    if app.state::<Shell>().busy.swap(true, Ordering::SeqCst) {
        return json!({ "ok": false, "detail": "a job is already running" });
    }
    let worker = app.clone();
    let outcome = tauri::async_runtime::spawn_blocking(move || {
        let staging = worker.state::<Shell>().staging.clone();
        work(&staging, &mut |stage| {
            let _ = worker.emit("dnet-setup:stage", stage);
        })
    })
    .await
    .unwrap_or_else(|error| Outcome::failed(FailureCode::Unknown, error.to_string()));
    app.state::<Shell>().busy.store(false, Ordering::SeqCst);
    let has_log = match &outcome {
        Outcome::Done { .. } => {
            win::forget_log();
            false
        }
        Outcome::Failed { code, detail, .. } => {
            WinSystem.log(&format!("failed: {code:?}: {detail}"));
            win::log_path().is_some_and(|p| p.is_file())
        }
    };
    outcome.to_json(has_log)
}

#[tauri::command]
async fn setup_install(app: AppHandle, options: Options) -> Value {
    job(app, move |staging, progress| match win::payload() {
        Some(payload) => {
            let temp = staging.temp();
            let package = flow::Package {
                payload,
                version: VERSION,
                staging: &staging.dir,
                temp: &temp,
            };
            flow::install(&mut WinSystem, package, options, progress)
        }
        None => Outcome::failed(FailureCode::Unknown, "this program carries no installer"),
    })
    .await
}

#[tauri::command]
async fn setup_remove(app: AppHandle, delete_data: bool) -> Value {
    job(app, move |staging, progress| {
        // Only the uninstaller removes; the setup program never does.
        if win::payload().is_some() {
            return Outcome::failed(FailureCode::Unknown, "this program does not remove");
        }
        flow::remove(&mut WinSystem, &staging.temp(), delete_data, progress)
    })
    .await
}

#[tauri::command]
fn setup_open_app() -> bool {
    flow::app_path(&mut WinSystem).is_some_and(|app| WinSystem.start_as_user(&app, "").is_ok())
}

#[tauri::command]
fn setup_open_log() -> bool {
    win::open_log()
}

#[tauri::command]
fn window_ready(window: WebviewWindow, shell: State<'_, Shell>) {
    if !shell.ready.swap(true, Ordering::SeqCst) {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
fn window_minimize(window: WebviewWindow) {
    let _ = window.minimize();
}

#[tauri::command]
fn window_start_drag(window: WebviewWindow) {
    let _ = window.start_dragging();
}

#[tauri::command]
fn window_close(window: WebviewWindow, shell: State<'_, Shell>) {
    if !shell.busy.load(Ordering::SeqCst) {
        let _ = window.close();
    }
}
