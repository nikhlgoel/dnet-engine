// SPDX-License-Identifier: GPL-3.0-or-later
//! T214 — starting the service again and quitting completely, the parts that touch the system.
//!
//! The service decides what a quit does (it turns the connection off, takes the firewall guard out, forgets that it was
//! left on and stops itself: `Request::Shutdown`). This file asks it, then *looks*: is the service stopped, and is any
//! program of DNet Engine still running? A quit that only closed the tray would leave the service and the transport
//! programs, which is exactly what the person quitting wants gone. Reading what the tools say is `dnet_view::lifecycle`
//! (tested); this is the running of them.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dnet_view::lifecycle::{
    count_processes, leftovers_in_words, parse_sc_query, ServiceState, PROGRAMS, SERVICE_NAME,
};
use dnet_view::link::PipeLink;
use dnet_view::Bridge;
use serde_json::Value;

/// The service has no console, and neither may the tools run for it.
#[cfg(windows)]
fn quiet(command: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW)
}

#[cfg(not(windows))]
fn quiet(command: &mut Command) -> &mut Command {
    command
}

/// The system's own folder, from the environment the system sets (`SystemRoot`), with the usual place as the fallback.
fn system32() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join("System32")
}

/// One of the system's tools by its full path. A tool named bare is looked for first in the folder the program was started
/// from (a shortcut starts it in the person's own folder), which a program of theirs could have written to.
fn tool(name: &str) -> PathBuf {
    system32().join(name)
}

fn powershell() -> PathBuf {
    system32()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

fn run(program: &std::path::Path, args: &[&str]) -> Option<Output> {
    quiet(Command::new(program).args(args).current_dir(system32()))
        .output()
        .ok()
}

/// What the service control manager says about the service now.
pub fn service_state() -> ServiceState {
    match run(&tool("sc.exe"), &["query", SERVICE_NAME]) {
        Some(out) => parse_sc_query(&String::from_utf8_lossy(&out.stdout), out.status.code()),
        None => ServiceState::Unknown,
    }
}

/// Wait until the service is stopped (or was never there), or `limit` passes. A service that is stopping is waited for.
pub async fn wait_until_stopped(limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        // Run on a blocking thread: `sc.exe` is quick, but a wait must not hold up the tray's own loop.
        let state = tauri::async_runtime::spawn_blocking(service_state)
            .await
            .unwrap_or(ServiceState::Unknown);
        if matches!(state, ServiceState::Stopped | ServiceState::NotInstalled) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

/// Wait until the service is running, or `limit` passes.
pub async fn wait_until_running(limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        let state = tauri::async_runtime::spawn_blocking(service_state)
            .await
            .unwrap_or(ServiceState::Unknown);
        if state == ServiceState::Running {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

/// Run `program` with `args` with administrator rights, which Windows asks the person to allow, and say whether it
/// finished with success. Declining the prompt is a "no", not an error.
fn elevated(program: &str, args: &[&str]) -> bool {
    // PowerShell's `Start-Process -Verb RunAs` is what shows the prompt; each argument is quoted for it.
    // PowerShell reads the typographic quotes (U+2018 to U+201B) as quotes too, so each one is doubled like the plain one.
    let quoted = |text: &str| {
        let mut out = String::from("'");
        for c in text.chars() {
            out.push(c);
            if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
                out.push(c);
            }
        }
        out.push('\'');
        out
    };
    let argument_list = args.iter().map(|a| quoted(a)).collect::<Vec<_>>().join(",");
    let script = format!(
        "$p = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode",
        quoted(program),
        if argument_list.is_empty() { "@()".to_owned() } else { argument_list }
    );
    run(
        &powershell(),
        &[
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ],
    )
    .is_some_and(|out| out.status.success())
}

/// Start the service. A person who is signed in may start it without being an administrator (the installer says so);
/// where that was not granted, the start is asked for with administrator rights, but only when `may_ask_for_administrator`
/// (a person pressing "Start" may be asked; the program opening by itself may not). `true` once it is running.
pub async fn start_service(may_ask_for_administrator: bool) -> bool {
    let direct = tauri::async_runtime::spawn_blocking(|| {
        run(&tool("sc.exe"), &["start", SERVICE_NAME]).is_some_and(|out| out.status.success())
    })
    .await
    .unwrap_or(false);
    if !direct && service_state() != ServiceState::Running {
        if !may_ask_for_administrator {
            return false;
        }
        let asked = tauri::async_runtime::spawn_blocking(|| {
            elevated(&tool("sc.exe").to_string_lossy(), &["start", SERVICE_NAME])
        })
        .await
        .unwrap_or(false);
        if !asked {
            return false;
        }
    }
    wait_until_running(Duration::from_secs(30)).await
}

/// Stop the service with administrator rights. The way out when the service would not take the request itself (an older
/// one, or one that is not answering). It is the system's own `sc.exe stop`, by full path, which asks the service to stop
/// the way it always stops: the tunnel and the guard come down. Nothing that is run here depends on where this program is.
pub async fn stop_service_elevated() -> bool {
    tauri::async_runtime::spawn_blocking(|| {
        elevated(&tool("sc.exe").to_string_lossy(), &["stop", SERVICE_NAME])
    })
    .await
    .unwrap_or(false)
}

/// The programs of DNet Engine that are still running, in words, or `None` when none is.
pub fn leftovers() -> Option<String> {
    let counts: Vec<(&str, usize)> = PROGRAMS
        .iter()
        .map(|image| {
            let filter = format!("IMAGENAME eq {image}");
            let n = run(
                &tool("tasklist.exe"),
                &["/FO", "CSV", "/NH", "/FI", &filter],
            )
            .map_or(0, |out| {
                count_processes(&String::from_utf8_lossy(&out.stdout), image)
            });
            (*image, n)
        })
        .collect();
    leftovers_in_words(&counts)
}

/// End any program of DNet Engine still running that runs from the folder this program is installed in, with administrator
/// rights. The last resort after a stop that left something behind; a transport program is a child of the service and goes
/// with it, so this is not expected to run. By folder, so a copy somebody runs from elsewhere (a developer's console run) is
/// not touched.
pub async fn end_leftovers_elevated() -> bool {
    let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
    else {
        return false;
    };
    let dir = dir.to_string_lossy().replace('\'', "''");
    let names = PROGRAMS
        .iter()
        .map(|p| p.trim_end_matches(".exe"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "Get-Process -Name {names} -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -like '{dir}\\*' }} | Stop-Process -Force -ErrorAction SilentlyContinue"
    );
    tauri::async_runtime::spawn_blocking(move || {
        elevated(
            &powershell().to_string_lossy(),
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )
    })
    .await
    .unwrap_or(false)
}

/// How a complete quit ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuitOutcome {
    /// The service is stopped and none of its programs is running: there is only the ordinary network.
    Done,
    /// The service stopped but a program of it is still running (said in words).
    StillRunning(String),
    /// The service could not be stopped (the request was not taken, and the administrator prompt was declined or failed).
    NotStopped,
}

impl QuitOutcome {
    /// What to tell the person when the quit did not work, or `None` when it did (T247).
    pub fn failure(&self) -> Option<&'static str> {
        match self {
            Self::Done => None,
            Self::StillRunning(_) => Some(
                "The background service stopped, but a part of DNet Engine is still running. Restart the computer to close it.",
            ),
            Self::NotStopped => Some(
                "DNet Engine could not be stopped and is still running. Try again and choose Yes when Windows asks.",
            ),
        }
    }
}

/// Quit completely, and look. The service is asked to turn the connection off, take the guard out and stop; a service that
/// is already stopped is not asked anything; one that would not take the request, or did not stop in time, is stopped with
/// administrator rights (Windows asks); and a program of DNet Engine that is still running afterwards is ended. Only a
/// service that is stopped with nothing left running is `Done`.
pub async fn quit_service(bridge: &Bridge<Arc<PipeLink>>) -> QuitOutcome {
    let state = tauri::async_runtime::spawn_blocking(service_state)
        .await
        .unwrap_or(ServiceState::Unknown);
    let mut stopped = matches!(state, ServiceState::Stopped | ServiceState::NotInstalled);
    if !stopped {
        let asked = bridge.quit_everything().await["ok"] == Value::Bool(true);
        stopped = asked && wait_until_stopped(Duration::from_secs(45)).await;
    }
    if !stopped {
        stopped =
            stop_service_elevated().await && wait_until_stopped(Duration::from_secs(45)).await;
    }
    if !stopped {
        return QuitOutcome::NotStopped;
    }
    let left = tauri::async_runtime::spawn_blocking(leftovers)
        .await
        .ok()
        .flatten();
    if left.is_some() {
        let _ = end_leftovers_elevated().await;
    }
    match tauri::async_runtime::spawn_blocking(leftovers)
        .await
        .ok()
        .flatten()
    {
        None => QuitOutcome::Done,
        Some(words) => QuitOutcome::StillRunning(words),
    }
}

/// End the other copies of this program (a tray that is already running), which hold nothing but a picture. Not this one.
pub fn end_other_trays() {
    let me = std::process::id().to_string();
    let filter = format!("PID ne {me}");
    let _ = run(
        &tool("taskkill.exe"),
        &["/F", "/IM", "dnet-tray.exe", "/FI", &filter],
    );
}

/// `dnet-tray.exe --quit`: quit completely without a tray or a window, for a shortcut or a script. The exit code says how it
/// ended: 0 done, 1 the service could not be stopped, 2 the service stopped but a program of it is still running. A quit
/// that did not work is also shown as a Windows notification, because a shortcut shows no exit code (T247).
pub fn quit_cli() -> i32 {
    let outcome = tauri::async_runtime::block_on(async {
        let bridge = Bridge::new(Arc::new(PipeLink::service()));
        quit_service(&bridge).await
    });
    if let Some(why) = outcome.failure() {
        crate::shell::notify_without_tray("DNet Engine did not quit", why);
    }
    match outcome {
        QuitOutcome::Done => {
            end_other_trays();
            0
        }
        QuitOutcome::NotStopped => 1,
        QuitOutcome::StillRunning(_) => 2,
    }
}
