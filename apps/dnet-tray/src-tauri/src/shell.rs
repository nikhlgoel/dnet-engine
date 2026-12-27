// SPDX-License-Identifier: GPL-3.0-or-later
//! T100, T101 — the tray, the window's life, and the commands (ADR-0007 R1, R2, R4).
//!
//! Everything that decides something is in `dnet-view`; this is the part that touches the operating system.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnet_ipc::appupdate::AppUpdatePhase;
use dnet_ipc::client::Trust;
use dnet_view::app_update::{self, UpdateWatch};
use dnet_view::drops::{self, DropWatch, Notice, Reading};
use dnet_view::events::{follow, Ended};
use dnet_view::link::PipeLink;
use dnet_view::outcome::{done, refused};
use dnet_view::service_watch::ServiceWatch;
use dnet_view::session::{poll_interval, Backlog, Grace, GRACE};
use dnet_view::tray::{self, Control, Lamp, TrayText};
use dnet_view::{prefs, Bridge};

use crate::tray_icon;
use dnet_view::lifecycle::ServiceState;
use serde_json::Value;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::webview::PageLoadEvent;
use tauri::{
    AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
    Wry,
};
use tauri_plugin_notification::NotificationExt;

/// The one window's label.
const WINDOW: &str = "main";

/// What the tray menu is made of, kept so its text can change as the state does.
struct TrayParts {
    icon: TrayIcon<Wry>,
    title: MenuItem<Wry>,
    state: MenuItem<Wry>,
    detail: MenuItem<Wry>,
    control: MenuItem<Wry>,
    quit: MenuItem<Wry>,
    quit_all: MenuItem<Wry>,
    /// "Restart to update" (T248): in the menu only while a release is downloaded and ready.
    menu: Menu<Wry>,
    restart: MenuItem<Wry>,
    restart_shown: AtomicBool,
}

/// Where "Restart to update" goes in the menu: with the things that can be done, above the one control.
const RESTART_AT: usize = 4;

/// Everything the tray, the window and the commands share.
struct Shell {
    link: Arc<PipeLink>,
    bridge: Bridge<Arc<PipeLink>>,
    /// What the service reported this session, for a window that opens late, and the latest reason.
    backlog: Mutex<Backlog>,
    /// When the web view is let go after the window closes (R2).
    grace: Mutex<Grace>,
    /// Whether the window is on screen. Nothing is sent to it while it is not.
    visible: AtomicBool,
    /// The page has drawn its own title bar. The window has no system frame, so if this does not become true soon
    /// after the window is made, the frame is given back (a page that failed to start must not leave a window that
    /// cannot be moved or closed).
    page_ready: AtomicBool,
    /// Wakes the state loop early: the service said something, or the person asked for something.
    wake: tokio::sync::Notify,
    tray: Mutex<Option<TrayParts>>,
    /// The menu as last drawn, so it is only touched when it changes.
    text: Mutex<Option<TrayText>>,
    /// Whether the tray's breath (the probing pictures) is running: one at a time, and only while probing.
    breathing: AtomicBool,
    /// A complete quit or a start of the service is under way: the menu does not offer another meanwhile (T214).
    lifecycle_busy: AtomicBool,
    /// Whether the service is answering, and what the window was told about it (T247).
    service: Mutex<ServiceWatch>,
    /// Whether a lost connection is worth a notification (T247).
    drops: Mutex<DropWatch>,
    /// Wakes the update watcher early (T248): the person asked for something, or the window opened.
    update_wake: tokio::sync::Notify,
    /// The window was just opened: what is downloaded may be installed for it. A hidden start at sign-in does not
    /// count, since the program would come back with its window after the update.
    opening: AtomicBool,
}

impl Shell {
    fn new(link: Arc<PipeLink>) -> Self {
        Self {
            bridge: Bridge::new(link.clone()),
            link,
            backlog: Mutex::new(Backlog::new()),
            grace: Mutex::new(Grace::new()),
            visible: AtomicBool::new(false),
            page_ready: AtomicBool::new(false),
            wake: tokio::sync::Notify::new(),
            tray: Mutex::new(None),
            text: Mutex::new(None),
            breathing: AtomicBool::new(false),
            lifecycle_busy: AtomicBool::new(false),
            service: Mutex::new(ServiceWatch::default()),
            drops: Mutex::new(DropWatch::default()),
            update_wake: tokio::sync::Notify::new(),
            opening: AtomicBool::new(false),
        }
    }

    /// The one control. What the person asked for is remembered, so that doing it is not reported as a loss.
    async fn stabilize(&self, on: bool, acknowledge_tier2: bool) -> Value {
        let outcome = self.bridge.stabilize(on, acknowledge_tier2).await;
        if outcome["ok"] == Value::Bool(true) {
            let mut drops = self.drops.lock().unwrap();
            if on {
                drops.asked_on();
            } else {
                drops.asked_off(now_ms());
            }
        }
        outcome
    }

    fn last_because(&self) -> Option<String> {
        self.backlog
            .lock()
            .unwrap()
            .last_because()
            .map(str::to_owned)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

// ---------------------------------------------------------------------------------------- notifications

/// Show a Windows notification. One that cannot be shown is not an error: it is said on standard error and no more.
fn notify(app: &AppHandle, title: &str, body: &str) {
    let shown = app
        .notification()
        .builder()
        .title(title)
        .body(dnet_view::text::plain(body, 220))
        .show();
    if let Err(error) = shown {
        eprintln!("a notification could not be shown ({error}): {title}");
    }
}

/// The same for `--quit`, which has no tray and no window: an application is built only to say it (T247).
pub fn notify_without_tray(title: &str, body: &str) {
    let built = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .build(context());
    match built {
        Ok(app) => {
            notify(app.handle(), title, body);
            // It is shown from the runtime's own thread: give it a moment before this program ends.
            std::thread::sleep(Duration::from_secs(2));
        }
        Err(error) => eprintln!("{title}: {body} (no notification: {error})"),
    }
}

/// The application's configuration and its built-in page, generated once for the whole program.
fn context() -> tauri::Context<Wry> {
    tauri::generate_context!()
}

// ---------------------------------------------------------------------------------------- the tray

/// Change the menu to say `text`, and the icon to show it, if the tray is not doing so already.
fn apply_tray(shell: &Arc<Shell>, text: TrayText) {
    let mut current = shell.text.lock().unwrap();
    if current.as_ref() == Some(&text) {
        return;
    }
    if let Some(parts) = shell.tray.lock().unwrap().as_ref() {
        let _ = parts.title.set_text(&text.title);
        let _ = parts.state.set_text(&text.state);
        let _ = parts.detail.set_text(&text.detail);
        let _ = parts.control.set_text(&text.control);
        let _ = parts.control.set_enabled(text.action != Control::None);
        let _ = parts.icon.set_tooltip(Some(&text.tooltip));
        if let Some(picture) = tray_icon::image(text.lamp, 0) {
            let _ = parts.icon.set_icon(Some(picture));
        }
    }
    let probing = text.lamp == Lamp::Probe;
    *current = Some(text);
    drop(current);
    if probing && !shell.breathing.swap(true, Ordering::SeqCst) {
        let shell = Arc::clone(shell);
        tauri::async_runtime::spawn(async move { breathe(shell).await });
    }
}

/// The tray's one motion: while the service is finding a way through, the doorway fills and drains. It stops, and
/// costs nothing, the moment the state is anything else.
async fn breathe(shell: Arc<Shell>) {
    let probing = |shell: &Shell| {
        shell
            .text
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|text| text.lamp == Lamp::Probe)
    };
    let mut step = 0usize;
    loop {
        tokio::time::sleep(tray_icon::PROBE_STEP).await;
        if !probing(&shell) {
            shell.breathing.store(false, Ordering::SeqCst);
            // A probe that began between the look and the store must not be left still.
            if probing(&shell) && !shell.breathing.swap(true, Ordering::SeqCst) {
                continue;
            }
            return;
        }
        step = (step + 1) % tray_icon::PROBE_FRAMES;
        if let Some(parts) = shell.tray.lock().unwrap().as_ref() {
            if let Some(picture) = tray_icon::image(Lamp::Probe, step) {
                let _ = parts.icon.set_icon(Some(picture));
            }
        }
    }
}

fn build_tray(app: &tauri::App, shell: &Arc<Shell>) -> tauri::Result<()> {
    let initial = tray::text(None);
    let title = MenuItem::with_id(app, "title", &initial.title, false, None::<&str>)?;
    let state = MenuItem::with_id(app, "state", &initial.state, false, None::<&str>)?;
    let detail = MenuItem::with_id(app, "detail", &initial.detail, false, None::<&str>)?;
    let control = MenuItem::with_id(app, "control", &initial.control, false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", &initial.open, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", &initial.quit, true, None::<&str>)?;
    let quit_all = MenuItem::with_id(app, "quit_all", &initial.quit_all, true, None::<&str>)?;
    let restart = MenuItem::with_id(
        app,
        "restart_update",
        app_update::RESTART_ITEM,
        true,
        None::<&str>,
    )?;
    let separator = PredefinedMenuItem::separator(app)?;
    let separator_two = PredefinedMenuItem::separator(app)?;
    // What this is and its version, how it stands and the facts of it, then what can be done: the order of a person's
    // questions. The first three lines are information, not buttons (they cannot be pressed).
    let menu = Menu::with_items(
        app,
        &[
            &title,
            &state,
            &detail,
            &separator,
            &control,
            &open,
            &separator_two,
            &quit,
            &quit_all,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        // A left click opens the native menu (R1); nothing about it depends on the web view.
        .show_menu_on_left_click(true)
        .tooltip(&initial.tooltip)
        .on_menu_event(|app, event| match event.id.as_ref() {
            // Not from inside the handler: making a window there can deadlock on Windows (tauri's known issue).
            "open" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { open_window(&app) });
            }
            // Closing this app does not touch the service: the connection stays exactly as it was.
            "quit" => app.exit(0),
            // Quitting completely: off, the guard out, the service stopped, and a look that nothing is left (T214).
            "quit_all" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Err(why) = quit_everything(&app).await {
                        notify(&app, "DNet Engine did not quit", why);
                    }
                });
            }
            "control" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { press_control(&app).await });
            }
            "restart_update" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { restart_to_update(&app).await });
            }
            _ => {}
        });
    // The picture of "not connected" until the service has been asked; the state loop changes it from then on.
    if let Some(picture) = tray_icon::image(Lamp::Off, 0) {
        builder = builder.icon(picture);
    } else if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    let icon = builder.build(app)?;
    *shell.tray.lock().unwrap() = Some(TrayParts {
        icon,
        title,
        state,
        detail,
        control,
        quit,
        quit_all,
        menu,
        restart,
        restart_shown: AtomicBool::new(false),
    });
    Ok(())
}

/// The tray's one control, which is the window's one control (FR-036). A refusal, including the one that asks
/// for consent to a method that drops connections, is answered by opening the window, where the reason and the
/// consent can be shown: a menu has no room for either.
async fn press_control(app: &AppHandle) {
    let shell = app.state::<Arc<Shell>>().inner().clone();
    let action = shell.text.lock().unwrap().as_ref().map(|t| t.action);
    // Nothing is switched on before the acceptable-use notice was accepted (FR-032): the window shows it.
    if action == Some(Control::Connect) && !prefs::acknowledged(&prefs::data_dir()) {
        open_window(app);
        return;
    }
    let outcome = match action {
        Some(Control::Connect) => shell.stabilize(true, false).await,
        Some(Control::Disconnect) => shell.stabilize(false, false).await,
        Some(Control::StartService) => {
            if let Err(why) = start_engine(&shell).await {
                notify(app, "DNet Engine did not start", why);
            }
            return;
        }
        Some(Control::None) | None => return,
    };
    if outcome["ok"] != Value::Bool(true) {
        if let Some(why) = outcome["reason"].as_str() {
            notify(app, "DNet Engine could not do that", why);
        }
        open_window(app);
    }
    shell.wake.notify_one();
}

// ---------------------------------------------------------------------------------------- updates (T248)
//
// The service checks, downloads, verifies and installs (ADR-0014). What to do with its state is
// `dnet_view::app_update` (tested without a window); this asks, draws the menu item, says it once and tells the window.

/// Put "Restart to update" in the menu while a release is ready, and take it out otherwise.
fn offer_restart(shell: &Shell, ready: bool) {
    let tray = shell.tray.lock().unwrap();
    let Some(parts) = tray.as_ref() else {
        return;
    };
    if parts.restart_shown.load(Ordering::SeqCst) == ready {
        return;
    }
    let changed = if ready {
        parts.menu.insert(&parts.restart, RESTART_AT)
    } else {
        parts.menu.remove(&parts.restart)
    };
    match changed {
        Ok(()) => parts.restart_shown.store(ready, Ordering::SeqCst),
        // Tried again at the next look.
        Err(error) => eprintln!("the tray menu could not be changed: {error}"),
    }
}

/// The tray's "Restart to update". A refusal is shown, with the window where the whole story is.
async fn restart_to_update(app: &AppHandle) {
    let shell = app.state::<Arc<Shell>>().inner().clone();
    let outcome = shell.bridge.install_app_update().await;
    if outcome["ok"] != Value::Bool(true) {
        if let Some(why) = outcome["detail"].as_str() {
            notify(app, "DNet Engine could not update", why);
        }
        open_window(app);
    }
    shell.update_wake.notify_one();
}

/// Keep up with the program's own update: ask for a check at the start and every twelve hours, read the state
/// (often while something is under way), offer the restart while one is ready, say so once, and send an open
/// window what changed.
async fn watch_updates(app: AppHandle, shell: Arc<Shell>) {
    let mut watch = UpdateWatch::default();
    loop {
        if watch.check_due(now_ms()) {
            let reply = shell.bridge.check_app_update(false).await;
            watch.checked(&reply, now_ms());
        }
        let state = shell.bridge.app_update_state().await;
        let phase = state.as_ref().map(|s| s.phase);
        // The installer takes the connection down: that is the person's own doing, not a loss to report.
        if phase == Some(AppUpdatePhase::Installing) {
            shell.drops.lock().unwrap().asked_off(now_ms());
        }
        let seen = watch.see(state.as_ref());
        offer_restart(&shell, seen.ready);
        if shell.opening.swap(false, Ordering::Relaxed) {
            watch.opened(now_ms());
        }
        // An app that is opening puts what is ready in place and comes back by itself, when the service says
        // nothing would be cut off. A refusal is in the state, in words.
        if watch.install_now(state.as_ref(), now_ms()) {
            shell.bridge.install_app_update().await;
        } else if let Some(toast) = seen.toast {
            notify(&app, &toast.title, &toast.body);
        }
        if let Some(view) = seen.view.filter(|_| seen.unsent) {
            if shell.visible.load(Ordering::Relaxed)
                && app.emit_to(WINDOW, "dnet:update", view).is_ok()
            {
                watch.sent();
            }
        }
        tokio::select! {
            () = shell.update_wake.notified() => {}
            () = tokio::time::sleep(app_update::next_look(phase)) => {}
        }
    }
}

/// Change the tray's tooltip and which of its items can be pressed, for the length of a start or a quit.
fn tray_busy(shell: &Shell, tooltip: &str, busy: bool) {
    if let Some(parts) = shell.tray.lock().unwrap().as_ref() {
        let _ = parts.icon.set_tooltip(Some(tooltip));
        let _ = parts.quit.set_enabled(!busy);
        let _ = parts.quit_all.set_enabled(!busy);
        if busy {
            let _ = parts.control.set_enabled(false);
        }
    }
}

/// What the person is told when a start or a quit is asked for while one is under way.
const LIFECYCLE_BUSY: &str = "DNet Engine is already being started or closed. Wait a moment.";

async fn service_state() -> ServiceState {
    tauri::async_runtime::spawn_blocking(crate::lifecycle::service_state)
        .await
        .unwrap_or(ServiceState::Unknown)
}

/// "Start DNet Engine", asked for by the person: the service was stopped (a complete quit) or is not answering. Asking
/// Windows to start it needs no administrator when the installer granted that to the signed-in person, and asks for one
/// when it did not. An error says why it did not start.
async fn start_engine(shell: &Arc<Shell>) -> Result<(), &'static str> {
    if shell.lifecycle_busy.swap(true, Ordering::SeqCst) {
        return Err(LIFECYCLE_BUSY);
    }
    tray_busy(shell, "Starting DNet Engine…", true);
    let outcome = if service_state().await == ServiceState::NotInstalled {
        Err("The background service is not installed. Install DNet Engine again.")
    } else if crate::lifecycle::start_service(true).await {
        Ok(())
    } else {
        Err("The background service did not start. Try again and choose Yes if Windows asks, or restart the computer.")
    };
    // The two "quit" items were greyed out for the start; drawing the state again does not bring them back.
    tray_busy(shell, "DNet Engine", false);
    shell.lifecycle_busy.store(false, Ordering::SeqCst);
    // The state loop draws what is true now (running, or still not answering).
    *shell.text.lock().unwrap() = None;
    shell.wake.notify_one();
    outcome
}

/// "Quit completely (back to my normal network)" (T214). The service is asked to turn the connection off, take the guard out and stop;
/// then this *looks*: the service must be stopped and none of its programs running. A service that would not take the
/// request is stopped with administrator rights (Windows asks). Only when it is really gone does this program end too, so
/// a quit that did not work is said to have not worked (the error), and the person can try again.
async fn quit_everything(app: &AppHandle) -> Result<(), &'static str> {
    let shell = app.state::<Arc<Shell>>().inner().clone();
    if shell.lifecycle_busy.swap(true, Ordering::SeqCst) {
        return Err(LIFECYCLE_BUSY);
    }
    tray_busy(&shell, "Quitting DNet Engine…", true);
    shell.drops.lock().unwrap().asked_off(now_ms());

    if let Some(why) = crate::lifecycle::quit_service(&shell.bridge)
        .await
        .failure()
    {
        tray_busy(&shell, why, false);
        shell.lifecycle_busy.store(false, Ordering::SeqCst);
        *shell.text.lock().unwrap() = None;
        shell.wake.notify_one();
        return Err(why);
    }
    app.exit(0);
    Ok(())
}

// ---------------------------------------------------------------------------------------- the window

fn open_window(app: &AppHandle) {
    let shell = app.state::<Arc<Shell>>();
    shell.grace.lock().unwrap().window_opened();
    shell.visible.store(true, Ordering::Relaxed);
    shell.opening.store(true, Ordering::Relaxed);
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        shell.wake.notify_one();
        shell.update_wake.notify_one();
        return;
    }
    // Created hidden and shown when the page has loaded, so there is no blank frame (R2).
    shell.page_ready.store(false, Ordering::Relaxed);
    shell.service.lock().unwrap().new_window();
    let built = WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::App("index.html".into()))
        .title("DNet Engine")
        // No system frame: the page draws the title bar and the edge (ADR-0007 R4 keeps what it may ask of the
        // window to the four commands below).
        .decorations(false)
        .inner_size(960.0, 660.0)
        .min_inner_size(560.0, 420.0)
        // Left where the system puts a new window, the bottom of it went under the taskbar on a small screen (T254).
        .center()
        .visible(false)
        .on_page_load(|webview, payload| {
            if let PageLoadEvent::Finished = payload.event() {
                let _ = webview.show();
            }
        })
        .build();
    match built {
        Ok(_) => {
            shell.wake.notify_one();
            watch_page(app.clone());
        }
        Err(error) => {
            shell.visible.store(false, Ordering::Relaxed);
            eprintln!("could not open the window: {error}");
        }
    }
}

/// How long a new window has to say its title bar is drawn before the system frame is given back, until it does.
const PAGE_READY_WITHIN: Duration = Duration::from_secs(10);

/// Give the window its system frame back if its page never says it is up: the window has none of its own, and a
/// page that failed to start would otherwise leave it with no way to move or close it.
fn watch_page(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(PAGE_READY_WITHIN).await;
        let shell = app.state::<Arc<Shell>>();
        if shell.page_ready.load(Ordering::Relaxed) {
            return;
        }
        if let Some(window) = app.get_webview_window(WINDOW) {
            eprintln!("the window's page did not start; giving the window its system frame back");
            let _ = window.set_decorations(true);
        }
    });
}

/// The window was closed: hide it, send it nothing, and let the web view go if nobody wants it back (R2).
fn close_window(app: &AppHandle) {
    let shell = app.state::<Arc<Shell>>().inner().clone();
    shell.visible.store(false, Ordering::Relaxed);
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.hide();
    }
    let token = shell.grace.lock().unwrap().window_closed();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(GRACE).await;
        if shell.grace.lock().unwrap().still_current(token) {
            if let Some(window) = app.get_webview_window(WINDOW) {
                let _ = window.destroy();
            }
        }
    });
}

// ---------------------------------------------------------------------------------------- watching

/// How long one reading of the state is waited for (T247).
const READING_WAIT: Duration = Duration::from_secs(20);

/// Ask the service for the state: often while the window is on screen, rarely while only the tray is there,
/// and at once when the service says something happened. The tray always follows; the window only when shown.
async fn watch_state(app: AppHandle, shell: Arc<Shell>) {
    // Tell the service this program's process id (T240), so that ending it from Task Manager is a quit and not a program
    // left running with the old connection. Again after the service was away (it forgets), and no more than once a minute
    // when it refuses (an older service does not know the request).
    let mut announced = false;
    let mut last_try: Option<std::time::Instant> = None;
    loop {
        let because = shell.last_because();
        // A service that takes the request and never answers it is not answering either.
        let reading = tokio::time::timeout(
            READING_WAIT,
            shell.bridge.snapshot(because.as_deref(), now_ms()),
        )
        .await
        .unwrap_or_else(|_| Err("the service did not answer in time".to_string()));
        // Opening the program after a complete quit is a wish for it to work: the stopped service is started once,
        // quietly (no administrator prompt is raised by the program opening by itself). Never later (T247).
        let opening_unanswered = shell.service.lock().unwrap().read(reading.is_ok());
        if shell.visible.load(Ordering::Relaxed) {
            let news = shell.service.lock().unwrap().news_for_window();
            if let Some(up) = news {
                let _ = app.emit_to(WINDOW, "dnet:service", serde_json::json!({ "up": up }));
            }
        }
        match &reading {
            Ok(view) => {
                if !announced && last_try.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    last_try = Some(std::time::Instant::now());
                    announced =
                        shell.bridge.watch_app(std::process::id()).await["ok"] == Value::Bool(true);
                }
                apply_tray(&shell, tray::text(Some(view)));
                if shell.visible.load(Ordering::Relaxed) {
                    let _ = app.emit_to(WINDOW, "dnet:snapshot", view);
                }
            }
            Err(_) => {
                announced = false;
                last_try = None;
                apply_tray(&shell, tray::text(None));
                if opening_unanswered
                    && !shell.lifecycle_busy.load(Ordering::SeqCst)
                    && service_state().await == ServiceState::Stopped
                {
                    let _ = crate::lifecycle::start_service(false).await;
                }
            }
        }
        tell_of_drops(&app, &shell, reading.as_ref().ok()).await;
        let wait = poll_interval(shell.visible.load(Ordering::Relaxed));
        tokio::select! {
            () = shell.wake.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// Show a notification when a connection that was up is lost, or comes back after that (T247). The rule is
/// `dnet_view::drops`. A start or a quit under way is the person's own doing and is not watched.
async fn tell_of_drops(app: &AppHandle, shell: &Arc<Shell>, view: Option<&Value>) {
    if shell.lifecycle_busy.load(Ordering::SeqCst) {
        return;
    }
    let Some(reading) = Reading::of(view) else {
        return;
    };
    let choice = dnet_view::notices::Choice::load(&notice_file());
    let notice = shell.drops.lock().unwrap().read(reading, choice, now_ms());
    let Some(notice) = notice else {
        return;
    };
    // Whether the kill switch is why there is no internet, if the service can still say.
    let guard_in = match notice {
        Notice::Dropped(Reading::Failed | Reading::Off) => shell
            .bridge
            .guard()
            .await
            .ok()
            .and_then(|guard| guard["guardIn"].as_bool()),
        _ => None,
    };
    let toast = drops::toast(notice, guard_in);
    notify(app, &toast.title, &toast.body);
}

/// How long the service's replay is given before an open window reads the list again (T247).
const REPLAY_SETTLES: Duration = Duration::from_secs(1);

/// Follow the service's events, for the Activity view and for the reason under the state. A service that is
/// not there yet, or goes away, is retried with a growing pause; the state loop shows meanwhile that it did not
/// answer.
async fn follow_events(app: AppHandle, shell: Arc<Shell>) {
    let mut pause = Duration::from_secs(1);
    loop {
        if let Ok(mut connection) = shell.link.stream().await {
            // The service replays the session it still holds, so what was kept is replaced and not added to.
            shell.backlog.lock().unwrap().restart();
            // What the service replays is kept and not sent on: an open window is told to read the list again once
            // the replay is in. The first time too, or a window opened while the service was down would miss it.
            let (window, told) = (app.clone(), shell.clone());
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(REPLAY_SETTLES).await;
                // Nothing to read, as when the subscription was refused: what the window shows stays.
                let has_lines = !told.backlog.lock().unwrap().items().is_empty();
                if has_lines && told.visible.load(Ordering::Relaxed) {
                    let _ = window.emit_to(WINDOW, "dnet:backlog", ());
                }
            });
            let ended = follow(&mut connection, |line, replay| {
                shell.backlog.lock().unwrap().push(line.clone());
                if !replay {
                    if shell.visible.load(Ordering::Relaxed) {
                        let _ = app.emit_to(WINDOW, "dnet:activity", &line);
                    }
                    shell.wake.notify_one();
                }
                true
            })
            .await;
            if matches!(ended, Ok(Ended::Closed | Ended::Stopped)) {
                pause = Duration::from_secs(1);
            }
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

// ---------------------------------------------------------------------------------------- commands
//
// The web view may give exactly these (build.rs, capabilities/default.json), and each is one call into
// `dnet_view::Bridge`, which checks what it is given before anything goes to the service.

type Shared<'a> = State<'a, Arc<Shell>>;

/// The version of this build, for the window to show and to notice an upgrade by. It is the version the program was built
/// with (one number for the whole product: the service, the command line and this window are built together).
#[tauri::command]
fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[tauri::command]
fn capabilities(shell: Shared<'_>) -> Value {
    shell.bridge.capabilities()
}

#[tauri::command]
async fn snapshot(shell: Shared<'_>) -> Result<Value, String> {
    let because = shell.last_because();
    shell.bridge.snapshot(because.as_deref(), now_ms()).await
}

#[tauri::command]
fn activity_backlog(shell: Shared<'_>) -> Vec<Value> {
    shell.backlog.lock().unwrap().items()
}

#[tauri::command]
async fn stabilize(shell: Shared<'_>, on: bool, acknowledge_tier2: bool) -> Result<Value, String> {
    let outcome = shell.stabilize(on, acknowledge_tier2).await;
    shell.wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn list_endpoints(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.endpoints().await
}

#[tauri::command]
async fn add_endpoint(
    shell: Shared<'_>,
    label: String,
    host: String,
    credentials: String,
) -> Result<Value, String> {
    let outcome = shell.bridge.add_endpoint(&label, &host, &credentials).await;
    shell.wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn remove_endpoint(shell: Shared<'_>, id: String) -> Result<Value, String> {
    let outcome = shell.bridge.remove_endpoint(&id).await;
    shell.wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn set_endpoint_enabled(
    shell: Shared<'_>,
    id: String,
    enabled: bool,
) -> Result<Value, String> {
    let outcome = shell.bridge.set_endpoint_enabled(&id, enabled).await;
    shell.wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn list_profiles(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.profiles().await
}

/// Brutal on (`up` and `down` in Mbit/s) or off (neither). `warning_revision` is the revision of the
/// warning the window showed; the service records the acceptance only if it is the one in force.
#[tauri::command]
async fn set_brutal(
    shell: Shared<'_>,
    profile: String,
    up: Option<u32>,
    down: Option<u32>,
    warning_revision: u32,
) -> Result<Value, String> {
    let bandwidth = match (up, down) {
        (Some(up), Some(down)) => Some((up, down)),
        (None, None) => None,
        // One direction alone would half-enable it (CC-04): not a request this window makes.
        _ => return Err("both directions are needed, or neither".to_owned()),
    };
    let outcome = shell
        .bridge
        .set_brutal(&profile, bandwidth, warning_revision)
        .await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// The script to run on the person's own server, and the ports to open (T150).
#[tauri::command]
async fn prepare_server(shell: Shared<'_>, arch: String) -> Result<Value, String> {
    Ok(shell.bridge.prepare_server(&arch).await)
}

/// What the server printed, pasted back: checked, and the server added (T150).
#[tauri::command]
async fn finish_server(
    shell: Shared<'_>,
    label: String,
    host: String,
    report: String,
) -> Result<Value, String> {
    let outcome = shell.bridge.finish_server(&label, &host, &report).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// A friend's computer asks to join a server: the text to send to its owner (T188).
#[tauri::command]
async fn request_join(shell: Shared<'_>, name: String) -> Result<Value, String> {
    Ok(shell.bridge.request_join(&name).await)
}

/// The owner's invite, pasted: the server is added after an approval, with this computer's own key (T188).
#[tauri::command]
async fn accept_invite(
    shell: Shared<'_>,
    invite: String,
    label: Option<String>,
) -> Result<Value, String> {
    let outcome = shell.bridge.accept_invite(&invite, label.as_deref()).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// The owner adds a friend's device to one of their servers: the script to run on it (T188).
#[tauri::command]
async fn prepare_device(
    shell: Shared<'_>,
    endpoint: String,
    text: String,
) -> Result<Value, String> {
    Ok(shell.bridge.prepare_device(&endpoint, &text).await)
}

/// What that script printed, pasted back: the invite to send to the friend (T188).
#[tauri::command]
async fn finish_device(
    shell: Shared<'_>,
    endpoint: String,
    text: String,
    report: String,
) -> Result<Value, String> {
    Ok(shell.bridge.finish_device(&endpoint, &text, &report).await)
}

/// The owner's friend added to their server over the owner's own `ssh`, without a terminal (T233, ADR-0013). The window names a
/// server the service holds, pastes the friend's request, and says which user and key file to log in with; the script that runs
/// is the service's, asked for here, never the page's.
#[tauri::command]
async fn add_device_over_ssh(
    shell: Shared<'_>,
    endpoint: String,
    text: String,
    user: String,
    key: String,
) -> Result<Value, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    // One at a time: a page cannot start a second login to the server while the first is running.
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(serde_json::json!({
            "ok": false, "code": "ServiceBusy",
            "reason": "A friend is already being added. Wait for it to finish."
        }));
    }
    let outcome = shell
        .bridge
        .add_device_over_ssh(
            &dnet_view::ssh_add::SystemSsh::new(),
            &endpoint,
            &text,
            &user,
            &key,
        )
        .await;
    RUNNING.store(false, Ordering::Release);
    Ok(outcome)
}

/// A code that lets one device on to a server for ten minutes (T262, ADR-0018).
#[tauri::command]
async fn create_join_code(
    shell: Shared<'_>,
    endpoint: String,
    can_invite: bool,
) -> Result<Value, String> {
    let outcome = shell.bridge.create_join_code(&endpoint, can_invite).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// Join the server a code was made for.
#[tauri::command]
async fn join_with_code(shell: Shared<'_>, code: String, name: String) -> Result<Value, String> {
    let outcome = shell.bridge.join_with_code(&code, &name).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// Who is on a server, as far as this computer may see.
#[tauri::command]
async fn list_members(shell: Shared<'_>, endpoint: String) -> Result<Value, String> {
    Ok(shell.bridge.list_members(&endpoint).await)
}

#[tauri::command]
async fn remove_member(shell: Shared<'_>, endpoint: String, key: String) -> Result<Value, String> {
    let outcome = shell.bridge.remove_member(&endpoint, &key).await;
    shell.wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn set_member_invite(
    shell: Shared<'_>,
    endpoint: String,
    key: String,
    allowed: bool,
) -> Result<Value, String> {
    let outcome = shell
        .bridge
        .set_member_invite(&endpoint, &key, allowed)
        .await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// Leave a server: it forgets this computer, and this computer forgets it.
#[tauri::command]
async fn leave_server(shell: Shared<'_>, endpoint: String) -> Result<Value, String> {
    let outcome = shell.bridge.leave_server(&endpoint).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// Turn join codes on for a server set up before them, over the owner's own `ssh`. The script is the service's.
#[tauri::command]
async fn turn_on_join_codes(
    shell: Shared<'_>,
    endpoint: String,
    user: String,
    key: String,
) -> Result<Value, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    // One login to a server at a time.
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(serde_json::json!({
            "ok": false, "code": "ServiceBusy",
            "reason": "Join codes are already being turned on. Wait for it to finish."
        }));
    }
    let outcome = shell
        .bridge
        .turn_on_join_codes(
            &dnet_view::ssh_add::SystemSsh::new(),
            &endpoint,
            &user,
            &key,
        )
        .await;
    RUNNING.store(false, Ordering::Release);
    Ok(outcome)
}

/// Key files this computer has that look like the one used to log in to a server: paths only (T233).
#[tauri::command]
fn list_ssh_keys() -> Value {
    let keys = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .map(|home| dnet_view::ssh_add::candidate_keys(&home))
        .unwrap_or_default();
    serde_json::json!({ "keys": keys })
}

#[tauri::command]
async fn add_rule(
    shell: Shared<'_>,
    kind: String,
    value: String,
    action: String,
) -> Result<Value, String> {
    let outcome = shell.bridge.add_rule(&kind, &value, &action).await;
    shell.wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn remove_rule(shell: Shared<'_>, id: String) -> Result<Value, String> {
    let outcome = shell.bridge.remove_rule(&id).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// The live map of parts, read-only (T170).
#[tauri::command]
async fn list_components(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.components().await
}

/// How serious a notice must be to pop up as a Windows toast (T223, ADR-0012): `off`, `critical`, `warning` or `notice`.
#[tauri::command]
fn get_notice_level() -> Value {
    serde_json::json!({ "level": dnet_view::notices::Choice::load(&notice_file()).word() })
}

/// Save that choice. A word that is not one of the four is refused and nothing changes.
#[tauri::command]
fn set_notice_level(level: String) -> Result<Value, String> {
    let Some(choice) = dnet_view::notices::Choice::from_word(&level) else {
        return Err("That is not a way to choose which notices pop up.".to_owned());
    };
    choice
        .save(&notice_file())
        .map_err(|_| "The choice could not be saved.".to_owned())?;
    Ok(serde_json::json!({ "level": choice.word() }))
}

/// Where the choice is kept: the tray program's own small file, because the tray decides while no window exists.
fn notice_file() -> std::path::PathBuf {
    prefs::data_dir().join("notices.json")
}

/// Read the service's notices every ten seconds and show a Windows toast for what is new and serious enough (T223, ADR-0012).
/// The decision is `dnet_view::notices` (tested without a window); this only reads, asks it, and shows what it says. A toast
/// that cannot be shown is not an error: the notice is on the page and the bell.
async fn watch_notices(app: AppHandle, shell: Arc<Shell>) {
    let mut watch = dnet_view::notices::NoticeWatch::new();
    // A failure is said once, when it starts and when it ends, not every ten seconds: the notices are on the page and the bell either way.
    let mut told = false;
    let mut toast_told = false;
    loop {
        match shell.bridge.signals_list().await {
            Ok(signals) => {
                if told {
                    eprintln!("notices can be read again");
                    told = false;
                }
                let choice = dnet_view::notices::Choice::load(&notice_file());
                if let Some(toast) = watch.due(&signals, choice, now_ms()) {
                    let shown = app
                        .notification()
                        .builder()
                        .title(toast.title)
                        .body(toast.body)
                        .show();
                    if let Err(error) = shown {
                        // Not lost: it is due again at the next reading, and the reason is said once.
                        if !toast_told {
                            eprintln!("a notice could not be shown as a notification ({error}); it will be tried again");
                            toast_told = true;
                        }
                        watch.undo_last();
                    } else {
                        toast_told = false;
                    }
                }
            }
            Err(reason) => {
                if !told {
                    eprintln!("notices cannot be read, so none can pop up: {reason}");
                    told = true;
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

/// What the product noticed about an attack on the network, read-only (T222).
#[tauri::command]
async fn list_signals(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.signals().await
}

#[tauri::command]
async fn list_rules(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.rules().await
}

#[tauri::command]
async fn list_pending(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.pending().await
}

#[tauri::command]
async fn reject_change(shell: Shared<'_>, id: String) -> Result<Value, String> {
    let outcome = shell.bridge.reject_change(&id).await;
    shell.wake.notify_one();
    Ok(outcome)
}

/// Approve a waiting change (T160b). The window is not an elevated client, so the service would refuse it:
/// this starts `dnetctl approve <id>` beside the window's own program, which asks Windows for elevation and
/// applies the change only when the person types `yes` in its own window. Only the change's name is handed
/// over, checked first (`dnet_view::approver`). Waits for it to end, which is when the person has answered.
#[tauri::command]
async fn approve_change(shell: Shared<'_>, id: String) -> Result<Value, String> {
    let any_service = std::env::args().any(|a| a == "--allow-unprivileged-service");
    let args = match dnet_view::approver::arguments(&id, any_service) {
        Ok(args) => args,
        Err(why) => return Ok(dnet_view::outcome::refused(&why, "Refused")),
    };
    let ended = tauri::async_runtime::spawn_blocking(move || run_approver(&args))
        .await
        .map_err(|_| "the approval could not be waited for".to_string())?;
    shell.wake.notify_one();
    Ok(dnet_view::approver::outcome(ended))
}

/// Run `dnetctl` beside this program with `args` and say how it ended: its exit code, or `None` when it
/// could not be started or ended without one. It has no console window of its own (the elevated window it
/// opens does).
fn run_approver(args: &[String]) -> Option<i32> {
    let program = std::env::current_exe()
        .ok()?
        .parent()?
        .join(dnet_view::approver::APPROVER);
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.status().ok()?.code()
}

// ---------------------------------------------------------------------------------------- the window's frame
//
// The page draws its own title bar, so it needs four things from the window and no more. Each acts on this
// program's own window and takes no argument.

#[tauri::command]
fn window_minimize(app: AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.minimize();
    }
}

#[tauri::command]
fn window_toggle_maximize(app: AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let maximized = window.is_maximized().unwrap_or(false);
        let _ = if maximized {
            window.unmaximize()
        } else {
            window.maximize()
        };
    }
}

#[tauri::command]
fn window_start_drag(app: AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.start_dragging();
    }
}

/// Asks to close, which is what the system's own button did: the close handler hides the window and lets the web
/// view go after its grace (R2). The tray keeps running.
#[tauri::command]
fn window_close(app: AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.close();
    }
}

/// The page has drawn its title bar: the system frame is not needed (see `watch_page`). It can hear events now, so it
/// is told again if the service is not answering (T247).
#[tauri::command]
fn window_ready(window: tauri::WebviewWindow, shell: Shared<'_>) {
    shell.page_ready.store(true, Ordering::Relaxed);
    // A slow first start may have been given the system frame back already (`watch_page`): the page draws its own, and
    // the two together are two title bars.
    let _ = window.set_decorations(false);
    shell.service.lock().unwrap().new_window();
    shell.wake.notify_one();
}

// ---------------------------------------------------------------------------------------- the program itself (T247)

/// Start the background service, asked for by the person in the window.
#[tauri::command]
async fn start_service(shell: Shared<'_>) -> Result<Value, String> {
    Ok(match start_engine(&shell).await {
        Ok(()) => done(serde_json::json!({})),
        Err(why) => refused(why, "Refused"),
    })
}

/// The tray's "Quit completely", from the window.
#[tauri::command]
async fn quit_completely(app: AppHandle) -> Result<Value, String> {
    Ok(match quit_everything(&app).await {
        Ok(()) => done(serde_json::json!({})),
        Err(why) => refused(why, "Refused"),
    })
}

/// Open one of the project's own pages in the person's browser. The page names it; the address is fixed here.
#[tauri::command]
fn open_page(page: String) -> Value {
    match dnet_view::pages::url(&page).map(open_in_default_browser) {
        Some(Ok(())) => done(serde_json::json!({})),
        Some(Err(_)) => refused("The page could not be opened in your browser.", "Refused"),
        None => refused("That page cannot be opened from here.", "Refused"),
    }
}

/// The text a person can send to whoever is helping them: cleaned, and made even when the service is down.
#[tauri::command]
async fn problem_report(shell: Shared<'_>) -> Result<Value, String> {
    let state = service_state().await;
    Ok(shell
        .bridge
        .problem_report(env!("CARGO_PKG_VERSION"), state.words())
        .await)
}

/// The window reports that the acceptable-use notice was accepted, so the tray's Connect may connect (FR-032).
#[tauri::command]
fn acknowledged() -> Value {
    match prefs::set_acknowledged(&prefs::data_dir()) {
        Ok(()) => done(serde_json::json!({})),
        Err(_) => refused("Your answer could not be saved.", "Refused"),
    }
}

#[tauri::command]
fn get_autostart() -> Value {
    done(serde_json::json!({ "enabled": prefs::autostart(&prefs::data_dir()) }))
}

/// Whether the tray program starts at sign-in. The background service is not changed by this.
#[tauri::command]
fn set_autostart(enabled: bool) -> Value {
    match prefs::set_autostart(&prefs::data_dir(), enabled) {
        Ok(()) => done(serde_json::json!({ "enabled": enabled })),
        Err(_) => refused("The choice could not be saved.", "Refused"),
    }
}

#[tauri::command]
async fn set_encrypted_dns(shell: Shared<'_>, block: bool) -> Result<Value, String> {
    Ok(shell.bridge.set_encrypted_dns(block).await)
}

#[tauri::command]
async fn set_ad_blocking(shell: Shared<'_>, block: bool) -> Result<Value, String> {
    Ok(shell.bridge.set_ad_blocking(block).await)
}

#[tauri::command]
async fn get_guard(shell: Shared<'_>) -> Result<Value, String> {
    shell.bridge.guard().await
}

#[tauri::command]
async fn set_kill_switch(shell: Shared<'_>, enabled: bool) -> Result<Value, String> {
    Ok(shell.bridge.set_kill_switch(enabled).await)
}

#[tauri::command]
async fn release_guard(shell: Shared<'_>) -> Result<Value, String> {
    Ok(shell.bridge.release_guard().await)
}

#[tauri::command]
async fn check_updates(shell: Shared<'_>) -> Result<Value, String> {
    Ok(shell.bridge.check_updates().await)
}

/// Where the program's own update stands (T248).
#[tauri::command]
async fn app_update(shell: Shared<'_>) -> Result<Value, String> {
    Ok(shell.bridge.app_update().await)
}

/// Look for a newer release; `install` is the About page's "download and install at once".
#[tauri::command]
async fn check_app_update(shell: Shared<'_>, install: bool) -> Result<Value, String> {
    let outcome = shell.bridge.check_app_update(install).await;
    shell.update_wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn install_app_update(shell: Shared<'_>) -> Result<Value, String> {
    let outcome = shell.bridge.install_app_update().await;
    shell.update_wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
async fn set_automatic_updates(shell: Shared<'_>, enabled: bool) -> Result<Value, String> {
    let outcome = shell.bridge.set_automatic_updates(enabled).await;
    shell.update_wake.notify_one();
    Ok(outcome)
}

#[tauri::command]
fn open_login_page(shell: Shared<'_>) -> Value {
    shell.bridge.open_login_page_with(open_in_default_browser)
}

/// Start the person's default browser on `url`. Windows' own way, `url.dll,FileProtocolHandler`: the address is one
/// argument, not text a shell reads. The bridge only ever passes the operating system's own probe address, never one
/// the network chose.
fn open_in_default_browser(url: &str) -> std::io::Result<()> {
    std::process::Command::new("rundll32.exe")
        .arg("url.dll,FileProtocolHandler")
        .arg(url)
        .spawn()
        .map(|_| ())
}

// ---------------------------------------------------------------------------------------- start

pub fn run() {
    let trust = if std::env::args().any(|a| a == "--allow-unprivileged-service") {
        eprintln!("--allow-unprivileged-service: talking to a control pipe that any program could have made");
        Trust::AnyServer
    } else {
        Trust::ServiceOwnedOnly
    };
    let shell = Arc::new(Shell::new(Arc::new(PipeLink::with_trust(trust))));

    // One tray per person: a second copy asks the first to open its window and ends (`single`). If the name is held by
    // something that does not answer, this copy starts anyway: a second tray is a smaller fault than none.
    let pipe = crate::single::pipe_name();
    let mut listener = match tauri::async_runtime::block_on(async { crate::single::acquire(&pipe) })
    {
        Ok(crate::single::Role::First(listener)) => Some(listener),
        Ok(crate::single::Role::Second) => {
            if tauri::async_runtime::block_on(crate::single::tell_first(&pipe)).is_ok() {
                return;
            }
            eprintln!("another copy owns the tray's pipe but did not answer; starting anyway");
            None
        }
        Err(error) => {
            eprintln!("could not set up the one-tray guard ({error}); starting anyway");
            None
        }
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(shell.clone())
        .invoke_handler(tauri::generate_handler![
            capabilities,
            app_version,
            snapshot,
            activity_backlog,
            stabilize,
            list_endpoints,
            add_endpoint,
            remove_endpoint,
            prepare_server,
            finish_server,
            request_join,
            accept_invite,
            prepare_device,
            finish_device,
            add_device_over_ssh,
            list_ssh_keys,
            create_join_code,
            join_with_code,
            list_members,
            remove_member,
            set_member_invite,
            leave_server,
            turn_on_join_codes,
            set_endpoint_enabled,
            list_profiles,
            list_components,
            list_signals,
            get_notice_level,
            set_notice_level,
            set_brutal,
            list_rules,
            add_rule,
            remove_rule,
            list_pending,
            reject_change,
            approve_change,
            set_encrypted_dns,
            set_ad_blocking,
            get_guard,
            set_kill_switch,
            release_guard,
            check_updates,
            app_update,
            check_app_update,
            install_app_update,
            set_automatic_updates,
            open_login_page,
            window_minimize,
            window_toggle_maximize,
            window_start_drag,
            window_close,
            window_ready,
            start_service,
            quit_completely,
            open_page,
            problem_report,
            acknowledged,
            get_autostart,
            set_autostart,
        ])
        .on_window_event(|window, event| {
            if window.label() == WINDOW {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        close_window(window.app_handle());
                    }
                    // The page draws a Maximize or a Restore button; it is told which, whoever changed it (the
                    // title bar, a keyboard shortcut, or snapping the window to an edge).
                    WindowEvent::Resized(_) => {
                        let maximized = window.is_maximized().unwrap_or(false);
                        let _ = window.emit_to(WINDOW, "dnet:window", maximized);
                    }
                    _ => {}
                }
            }
        })
        .setup(move |app| {
            build_tray(app, &shell)?;
            tauri::async_runtime::spawn(watch_state(app.handle().clone(), shell.clone()));
            tauri::async_runtime::spawn(follow_events(app.handle().clone(), shell.clone()));
            tauri::async_runtime::spawn(watch_notices(app.handle().clone(), shell.clone()));
            tauri::async_runtime::spawn(watch_updates(app.handle().clone(), shell.clone()));
            // The window opens when a person starts the program (a shortcut, the installer's last page, a second copy
            // asking); only the login start (`--background`) leaves the tray alone.
            if crate::single::shows_window(std::env::args()) {
                open_window(app.handle());
            }
            if let Some(mut listener) = listener.take() {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    while listener.wait().await.is_ok() {
                        open_window(&handle);
                    }
                });
            }
            Ok(())
        })
        .build(context())
        .expect("could not build the application");

    app.run(|_app, event| {
        // Closing the last window must not end the app: it lives in the tray.
        if let RunEvent::ExitRequested { api, code, .. } = event {
            if code.is_none() {
                api.prevent_exit();
            }
        }
    });
}
