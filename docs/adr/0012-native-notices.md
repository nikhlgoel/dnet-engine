# ADR-0012: A native Windows toast for a notice, from the tray program, not the web view

**Status**: **Accepted** 2026-12-14 (the owner delegated technical decisions and asked that a notice "also appear as a normal Windows
notification, so it doesn't go unnoticed").
**Task**: T223. Builds on ADR-0007 (R1: the tray is native; R4: the web view never touches the pipe) and ADR-0011 (what a notice is).

## 1. The problem

A notice about an attack on the network (ADR-0011) is only useful if the person sees it. The Notices page lives in the window, and
the window is closed most of the time (ADR-0007 R2 even destroys its web view after a grace). A bell in a closed window tells no
one. The tray program runs all the time and already talks to the service; it can show a Windows toast.

## 2. Decision

1. **The toast is shown by the tray program's Rust side, never by the web view.** The shell reads the service's signals on a timer
   (it already holds the pipe client, R4), decides in `dnet-view` (pure, tested) which are due, and shows the toast. The web
   view is not given the notification permission, so a compromised page cannot raise or forge one.
2. **One new dependency: `tauri-plugin-notification` 2.x** (MIT/Apache-2.0), used only from Rust. ADR-0007's "no plugin" was
   the minimum for the *web view's capability list*, which does not change: `capabilities/default.json` gains no notification
   permission. The alternative, calling the WinRT toast API directly with the `windows` crate, needs an application identity
   registered by hand for an unpackaged program and is more code for the same result.
3. **What a toast says.** The title is the notice's fixed title; the body is the first two facts (for a probe, the address and how many ports; for a router, the router's
   and the new hardware address) and, always, that nothing was sent to the other device; a probe's also says the address can
   be forged (added after the security review: the page's explanation does not fit in a toast). The text goes through the same
   cleaning as every string from the service. It never includes more than the Notices page does, and a toast is not a place for a
   long list: "details" is the page.
4. **When.** Only for a notice at or above the person's chosen level, and only for what is **new since the tray program started**
   (the first read sets the mark; history is not replayed), judged by when it was last seen, not by its number (numbers start again
   when the service restarts). The same notice seen again inside its merge window does not toast again unless it got more
   serious. **Default level: Warning and above.** A Notice (unusual, not an attempt) is on the page and the bell, not on the screen,
   until the person asks for it.
5. **The choice lives in the tray program's own small file** (`notices.json` in its configuration folder), not in the web view's
   storage, because the tray decides while no window exists. The window's Settings reads and writes it through two commands
   (`get_notice_level`, `set_notice_level`); a value that is not one of the four levels or "off" is refused.

## 3. What this does not do

It does not act on a notice, answer anyone, or add a button that does (ADR-0011 §2). A toast has no actions but opening the window to
Notices. It does not show a toast while the person has turned them off, and it cannot show one before the tray program is running (a
service that notices something while no one is signed in records it; the page shows it later).

## 4. Risks and how they are held

- **A flood of toasts** (an attack that keeps producing notices) is an annoyance an attacker could cause: at most one toast per
  30 s; the rest wait on the page, and the toast then says how many more there are.
- **Text from the network** reaches the screen in a toast: cleaned and cut like everything else, and the title is fixed per kind.
- **The plugin's permission surface**: the shell calls the Rust API directly; no command or capability exposes it to the page (a
  test reads `capabilities/default.json` and fails if a notification permission appears).
