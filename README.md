# DNet Engine

A self-hosted tunnel client for Windows and Android that keeps you connected on unreliable or restrictive networks.
Your traffic goes through a server **you** run, or one a friend shares with you, using whichever of three connection
methods works where you are.

[Website](https://nikhlgoel.github.io/dnet-engine/) ·
[Download](https://github.com/nikhlgoel/dnet-engine/releases) ·
[Changelog](CHANGELOG.md)

No server or account is provided, and it is not a firewall bypass.

## Install

You need Windows 10 (version 1809 or later) or Windows 11, 64-bit, and administrator rights.

The window also needs Microsoft's WebView2. Windows 11 has it. On a computer without it, setup shows the plain
installer, which downloads it
from Microsoft, and setup stops if it cannot. In that case install it first from
[Microsoft's WebView2 page](https://developer.microsoft.com/microsoft-edge/webview2/) (the *Evergreen Standalone
Installer* also works on a computer with no internet).

1. On [Releases](https://github.com/nikhlgoel/dnet-engine/releases), open the newest **DNet Engine** release and
   download `DNetEngine-Setup-<version>.exe`. You do not need the other files. (Version 0.2.2 and older have only the
   file ending in `-x64-setup.exe`; use that one.)
2. [Check the file](docs/release-signing.md#checking-a-download).
3. Run it and choose *Install*. Windows says *Windows protected your PC* (unknown publisher), because the project signs with its own key.
   After checking the file, choose *More info* → *Run anyway*.

Some Windows 11 computers have **Smart App Control** turned on. It can block the installer and offer no *Run anyway*.
Windows has no exception for a single program there. The project has not tested this.

## On a phone

Android 10 or later, 64-bit. On the newest release, download `DNetEngine-<version>-android.apk`, open it on the phone,
allow your browser to install apps when asked, and choose *Install*. To add a server, scan the QR code or paste the
link that its owner shows you.

## Get a server

Open **DNet Engine** from the Start menu. It needs one server.

**Your own.** Choose *Servers* → *Set up a server for me*. The window shows each step, for Oracle Cloud's free tier or
any Ubuntu or Debian server.

**A friend's.** No cloud account needed:

1. Your friend, connected to their server: *Servers* → *People* → *Add someone*. A QR code and a link appear.
2. You, on a computer: *Servers* → *Add a friend’s server*, paste the link, choose *Add server*, and approve.
   On a phone: *Scan their code*, or *Paste their link*.

To approve on Windows, choose *Approve…*, answer Windows, then type `yes` in the second window. Whoever gets the code or
link can use that server until its owner removes them, so give it only to the person it is for. Whoever runs a server
can see what any server sees of your traffic, and everyone on it shares its speed.

## Connect

On the *Status* page, click the orb. If it cannot connect, the window says why.

## Updating and removing

DNet Engine looks for a newer release on GitHub, downloads it and checks that it is signed with the project's key. It
installs by itself as the app opens when you are not connected, or when you choose *Restart to update*, which drops
the connection while it updates. Your servers are kept.
*Settings* → *Check for updates automatically* turns the looking off; *About* → *Check for updates* does it by hand.
Only full releases are offered this way, not pre-releases.

- **Version 0.2.2 and older cannot do this.** Download the newer setup program, check it and run it. It keeps your
  servers.
- **Remove:** Windows *Settings* → *Apps* → *DNet Engine* → *Uninstall*, then *Remove*. This stops the service and puts
  your network back. Saved servers and keys stay on the computer unless you tick *Also delete my saved servers and
  keys*, which cannot be undone.

## Limits

This is an early release, not yet tested across a range of real networks.

- It hides what you send and the protocol, not how much you send or where the tunnel goes. It does not make you
  anonymous.
- The kill switch is optional, off by default, tested only in a lab, and does not cover one connection method. With it
  on, you have no internet while the server is unreachable. See below to get it back.
- Windows can still send name lookups to the network you are on.
- IPv6 and non-TCP connections (QUIC, calls, games) opened before you connect stay outside the tunnel.
- Switching methods or networks can drop open connections.
- Rules by destination work. Rules by application are not finished.

### No internet with the kill switch on?

1. If the window shows *Unblock my internet*, click it. If not, turn the connection off in the window.
2. Still nothing: *Settings* → *Take the guard out*.
3. If the window cannot do it, open PowerShell and run:

   ```powershell
   & "C:\Program Files\DNet Engine\dnetctl.exe" guard-release
   ```

4. If that says the service is not answering, open PowerShell **as administrator** and run:

   ```powershell
   & "C:\Program Files\DNet Engine\dnetd.exe" release-guard
   ```

## Responsible use

Using a tunnel on a managed network may break that network's rules, and the consequences are yours. Read its policy
first.

## How it works

`dnetd`, a privileged Windows service, is the only part that changes routes, DNS or adapters. It runs the transport
software as separate processes and restores your settings when it stops. The window and the `dnetctl` command line are
unprivileged and talk to it over an authenticated named pipe.

## Building and testing

You need Rust (version in `Cargo.toml`) and, for the transport programs, Go.

```bash
cargo run -p xtask -- fetch-vendor
cargo test --workspace
```

The window also needs Node 22 or later, pnpm and a newer Rust (see [CONTRIBUTING.md](CONTRIBUTING.md)):

```bash
cd apps/dnet-tray
pnpm install --frozen-lockfile && pnpm check && pnpm test && pnpm build
cargo build --manifest-path src-tauri/Cargo.toml
```

All checks and rules for changes are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report problems privately, as described in [SECURITY.md](SECURITY.md).

## Reporting a problem

In the window, open **About DNet Engine** and choose **Copy a problem report**. It shows you the text first and sends
nothing by itself; addresses, names and keys are removed. Read it, then paste it into a
[new issue](https://github.com/nikhlgoel/dnet-engine/issues/new/choose). For a security problem, follow
[SECURITY.md](SECURITY.md) instead.

## Code signing policy

Releases are signed with the project's own key, which Windows does not trust yet. See the
[code signing policy](docs/code-signing-policy.md).

## Licence

[GPL-3.0-or-later](LICENSE). Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
