# Changelog

What changed, for someone who uses the program. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The day-by-day record of how each part was built and tested is
[`specs/001-network-resilience-client/tasks.md`](specs/001-network-resilience-client/tasks.md). This file is
the short version.

## [Unreleased]

**No release has been published.** Everything below is in the repository and tested there, in a simulated
hostile network, a Windows lab and, where it says so, a clean Windows machine. None of it has run on a real
network yet; the checks that need one are listed in [`docs/owner-gates.md`](docs/owner-gates.md), and a first
release waits for them.

### Faster downloads on Hysteria 2

- **Hysteria 2 now carries your connections directly**, like the TCP method does since the last change, instead of
  through a tunnel inside its tunnel. On an upstairs Wi-Fi that gives 35 to 44 Mbit/s by itself, the old way gave 3 to 9
  through the tunnel and the new way gave 49 to 59 (measured the same hour). It needs a login of your own on the server,
  which the server now makes for each device: a server and devices set up earlier keep working the old way until the
  server is updated and the device is given its own login (ask the owner for a fresh invite).
- **The kill switch now works with the new direct connections.** It had refused them ("it has no control port").

### Added

- **Quit completely.** The tray menu has *Quit and use my normal network*: it turns the connection off, takes the
  firewall guard out, stops the background service and checks that none of its programs is still running, in about two
  seconds, so the network is exactly what it is without DNet Engine. *Close the tray (the connection stays on)* is the old
  behaviour, now named for what it does. The same is `dnet-tray.exe --quit`, a Start-menu shortcut, and `dnetctl quit`.
  Opening DNet Engine again starts the service again, with no administrator prompt.

### Fixed

- **A tunnel over the TCP method no longer collapses under normal use.** On a phone tether the tunnel used to die
  about 30 seconds after it came up (all of the computer's traffic sat in one connection that carried other
  connections). Now ordinary connections travel as streams of their own, with a login for each device on the server.
  On the same tether, same hour: before, 0 to 11 Mbit/s and large downloads were reset; after, about 28 Mbit/s for one
  download and 32 for four at once, which is what the phone's line to that server can carry at that time. Removing a
  device from a server also removes its login. Servers and devices set up before keep working as they did, until
  the server is updated and the device is given its own login.
- **A connection attempt that finds nothing is tried once more** before the program falls back to a method it cannot
  test ahead of time.

### Changed

- **The window reads like a person wrote it.** A failure now says "Can't reach your server" or "Sign in to this
  network first", with the reasons and what to try behind one arrow. While the service is still retrying, the switch
  stays on and can be turned off.
- **A new bottom bar**: Activity, Status and Settings always in view; Servers and Rules fold out when you point at it
  (or stay open if you ask in Settings). The top bar lost its duplicate name and its line.
- **The picture follows the line.** Its pace, brightness and steadiness come from the measured delay, loss and
  jitter, and it slows when the reading goes stale.
- **Activity and Rules have filters.** Activity shows 20 at a time and can be paused; a rule that cannot work is
  explained next to the field before anything is sent.
- **Settings**: About is an icon beside the title; opening animation, solid surfaces and keep-the-bar-open are
  switches. The icon has a black core in its light and a lit patch of floor.

### Added

- **The service (`dnetd`).** Connects through three connection methods, chooses between them by measuring,
  watches the server's health, recovers when a method is blocked, and puts the machine's routes and name
  servers back when it stops or after a crash. It has no "send it direct" fallback.
- **Following the network.** Moves the connection to another network when the one in use changes, and says
  why. Working for one of the three methods; not yet proven on two real networks.
- **The command line (`dnetctl`).** Status, connect and disconnect, events, networks, counts, every part of
  the connection with its state and reason, your own servers, rules, and signed updates from a file.
- **The tray icon and window.** Status, servers, rules, activity, settings, a first-run notice and an About
  page, with accessibility checks.
- **A guide that makes your own server** on Oracle Cloud's free tier or any Ubuntu or Debian server. It
  never asks for a cloud password or key.
- **Sharing a server.** A friend's device joins your server with a key of its own; no key is ever sent.
- **Destination rules**, and blocking programs' own encrypted name lookups so those rules apply to them.
- **Noticing a sign-in page** (a captive portal) in the way, and saying so instead of blaming the server.
- **An optional kill switch**, off by default: firewall rules that keep traffic inside the tunnel, survive a
  crash or a restart of the service, and can be taken out from the window, from `dnetctl guard-release`, or
  with `dnetd release-guard` when the service is not answering. Checked in a lab virtual machine only. One
  connection method (AmneziaWG) cannot be covered yet and is refused while the switch is on.
- **Changes that redirect traffic wait for your approval** in an elevated window: a new server, a rule that
  goes around the tunnel, an imported update.
- **Signed updates to the connection methods.** Built and tested; switched off until the publisher's keys
  exist.
- **A Windows installer**, signed with the project's own key (Windows shows "unknown publisher"), with a
  build attestation. About 15 MB.

- **A log file for the service**, in `%ProgramData%\DNet Engine\logs` (readable only by administrators and the system,
  about 4 MB at most). It records what the service did and why, and each request it refused. It holds no password or
  key, and never where you go on the network (the service does not know that).
- **Closed-preview tools.** `testing/server-lab/Add-Friend.ps1` adds a friend's device to your server from the request their
  window makes, lists the devices, and takes one off again; `docs/closed-preview.md` is the guide for a friend and for the
  owner.

### Changed

- **A new icon: the tunnel.** Arches receding to a doorway, polished from the concept you chose. It is the program's icon,
  the website's, the logo in the window, and the tray icon. The doorway shows the state by shape as well as colour: empty
  (not connected), filling and draining (finding a way through), lit (connected), half lit (slow), lit with a gap through
  it (failed), crossed (the service did not answer).
- **The window and the tray feel alive, and only when something is happening.** An opening that draws the tunnel in and
  opens it outward (skippable, and not made at all if you ask your computer for less motion); the logo and the tray icon
  breathe while the connection is being found, and are still otherwise; a ring leaves the core when the state changes;
  new words and new pages rise into place.

### Fixed

- **The service and `dnetctl` start on a Windows that has never had the Visual C++ runtime installed.** Built the
  default way they needed a library Windows does not include, so on such a computer the service would not have started.
  They now carry it, and the release build refuses a program that does not.
- **A server made by the setup guide now starts, and the program can connect to it over Hysteria 2 and REALITY.**
  Found by running the real setup script in a lab: the server's main service was not allowed to read the machine's
  routes and stopped at start, and the program waited for a log line that a quiet connection never prints, so only
  the AmneziaWG method could connect. Both are fixed.
- **Websites by name now load through a server made by the setup guide.** Found on the first real server: the
  connection carried only requests to numeric addresses, because the program had no way to turn a name into an address
  through the tunnel. It does now, and the server's firewall no longer blocks the machine's own name server.
- **The kill switch no longer opens for a moment when the connection's program restarts.** Found on the first real
  server by watching what leaves the network card: every time the connection's program stopped (a crash and its
  restart, say), the program took the kill switch out of the firewall with the tunnel, and for a second or so new
  connections went straight out of your network card until the restart put it back. The kill switch now stays in
  through restarts and failures, as it always claimed, and comes out only when you disconnect or turn it off.
- **Connections that were open before you connected no longer keep going out of your network card.** Found on the first
  real server: a connection already open (a kept-alive web page, say) kept reporting your own address through the
  connect, after the tunnel's program was stopped, and after the disconnect, and the kill switch could not stop it.
  The program now ends such IPv4 TCP connections when the tunnel comes up (sending nothing to the other end) and the
  program that held one reconnects through the tunnel. IPv6 TCP and connections that are not TCP are still not covered.
- `dnetctl endpoints` shows each server's id, which the commands that remove, enable and disable a server need.
- A new connection is no longer announced as "the network connection changed ... will not survive the move" when nothing
  had moved.

### Known limits

- The kill switch is not a guarantee: see above, and the [README](README.md#read-this-before-relying-on-it).
- Rules by program are best-effort and not connected to the service yet.
- Every method is treated as one that drops open transfers when the network changes, until a recorded
  measurement says otherwise.
- While connected, Windows still sends name lookups to the physical network's resolver as well as the tunnel's, so that
  network can see the names you look up; the kill switch does not stop this. See the README.
- IPv6 TCP connections and connections that are not TCP (QUIC, calls, games) that were open before you connected keep
  going out of your network card until they stop of their own accord.
- Networks that give only IPv6 are not supported.
- Windows 10 version 1809 or later, 64-bit (x64) only.

### Security

- Dependencies are checked for known vulnerabilities and for licences the project may combine with; the
  bundled network programs are built from pinned source and checked.
- To report a security problem, see [`SECURITY.md`](SECURITY.md).
