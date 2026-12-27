# Code signing policy

## What is signed today

Releases are signed with the project's own key and carry a GitHub build attestation. Windows does not trust that key, so it
shows an unknown publisher. How to check a download: [release-signing.md](release-signing.md).

## A certificate Windows trusts

The project is applying to the SignPath Foundation, which signs open-source releases free of charge after checking that
they were built from this repository. **Until it is accepted, nothing here is signed by them.** Once accepted, releases will
state: *Free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org).*

## Who may change and sign

| Role | Who |
|---|---|
| Author, reviewer | [@nikhlgoel](https://github.com/nikhlgoel); changes from anyone else are reviewed before they are merged |
| Approver of a signed release | [@nikhlgoel](https://github.com/nikhlgoel); every release is approved by hand |

Releases are built only by [`.github/workflows/release.yml`](../.github/workflows/release.yml) from a version tag, in an
environment that waits for that approval.

## What is signed, and what is not

Signed: the service, the command-line tool, the window program, the installer, the setup window (the downloadable setup
program and the installed `dnet-uninstall.exe`) and the description of each release that the app's own updater reads
(`update.json`), all built from this repository. Not signed
by the project: the two bundled network programs (built here from pinned upstream sources, listed with their licences in
[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)) and the adapter library, which carries its own vendor's signature.

## Privacy

DNet Engine has no telemetry and sends nothing to its developers or to any server run by the project. It contacts:

| What | When | Why |
|---|---|---|
| Your server, or the friend's server you joined | while connected, and when you add it | it carries your traffic |
| Microsoft's connectivity test pages (`www.msftconnecttest.com`, `www.msftncsi.com`) | when connecting, and while a sign-in page is in the way | to notice a sign-in page; the same pages Windows itself asks |
| Public STUN servers (Cloudflare, Google), through your server | about once a second while connected | to measure loss and round trip through the connection; a 20-byte question with nothing about you in it |
| A public DNS resolver, through your server | while connected | to look up names |
| GitHub | when your server is being set up (the server downloads two programs) | to fetch the server programs, whose checksums are checked |
| GitHub (`github.com` and its download servers) | when DNet Engine starts, when its window opens and every 12 hours while it runs (automatically at most once an hour), and when you choose *Check for updates* | to see whether there is a newer release and to download it. The request carries no identifier and nothing about you or your computer beyond what any download does. *Settings → Check for updates automatically* turns the automatic checks off |
| GitHub (`raw.githubusercontent.com`) | when the service starts and every few days while it runs, if ad blocking is on | to download the lists of names to block. The request carries no identifier. *Settings → Block ads and trackers* turns it off |
| Microsoft (`go.microsoft.com` and its download servers) | only while installing, and only on a computer without WebView2 | the installer downloads Microsoft's WebView2, which the window needs |

It keeps a log of what it did on your own computer and never records where you go. Adding a friend's device logs in to
your server with your own `ssh`.

## Removing it

*Settings → Apps → DNet Engine → Uninstall* stops the service and puts the network back as it was. Saved servers and
keys stay on the computer unless you tick *Also delete my saved servers and keys*.
