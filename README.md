# DNet Engine

A self-hosted tunnel client for Windows that keeps a computer connected on unreliable or restrictive networks.
Your traffic goes through a server **you** run, using whichever of three connection methods works where you are.

[Website](https://nikhlgoel.github.io/dnet-engine/) ·
[Download](https://github.com/nikhlgoel/dnet-engine/releases) ·
[Changelog](CHANGELOG.md)

No server or account is provided, and it is not a firewall bypass. The window has a step-by-step guide for making a
server on Oracle Cloud's free tier, or on any Ubuntu or Debian server.

## Install

Needs Windows 10 (1809 or later) or Windows 11, 64-bit, and administrator rights to install.

Get the installer from [Releases](https://github.com/nikhlgoel/dnet-engine/releases). Windows shows an unknown
publisher, because the project signs with its own key: [check the file](docs/release-signing.md), then choose
*More info* → *Run anyway*.

## Limits

This is an early pre-release, not yet tested across a range of real networks.

- It hides what you send and the protocol, not how much you send or where the tunnel goes. It does not make you
  anonymous.
- The kill switch is optional, off by default, tested only in a lab, and does not cover one connection method. With it
  on, you stay offline while the server is unreachable, until you disconnect or run `dnetctl guard-release`.
- Windows can still send name lookups to the network you are on.
- IPv6 and non-TCP connections (QUIC, calls, games) opened before you connect stay outside the tunnel.
- Switching methods or networks can drop open connections.
- Rules by destination work. Rules by application are not finished.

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

The window also needs Node 22 or later and pnpm:

```bash
cd apps/dnet-tray
pnpm install --frozen-lockfile && pnpm check && pnpm test && pnpm build
cargo build --manifest-path src-tauri/Cargo.toml
```

All checks and rules for changes are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report problems privately, as described in [SECURITY.md](SECURITY.md).

## Code signing policy

Releases are signed with the project's own key, which Windows does not trust yet. See the
[code signing policy](docs/code-signing-policy.md).

## Licence

[GPL-3.0-or-later](LICENSE). Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
