// SPDX-License-Identifier: GPL-3.0-or-later
//! Named-pipe protocol, framing, and the authorization boundary.
//!
//! This crate is the privilege boundary between the unprivileged tray and the
//! LocalSystem service (Constitution Principle V).
//!
//! Contract: `specs/001-network-resilience-client/contracts/ipc-protocol.md`.

pub mod authz;
pub mod client;
pub mod componentview;
pub mod devices;
pub mod frame;
pub mod netview;
pub mod protocol;
pub mod server;
pub mod server_setup;
pub mod service;
pub mod signals;
pub mod version;
pub mod wire;

#[cfg(windows)]
pub(crate) mod win;
