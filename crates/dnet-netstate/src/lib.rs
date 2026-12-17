// SPDX-License-Identifier: GPL-3.0-or-later
//! Interfaces, routes, DNS, change notification, and restoration guarantees.
//!
//! See `specs/001-network-resilience-client/` for the governing specification.

pub mod adapter;
pub mod cost;
pub mod dhcp;
pub mod drop_events;
pub mod echo;
pub mod error;
pub mod flow_end;
#[cfg(windows)]
pub mod guard_engine;
pub mod guard_wfp;
pub mod host_route;
pub mod neighbor;
pub mod notify;
pub mod paths;
pub mod probe;
pub mod undo;
pub mod undo_file;
pub mod wifi;
pub mod win_bringup;
pub mod win_route;

pub use error::NetstateError;
pub use host_route::{
    bring_up, move_to_gateway, on_carrying_path_change, tear_down, HostRoute, TunnelBringup,
};
