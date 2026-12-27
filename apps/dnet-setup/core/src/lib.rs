// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — what the setup program decides, with no window and no Windows: which screen it opens on, which
//! arguments the NSIS installer and uninstaller are given, which folder may be trusted, and the order of the steps.
//! Everything that touches the computer is behind [`system::System`], so the order is tested against a fake.

pub mod command;
pub mod flow;
pub mod own;
pub mod paths;
pub mod screen;
pub mod system;
pub mod wire;
