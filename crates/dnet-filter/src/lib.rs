// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — filtering inside web pages, for the browsers on a phone (ADR-0017).
//!
//! The core hands a browser's connections to a proxy that listens on the loopback only, asks for a password, and
//! sends every byte on through the tunnel. It opens the TLS of a page with a certificate this phone made for itself,
//! refuses requests that match the block rules, and hides what is left of the adverts inside the page.
//!
//! What it never does: show the browser a good certificate for a site whose own certificate is bad, open up an
//! excluded site, or write down where anyone went.

mod ca;
mod csp;
mod proxy;
mod rules;
mod upstream;

pub use ca::{generate_ca, CaPair};
pub use proxy::{Filter, Settings, NEVER};
pub use rules::Lists;

/// Why the filter could not start.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the filter's certificate could not be made or read: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("the filter's secure connection settings are not usable: {0}")]
    Tls(#[from] rustls::Error),
    #[error("the scriptlet file is not readable: {0}")]
    Resources(#[from] serde_json::Error),
    #[error("the filter could not start listening: {0}")]
    Io(#[from] std::io::Error),
}
