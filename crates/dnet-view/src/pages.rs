// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — the only web pages the window may ask to have opened. It names a page; it never gives an address.

/// The address of the named page, or `None` for a name that is not one of the three.
#[must_use]
pub fn url(page: &str) -> Option<&'static str> {
    Some(match page {
        "help" => "https://github.com/nikhlgoel/dnet-engine/issues",
        "releases" => "https://github.com/nikhlgoel/dnet-engine/releases",
        "readme" => "https://github.com/nikhlgoel/dnet-engine#readme",
        _ => return None,
    })
}
