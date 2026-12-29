// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — whether the service is answering, what the window is told about it, and the one time the program may start it.
//!
//! Pure: the shell reads the state on its timer and hands the result here.

/// Readings in a row that must fail before the service is called unanswering. One miss is a hiccup.
pub const MISSES_BEFORE_DOWN: u32 = 2;

#[derive(Debug, Default)]
pub struct ServiceWatch {
    misses: u32,
    read_before: bool,
    /// The window on screen has been told the service is down.
    window_told_down: bool,
}

impl ServiceWatch {
    /// Apply one reading of the state. `true` only for the first reading of this run, when it failed: opening the
    /// program while the service is stopped is a wish for it to work. A service lost later was stopped by somebody (a
    /// quit, an uninstall, an administrator) or is being restarted by Windows, and is never started from here.
    pub fn read(&mut self, answered: bool) -> bool {
        let opening = !std::mem::replace(&mut self.read_before, true);
        if answered {
            self.misses = 0;
        } else {
            self.misses = self.misses.saturating_add(1);
        }
        opening && !answered
    }

    #[must_use]
    pub fn is_down(&self) -> bool {
        self.misses >= MISSES_BEFORE_DOWN
    }

    /// What the window on screen should be told now: `Some(up)` when it differs from what it was last told. A new
    /// window assumes the service is up.
    pub fn news_for_window(&mut self) -> Option<bool> {
        let down = self.is_down();
        (down != std::mem::replace(&mut self.window_told_down, down)).then_some(!down)
    }

    /// A new page was made: it has been told nothing.
    pub fn new_window(&mut self) {
        self.window_told_down = false;
    }
}
