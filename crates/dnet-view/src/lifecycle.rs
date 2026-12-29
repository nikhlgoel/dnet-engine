// SPDX-License-Identifier: GPL-3.0-or-later
//! T214 — reading the system's answers about the service and its programs, for the tray's "Quit and use my normal
//! network" and "Start DNet Engine" (pure: the shell runs `sc.exe` and `tasklist.exe` and hands the text here).
//!
//! The tools print their labels in the person's language, so nothing here depends on a label: the service's state is
//! found by its state *word*, which the system never translates, and a running program by its image name at the start
//! of a CSV row.

/// What the service control manager says about the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Running,
    Stopped,
    /// Starting or being continued: it will be running soon.
    Starting,
    /// Stopping: it will be stopped soon. Not "stopped" yet, and not to be mistaken for it.
    Stopping,
    /// There is no such service (a computer where DNet Engine was never installed, or was removed).
    NotInstalled,
    /// The tool said something this does not recognise (it did not run, or was refused).
    Unknown,
}

impl ServiceState {
    /// In plain words, for the problem report.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Stopping => "stopping",
            Self::NotInstalled => "not installed",
            Self::Unknown => "not known",
        }
    }
}

/// The programs that make up DNet Engine on the machine, each by the name of its image. After a complete quit, none of
/// them may be running: the service, and the two transport programs it starts.
pub const PROGRAMS: [&str; 3] = ["dnetd.exe", "primary-core.exe", "amneziawg-go.exe"];

/// The service name, as the service control manager knows it.
pub const SERVICE_NAME: &str = "DNetEngine";

/// The exit code `sc.exe` gives for a service that does not exist (ERROR_SERVICE_DOES_NOT_EXIST).
const NOT_INSTALLED: i32 = 1060;

/// Read the output of `sc query DNetEngine`, with the exit code it gave if it ran at all.
#[must_use]
pub fn parse_sc_query(output: &str, exit_code: Option<i32>) -> ServiceState {
    if exit_code == Some(NOT_INSTALLED) {
        return ServiceState::NotInstalled;
    }
    for line in output.lines() {
        // `STATE              : 4  RUNNING`: the word after the number is not translated, the label before it is.
        let Some((_, after)) = line.split_once(':') else {
            continue;
        };
        let mut words = after.split_whitespace();
        let (Some(number), Some(word)) = (words.next(), words.next()) else {
            continue;
        };
        if number.parse::<u8>().is_err() {
            continue;
        }
        return match word {
            "RUNNING" => ServiceState::Running,
            "STOPPED" => ServiceState::Stopped,
            "START_PENDING" | "CONTINUE_PENDING" => ServiceState::Starting,
            "STOP_PENDING" | "PAUSE_PENDING" => ServiceState::Stopping,
            // A paused service is not running and not stopping: it is not a state DNet Engine has.
            _ => continue,
        };
    }
    ServiceState::Unknown
}

/// How many processes of `image` the output of `tasklist /FO CSV /NH /FI "IMAGENAME eq <image>"` lists.
#[must_use]
pub fn count_processes(output: &str, image: &str) -> usize {
    let wanted = image.to_ascii_lowercase();
    output
        .lines()
        .filter(|line| {
            line.trim()
                .strip_prefix('"')
                .and_then(|row| row.split('"').next())
                .is_some_and(|name| name.to_ascii_lowercase() == wanted)
        })
        .count()
}

/// What a complete quit found left over, in words a person can read: nothing, or the programs still running.
#[must_use]
pub fn leftovers_in_words(counts: &[(&str, usize)]) -> Option<String> {
    let still: Vec<String> = counts
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(image, n)| {
            if *n == 1 {
                (*image).to_owned()
            } else {
                format!("{image} (x{n})")
            }
        })
        .collect();
    (!still.is_empty()).then(|| format!("Still running: {}.", still.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNNING: &str = "\nSERVICE_NAME: DNetEngine\n        TYPE               : 10  WIN32_OWN_PROCESS  \n        STATE              : 4  RUNNING \n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\n        WIN32_EXIT_CODE    : 0  (0x0)\n";

    #[test]
    fn the_state_word_is_read_and_the_type_line_is_not_mistaken_for_it() {
        assert_eq!(parse_sc_query(RUNNING, Some(0)), ServiceState::Running);
        for (word, wanted) in [
            ("STOPPED", ServiceState::Stopped),
            ("START_PENDING", ServiceState::Starting),
            ("STOP_PENDING", ServiceState::Stopping),
            ("CONTINUE_PENDING", ServiceState::Starting),
        ] {
            let text = RUNNING.replace("4  RUNNING", &format!("1  {word}"));
            assert_eq!(parse_sc_query(&text, Some(0)), wanted, "{word}");
        }
    }

    #[test]
    fn a_translated_label_does_not_matter_because_only_the_state_word_is_read() {
        let german = "\nSERVICENAME: DNetEngine\n        TYP                : 10  WIN32_OWN_PROCESS\n        STATUS             : 1  STOPPED\n";
        assert_eq!(parse_sc_query(german, Some(0)), ServiceState::Stopped);
    }

    #[test]
    fn a_missing_service_and_unreadable_output_are_not_called_stopped() {
        assert_eq!(parse_sc_query("", Some(1060)), ServiceState::NotInstalled);
        assert_eq!(
            parse_sc_query("[SC] OpenService FAILED 1060:\n", Some(1060)),
            ServiceState::NotInstalled
        );
        for odd in [
            "",
            "nonsense",
            "STATE : x RUNNING",
            "STATE : 4",
            "access denied",
        ] {
            assert_eq!(
                parse_sc_query(odd, Some(5)),
                ServiceState::Unknown,
                "{odd:?}"
            );
        }
        // A paused service is not a state this program has, so it is not guessed at.
        let paused = RUNNING.replace("4  RUNNING", "7  PAUSED");
        assert_eq!(parse_sc_query(&paused, Some(0)), ServiceState::Unknown);
    }

    #[test]
    fn processes_are_counted_by_image_name_at_the_start_of_a_row_and_nothing_else() {
        let rows = "\"primary-core.exe\",\"1234\",\"Services\",\"0\",\"38,000 K\"\r\n\"PRIMARY-CORE.EXE\",\"4321\",\"Services\",\"0\",\"38,000 K\"\r\n\"notprimary-core.exe\",\"1\",\"x\",\"0\",\"1 K\"\r\n";
        assert_eq!(count_processes(rows, "primary-core.exe"), 2);
        assert_eq!(count_processes(rows, "dnetd.exe"), 0);
        // The message tasklist prints when nothing matches, and a row that merely mentions the name.
        assert_eq!(
            count_processes(
                "INFO: No tasks are running which match the specified criteria.\r\n",
                "dnetd.exe"
            ),
            0
        );
        assert_eq!(
            count_processes(
                "\"cmd.exe\",\"9\",\"x\",\"0\",\"dnetd.exe K\"\r\n",
                "dnetd.exe"
            ),
            0
        );
    }

    #[test]
    fn leftovers_are_named_and_nothing_left_says_nothing() {
        assert_eq!(
            leftovers_in_words(&[("dnetd.exe", 0), ("primary-core.exe", 0)]),
            None
        );
        assert_eq!(
            leftovers_in_words(&[
                ("dnetd.exe", 1),
                ("primary-core.exe", 2),
                ("amneziawg-go.exe", 0)
            ])
            .as_deref(),
            Some("Still running: dnetd.exe, primary-core.exe (x2).")
        );
        assert_eq!(PROGRAMS.len(), 3);
    }
}
