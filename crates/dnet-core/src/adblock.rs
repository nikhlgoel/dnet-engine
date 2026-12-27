// SPDX-License-Identifier: GPL-3.0-or-later
//! T252 — the lists behind "block ads and trackers": reading them, and what they may never block.
//!
//! A list is downloaded text from someone else, so it is untrusted input. It can only ever make a name answer "there
//! is no such record", never send a connection anywhere, and it is still held to three things: it must look like a
//! list (a sign-in page or an error page is refused whole, so the list already held stays in use), it must be of a
//! believable size, and nothing in it may block what the program itself needs to work (updates, the sign-in check,
//! the server in use).
//!
//! An entry blocks the name **and everything under it**, which is how the core matches a name suffix.

use std::collections::HashSet;

use crate::rule_eval::normalize_domain;

/// The most text one list may be. The largest list used today is under 5 MB.
pub const MAX_LIST_BYTES: usize = 32 * 1024 * 1024;
/// Fewer names than this is not a list, whatever it looks like.
pub const MIN_LIST_ENTRIES: usize = 1_000;
/// The most names one list may hold.
pub const MAX_LIST_ENTRIES: usize = 1_000_000;
/// How many in a hundred of a list's lines may fail to be a name before the whole text is refused.
const MAX_BAD_PERCENT: usize = 5;

/// The lists, from HaGeZi's (GPL-3.0; see `THIRD-PARTY-NOTICES.md`): ads and trackers, pop-up and redirect ads, and
/// known phishing and malware.
pub const SOURCES: [&str; 3] = [
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads-onlydomains.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
];

/// The lists for a protection level (T260): "basic" takes the list that rarely breaks a site, "max" the widest ad
/// list and every known phishing, malware and fake-shop name. Anything else is the everyday level, never nothing.
pub fn sources_for(level: &str) -> &'static [&'static str] {
    const BASIC: [&str; 2] = [
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads-onlydomains.txt",
    ];
    const MAX: [&str; 4] = [
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads-onlydomains.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",
    ];
    match level {
        "off" => &[],
        "basic" => &BASIC,
        "max" => &MAX,
        _ => &SOURCES,
    }
}

/// Names that stay reachable whatever a list says: what checks for and downloads the program's own updates and lists,
/// what Windows and phones use to notice a sign-in page, and the servers a call uses to find its own address.
pub const NEVER_BLOCKED: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "captive.apple.com",
    "stun.cloudflare.com",
    "stun.l.google.com",
];

/// Why a downloaded text was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    #[error("the downloaded list is too large")]
    TooLarge,
    #[error("the downloaded text is not a list of names")]
    NotAList,
    #[error("the downloaded list has only {0} names, too few to be the real one")]
    TooShort(usize),
    #[error("the downloaded list has too many names")]
    TooLong,
}

/// The names in one list: one name per line, `#` or `!` starting a comment.
pub fn parse_list(text: &str) -> Result<Vec<String>, ListError> {
    if text.len() > MAX_LIST_BYTES {
        return Err(ListError::TooLarge);
    }
    let (mut names, mut bad) = (Vec::new(), 0usize);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        // A name of one label (or a local one) is this computer's or the home network's business, not a list's.
        match normalize_domain(line).filter(|name| is_public_name(name)) {
            Some(name) => names.push(name),
            None => bad += 1,
        }
        if names.len() > MAX_LIST_ENTRIES {
            return Err(ListError::TooLong);
        }
    }
    if bad * 100 > (names.len() + bad) * MAX_BAD_PERCENT {
        return Err(ListError::NotAList);
    }
    if names.len() < MIN_LIST_ENTRIES {
        return Err(ListError::TooShort(names.len()));
    }
    Ok(names)
}

/// Several lists as one, sorted: no name twice, no name already covered by a shorter one, and none that would block
/// a name in [`NEVER_BLOCKED`] or in `keep` (the server in use).
pub fn merge(lists: Vec<Vec<String>>, keep: &[&str]) -> Vec<String> {
    let all: HashSet<String> = lists.into_iter().flatten().collect();
    let needed: HashSet<String> = NEVER_BLOCKED
        .iter()
        .chain(keep)
        .filter_map(|name| normalize_domain(name))
        .flat_map(|name| suffixes(&name).map(str::to_owned).collect::<Vec<_>>())
        .collect();
    let mut merged: Vec<String> = all
        .iter()
        .filter(|name| !needed.contains(name.as_str()))
        .filter(|name| {
            !suffixes(name)
                .skip(1)
                .any(|parent| all.contains(parent) && !needed.contains(parent))
        })
        .cloned()
        .collect();
    merged.sort_unstable();
    merged
}

/// The name itself, then each of its parents: `a.b.c`, `b.c`, `c`.
fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |rest| {
        rest.split_once('.').map(|(_, parent)| parent)
    })
}

fn is_public_name(name: &str) -> bool {
    const LOCAL: &[&str] = &["local", "lan", "localhost", "internal", "home.arpa"];
    let Some((_, top)) = name.rsplit_once('.') else {
        return false;
    };
    // An address is not a name (a hosts-format line that slipped through).
    !top.bytes().all(|b| b.is_ascii_digit()) && !suffixes(name).any(|s| LOCAL.contains(&s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filler(n: usize) -> String {
        (0..n).map(|i| format!("ad{i}.example\n")).collect()
    }

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn comments_blank_lines_and_case_are_handled() {
        let text = format!(
            "# Title: x\n! also a comment\n\n  Ads.Example.COM.  \n{}",
            filler(1000)
        );
        let names = parse_list(&text).unwrap();
        assert_eq!(names.len(), 1001);
        assert_eq!(names[0], "ads.example.com");
    }

    #[test]
    fn a_sign_in_page_is_refused_whole() {
        let page = "<!DOCTYPE html>\n<html>\n<head><title>Sign in</title></head>\n</html>\n";
        assert_eq!(parse_list(page), Err(ListError::NotAList));
    }

    #[test]
    fn a_cut_short_or_empty_download_is_refused() {
        assert_eq!(parse_list(""), Err(ListError::TooShort(0)));
        assert_eq!(parse_list(&filler(999)), Err(ListError::TooShort(999)));
    }

    #[test]
    fn a_few_bad_lines_are_skipped() {
        let text = format!(
            "not a name\n127.0.0.1\nprinter.local\nlocalhost\n{}",
            filler(1000)
        );
        assert_eq!(parse_list(&text).unwrap().len(), 1000);
    }

    #[test]
    fn an_oversized_download_is_refused_before_it_is_read() {
        let text = "a".repeat(MAX_LIST_BYTES + 1);
        assert_eq!(parse_list(&text), Err(ListError::TooLarge));
    }

    #[test]
    fn merging_drops_repeats_and_names_already_covered() {
        let merged = merge(
            vec![
                owned(&["x.ads.example", "ads.example", "other.test"]),
                owned(&["ads.example", "a.b.other.test"]),
            ],
            &[],
        );
        assert_eq!(merged, owned(&["ads.example", "other.test"]));
    }

    #[test]
    fn nothing_the_program_needs_can_be_blocked_not_even_through_a_parent() {
        let merged = merge(
            vec![owned(&[
                "github.com",
                "githubusercontent.com",
                "msftconnecttest.com",
                "ads.github.com",
                "example.org",
                "tracker.net",
            ])],
            &["vpn.example.org"],
        );
        assert_eq!(merged, owned(&["ads.github.com", "tracker.net"]));
    }

    #[test]
    fn a_name_that_merely_ends_alike_is_not_a_parent() {
        let merged = merge(vec![owned(&["ds.example", "ads.example"])], &[]);
        assert_eq!(merged, owned(&["ads.example", "ds.example"]));
    }
}
