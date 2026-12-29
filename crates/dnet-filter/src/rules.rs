// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — the block rules: which requests are refused, and what is hidden or run inside a page.

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::resources::{PermissionMask, Resource};
use adblock::Engine;
use base64::Engine as _;

use crate::Error;

/// The rules as text, the way the public lists publish them.
pub struct Lists {
    pub filters: Vec<String>,
    /// Lists that may also call the scripts that can change anything in a page: uBlock Origin's own.
    pub trusted: Vec<String>,
    /// The scriptlets the rules refer to by name, as a JSON array of resources.
    pub resources: Option<String>,
}

pub(crate) enum Verdict {
    Pass,
    /// Go on, to this address instead: tracking parameters taken off.
    Rewrite(String),
    Refuse,
    /// Answer with a harmless stand-in of this type, so the page does not notice anything missing.
    Substitute(String, Vec<u8>),
}

pub(crate) struct Rules(Engine);

impl Rules {
    pub(crate) fn new(lists: Lists) -> Result<Self, Error> {
        let mut set = FilterSet::new(false);
        for list in lists.filters {
            set.add_filter_list(for_this_browser(&list), ParseOptions::default());
        }
        for list in lists.trusted {
            let options = ParseOptions {
                permissions: PermissionMask::from_bits(1),
                ..ParseOptions::default()
            };
            set.add_filter_list(for_this_browser(&list), options);
        }
        let mut engine = Engine::new_with_filter_set(set);
        if let Some(json) = lists.resources {
            let resources: Vec<Resource> = serde_json::from_str(&json)?;
            engine.use_resources(resources);
        }
        Ok(Self(engine))
    }

    pub(crate) fn verdict(&self, url: &str, source: &str, kind: &str, method: &str) -> Verdict {
        let Ok(request) = Request::new(url, source, kind, method) else {
            return Verdict::Pass;
        };
        let result = self.0.check_network_request(&request);
        if result.should_block() {
            return result
                .redirect
                .as_deref()
                .and_then(stand_in)
                .map_or(Verdict::Refuse, |(kind, body)| {
                    Verdict::Substitute(kind, body)
                });
        }
        result.rewritten_url.map_or(Verdict::Pass, Verdict::Rewrite)
    }

    /// The content security policy the rules add to a page.
    pub(crate) fn policy(&self, url: &str) -> Option<String> {
        let request = Request::new(url, url, "document", "GET").ok()?;
        self.0.get_csp_directives(&request)
    }

    /// `page` with the hiding rules and scriptlets for `url` put ahead of everything of its own. `None` when there
    /// is nothing to add.
    pub(crate) fn dress(&self, url: &str, page: &[u8], nonce: &str) -> Option<Vec<u8>> {
        let found = self.0.url_cosmetic_resources(url);
        let mut hide: Vec<String> = found.hide_selectors.into_iter().collect();
        if !found.generichide {
            let text = String::from_utf8_lossy(page);
            hide.extend(self.0.hidden_class_id_selectors(
                attribute_words(&text, "class="),
                attribute_words(&text, "id="),
                &found.exceptions,
            ));
        }
        hide.sort_unstable();
        hide.dedup();

        let mut added = String::new();
        // One rule each: one selector the browser does not understand must not cancel the rest.
        for selector in hide.iter().filter(|s| !s.contains('<') && !s.contains('{')) {
            added.push_str(selector);
            added.push_str("{display:none!important}");
        }
        if !added.is_empty() {
            added = format!("<style nonce=\"{nonce}\">{added}</style>");
        }
        if !found.injected_script.is_empty() {
            let script = inside_script(&found.injected_script);
            // In a scope of its own, with the settings object uBlock Origin's scriptlets expect to find.
            added = format!(
                "<script nonce=\"{nonce}\">(function(){{const scriptletGlobals={{}};\n{script}}})();</script>{added}"
            );
        }
        if added.is_empty() {
            return None;
        }
        let at = opening(page);
        let mut dressed = Vec::with_capacity(page.len() + added.len());
        dressed.extend_from_slice(&page[..at]);
        dressed.extend_from_slice(added.as_bytes());
        dressed.extend_from_slice(&page[at..]);
        Some(dressed)
    }
}

/// The list with its `!#if` blocks settled for a Chromium browser on a phone; the engine does not read them.
fn for_this_browser(list: &str) -> String {
    let holds = |condition: &str| {
        condition.split("||").any(|all| {
            all.split("&&").all(|term| {
                let term = term.trim().trim_start_matches('(').trim_end_matches(')');
                let (negated, name) = term
                    .strip_prefix('!')
                    .map_or((false, term), |name| (true, name));
                negated != matches!(name.trim(), "env_chromium" | "env_mobile" | "true")
            })
        })
    };
    // For each open block: whether the surroundings were kept, and whether its own condition holds.
    let mut open: Vec<(bool, bool)> = Vec::new();
    let mut keep = true;
    let mut out = String::with_capacity(list.len());
    for line in list.lines() {
        if let Some(condition) = line.strip_prefix("!#if ") {
            let own = holds(condition);
            open.push((keep, own));
            keep = keep && own;
        } else if line.starts_with("!#else") {
            if let Some(&(around, own)) = open.last() {
                keep = around && !own;
            }
        } else if line.starts_with("!#endif") {
            keep = open.pop().is_none_or(|(around, _)| around);
        } else if keep {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// `data:mime;base64,body`, as the engine gives a stand-in.
fn stand_in(data: &str) -> Option<(String, Vec<u8>)> {
    let (kind, body) = data.strip_prefix("data:")?.split_once(";base64,")?;
    let body = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()?;
    Some((kind.to_owned(), body))
}

/// The words of every quoted `attribute` in the page, for the rules that hide by class or id on any site.
fn attribute_words<'a>(page: &'a str, attribute: &'a str) -> impl Iterator<Item = &'a str> {
    page.match_indices(attribute)
        .filter_map(move |(at, _)| {
            let rest = &page[at + attribute.len()..];
            let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            rest[1..].split_once(quote).map(|(value, _)| value)
        })
        .flat_map(str::split_ascii_whitespace)
}

/// Where the page's own content starts: just inside `<head>`, or failing that `<html>` or the doctype.
fn opening(page: &[u8]) -> usize {
    let start = &page[..page.len().min(64 * 1024)];
    for tag in [&b"<head"[..], b"<html", b"<!doctype"] {
        let found = start.windows(tag.len() + 1).position(|w| {
            w[..tag.len()].eq_ignore_ascii_case(tag)
                && (w[tag.len()] == b'>' || w[tag.len()].is_ascii_whitespace())
        });
        if let Some(at) = found {
            if let Some(end) = start[at..].iter().position(|&b| b == b'>') {
                return at + end + 1;
            }
        }
    }
    0
}

/// Nothing from a rule list may end the element its script is put in, however the closing tag is capitalised.
fn inside_script(script: &str) -> String {
    // ASCII lower-casing keeps every byte where it was, so what is found there is found in `script`.
    let lower = script.to_ascii_lowercase();
    let mut safe = String::with_capacity(script.len());
    let mut from = 0;
    for (at, _) in lower.match_indices("</script") {
        safe.push_str(&script[from..=at]);
        safe.push('\\');
        from = at + 1;
    }
    safe.push_str(&script[from..]);
    safe
}

#[cfg(test)]
mod tests {
    use super::{attribute_words, for_this_browser, opening, Lists, Rules};

    #[test]
    fn blocks_meant_for_other_browsers_are_left_out() {
        let list = "a\n!#if env_firefox\nb\n!#else\nc\n!#endif\n!#if !cap_html_filtering && env_mobile\nd\n!#if ext_ubol\ne\n!#endif\nf\n!#endif\ng";
        assert_eq!(for_this_browser(list), "a\nc\nd\nf\ng\n");
    }

    #[test]
    fn nothing_from_a_list_can_end_the_script_it_is_put_in() {
        let safe = super::inside_script("a('</script><b>', '</ScRiPt >', '</SCRIPT>')");
        assert!(!safe.to_ascii_lowercase().contains("</script"), "{safe}");
        assert_eq!(safe, "a('<\\/script><b>', '<\\/ScRiPt >', '<\\/SCRIPT>')");
    }

    #[test]
    fn only_a_trusted_list_reaches_a_trusted_scriptlet() {
        let resources = r#"[{"name":"trusted-x.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"ZnVuY3Rpb24gdHJ1c3RlZFgoKXt9","permission":1}]"#;
        let rule = "site.test##+js(trusted-x)\n".to_owned();
        let dressed = |filters: Vec<String>, trusted: Vec<String>| {
            Rules::new(Lists {
                filters,
                trusted,
                resources: Some(resources.to_owned()),
            })
            .unwrap()
            .dress("https://site.test/", b"<head></head>", "n")
        };
        assert!(dressed(vec![rule.clone()], Vec::new()).is_none());
        assert!(dressed(Vec::new(), vec![rule]).is_some());
    }

    #[test]
    fn the_opening_is_inside_head_and_not_header() {
        let page = b"<!DOCTYPE html><HTML lang=en><header></header><HEAD data-x><title>t";
        assert_eq!(&page[opening(page)..], b"<title>t");
        assert_eq!(opening(b"just text"), 0);
    }

    #[test]
    fn class_words_are_found_in_either_quote() {
        let page = r#"<a class="x y"><b class='z'><c class=bare>"#;
        assert_eq!(
            attribute_words(page, "class=").collect::<Vec<_>>(),
            ["x", "y", "z"]
        );
    }
}
