// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — a page's content security policy stays as strict as the site wrote it; the two things added to the page
//! get a one-time pass, and only where the policy would otherwise stop them.

/// `header` with `nonce` admitted for inline scripts and styles wherever they are not already allowed.
pub(crate) fn admit(header: &str, nonce: &str) -> String {
    header
        .split(',')
        .map(|policy| admit_one(policy, nonce))
        .collect::<Vec<_>>()
        .join(",")
}

fn admit_one(policy: &str, nonce: &str) -> String {
    let mut directives: Vec<String> = policy
        .split(';')
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty())
        .collect();
    let mut changed = Vec::new();
    for kind in ["script", "style"] {
        let names = [
            format!("{kind}-src-elem"),
            format!("{kind}-src"),
            "default-src".to_owned(),
        ];
        // The first of these present is the one the browser applies.
        let Some(at) = names.iter().find_map(|name| {
            directives.iter().position(|d| {
                d.split_ascii_whitespace()
                    .next()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
        }) else {
            continue;
        };
        if changed.contains(&at) || inline_allowed(&directives[at]) {
            continue;
        }
        let mut words: Vec<&str> = directives[at].split_ascii_whitespace().collect();
        words.retain(|w| !w.eq_ignore_ascii_case("'none'"));
        let pass = format!("'nonce-{nonce}'");
        words.push(&pass);
        directives[at] = words.join(" ");
        changed.push(at);
    }
    directives.join("; ")
}

/// Whether any inline element runs already. A nonce or a hash beside `'unsafe-inline'` switches it off, so adding a
/// nonce to such a policy would break the page's own scripts.
fn inline_allowed(directive: &str) -> bool {
    let words: Vec<String> = directive
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    words.iter().any(|w| w == "'unsafe-inline'")
        && !words.iter().any(|w| {
            [
                "'nonce-",
                "'sha256-",
                "'sha384-",
                "'sha512-",
                "'strict-dynamic'",
            ]
            .iter()
            .any(|p| w.starts_with(p))
        })
}

#[cfg(test)]
mod tests {
    use super::admit;

    #[test]
    fn a_policy_that_names_its_scripts_lets_ours_in_beside_them() {
        assert_eq!(
            admit("script-src 'nonce-abc'; img-src *", "n"),
            "script-src 'nonce-abc' 'nonce-n'; img-src *"
        );
    }

    #[test]
    fn a_policy_that_already_runs_inline_code_is_left_alone() {
        let policy = "default-src 'self' 'unsafe-inline'";
        assert_eq!(admit(policy, "n"), policy);
    }

    #[test]
    fn unsafe_inline_beside_a_hash_does_not_count() {
        assert!(admit("script-src 'unsafe-inline' 'sha256-x'", "n").ends_with("'nonce-n'"));
    }

    #[test]
    fn a_shared_default_gets_one_pass_and_none_is_dropped() {
        assert_eq!(admit("default-src 'none'", "n"), "default-src 'nonce-n'");
    }

    #[test]
    fn each_of_several_policies_is_handled() {
        assert_eq!(
            admit("script-src 'self', style-src 'self'", "n"),
            "script-src 'self' 'nonce-n',style-src 'self' 'nonce-n'"
        );
    }

    #[test]
    fn a_policy_about_other_things_is_not_touched() {
        assert_eq!(
            admit("frame-ancestors 'none'", "n"),
            "frame-ancestors 'none'"
        );
    }
}
