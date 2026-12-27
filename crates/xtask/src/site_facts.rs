// SPDX-License-Identifier: GPL-3.0-or-later
//! T174 — the website's claims, checked against the repository (`cargo test -p xtask site_facts`).
//!
//! The page says what the program is, what it does not do and where it stands. Each sentence that states a
//! fact about the code is tied here to the thing that makes it true, so that when the code changes and the page
//! does not, a test fails instead of a visitor being told something that is no longer so. The page has no
//! script (a workflow checks that too), so nothing here can be a build step: it is a test.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn read(relative: &str) -> String {
        std::fs::read_to_string(root().join(relative)).unwrap_or_else(|e| panic!("{relative}: {e}"))
    }

    fn page() -> String {
        read("site/index.html")
    }

    /// The text between `<tag ...>` and the matching close, for a tag that does not nest in itself here.
    fn blocks<'a>(html: &'a str, open: &str, close: &str) -> Vec<&'a str> {
        let mut found = Vec::new();
        let mut rest = html;
        while let Some(start) = rest.find(open) {
            let after = &rest[start..];
            let Some(end) = after.find(close) else { break };
            found.push(&after[..end + close.len()]);
            rest = &after[end + close.len()..];
        }
        found
    }

    fn text_of(fragment: &str) -> String {
        let mut out = String::new();
        let mut in_tag = false;
        for c in fragment.chars() {
            match c {
                '<' => in_tag = true,
                '>' => {
                    in_tag = false;
                    out.push(' ');
                }
                _ if !in_tag => out.push(c),
                _ => {}
            }
        }
        out.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    // ------------------------------------------------------------------ what the page says about the platform

    /// The oldest Windows the installer accepts is what the page says, in the words people know it by.
    #[test]
    fn the_platform_is_what_the_installer_manifest_says() {
        let manifest = read("installer/winget/DNetEngine.DNetEngine.installer.yaml");
        assert!(
            manifest.contains("MinimumOSVersion: 10.0.17763.0"),
            "1809 is build 17763"
        );
        assert!(manifest.contains("Architecture: x64"));
        let page = page();
        assert!(
            page.contains("Windows 10 (version 1809) or later"),
            "the oldest version is named"
        );
        assert!(page.contains("64-bit"), "the architecture is named");
        assert!(
            !page.contains("Windows 10 or later"),
            "the vague form is gone"
        );
    }

    // ------------------------------------------------------------------ the installer

    /// The installer is built, signed with the project's own key, and has been installed and removed on a clean
    /// Windows machine and on one real computer (T114's record). The page must say that, and neither "not built" nor
    /// that there is nothing.
    #[test]
    fn the_installer_is_described_as_what_it_is() {
        for file in [
            "installer/hooks.nsh",
            "installer/tauri.installer.json",
            "installer/winget/DNetEngine.DNetEngine.installer.yaml",
            ".github/workflows/release.yml",
        ] {
            assert!(
                root().join(file).is_file(),
                "{file} is what the page's sentence rests on"
            );
        }
        let page = text_of(&page());
        assert!(!page.contains("No installer yet"), "{page}");
        assert!(
            !page.contains("Installer Not built"),
            "an installer is written"
        );
        // What the sentence rests on: the signing scripts and the install test exist.
        for file in ["installer/Sign-Files.ps1", "testing/Invoke-InstallTest.ps1"] {
            assert!(root().join(file).is_file(), "{file}");
        }
        assert!(
            !page.contains("not yet built or run on Windows"),
            "the installer has been built and run"
        );
        assert!(
            page.contains("Installer built and signed with the project&rsquo;s own key; installed and removed on a clean Windows machine and on one real computer"),
            "the page must say what is true of the installer"
        );
    }

    // ------------------------------------------------------------------ setting a server up

    #[test]
    fn setting_a_server_up_is_described_as_the_guide_it_now_is() {
        assert!(root().join("apps/dnet-tray/src/lib/guide.ts").is_file());
        assert!(root().join("crates/dnetd/src/server_setup.rs").is_file());
        let page = text_of(&page());
        assert!(
            !page.contains("no real provider connected"),
            "that row described the old plan"
        );
        assert!(
            !page.contains("stand-in"),
            "that row described the old plan"
        );
        assert!(page.contains("guide"), "the row names the guide");
        assert!(
            page.contains("never asks for a cloud password or key")
                || page.contains("asks for no cloud password or key")
        );
    }

    // ------------------------------------------------------------------ the map of parts

    /// The page says where the live map of parts can be seen; that changes the day the window shows it.
    #[test]
    fn the_map_of_parts_is_said_to_be_where_it_is() {
        let window_shows_it =
            read("apps/dnet-tray/src/views/Activity.svelte").contains("bridge.components()");
        let page = text_of(&page());
        if window_shows_it {
            assert!(
                !page.contains("not yet in the window"),
                "the window shows the map now"
            );
            assert!(
                page.contains("live map of every part"),
                "the row is still there"
            );
            assert!(page.contains("the window"), "and says the window has it");
        } else {
            assert!(page.contains("not yet in the window"));
        }
    }

    // ------------------------------------------------------------------ the three limits

    /// A limit is true only while the code is as it says. These tie each limit's wording to its cause.
    #[test]
    fn each_limit_is_said_exactly_while_its_cause_holds() {
        // Compared without regard to capitals: a sentence may begin with the phrase.
        let page = text_of(&page()).to_lowercase();

        // Rules by program: `dnet-etw` is a dependency of the service but nothing in the service calls it.
        let dnetd = std::fs::read_dir(root().join("crates/dnetd/src")).unwrap();
        let calls_etw = dnetd
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
            .any(|e| {
                std::fs::read_to_string(e.path())
                    .unwrap()
                    .contains("dnet_etw::")
            });
        if calls_etw {
            assert!(
                !page.contains("not yet connected to the service"),
                "the service now calls it; the limit changed"
            );
        } else {
            assert!(page.contains("built and tested, but not yet connected to the service"));
        }

        // Switching networks: no method has a recorded survival, so none is called better. The record is
        // data now (`evidence/survival.json`): a record whose runs all survived at the pinned commit is what
        // would make a method Tier 1.
        let evidence = read("crates/dnet-core/evidence/survival.json");
        let any_record = evidence.contains("\"method\"");
        if !any_record {
            assert!(page.contains("no method has yet been measured to keep an open transfer alive"));
        } else {
            assert!(
                !page.contains("no method has yet been measured"),
                "a measurement is recorded; say what it showed"
            );
        }

        // The kill switch. While the service does not put the guard in, the page says it is not built; once it does
        // (`engage_guard` in the effects, and the person's choice in `killswitch.rs`), it says what is true of that:
        // optional, off by default, tried in a lab and not on a real network.
        let wired = read("crates/dnetd/src/effects.rs").contains("fn engage_guard")
            && root().join("crates/dnetd/src/killswitch.rs").is_file();
        if wired {
            assert!(
                !page.contains("not built yet"),
                "the service puts the guard in now"
            );
            assert!(page.contains("off by default"), "it is optional");
            assert!(
                page.contains("lab virtual machine"),
                "where it has been tried"
            );
            assert!(
                page.contains("not yet tried on a real network"),
                "say what has not been done"
            );
            // Whether the guard survives a restart of the service is a fact about the start-up recovery.
            let keeps = read("crates/dnetd/src/recovery.rs")
                .contains("pub fn recover_at_start_keeping_the_guard")
                && read("crates/dnetd/src/main.rs").contains("recovery::recover_for_service()");
            assert_eq!(
                page.contains("it survives a restart of the service"),
                keeps,
                "the page and the start-up recovery must agree on whether the guard survives a restart"
            );
        } else {
            assert!(page.contains("not built yet"), "the guard is not wired in");
        }
    }

    /// Each limit says why it exists, what is being done and where it stands: nothing is only a confession.
    #[test]
    fn every_limit_says_why_what_is_being_done_and_where_it_stands() {
        let page = page();
        let limits = blocks(&page, "<li class=\"limit\"", "</li>");
        assert_eq!(
            limits.len(),
            3,
            "the three limits the page has always named"
        );
        for limit in limits {
            let text = text_of(limit);
            for label in ["Why", "Being done", "Where it stands"] {
                assert!(text.contains(label), "a limit has no \"{label}\": {text}");
            }
            assert!(limit.contains("<h3"), "a limit has a heading");
            assert!(
                limit.contains("data-state="),
                "a limit carries its state for the reader and the stylesheet"
            );
        }
    }

    /// The tray and window icons are real once the icon file is more than the spike's 233-byte placeholder (T186).
    #[test]
    fn the_icons_are_described_as_what_they_are() {
        let icon = std::fs::metadata(root().join("apps/dnet-tray/src-tauri/icons/icon.png"))
            .expect("the window's icon")
            .len();
        let page = text_of(&page());
        if icon > 4096 {
            assert!(
                !page.contains("placeholders"),
                "the icons are real ({icon} bytes)"
            );
        } else {
            assert!(
                page.contains("placeholders"),
                "{icon} bytes is a placeholder"
            );
        }
    }

    // ------------------------------------------------------------------ where it stands

    /// Three visible groups, each with its count, and the counts are the rows.
    #[test]
    fn the_status_is_three_groups_whose_counts_are_their_rows() {
        let page = page();
        let groups = blocks(&page, "<section class=\"group\"", "</section>");
        assert_eq!(groups.len(), 3, "works, built and tested, not yet");
        let mut names = Vec::new();
        let mut total = 0;
        for group in groups {
            let name = group
                .split("data-group=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .expect("data-group");
            names.push(name.to_owned());
            let rows = group.matches("<li>").count();
            let shown: usize = group
                .split("<span class=\"count\">")
                .nth(1)
                .and_then(|s| s.split("</span>").next())
                .and_then(|n| n.trim().parse().ok())
                .expect("a count");
            assert_eq!(shown, rows, "the count shown for {name} is not its rows");
            assert!(rows > 0, "{name} is empty");
            total += rows;
        }
        assert_eq!(names, ["works", "built", "not-yet"]);
        assert!(total >= 8, "{total}");
        // The line above the groups says the same totals.
        assert!(
            text_of(&page).contains(&format!("{total} parts")),
            "the summary line must state {total} parts"
        );
    }

    // ------------------------------------------------------------------ the footer

    #[test]
    fn the_footer_has_its_groups_and_every_document_it_links_exists() {
        let page = page();
        let footer = blocks(&page, "<footer", "</footer>")
            .pop()
            .expect("a footer");
        let text = text_of(footer);
        for heading in [
            "The project",
            "The documents",
            "Licence and notices",
            "The name",
        ] {
            assert!(text.contains(heading), "no \"{heading}\" in the footer");
        }
        assert!(text.contains("GPL-3.0-or-later"), "the licence is named");
        assert!(
            read("Cargo.toml").contains("license = \"GPL-3.0-or-later\"")
                || read("Cargo.toml").contains("GPL-3.0-or-later")
        );
        assert!(
            text.contains("Checked 2026-12-25"),
            "the date the page was last checked"
        );
        // Every link into this repository points at something that is there.
        let prefix = "https://github.com/nikhlgoel/dnet-engine/blob/master/";
        let mut linked = 0;
        for piece in page.split("href=\"").skip(1) {
            let href = piece.split('"').next().unwrap();
            if let Some(target) = href.strip_prefix(prefix) {
                linked += 1;
                let (path, fragment) = target.split_once('#').unwrap_or((target, ""));
                assert!(
                    root().join(path).is_file(),
                    "the page links to {path}, which is not in the repository"
                );
                // T247: a link to a heading needs the heading (GitHub's anchor form of its words).
                if !fragment.is_empty() {
                    assert!(
                        read(path).lines().filter(|l| l.starts_with('#')).any(|l| {
                            l.trim_start_matches('#')
                                .trim()
                                .to_lowercase()
                                .replace(' ', "-")
                                == fragment
                        }),
                        "{path} has no heading #{fragment}"
                    );
                }
            }
        }
        assert!(linked >= 5, "{linked} documents linked");
    }

    // ------------------------------------------------------------------ the page as a whole

    /// Fragment links resolve and identifiers are unique.
    #[test]
    fn anchors_resolve_and_ids_are_unique() {
        let page = page();
        let mut ids = Vec::new();
        for piece in page.split(" id=\"").skip(1) {
            ids.push(piece.split('"').next().unwrap().to_owned());
        }
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "an id is used twice");
        for piece in page.split("href=\"#").skip(1) {
            let id = piece.split('"').next().unwrap();
            assert!(ids.iter().any(|i| i == id), "href=#{id} points at nothing");
        }
    }

    /// The page keeps its promise: no script, no external load, no cookie.
    #[test]
    fn the_page_runs_nothing_and_loads_nothing_from_elsewhere() {
        let page = page();
        for forbidden in ["<script", "<iframe", "<object", "<embed", "document.cookie"] {
            assert!(!page.contains(forbidden), "{forbidden}");
        }
        for piece in page
            .split("<link")
            .skip(1)
            .chain(page.split("<img").skip(1))
        {
            let tag = piece.split('>').next().unwrap();
            assert!(
                !tag.contains("http://") && !tag.contains("https://"),
                "{tag}"
            );
        }
        let css = read("site/site.css");
        assert!(!css.contains("@import") && !css.contains("url(http"));
    }

    // ------------------------------------------------------------------ T247: getting started

    /// The release version, from the workspace manifest.
    fn version() -> String {
        read("Cargo.toml")
            .lines()
            .find_map(|l| l.strip_prefix("version = \""))
            .and_then(|v| v.split('"').next())
            .expect("the workspace version")
            .to_owned()
    }

    /// The same words with the page's curly apostrophe written as a plain character.
    fn words(fragment: &str) -> String {
        text_of(fragment).replace("&rsquo;", "\u{2019}")
    }

    /// A Markdown or YAML file as one line of single-spaced words, so a re-wrapped sentence still matches.
    fn flat(relative: &str) -> String {
        read(relative)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn get_started() -> String {
        let page = page();
        blocks(&page, "<section class=\"wrap start\"", "</section>")
            .first()
            .expect("a Get started section")
            .to_string()
    }

    /// The downloads are the setup program and the phone's package themselves, at this version.
    #[test]
    fn get_started_links_the_installers_of_this_version() {
        let v = version();
        for file in [
            format!("DNetEngine-Setup-{v}.exe"),
            format!("DNetEngine-{v}-android.apk"),
        ] {
            let asset = format!(
                "href=\"https://github.com/nikhlgoel/dnet-engine/releases/download/v{v}/{file}\""
            );
            assert!(get_started().contains(&asset), "{asset}");
        }
        assert!(!page().contains("/releases/latest"));
        assert!(
            page().contains("href=\"#start\""),
            "the top of the page leads there"
        );
    }

    /// The window's words, as the page, the README and the window all have to say them.
    const WINDOW_LABELS: [&str; 4] = [
        "Join a friend\u{2019}s server",
        "Add a friend\u{2019}s device",
        "Set up a server for me",
        "Take the guard out",
    ];

    #[test]
    fn get_started_and_the_readme_use_the_windows_own_words() {
        let window = read("apps/dnet-tray/src/lib/messages.ts");
        let start = words(&get_started());
        let readme = flat("README.md");
        for label in WINDOW_LABELS {
            assert!(window.contains(label), "the window no longer says {label}");
            if label != "Take the guard out" {
                assert!(start.contains(label), "the page does not say {label}");
            }
            assert!(readme.contains(label), "the README does not say {label}");
        }
    }

    /// Someone who has only the page and the installer can get connected, update and remove.
    #[test]
    fn get_started_covers_the_whole_path() {
        let start = words(&get_started());
        for needed in [
            "Run anyway",
            "Smart App Control",
            "WebView2",
            "Get-FileHash",
            "SHA256SUMS.txt",
            "Make my request",
            "Add the server",
            "click the orb",
            "Updating and removing",
            "From 0.2.2 or older",
            "Also delete my saved servers and keys",
        ] {
            assert!(
                start.contains(needed),
                "Get started does not say \"{needed}\""
            );
        }
    }

    /// A friend's server is a way in too, and the program has been run outside tests.
    #[test]
    fn the_page_is_not_behind_the_changelog() {
        let page = words(&page());
        assert!(!page.contains("Without a server you run yourself, it does nothing"));
        if flat("CHANGELOG.md").contains("run on the author's own computers and servers") {
            assert!(!page.contains("has not been used on a real network"));
            assert!(!page.contains("run only in tests"));
            assert!(page.contains("author\u{2019}s own computers and servers"));
        }
    }

    // ------------------------------------------------------------------ T247: the public documents

    /// An installed computer has no PATH entry, and a blocked person has no internet to work that out.
    #[test]
    fn commands_for_an_installed_computer_are_written_with_their_full_path() {
        const CLI: &str = "\"C:\\Program Files\\DNet Engine\\dnetctl.exe\"";
        let readme = flat("README.md");
        assert!(readme.contains(&format!("& {CLI} guard-release")), "{CLI}");
        assert!(!readme.contains("`dnetctl guard-release`"));
        let template = flat(".github/ISSUE_TEMPLATE/bug_report.yml");
        assert!(template.contains(&format!("& {CLI} status")), "{CLI}");
        assert!(!template.contains("`dnetctl "));
    }

    /// The window's one-click routes, offered "if your window has it": older installs do not.
    #[test]
    fn the_windows_one_click_help_is_named_as_the_window_names_it() {
        let window = read("apps/dnet-tray/src/lib/messages.ts");
        for (file, label) in [
            ("README.md", "Unblock my internet"),
            (
                ".github/ISSUE_TEMPLATE/bug_report.yml",
                "Copy a problem report",
            ),
        ] {
            assert!(window.contains(label), "the window no longer says {label}");
            assert!(flat(file).contains(label), "{file} does not say {label}");
        }
    }

    #[test]
    fn readme_says_how_to_update_remove_and_what_it_needs() {
        let readme = flat("README.md");
        for needed in [
            "## Updating and removing",
            "checks that it is signed with the project's key",
            // Those versions have no updater, so their owners have to be told to download by hand.
            "Version 0.2.2 and older cannot do this",
            "Also delete my saved servers and keys",
            "WebView2",
            "https://developer.microsoft.com/microsoft-edge/webview2/",
            "Smart App Control",
        ] {
            assert!(readme.contains(needed), "README does not say \"{needed}\"");
        }
        // T249: what the README says about updating is there in the program, under the same names.
        let window = read("apps/dnet-tray/src/lib/messages.ts");
        for label in ["Restart to update", "Check for updates automatically"] {
            assert!(window.contains(label), "the window no longer says {label}");
            assert!(readme.contains(label), "README does not say {label}");
        }
        let setup = read("apps/dnet-tray/src/setup/messages.ts");
        assert!(
            setup.contains("Also delete my saved servers and keys"),
            "the setup window no longer says it"
        );
        assert!(root()
            .join("crates/dnet-config/src/update_manifest.rs")
            .is_file());
    }

    /// The installer downloads WebView2 where it is missing: that is a contact, so it is in the table.
    #[test]
    fn the_privacy_table_lists_the_installers_download() {
        assert!(
            !read("installer/tauri.installer.json").contains("webviewInstallMode"),
            "the install mode is no longer the default download; update the documents"
        );
        let policy = read("docs/code-signing-policy.md");
        assert!(
            policy.lines().any(|l| l.starts_with('|')
                && l.contains("go.microsoft.com")
                && l.contains("WebView2")),
            "no table row for the WebView2 download"
        );
    }

    /// The check must work for someone who has two downloaded files and nothing else.
    #[test]
    fn the_download_check_needs_only_the_download() {
        let doc = read("docs/release-signing.md");
        let section = doc
            .split("## Checking a download")
            .nth(1)
            .and_then(|s| s.split("\n## ").next())
            .expect("the section");
        let first = section.split("```").nth(1).expect("a command block");
        // T249: the file people download is the setup program the release workflow names.
        assert!(read(".github/workflows/release.yml").contains("DNetEngine-Setup-$env:VERSION.exe"));
        assert!(
            section.contains("DNetEngine-<version>-x64-setup.exe"),
            "releases up to 0.2.2 have only the older name"
        );
        for needed in [
            "DNetEngine-Setup-<version>.exe".to_owned(),
            "Get-FileHash".to_owned(),
            "SHA256SUMS.txt".to_owned(),
        ] {
            assert!(first.contains(&needed), "{needed}");
        }
        assert!(!first.contains("installer\\"), "needs a clone: {first}");
        assert!(section.contains("Get-AuthenticodeSignature"));
        let fingerprint = read("installer/signing-cert.sha256");
        assert!(section.to_lowercase().contains(fingerprint.trim()));
    }

    #[test]
    fn security_names_the_supported_release() {
        let policy = flat("SECURITY.md");
        assert!(!policy.contains("There is no release yet"));
        assert!(
            policy.contains(&version()),
            "the supported release is named"
        );
    }

    #[test]
    fn contributing_names_the_rust_the_window_shell_needs() {
        let shell = read("apps/dnet-tray/src-tauri/Cargo.toml");
        let needs = shell
            .lines()
            .find_map(|l| l.strip_prefix("rust-version = \""))
            .and_then(|v| v.split('"').next())
            .expect("the shell's rust-version");
        assert!(
            flat("CONTRIBUTING.md").contains(&format!("Rust {needs}")),
            "{needs}"
        );
    }

    /// The decision records are not published, so a reader cannot open one.
    #[test]
    fn public_documents_do_not_cite_unpublished_ones() {
        for file in [
            "README.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "docs/release-signing.md",
            "docs/code-signing-policy.md",
        ] {
            assert!(
                !read(file).contains("ADR-"),
                "{file} cites a decision record"
            );
        }
    }
}
