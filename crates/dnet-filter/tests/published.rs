// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — against the public lists and the built scripts, when they are at hand:
//! `DNET_PAGE_LISTS=<folder with easylist.txt, ubo.txt, quick.txt> cargo test -p dnet-filter -- --ignored`

use std::path::Path;

use dnet_filter::{generate_ca, Filter, Lists, Settings};

#[test]
#[ignore = "needs the downloaded lists"]
fn the_published_lists_load_and_start() {
    let folder = std::env::var("DNET_PAGE_LISTS").expect("DNET_PAGE_LISTS");
    let read = |name: &str| std::fs::read_to_string(Path::new(&folder).join(name)).expect(name);
    let ca = generate_ca().unwrap();
    let started = std::time::Instant::now();
    let filter = Filter::start(
        Settings {
            ca_cert_pem: ca.cert_pem,
            ca_key_pem: ca.key_pem,
            user: "u".to_owned(),
            password: "p".to_owned(),
            upstream_port: 1,
            upstream_user: "u".to_owned(),
            upstream_password: "p".to_owned(),
            never: Vec::new(),
            extra_roots_pem: None,
        },
        Lists {
            filters: vec![read("easylist.txt"), read("easyprivacy.txt")],
            trusted: vec![read("ubo.txt"), read("quick.txt")],
            resources: Some(read("page-scripts.json")),
        },
    )
    .unwrap();
    println!("started on {} in {:?}", filter.port(), started.elapsed());
}
