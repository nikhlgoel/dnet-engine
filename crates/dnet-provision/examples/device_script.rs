// SPDX-License-Identifier: GPL-3.0-or-later
//! T233 — print the script that lists the devices on a server, or takes one off, to run there (the same scripts the window
//! uses). `cargo run -p dnet-provision --example device_script -- list` or `-- remove <public key>`.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["list"] => print!("{}", dnet_provision::devices::list_devices_script()),
        ["remove", key] => match dnet_provision::devices::remove_device_script(key) {
            Ok(script) => print!("{script}"),
            Err(error) => {
                eprintln!("not a device key: {error}");
                std::process::exit(1);
            }
        },
        _ => {
            eprintln!("usage: device_script list | remove <public key>");
            std::process::exit(2);
        }
    }
}
