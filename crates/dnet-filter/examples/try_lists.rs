// SPDX-License-Identifier: GPL-3.0-or-later
//! A development tool: the filter with the public lists, going straight out instead of through a tunnel, so a
//! browser on this computer can try sites against it. Prints what to point the browser at.
//! `cargo run -p dnet-filter --release --example try_lists -- <folder with the lists>`

use std::path::PathBuf;

use dnet_filter::{generate_ca, Filter, Lists, Settings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = PathBuf::from(
        std::env::args()
            .nth(1)
            .ok_or("give the folder with the lists")?,
    );
    let read = |name: &str| std::fs::read_to_string(folder.join(name));

    // What the core's own door does: CONNECT, and pass the bytes on.
    let door = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = door.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = door.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.ok()?);
                }
                let head = String::from_utf8(head).ok()?;
                let mut server = TcpStream::connect(head.split(' ').nth(1)?).await.ok()?;
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.ok()?;
                tokio::io::copy_bidirectional(&mut stream, &mut server)
                    .await
                    .ok()
            });
        }
    });

    let ca = generate_ca()?;
    let filter = Filter::start(
        Settings {
            ca_cert_pem: ca.cert_pem,
            ca_key_pem: ca.key_pem,
            user: "try".to_owned(),
            password: "try".to_owned(),
            upstream_port,
            upstream_user: "u".to_owned(),
            upstream_password: "p".to_owned(),
            never: Vec::new(),
            extra_roots_pem: None,
        },
        Lists {
            filters: vec![read("easylist.txt")?, read("easyprivacy.txt")?],
            trusted: vec![read("ubo.txt")?, read("quick.txt")?],
            resources: Some(read("page-scripts.json")?),
        },
    )?;
    println!("http://127.0.0.1:{}  user try  password try", filter.port());
    std::future::pending::<()>().await;
    Ok(())
}
