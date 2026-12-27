// SPDX-License-Identifier: GPL-3.0-or-later
//! T233 — adding a friend's device to the owner's server without the owner opening a terminal (ADR-0013).
//!
//! The server keeps its own list of devices, and only a program running as root on it can change that list. Until now the
//! owner had to copy a script, open a terminal, connect to the server, paste the script, copy what it printed and paste that
//! back. This does the middle of that for them: it runs the very same script the service made, over the computer's own
//! `ssh`, with the key file the owner already uses to log in to the server, and hands back what it printed.
//!
//! What keeps this from being a new way in:
//!
//! - **The window never supplies the script.** It names a server the service already holds and pastes the friend's request; the
//!   script is asked of the service here (`Bridge::prepare_device`), so a compromised page cannot run anything of its own
//!   choosing on the owner's server with the owner's key.
//! - **The address is the service's, not the page's.** The host comes from the server's stored address; the user name and the
//!   key file are checked to be what they claim (a name made of the usual characters, an absolute path to a file that starts
//!   as a private key does). The key file is only handed to `ssh` as its identity; this program never reads past its first line
//!   and never sends it anywhere.
//! - **No prompts, no tricks.** `BatchMode` (a passphrase or a password is never asked for and so never typed by a program),
//!   `IdentitiesOnly` (no other key is offered), `StrictHostKeyChecking=yes` (a server whose fingerprint the owner has not
//!   accepted before is refused, with the one command that accepts it, rather than trusted on first sight), every forwarding
//!   off, and the command that runs on the server is one fixed line.
//! - **Bounded.** Two minutes, 64 KiB of what comes back, and the process is killed when the time is over or the request is
//!   dropped.
//!
//! The result is what the script printed. It is handed to the window as text, and the window gives it to `FinishDevice` like any
//! pasted result: the service checks it against the request before an invite exists.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use crate::bridge::Bridge;
use crate::link::Link;
use crate::outcome::refused;
use crate::text::plain;

/// How long the whole thing may take.
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// The most output that is kept, from either stream.
pub const MAX_OUTPUT: usize = 64 * 1024;
/// The longest a key file may be: a private key is a few kilobytes.
const MAX_KEY_FILE: u64 = 16 * 1024;
/// The one line that runs on the server: the script arrives on the input, is put in a file only its owner can read, run as the
/// administrator without asking for a password (`-n`), and the file is removed whatever happened.
pub const REMOTE_COMMAND: &str =
    "f=$(mktemp) && cat > $f && sudo -n sh $f; rc=$?; rm -f $f; exit $rc";

/// What ran, as far as the caller needs to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    /// The exit code, `None` if it was ended by a signal or the time ran out.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Something that runs `ssh`. A fake in the tests; [`SystemSsh`] for real.
pub trait Ssh: Send + Sync {
    fn run(
        &self,
        args: Vec<String>,
        input: Vec<u8>,
    ) -> impl Future<Output = Result<Finished, String>> + Send;
}

/// A user name on the server: the usual characters, not starting with a dash (which `ssh` would read as an option).
#[must_use]
pub fn valid_user(user: &str) -> bool {
    let mut chars = user.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    user.len() <= 32
        && (first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The host of a stored `host:port` address, if it is a plain name or IPv4 address `ssh` can be given.
#[must_use]
pub fn host_of(address: &str) -> Option<String> {
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    let plain_chars = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    // An address nothing can have, or this machine itself, is not a server to log in to.
    let could_be_a_server = host.parse::<std::net::Ipv4Addr>().map_or(true, |ip| {
        !(ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_link_local())
    });
    (plain_chars
        && could_be_a_server
        && dnet_core::endpoint::EndpointAddress::new(host, 22).is_ok())
    .then(|| host.to_owned())
}

/// Why a key file is not usable, in words for the person. `Ok` when it is an absolute path to a small file that starts as a
/// private key does. Only the first line is read.
pub fn check_key_file(path: &str) -> Result<PathBuf, String> {
    let bad = || {
        "That is not a private key file. Choose the key file you use to log in to the server."
            .to_owned()
    };
    if path.is_empty() || path.len() > 1024 || path.chars().any(char::is_control) {
        return Err(bad());
    }
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err("Give the full path of the key file.".to_owned());
    }
    let meta =
        std::fs::metadata(path).map_err(|_| "That key file could not be found.".to_owned())?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE || meta.len() == 0 {
        return Err(bad());
    }
    let first = read_first_line(path).ok_or_else(bad)?;
    if first.starts_with("-----BEGIN") && first.contains("PRIVATE KEY") {
        Ok(path.to_path_buf())
    } else {
        Err(bad())
    }
}

fn read_first_line(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut head = [0u8; 80];
    let n = std::fs::File::open(path).ok()?.read(&mut head).ok()?;
    let text = String::from_utf8_lossy(&head[..n]);
    Some(text.lines().next()?.trim().to_owned())
}

/// Key files the owner probably means, for the window to offer: in `~/.ssh` (not the public halves, not the bookkeeping files)
/// and the `.key` and `.pem` files the cloud providers hand out, in the folders downloads and documents go to. Only paths, never
/// contents; each one has been checked to start as a private key does.
#[must_use]
pub fn candidate_keys(home: &Path) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut look = |dir: PathBuf, only_named: bool| {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten().take(200) {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let key_like = if only_named {
                name.ends_with(".key") || name.ends_with(".pem")
            } else {
                !name.ends_with(".pub")
                    && !matches!(
                        name.as_str(),
                        "known_hosts" | "known_hosts.old" | "config" | "authorized_keys"
                    )
            };
            if key_like {
                if let (Some(text), Ok(_)) =
                    (path.to_str(), check_key_file(path.to_str().unwrap_or("")))
                {
                    found.push(text.to_owned());
                }
            }
        }
    };
    look(home.join(".ssh"), false);
    for folder in ["Downloads", "Documents", "Desktop"] {
        look(home.join(folder), true);
    }
    found.sort();
    found.dedup();
    found.truncate(12);
    found
}

/// The arguments of the one `ssh` run.
#[must_use]
pub fn args(key: &Path, user: &str, host: &str) -> Vec<String> {
    let mut args: Vec<String> = vec!["-i".into(), key.to_string_lossy().into_owned()];
    for option in [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",
        "ConnectTimeout=15",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
        "RequestTTY=no",
    ] {
        args.push("-o".into());
        args.push(option.into());
    }
    args.push(format!("{user}@{host}"));
    args.push(REMOTE_COMMAND.into());
    args
}

/// What went wrong, from what `ssh` and the server said, in words for the person (never the server's own text alone: it is
/// shown only as a bounded, cleaned tail).
#[must_use]
pub fn explain(done: &Finished, user: &str, host: &str) -> String {
    let said = &done.stderr;
    let tail = || {
        let last = said
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        plain(last.trim(), 160)
    };
    if done.timed_out {
        return "The server did not answer in time. Check that it is on and that port 22 is open, then try again.".to_owned();
    }
    if said.contains("Host key verification failed")
        || said.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
    {
        return format!(
            "This computer has not accepted the server's fingerprint yet, or it has changed. If you set the server up yourself, run \
             `ssh {user}@{host}` once in a terminal, check the fingerprint it shows and answer yes; then try again."
        );
    }
    if said.contains("Permission denied") {
        return format!("The server did not accept that key for the user \"{user}\". Check the user name and the key file.");
    }
    if said.contains("a password is required") || said.contains("sudo:") {
        return format!("The user \"{user}\" cannot run administrator commands without a password on that server.");
    }
    if said.contains("timed out")
        || said.contains("No route")
        || said.contains("refused")
        || said.contains("Could not resolve")
    {
        return "The server could not be reached over ssh. Check that it is on, and that port 22 is open to this computer.".to_owned();
    }
    if said.contains("ssh: command not found") || said.contains("not recognized") {
        return "This computer has no ssh program. In Windows it is an optional feature called OpenSSH Client.".to_owned();
    }
    match done.code {
        Some(code) => format!(
            "The script on the server stopped with code {code}. {}",
            tail()
        ),
        None => format!(
            "The connection to the server ended unexpectedly. {}",
            tail()
        ),
    }
}

/// Run `ssh` as a program on this computer.
pub struct SystemSsh {
    program: PathBuf,
}

impl SystemSsh {
    /// The system's own `ssh`: on Windows the OpenSSH Client the system ships, by its full path so nothing on the search path can
    /// stand in for it; elsewhere `ssh`.
    #[must_use]
    pub fn new() -> Self {
        let program = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join(r"System32\OpenSSH\ssh.exe"))
            .filter(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("ssh"));
        Self { program }
    }
}

impl Default for SystemSsh {
    fn default() -> Self {
        Self::new()
    }
}

impl Ssh for SystemSsh {
    async fn run(&self, args: Vec<String>, input: Vec<u8>) -> Result<Finished, String> {
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut command = tokio::process::Command::new(&self.program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // no console window
        let mut child = command
            .spawn()
            .map_err(|_| "This computer has no ssh program. In Windows it is an optional feature called OpenSSH Client.".to_owned())?;

        let mut stdin = child.stdin.take().ok_or("ssh gave no input channel")?;
        let mut stdout = child.stdout.take().ok_or("ssh gave no output channel")?;
        let mut stderr = child.stderr.take().ok_or("ssh gave no error channel")?;
        let work = async {
            let write = async {
                // The server may stop reading early (a refused login): that is ssh's exit code to explain, not an error here.
                let _ = stdin.write_all(&input).await;
                let _ = stdin.shutdown().await;
                drop(stdin);
            };
            let read_out = async {
                let mut buffer = Vec::new();
                let _ = (&mut stdout)
                    .take(MAX_OUTPUT as u64)
                    .read_to_end(&mut buffer)
                    .await;
                buffer
            };
            let read_err = async {
                let mut buffer = Vec::new();
                let _ = (&mut stderr)
                    .take(MAX_OUTPUT as u64)
                    .read_to_end(&mut buffer)
                    .await;
                buffer
            };
            let (_, out, err) = tokio::join!(write, read_out, read_err);
            let status = child.wait().await;
            (status, out, err)
        };
        match tokio::time::timeout(TIMEOUT, work).await {
            Ok((status, out, err)) => Ok(Finished {
                code: status.ok().and_then(|s| s.code()),
                stdout: String::from_utf8_lossy(&out).into_owned(),
                stderr: String::from_utf8_lossy(&err).into_owned(),
                timed_out: false,
            }),
            // The process is killed when `child` is dropped (`kill_on_drop`).
            Err(_) => Ok(Finished {
                code: None,
                stdout: String::new(),
                stderr: String::new(),
                timed_out: true,
            }),
        }
    }
}

impl<L: Link> Bridge<L> {
    /// Add the friend's device to `endpoint` over `ssh`: ask the service for the script, run it on the server as `user` with the
    /// key file `key`, and return what it printed as `report` for the caller to give to `finish_device`.
    pub async fn add_device_over_ssh<S: Ssh>(
        &self,
        ssh: &S,
        endpoint: &str,
        request_text: &str,
        user: &str,
        key: &str,
    ) -> Value {
        if !valid_user(user) {
            return refused(
                "That is not a user name. It is the name you log in to the server with, such as ubuntu.",
                "Refused",
            );
        }
        let key = match check_key_file(key) {
            Ok(key) => key,
            Err(why) => return refused(&why, "Refused"),
        };
        // The host is the stored address of the server the service names, never one the page supplies.
        let host = match self.endpoint_host(endpoint).await {
            Ok(host) => host,
            Err(why) => return refused(&why, "Refused"),
        };
        // The script is the service's own, for this request on this server.
        let prepared = self.prepare_device(endpoint, request_text).await;
        if prepared["ok"] != json!(true) {
            return prepared;
        }
        let Some(script) = prepared["script"].as_str() else {
            return refused("The service gave no script.", "Refused");
        };
        let done = match ssh
            .run(args(&key, user, &host), script.as_bytes().to_vec())
            .await
        {
            Ok(done) => done,
            Err(why) => return refused(&why, "Refused"),
        };
        if done.timed_out || done.code != Some(0) {
            return refused(&explain(&done, user, &host), "Refused");
        }
        crate::outcome::done(json!({ "report": plain_keep_lines(&done.stdout) }))
    }

    /// Turn join codes on for a server that was set up before them (T262): the service's script, run over `ssh` as
    /// `user` with the key file `key`. The same rules as adding a device: the host is the stored one, and the page
    /// supplies no script.
    pub async fn turn_on_join_codes<S: Ssh>(
        &self,
        ssh: &S,
        endpoint: &str,
        user: &str,
        key: &str,
    ) -> Value {
        if !valid_user(user) {
            return refused(
                "That is not a user name. It is the name you log in to the server with, such as ubuntu.",
                "Refused",
            );
        }
        let key = match check_key_file(key) {
            Ok(key) => key,
            Err(why) => return refused(&why, "Refused"),
        };
        let host = match self.endpoint_host(endpoint).await {
            Ok(host) => host,
            Err(why) => return refused(&why, "Refused"),
        };
        let script = match self.door_script().await {
            Ok(script) => script,
            Err(why) => return refused(&why, "Refused"),
        };
        let done = match ssh.run(args(&key, user, &host), script.into_bytes()).await {
            Ok(done) => done,
            Err(why) => return refused(&why, "Refused"),
        };
        if done.timed_out || done.code != Some(0) || !done.stdout.contains("DNET-DOOR-REPORT ") {
            return refused(&explain(&done, user, &host), "Refused");
        }
        crate::outcome::done(json!({}))
    }

    async fn endpoint_host(&self, endpoint: &str) -> Result<String, String> {
        let list = self.endpoints().await?;
        let address = list["endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["id"].as_str() == Some(endpoint))
            .and_then(|e| e["address"].as_str())
            .ok_or_else(|| "That server is not in the list.".to_owned())?;
        host_of(address)
            .ok_or_else(|| "That server's address is not one ssh can be given.".to_owned())
    }
}

/// The server's output with only characters that a text field can hold: the report is one long line, and the other lines are
/// whatever the script said on its way. Control characters other than the line break are dropped.
fn plain_keep_lines(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_is_the_usual_characters_and_never_an_option() {
        for good in ["ubuntu", "opc", "ec2-user", "a.b_c", "_svc", "User1"] {
            assert!(valid_user(good), "{good}");
        }
        for bad in [
            "",
            "-oProxyCommand=x",
            "a b",
            "a;b",
            "a@b",
            "a/b",
            "$(x)",
            "ü",
            &"a".repeat(33),
        ] {
            assert!(!valid_user(bad), "{bad}");
        }
    }

    #[test]
    fn a_host_is_a_plain_name_or_address_from_the_stored_address() {
        assert_eq!(
            host_of("203.0.113.10:51820").as_deref(),
            Some("203.0.113.10")
        );
        assert_eq!(
            host_of("vpn.example.net:443").as_deref(),
            Some("vpn.example.net")
        );
        assert_eq!(
            host_of("vpn.example.net").as_deref(),
            Some("vpn.example.net")
        );
        for bad in [
            "-oProxyCommand=x:22",
            "a b:22",
            ":22",
            "",
            "[::1]:22",
            "127.0.0.1:22",
            "0.0.0.0:22",
            "a;b:22",
            ".x:22",
        ] {
            assert_eq!(host_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_command_line_is_fixed_and_offers_nothing_to_the_server_but_the_one_key() {
        let a = args(Path::new("C:\\keys\\k.key"), "ubuntu", "203.0.113.9");
        assert_eq!(a[0], "-i");
        assert_eq!(a[1], "C:\\keys\\k.key");
        let joined = a.join(" ");
        for must in [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "StrictHostKeyChecking=yes",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "RequestTTY=no",
        ] {
            assert!(joined.contains(must), "{must}");
        }
        assert_eq!(a[a.len() - 2], "ubuntu@203.0.113.9");
        assert_eq!(a[a.len() - 1], REMOTE_COMMAND);
        assert!(!joined.contains("accept-new") && !joined.contains("StrictHostKeyChecking=no"));
    }

    #[test]
    fn a_key_file_must_be_a_small_absolute_file_that_starts_as_a_private_key() {
        let dir = std::env::temp_dir().join(format!("dnet-ssh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.key");
        std::fs::write(
            &ok,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", // agent-check: allow (a fake key header in a test)
        )
        .unwrap();
        assert_eq!(check_key_file(ok.to_str().unwrap()).unwrap(), ok);
        let public = dir.join("id.pub");
        std::fs::write(&public, "ssh-ed25519 AAAA me\n").unwrap();
        let empty = dir.join("empty.key");
        std::fs::write(&empty, "").unwrap();
        let big = dir.join("big.key");
        std::fs::write(
            &big,
            format!("-----BEGIN RSA PRIVATE KEY-----\n{}", "A".repeat(20_000)), // agent-check: allow (a fake key header in a test)
        )
        .unwrap();
        for bad in [
            public.to_str().unwrap().to_owned(),
            empty.to_str().unwrap().to_owned(),
            big.to_str().unwrap().to_owned(),
            dir.to_str().unwrap().to_owned(),
            dir.join("missing").to_str().unwrap().to_owned(),
            "relative.key".to_owned(),
            String::new(),
            "x\nfile".to_owned(),
        ] {
            assert!(check_key_file(&bad).is_err(), "{bad}");
        }
        // The candidates a person is offered are the same files, by path only.
        let ssh = dir.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(
            ssh.join("id_ed25519"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n", // agent-check: allow (a fake key header in a test)
        )
        .unwrap();
        std::fs::write(ssh.join("id_ed25519.pub"), "ssh-ed25519 AAAA\n").unwrap();
        std::fs::write(ssh.join("known_hosts"), "x\n").unwrap();
        let found = candidate_keys(&dir);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].ends_with("id_ed25519"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn each_failure_is_said_in_words_the_person_can_act_on() {
        let run = |stderr: &str, code: Option<i32>, timed_out: bool| {
            explain(
                &Finished {
                    code,
                    stdout: String::new(),
                    stderr: stderr.to_owned(),
                    timed_out,
                },
                "ubuntu",
                "203.0.113.9",
            )
        };
        assert!(run("", None, true).contains("did not answer in time"));
        assert!(run("Host key verification failed.", Some(255), false)
            .contains("ssh ubuntu@203.0.113.9"));
        assert!(
            run("ubuntu@x: Permission denied (publickey).", Some(255), false)
                .contains("did not accept that key")
        );
        assert!(run("sudo: a password is required", Some(1), false).contains("without a password"));
        assert!(run(
            "ssh: connect to host x port 22: Connection timed out",
            Some(255),
            false
        )
        .contains("could not be reached"));
        let odd = run("line one\n\u{202e}hidden\x1b[31m", Some(3), false);
        assert!(
            odd.contains("code 3") && !odd.contains('\u{202e}') && !odd.contains('\x1b'),
            "{odd}"
        );
    }
}
