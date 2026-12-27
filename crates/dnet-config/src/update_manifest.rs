// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — `update.json`: what the newest release says it is, and whether to believe it (ADR-0014). No I/O.
//! Shared by the service on a computer and the app on a phone, which has its own document (T260, ADR-0016).
//!
//! The document is `{"version","file","size","sha256"}`. `update.json.sig` is the raw RSA PKCS#1 v1.5 SHA-256
//! signature of its exact bytes, made with the project's code-signing key. The signature is checked first; only
//! then is anything in the document read.

use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use serde_json::Value;

/// The public half of the project's code-signing key (`installer/dnet-engine-signing.cer`), PKCS#1 DER. A test ties
/// the two together. Replacing it needs a release, signed by this key, that carries the new one (ADR-0014).
pub const PROJECT_KEY: &[u8] = include_bytes!("../../dnetd/src/update/signing-key.pkcs1.der");

/// The most a manifest may be.
pub const MANIFEST_MAX: usize = 4 * 1024;
/// The most a signature may be (an 8192-bit key).
pub const SIGNATURE_MAX: usize = 1024;
/// The most an installer may be. A release is refused over 60 MB (SC-012); this leaves room to grow.
pub const INSTALLER_MAX: u64 = 150 * 1024 * 1024;

/// What a verified manifest offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// `MAJOR.MINOR.PATCH`.
    pub version: String,
    /// Exactly `DNetEngine-<version>-x64-setup.exe`, so it can name a file and nothing else.
    pub file: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Why a release is not believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Signature,
    Form,
    Version,
    Name,
    Size,
    Hash,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refusal::Signature => "its signature is not the project's",
            Refusal::Form => "its description is not in a form this version reads",
            Refusal::Version => "its version number is not a release's",
            Refusal::Name => "its installer is not named as a release's installer is",
            Refusal::Size => "the size it gives for the installer is not believable",
            Refusal::Hash => "it does not say what the installer should contain",
        })
    }
}

/// The signature first, over the exact bytes; then the document.
pub fn verify(manifest: &[u8], signature: &[u8], key: &[u8]) -> Result<Offer, Refusal> {
    verify_named(manifest, signature, key, installer_name)
}

/// [`verify`] for a release whose file is named by `name` (the phone's package).
pub fn verify_named(
    manifest: &[u8],
    signature: &[u8],
    key: &[u8],
    name: fn(&str) -> String,
) -> Result<Offer, Refusal> {
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key)
        .verify(manifest, signature)
        .map_err(|_| Refusal::Signature)?;
    read_named(manifest, name)
}

/// Read a manifest. **Only [`verify`] says whether it may be believed.** Fields this version does not know are
/// left alone: a later release may add some, and this version must still be able to update to it.
pub fn read(manifest: &[u8]) -> Result<Offer, Refusal> {
    read_named(manifest, installer_name)
}

fn read_named(manifest: &[u8], name: fn(&str) -> String) -> Result<Offer, Refusal> {
    if manifest.len() > MANIFEST_MAX {
        return Err(Refusal::Form);
    }
    let value: Value = serde_json::from_slice(manifest).map_err(|_| Refusal::Form)?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).ok_or(Refusal::Form);
    let version = text("version")?;
    if release(version).is_none() {
        return Err(Refusal::Version);
    }
    let file = text("file")?;
    if file != name(version) {
        return Err(Refusal::Name);
    }
    let size = value
        .get("size")
        .and_then(Value::as_u64)
        .ok_or(Refusal::Form)?;
    if size == 0 || size > INSTALLER_MAX {
        return Err(Refusal::Size);
    }
    Ok(Offer {
        version: version.to_owned(),
        file: file.to_owned(),
        size,
        sha256: hash(text("sha256")?).ok_or(Refusal::Hash)?,
    })
}

/// The name a release's installer has.
pub fn installer_name(version: &str) -> String {
    format!("DNetEngine-{version}-x64-setup.exe")
}

/// The name a release's package for a phone has.
pub fn package_name(version: &str) -> String {
    format!("DNetEngine-{version}-android.apk")
}

/// Whether `name` is the name of some release's installer: what may be deleted from the updates folder.
pub fn is_installer_name(name: &str) -> bool {
    name.strip_prefix("DNetEngine-")
        .and_then(|rest| rest.strip_suffix("-x64-setup.exe"))
        .is_some_and(|version| release(version).is_some())
}

/// Sixty-four lower-case hexadecimal digits.
fn hash(text: &str) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (at, out) in hash.iter_mut().enumerate() {
        *out = digit(bytes[2 * at])? * 16 + digit(bytes[2 * at + 1])?;
    }
    Some(hash)
}

/// A release's version: exactly `MAJOR.MINOR.PATCH`, digits only, no leading zeros.
fn release(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.').map(|part| {
        let plain = !part.is_empty()
            && part.len() <= 9
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'));
        plain.then(|| part.parse::<u64>().ok()).flatten()
    });
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// Whether the release `candidate` is strictly newer than the version `running`. A running pre-release
/// (`0.3.0-dev`) is older than the release of the same number. Anything that cannot be read is not newer.
pub fn is_newer(candidate: &str, running: &str) -> bool {
    let without_build = running.split('+').next().unwrap_or_default();
    let (number, early) = match without_build.split_once('-') {
        Some((number, _)) => (number, true),
        None => (without_build, false),
    };
    match (release(candidate), release(number)) {
        (Some(offered), Some(have)) => offered > have || (early && offered == have),
        _ => false,
    }
}
