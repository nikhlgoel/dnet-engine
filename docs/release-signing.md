# Release signing

DNet Engine releases are signed with **the project's own key**, the way an Android app is signed with its own
keystore. It is not a purchased Windows certificate, and it does not make Windows trust the program.

## What the signature does, and does not

| It does | It does not |
|---|---|
| Lets anyone check that a file is unchanged since it was signed, and was signed by *this* key, by comparing the key's published fingerprint | Remove Windows SmartScreen's "unknown publisher" warning: Windows trusts only certificates from its own list of authorities, and the project's key is not on it |
| Keeps a different program from claiming to be this one, for anyone who compares the fingerprint | Prove who the person behind the key is: nobody vouches for that, only the fingerprint is published |

There are two independent checks, and they say different things:

1. **The key signature** (Authenticode). The fingerprint is in `installer/signing-cert.sha256` and
   `installer/dnet-engine-signing.cer`, both in this repository.
2. **The build attestation** (Sigstore, no key to steal). It says the file was built by this repository's
   release workflow at a given commit: `gh attestation verify <file> --repo nikhlgoel/dnet-engine`.

Checking both is stronger than either. The SHA-256 of each installer is also in the release's `SHA256SUMS.txt`.

## The project's key

| | |
|---|---|
| Made | 2026-11-04, valid until 2036-11-04 |
| Algorithm | RSA 3072, SHA-256; the key file is encrypted with AES-256 |
| SHA-256 fingerprint | `ab484a617207eea3cd885d586c0dbb3cc2db414ca6d017291311e5c8e58f51b1` |
| Public certificate | `installer/dnet-engine-signing.cer` |

The private key is not in this repository. The owner keeps the key file in their cloud-synced documents, a second copy
on another drive, and the password apart from both (and in a password manager). The release workflow has it as the
secrets `SIGN_PFX_BASE64` and `SIGN_PFX_PASSWORD` of the GitHub environment `release`, which only runs for tags
matching `v*.*.*` and waits for the owner's approval; no other environment or branch can read them.

## Checking a download

You need two files from the same release: the setup program and `SHA256SUMS.txt`. Put both in your Downloads folder,
open PowerShell and paste this, with your file's version number in the name. (Releases up to 0.2.2 have only
`DNetEngine-<version>-x64-setup.exe`; use that name for those.)

```powershell
cd $HOME\Downloads
$file = '.\DNetEngine-Setup-<version>.exe'
[bool](Select-String -Path .\SHA256SUMS.txt -Pattern (Get-FileHash $file).Hash -Quiet)
```

It must print `True`. If it prints `False` or an error, do not run the file.

Then check that it was signed with the project's key, in the same PowerShell window:

```powershell
$signature = Get-AuthenticodeSignature $file
$signature.SignerCertificate.GetCertHashString('SHA256')
$signature.Status
```

- The first line must be this (capital or small letters do not matter):
  `ab484a617207eea3cd885d586c0dbb3cc2db414ca6d017291311e5c8e58f51b1`
- The second line is normally `UnknownError`, because Windows does not trust the project's key.
  `HashMismatch` (the file was changed) or `NotSigned` means do not run it.

If you have a copy of the repository, one script does the signature check:

```powershell
installer\Test-Signature.ps1 -CertSha256 (Get-Content installer\signing-cert.sha256 -Raw).Trim() <the file>
```

`OK` means signed, unchanged, and by the project's key. `FAIL` says why. Windows will call the signature "not trusted"
in the file's Properties: that is expected.

## What is signed

`dnetd.exe`, `dnetctl.exe`, the tray program, the installer (and its uninstaller), the setup window
(`DNetEngine-Setup-<version>.exe` and the installed `dnet-uninstall.exe`, the same program without the installer inside)
and `update.json` (below). **Not** signed by us: the
third-party transport programs and the adapter library. They are pinned by digest instead, and the
adapter library carries its own vendor's signature, which must not be replaced.

## What the app's own updater trusts

From the release after 0.2.2, the service updates the program. Each signed release carries `update.json`
(`{"version","file","size","sha256"}`, naming `DNetEngine-<version>-x64-setup.exe`) and `update.json.sig`, the raw RSA
PKCS#1 v1.5 SHA-256 signature of its exact bytes, both made by `installer\New-UpdateManifest.ps1` with the key above.
The service has the public half compiled in and installs nothing whose manifest, size or hash does not check out. So:

- **Whoever holds the key can run code as the system on every installed computer.** It stays in the release
  environment's secrets, behind the owner's approval.
- **The key cannot simply be replaced.** A new key (or a certificate Windows trusts) needs a release that carries the
  new public key and is signed with the old one.
- A release built without the key has no `update.json`, so installed copies do not see it.

## One-time: make the key (the owner does this)

```powershell
installer\New-SigningCertificate.ps1
```

It asks for a password (16 or more characters, with at least three of lower case, upper case, digits and symbols: a
stolen key file can be attacked offline), writes `dnet-engine-signing.pfx` (private, AES-256) and `.cer` (public) to
a folder **outside** the repository, removes the key from your certificate store (an exportable copy there would let
any program running as you copy it), and prints the fingerprint and the commands for the next steps. It refuses to
overwrite an existing key, to write inside the repository, and to accept a weak password. Then:

1. Commit the fingerprint and the public certificate (`installer\signing-cert.sha256`,
   `installer\dnet-engine-signing.cer`).
2. Give the release workflow the key as the secrets `SIGN_PFX_BASE64` and `SIGN_PFX_PASSWORD` (the script prints the
   `gh secret set` commands). Put them in a GitHub **Environment** named `release` rather than at repository level
   (`gh secret set ... --env release`), and in the environment's settings allow deployment only from tags matching
   `v*.*.*` and require your own approval. A self-made key cannot be revoked, so who can reach it matters: with
   repository-level secrets, anyone with write access could run a branch that reads them. Add a tag ruleset too, so
   only you can create a `v*` tag.
3. **Back up the `.pfx` and its password offline.** If the key is lost, the project has a new identity: old and new
   releases can no longer be tied together, and everyone must be told the new fingerprint.

The key is valid for ten years. Signatures are timestamped, so a file signed while the key was valid stays
verifiable after it expires. To rotate, make a new key, publish the new fingerprint beside the old one, and say so in
the release notes.

**Where to check the tray program:** Tauri signs it, packs it into the installer, and then restores the loose copy in
the build folder, so that copy carries no signature. Check the installed one: after installing, run
`Test-Signature.ps1` on `C:\Program Files\DNet Engine\dnetd.exe`, `dnetctl.exe` and the tray program.

## How a release uses it

The release workflow signs **only on a release tag**, and only if the secrets exist. A branch build never signs. A tag
without the secrets builds an unsigned installer and says so as a warning in the run; the attestation is made either
way. The work is split so that the key is never in a job that compiles other people's code:

1. **build** compiles everything, with no secrets.
2. **sign** imports the key into the runner's certificate store as a key that cannot be exported, deletes the key file
   at once, signs the service, the command-line tool, the window program, the uninstall window and the installer, puts
   the installer inside an unsigned copy of the setup window (`installer\Add-SetupPayload.ps1`) and signs that, writes
   and signs the update manifest, checks the signatures against `installer/signing-cert.sha256` and the certificate, and
   removes the key. Nothing is compiled here; the pinned Tauri packaging tool, NSIS and the project's own scripts run.
3. **install and upgrade tests** run without the key.

A key set without the fingerprint file is refused: nothing would say whose it is.

A local build signs with `DNET_SIGN_PFX` and `DNET_SIGN_PFX_PASSWORD` (the key file), or with
`DNET_SIGN_THUMBPRINT` if you kept the key in your store (`-KeepInStore`, at the risk described above). With none of
them set, `installer\Sign-Files.ps1` signs nothing and succeeds.

**What a signature does not cover:** the check does not require a timestamp, so a file signed later with a stolen key
would still pass against the old fingerprint. That follows from the design; the answer is rotation (above).

## Rehearsing without the real key

Run the release workflow by hand on any branch with `rehearse_signing` ticked. It makes a throwaway key on the runner
and runs the whole path with it: signing by thumbprint, Tauri signing the tray program and the installer, the
check against the expected fingerprint, and the install test's comparison of the installed files with the installer's
signer. What it builds is named `...-SIGNING-REHEARSAL-not-the-project-key.exe` and is not for anyone to use; its
update manifest is made and thrown away. A release
tag never rehearses and never runs without its own approval.

## Later: a certificate Windows trusts

Not needed to test. When the program is stable, two routes remove the warning: the **SignPath Foundation**
(free signing for open-source projects, by application; it signs with its own certificate after verifying the build
came from this repository), or a purchased code-signing certificate (hundreds of dollars a year, with a hardware
key). Microsoft's own signing service lists individuals in the USA and Canada only. The conditions and the project's
statement are in [code-signing-policy.md](code-signing-policy.md). Either replaces the step that
runs `Sign-Files.ps1`; the attestation stays.
