## Install

Download `DNetEngine-Setup-${VERSION}.exe` from this page and run it. Installing over an older version keeps
your saved servers. (`DNetEngine-${VERSION}-x64-setup.exe` is the same installer without the setup window, for
winget, scripts and the app's own updates.) Windows will say the publisher is unknown: the files are signed with the project's own key,
which Windows does not know. If it shows "Windows protected your PC", choose **More info**, then **Run anyway**.
On a PC with Smart App Control turned on there is no such button, and the installer cannot run.

The installer needs Microsoft Edge WebView2, which Windows 11 and up-to-date Windows 10 already have. If it is
missing, the installer downloads it from Microsoft.

If you run your own server and these notes say the server programs changed, run the server setup on it again.

## Check the file

In PowerShell, compare the result with `SHA256SUMS.txt` on this page:

```powershell
(Get-FileHash .\DNetEngine-Setup-${VERSION}.exe -Algorithm SHA256).Hash
```

The other checks, including whose key signed it, are in
[release signing](https://github.com/nikhlgoel/dnet-engine/blob/v${VERSION}/docs/release-signing.md#checking-a-download).

To check that this project's build made it:

```powershell
gh attestation verify .\DNetEngine-Setup-${VERSION}.exe --repo nikhlgoel/dnet-engine
```

## Licences and source code

DNet Engine is free software under the GNU GPL, version 3 or later. Its source for this release is at
<https://github.com/nikhlgoel/dnet-engine/tree/v${VERSION}>.

The installer and this page also carry two network programs made by other projects. Their source:

| Program | Licence | Version and commit | Source |
|---|---|---|---|
| Primary transport core: in the installer, and `primary-core-linux-*` | GPL-3.0-or-later, with an added term about its name | `v1.14.4`, `c005f35300ce76427dc285481ec5695f5b179cd2` | <https://github.com/SagerNet/sing-box> |
| amneziawg-go: in the installer, and `amneziawg-go-linux-*` | MIT | `v3.1.20260828`, `b5928efb6ca19f0153958460c3d141f04abc5c2e` | <https://github.com/amnezia-vpn/amneziawg-go> |

The copy of the primary transport core **in the installer** is changed from that source. The four changes were made
by the DNet Engine project, to its libraries `sing-tun v0.9.7-0.20261023115432-040db71fcd33` and
`sing-quic v0.7.2-0.20261020082049-7e0a5869a5f4`:

1. 2026-09-11: the adapter library is loaded from a separate signed file (`internal/wintun`).
2. 2026-12-18: the UDP packet queue holds 512 packets instead of 64 (`udp_nat.go`).
3. 2026-12-25: a video or call packet is sent whole when the path carries it, not cut in two (`hysteria2/packet.go`).
4. 2026-12-25: calls and shared screens are not held back while the line's delay is measured
   (`congestion_meta2/bbr_sender.go`).

The changed files are in
[`crates/xtask/patches`](https://github.com/nikhlgoel/dnet-engine/tree/v${VERSION}/crates/xtask/patches), and the third
and fourth changes in `crates/xtask/src/fetch_vendor.rs`. The Linux server programs are built with those two only.

The licences of the libraries built into the programs are installed in the `licences` folder. Those of the Linux
server programs are in `THIRD-PARTY-LICENSES-server-cores.txt` on this page. The versions of the build tools are
in `BUILD-TOOLCHAINS.txt`.
