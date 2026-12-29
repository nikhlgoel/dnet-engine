# DNet ${VERSION}

Stay connected on unreliable or restrictive networks, through a server **you** run or a friend shares. Now for Windows **and** Android.

## Download

| You have | Get this file |
|---|---|
| Windows 10 or 11, 64-bit | **`DNetEngine-Setup-${VERSION}.exe`** |
| Android 10 or later, 64-bit phone | **`DNetEngine-${VERSION}-android.apk`** |

The other files are used by the apps' updates and by server setup.

## Install

**Windows:** run the file. On "Windows protected your PC" choose **More info**, then **Run anyway** (the project signs with its own key, which Windows does not know). Installing over an older version keeps your servers. With Smart App Control on, it cannot be installed.

**Android:** open the file on the phone, allow your browser to install apps when asked, and choose **Install**.

## First steps

1. Get a server: **Servers** → **Set up a server** shows the steps for Oracle Cloud's free tier or any Ubuntu or Debian server. Or ask a friend to add you (below).
2. Connect.

**Add a friend or another device:** while connected, open **Servers** → **People** → **Add someone**. Scan the QR code with the phone app, or send the link and paste it under **Add a friend’s server** on a computer.

## New in ${VERSION}

- **DNet for Android:** QR or code setup, ad and tracker blocking, per-app routing, notification controls, widget.
- **Add someone in one step:** one QR code or link adds a phone or computer; remove them any time.
- **Updates from inside both apps**, signed with the project's key.
- **Smoother calls and screen sharing**, and a more accurate ping and response time.
- A new window design, and its own install and uninstall window.

Already have a server? Turn on adding people once (People page on a computer), or run the server setup again. Full list: [changelog](https://github.com/nikhlgoel/dnet-engine/blob/v${VERSION}/CHANGELOG.md).

## Next version

- Added-person codes that expire or work only once.
- Tests on real college and office networks, and switching between two real networks.
- Tighter checks in the phone's in-page advert remover.
- The phone app built by the same public pipeline as the Windows files.
- A certificate Windows trusts, and `winget install`.

## Not yet proven

Real restrictive networks, the kill switch outside a lab, and many phone models. Use it only on networks and servers you are allowed to use.

## Check a download

```powershell
(Get-FileHash .\DNetEngine-Setup-${VERSION}.exe -Algorithm SHA256).Hash
```

Compare with `SHA256SUMS.txt`. The Windows files also carry a build attestation (`gh attestation verify <file> --repo nikhlgoel/dnet-engine`) and the project's signature ([how to check it](https://github.com/nikhlgoel/dnet-engine/blob/v${VERSION}/docs/release-signing.md#checking-a-download)). The phone app is built and signed by the owner, so its check is the SHA-256.

## Licences and source

GPL-3.0-or-later. Source: <https://github.com/nikhlgoel/dnet-engine/tree/v${VERSION}>. It carries two network programs made by others:

| Program | Licence | Version and commit | Source |
|---|---|---|---|
| Primary transport core: in the installer, the phone app and `primary-core-linux-*` | GPL-3.0-or-later, with an added term about its name | `v1.14.4`, `c005f35300ce76427dc285481ec5695f5b179cd2` | <https://github.com/SagerNet/sing-box> |
| amneziawg-go: in the installer and `amneziawg-go-linux-*` | MIT | `v3.1.20260828`, `b5928efb6ca19f0153958460c3d141f04abc5c2e` | <https://github.com/amnezia-vpn/amneziawg-go> |

The project changed the primary core's libraries `sing-tun v0.9.7-0.20261023115432-040db71fcd33` and `sing-quic v0.7.2-0.20261020082049-7e0a5869a5f4`: the adapter library is loaded from a separate signed file (2026-09-11, `internal/wintun`), the UDP queue holds 512 packets (2026-12-18, `udp_nat.go`), video packets are sent whole (`hysteria2/packet.go`) and calls are not held back while delay is measured (`congestion_meta2/bbr_sender.go`, both 2026-12-25). The changes are in [`crates/xtask/patches`](https://github.com/nikhlgoel/dnet-engine/tree/v${VERSION}/crates/xtask/patches) and `crates/xtask/src/fetch_vendor.rs`; the Linux server programs carry the last two. The phone's copy is changed by [`build-android-core.sh`](https://github.com/nikhlgoel/dnet-engine/blob/v${VERSION}/crates/xtask/scripts/build-android-core.sh), which also changes its `sing` library to use less memory and to log less.

Other licences: in the installed `licences` folder, inside the phone app (also `THIRD-PARTY-LICENSES-android.txt`), and in `THIRD-PARTY-LICENSES-server-cores.txt`. Build tool versions: `BUILD-TOOLCHAINS.txt`.
