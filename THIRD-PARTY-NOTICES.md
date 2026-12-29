# Third-Party Notices

DNet Engine is licensed under the GNU General Public License v3.0 or later (see `LICENSE`).

It **bundles and executes** the following third-party components as **separate processes**.
They are not linked into DNet Engine; the arrangement is aggregation rather than a combined
work. Their licence texts ship with the installer and are reproduced under `vendor/`.

Every third-party binary ships as its **own separate, pinned file**. No bundled executable
carries an embedded copy of another binary (DLL, driver, or executable); `cargo xtask
verify-vendor` scans the built cores and fails the build if one does.

---

## Primary transport core

- **Licence**: GNU General Public License v3.0 or later, with an additional term
  permitted by GPLv3 §7(e).
- **Additional term**: *"In addition, no derivative work may use the name or imply
  association with this application without prior consent."*
- **Compliance**: DNet Engine does not use this project's name in its product name,
  branding, user interface, installer, or marketing, and does not imply association
  with or endorsement by it. This attribution notice and the application's About screen
  are the only surfaces that name it. Enforced in CI by `cargo xtask lint-branding`.
- **Source**: offered per GPLv3 §6. Upstream repository <https://github.com/SagerNet/sing-box>, version
  `v1.14.4`, commit `c005f35300ce76427dc285481ec5695f5b179cd2`. The patch files are in
  `crates/xtask/patches/` of this project's source, at the tag of each release. The installed
  `licences/primary-core/BUILD-PROVENANCE.md` records the same, with the patch digest.
- **Modified build (GPLv3 §5(a) notice)**: the bundled Windows executable is built from that commit with
  four changes **made by the DNet Engine project**: two to its TUN library dependency
  (`sing-tun v0.9.7-0.20261023115432-040db71fcd33`) and two to its QUIC proxy library
  (`sing-quic v0.7.2-0.20261020082049-7e0a5869a5f4`):
  1. **2026-09-11**, the Windows adapter-DLL loader (`internal/wintun`). Upstream compiled a copy of the DLL
     into the executable and mapped it from memory. The modified loader embeds nothing. It loads the
     separately shipped signed DLL (below) from beside the executable, after verifying its SHA-256.
  2. **2026-12-18**, the UDP packet queue (`udp_nat.go`). It holds 512 packets per connection instead of 64,
     so a burst of video packets is no longer dropped.
  3. **2026-12-25**, the largest datagram sent whole (`hysteria2/packet.go` in `sing-quic`). Upstream cuts every
     datagram over 1197 bytes into pieces; the modified library sends it whole when the measured path carries it,
     so a video or call packet is not lost by losing one of two halves.
  4. **2026-12-25**, the pause that measures the path's delay (`congestion_meta2/bbr_sender.go` in `sing-quic`). It
     is skipped while the sender has less to send than it may, so calls and shared screens are not held back.
- **Server programs on the release page** (`primary-core-linux-*`): built from the same commit with the third and
  fourth changes only. The source of every change is in `crates/xtask/`.
- **Build options**: built **without** the embedded packet-diversion kernel driver
  (`with_external_windivert`); see *Not bundled* below.

## amneziawg-go

- **Licence**: MIT.
- **Source**: <https://github.com/amnezia-vpn/amneziawg-go>, version `v3.1.20260828`, commit
  `b5928efb6ca19f0153958460c3d141f04abc5c2e`, built unchanged.
- **Compliance**: copyright notice retained in `vendor/amneziawg-go/LICENSE`.

## Wintun

- **Licence**: **proprietary**, not a FOSS licence. The prebuilt signed binaries are
  distributed under the "Prebuilt Binaries License" reproduced in
  `vendor/wintun/LICENSE.txt`, which is distinct from and additional to the GPLv2 that
  covers Wintun's source.
- **Redistribution basis**: §3(d) of that licence forbids redistribution *"without the
  prior written consent of WireGuard LLC, except insofar as the Software is distributed
  alongside other software that uses the Software only via the Permitted API."* DNet Engine
  relies on that exception: the DLL is distributed alongside software that uses it solely
  through the documented `wintun.h` API.
- **Relationship to this project's GPLv3 licence**: DNet Engine's own code neither links
  nor loads `wintun.dll`. The DLL is a dependency of the two supervised third-party
  processes, which run as separate programs. The arrangement is aggregation under GPLv3 §5,
  not a combined work. The DLL is shipped **only as a separate file**, placed beside each
  core that loads it at run time. It is never embedded inside any bundled executable.
- **Compliance**:
  - Only the vendor-signed prebuilt DLL is bundled, taken from the official distribution
    zip as published. Wintun is never built from source (its source is GPLv2, incompatible
    with this project's GPLv3), and the DLL is never extracted from another product
    (forbidden by §3(a)). Enforced in CI by `cargo xtask verify-vendor`.
  - No embedded copies. The primary core's upstream build carried its own embedded copy of
    this DLL. We build it with a patched loader instead (see *Primary transport core*), and
    `verify-vendor` scans the built executables to confirm that no copy remains
   .
  - The DLL is not modified, reverse engineered, or derived from.
  - Per §3(e), DNet Engine does not use the WireGuard LLC, WireGuard project, or Wintun
    names to endorse or promote itself. This attribution notice and the About screen are
    not endorsement and are permitted.
- **Licence text**: `vendor/wintun/LICENSE.txt`.

---

## Libraries built into the programs

The service, the command-line tool, the window and both transport programs are built with other people's
libraries (Rust crates, JavaScript packages and Go modules). Their copyright and licence notices are installed
with the program, in the folder `licences/third-party`. They are generated at build time from the exact
versions built in (`cargo xtask stage-installer`), so they are not copied into this file. Those for the Linux
server programs are a file on the release page, `THIRD-PARTY-LICENSES-server-cores.txt`.

## Block lists (downloaded, not included)

While ad blocking is on, the service downloads lists of domain names from HaGeZi's DNS Blocklists
(<https://github.com/hagezi/dns-blocklists>, GPL-3.0): Multi PRO, Pop-Up Ads and Threat Intelligence Feeds (medium).
They are not part of the installer or of this source.

## Android app

Built in: the primary transport core as a library (same version and patches as above, through gomobile, BSD-3-Clause);
ZXing and `zxing-android-embedded` (Apache-2.0); AndroidX libraries (Apache-2.0); `qrcode-generator` (MIT); and, for
filtering pages in browsers, `adblock-rust` (MPL-2.0), `rcgen`, `rustls`, `hyper-rustls` and `webpki-roots` (their own
permissive licences), `brotli` and `flate2` (MIT or BSD-style).

The script resources the page filter injects are built from uBlock Origin (GPL-3.0) and Brave's `adblock-resources`
(MPL-2.0). The app downloads rule lists at run time and does not include them: EasyList and EasyPrivacy, uBlock
Origin's lists (GPL-3.0) and HaGeZi's DNS Blocklists (GPL-3.0).

## Installer

The installer is made with NSIS (zlib/libpng licence), from the NSIS template and the `nsis_tauri_utils`
plugin of the Tauri project (MIT or Apache-2.0, Copyright the Tauri Programme within The Commons
Conservancy). Our one change to the template is in `installer/nsis/installer.nsi`.

---

## Not bundled

### WinDivert kernel driver

- **Licence**: GNU LGPL v3 or GNU GPL v2, at the recipient's choice.
- **Status**: **not distributed.**
  - The primary core's upstream Windows build embeds this signed kernel driver
    (`WinDivert64.sys`) for its TLS-spoofing and bridge features.
  - DNet Engine builds the core with `with_external_windivert`, so the driver is not
    compiled in, and does not ship the driver file. Features that need it cannot start.
  - No DNet Engine profile uses them, and a config contract test keeps it that way.
  - `cargo xtask verify-vendor` fails the build if the driver reappears inside the core.
- Recorded here because it would otherwise be an undisclosed kernel-mode component of a
  LocalSystem service.

---

*Vendor names are recorded in `vendor/*/LICENSE` and in the About screen. This file and
those surfaces satisfy the attribution obligations above.*
