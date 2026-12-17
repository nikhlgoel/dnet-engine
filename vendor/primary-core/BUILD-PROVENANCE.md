# Build provenance

repository:  https://github.com/SagerNet/sing-box
version:     v1.14.4
commit:      c005f35300ce76427dc285481ec5695f5b179cd2
package:     ./cmd/sing-box
build tags:  with_quic,with_utls,with_clash_api,with_gvisor,with_wireguard,with_external_windivert
patches:     github.com/sagernet/sing-tun v0.9.7-0.20261023115432-040db71fcd33 patched from crates/xtask/patches/sing-tun (sha256 0bf3ad3d6cd16d7a16c05013586b34e87e1c07e8946a88057a0b415fe434c4bc)
binary:      primary-core.exe (44060672 bytes)
built by:    cargo xtask fetch-vendor

fingerprint: c005f35300ce76427dc285481ec5695f5b179cd2 tags=with_quic,with_utls,with_clash_api,with_gvisor,with_wireguard,with_external_windivert patch=github.com/sagernet/sing-tun@v0.9.7-0.20261023115432-040db71fcd33+0bf3ad3d6cd16d7a16c05013586b34e87e1c07e8946a88057a0b415fe434c4bc

This binary was built from the exact commit above, with the patches listed. See
`docs/adr/0004-vendored-binary-pins.md` and `THIRD-PARTY-NOTICES.md`.
