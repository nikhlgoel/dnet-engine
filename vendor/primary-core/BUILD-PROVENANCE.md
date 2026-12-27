# Build provenance

repository:  https://github.com/SagerNet/sing-box
version:     v1.14.4
commit:      c005f35300ce76427dc285481ec5695f5b179cd2
package:     ./cmd/sing-box
build tags:  with_quic,with_utls,with_clash_api,with_gvisor,with_wireguard,with_external_windivert
patches:     github.com/sagernet/sing-tun v0.9.7-0.20261023115432-040db71fcd33 patched from crates/xtask/patches/sing-tun (sha256 0bf3ad3d6cd16d7a16c05013586b34e87e1c07e8946a88057a0b415fe434c4bc)
             github.com/sagernet/sing-quic v0.7.2-0.20261020082049-7e0a5869a5f4 patched from crates/xtask/src/fetch_vendor.rs (sha256 95334a393e56dfae405b66792dd00bc403b71ee98d0ef3527d2d97c1059f48a5)
binary:      primary-core.exe (44085760 bytes)
built by:    cargo xtask fetch-vendor

fingerprint: c005f35300ce76427dc285481ec5695f5b179cd2 tags=with_quic,with_utls,with_clash_api,with_gvisor,with_wireguard,with_external_windivert patch=github.com/sagernet/sing-tun@v0.9.7-0.20261023115432-040db71fcd33+0bf3ad3d6cd16d7a16c05013586b34e87e1c07e8946a88057a0b415fe434c4bc,github.com/sagernet/sing-quic@v0.7.2-0.20261020082049-7e0a5869a5f4+95334a393e56dfae405b66792dd00bc403b71ee98d0ef3527d2d97c1059f48a5

This binary was built from the exact commit above, with the patches listed. See
`THIRD-PARTY-NOTICES.md`.
