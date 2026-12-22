// SPDX-License-Identifier: GPL-3.0-or-later
//! T225 — the address of the DHCP server each adapter's lease came from, read from the system's own account of its adapters.
//!
//! Reading it sends nothing and needs no privilege: the system keeps the address with the lease. Reading it is Windows-only
//! ([`read`]); turning the system's socket address into an IPv4 address is [`server_of`], pure and tested on plain bytes
//! (`dnet_core::dhcp_watch`, ADR-0011 §3.3).

use std::net::Ipv4Addr;

/// `AF_INET`.
const AF_INET: u16 = 2;
/// The size of an IPv4 `SOCKADDR_IN`: family (2), port (2), address (4), padding (8).
const SOCKADDR_IN_LEN: usize = 16;

/// The IPv4 address in a socket address, or `None` if it is not one (not IPv4, too short, or the unspecified address).
#[cfg_attr(not(windows), allow(dead_code))] // read on Windows; tested everywhere
pub(crate) fn server_of(sockaddr: &[u8]) -> Option<Ipv4Addr> {
    if sockaddr.len() < SOCKADDR_IN_LEN {
        return None;
    }
    let family = u16::from_ne_bytes([sockaddr[0], sockaddr[1]]);
    if family != AF_INET {
        return None;
    }
    let ip = Ipv4Addr::new(sockaddr[4], sockaddr[5], sockaddr[6], sockaddr[7]);
    (!ip.is_unspecified()).then_some(ip)
}

#[cfg(windows)]
pub use windows_reader::read;

#[cfg(windows)]
mod windows_reader {
    use std::net::Ipv4Addr;

    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    use super::server_of;
    use crate::error::NetstateError;

    /// `ERROR_BUFFER_OVERFLOW`: the buffer was too small, and the size needed was written back.
    const BUFFER_TOO_SMALL: u32 = 111;
    /// The most a list of adapters is allowed to take (a computer has a handful).
    const MAX_BYTES: u32 = 4 * 1024 * 1024;

    /// Each adapter's LUID and the DHCP server its IPv4 lease came from (`None` for no lease).
    pub fn read() -> Result<Vec<(u64, Option<Ipv4Addr>)>, NetstateError> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        // Eight-byte units, so the buffer is aligned for the structures the system lays out in it.
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let list = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `list` points at `size` writable, aligned bytes and `size` is a valid place for the size needed.
            let code = unsafe {
                GetAdaptersAddresses(u32::from(AF_INET.0), flags, None, Some(list), &mut size)
            };
            if code == BUFFER_TOO_SMALL && size <= MAX_BYTES {
                continue;
            }
            if code != 0 {
                return Err(NetstateError::Operation(format!(
                    "could not list the network adapters (error {code})"
                )));
            }
            let mut out = Vec::new();
            let mut at = list;
            // SAFETY: the system filled `buffer` with a linked list of adapters that stays inside it; `at` is null at the end.
            // Everything read is plain data, copied out while `buffer` is alive.
            unsafe {
                while !at.is_null() {
                    let a = &*at;
                    let server = (!a.Dhcpv4Server.lpSockaddr.is_null()
                        && a.Dhcpv4Server.iSockaddrLength > 0)
                        .then(|| {
                            std::slice::from_raw_parts(
                                a.Dhcpv4Server.lpSockaddr.cast::<u8>(),
                                a.Dhcpv4Server.iSockaddrLength as usize,
                            )
                        })
                        .and_then(server_of);
                    out.push((a.Luid.Value, server));
                    at = a.Next;
                }
            }
            return Ok(out);
        }
        Err(NetstateError::Operation(
            "the list of network adapters kept growing".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sockaddr(family: u16, ip: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0u8; SOCKADDR_IN_LEN];
        b[..2].copy_from_slice(&family.to_ne_bytes());
        b[4..8].copy_from_slice(&ip);
        b
    }

    #[test]
    fn an_ipv4_socket_address_gives_its_address() {
        assert_eq!(
            server_of(&sockaddr(2, [192, 168, 1, 1])),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn anything_else_gives_nothing() {
        assert_eq!(
            server_of(&sockaddr(23, [1, 2, 3, 4])),
            None,
            "IPv6's family"
        );
        assert_eq!(
            server_of(&sockaddr(2, [0, 0, 0, 0])),
            None,
            "the unspecified address"
        );
        assert_eq!(
            server_of(&[2, 0, 0, 0]),
            None,
            "too short to hold an address"
        );
        assert_eq!(server_of(&[]), None);
    }

    /// Reads the real adapters of the computer this runs on: it must not fail.
    #[cfg(windows)]
    #[test]
    fn the_real_adapters_can_be_read() {
        let rows = read().expect("the adapters are readable without any privilege");
        assert!(!rows.is_empty());
    }
}
