// SPDX-License-Identifier: GPL-3.0-or-later
//! T224 — the hardware address this computer holds for a neighbour (the router), read from the system's neighbour table.
//!
//! Reading the table sends nothing: the system keeps the router's entry fresh by using it. Reading it is Windows-only
//! ([`read`]); deciding which row is the router's, and whether a row says anything, is [`pick`], pure and tested on plain
//! data (ADR-0011 §3.1, `dnet_core::gateway_watch`).

use std::net::Ipv4Addr;

/// A hardware (MAC) address.
pub type Mac = [u8; 6];

/// One row of the neighbour table, reduced to what matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawNeighbor {
    pub luid: u64,
    pub ip: Ipv4Addr,
    /// `None` when the row holds no hardware address that means anything (not resolved, or not a hardware address).
    pub mac: Option<Mac>,
}

/// `NL_NEIGHBOR_STATE` values below which the entry has not been resolved: `Unreachable` (0) and `Incomplete` (1). From
/// `Probe` (2) up the system holds an address it has heard, though it may be old.
const FIRST_RESOLVED_STATE: i32 = 2;

/// A row's hardware address, or `None` if it says nothing: unresolved, not six bytes, all zero, or the broadcast address.
#[cfg_attr(not(windows), allow(dead_code))] // read on Windows; tested everywhere
pub(crate) fn mac_of(state: i32, length: u32, bytes: &[u8]) -> Option<Mac> {
    if state < FIRST_RESOLVED_STATE || length != 6 || bytes.len() < 6 {
        return None;
    }
    let mac: Mac = bytes[..6].try_into().ok()?;
    (mac != [0; 6] && mac != [0xff; 6]).then_some(mac)
}

/// The hardware address held for `ip` on the adapter `luid`, if there is exactly one answer. Two rows for the same address
/// on one adapter that disagree are not an answer here: the system holds one entry per address, so that cannot be read from
/// a healthy table, and picking one would be a guess.
pub fn pick(neighbors: &[RawNeighbor], luid: u64, ip: Ipv4Addr) -> Option<Mac> {
    let mut found: Option<Mac> = None;
    for n in neighbors.iter().filter(|n| n.luid == luid && n.ip == ip) {
        let mac = n.mac?;
        match found {
            None => found = Some(mac),
            Some(seen) if seen == mac => {}
            Some(_) => return None,
        }
    }
    found
}

#[cfg(windows)]
pub use windows_reader::read;

#[cfg(windows)]
mod windows_reader {
    use std::net::Ipv4Addr;

    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    use super::{mac_of, RawNeighbor};
    use crate::error::NetstateError;

    /// Frees a table the system allocated, on every path out, including a panic between the call and the end of the copy.
    struct Table(*mut MIB_IPNET_TABLE2);

    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful `GetIpNetTable2` and is freed exactly once, here.
            unsafe { FreeMibTable(self.0 as *const _) };
        }
    }

    /// The IPv4 neighbour table, exactly as the system reports it.
    pub fn read() -> Result<Vec<RawNeighbor>, NetstateError> {
        let mut raw: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        // SAFETY: `raw` is a valid out-pointer; on success it owns a table that `Table` frees.
        let status = unsafe { GetIpNetTable2(AF_INET, &mut raw) };
        if status != NO_ERROR || raw.is_null() {
            return Err(NetstateError::Operation(format!(
                "could not read the neighbour table (error {})",
                status.0
            )));
        }
        let table = Table(raw);
        // SAFETY: `raw` is non-null and the system laid out `NumEntries` rows from the start of `Table`, which is the first
        // field after the count. The pointer is taken without going through the declared one-element array, so its
        // provenance covers every row; the rows are plain data, copied out before `table` is dropped.
        let rows: &[MIB_IPNET_ROW2] = unsafe {
            let first = std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPNET_ROW2>();
            std::slice::from_raw_parts(first, (*table.0).NumEntries as usize)
        };
        Ok(rows
            .iter()
            .map(|row| {
                // SAFETY: an IPv4 query fills the IPv4 member of the address union, and the LUID's `Value` is the whole
                // 64-bit identifier (the other member is the same eight bytes as bit fields).
                let (raw_ip, luid) = unsafe {
                    (
                        row.Address.Ipv4.sin_addr.S_un.S_addr,
                        row.InterfaceLuid.Value,
                    )
                };
                RawNeighbor {
                    luid,
                    ip: Ipv4Addr::from(u32::from_be(raw_ip)),
                    mac: mac_of(row.State.0, row.PhysicalAddressLength, &row.PhysicalAddress),
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = [1, 2, 3, 4, 5, 6];
    const B: Mac = [9, 9, 9, 9, 9, 9];
    const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn row(luid: u64, ip: Ipv4Addr, mac: Option<Mac>) -> RawNeighbor {
        RawNeighbor { luid, ip, mac }
    }

    #[test]
    fn a_row_says_something_only_when_resolved_and_a_real_hardware_address() {
        let bytes = [1, 2, 3, 4, 5, 6, 0, 0];
        assert_eq!(mac_of(5, 6, &bytes), Some(A), "reachable");
        assert_eq!(
            mac_of(4, 6, &bytes),
            Some(A),
            "stale is still what was heard"
        );
        assert_eq!(mac_of(6, 6, &bytes), Some(A), "permanent");
        assert_eq!(mac_of(1, 6, &bytes), None, "incomplete: not resolved");
        assert_eq!(mac_of(0, 6, &bytes), None, "unreachable");
        assert_eq!(
            mac_of(5, 8, &bytes),
            None,
            "not six bytes (an InfiniBand-length address)"
        );
        assert_eq!(mac_of(5, 6, &[0; 8]), None, "all zero");
        assert_eq!(mac_of(5, 6, &[0xff; 8]), None, "the broadcast address");
        assert_eq!(
            mac_of(5, 6, &[1, 2]),
            None,
            "a short buffer is not read past its end"
        );
    }

    #[test]
    fn the_router_is_the_row_for_its_address_on_its_adapter_and_no_other() {
        let table = [
            row(7, GW, Some(A)),
            row(8, GW, Some(B)),
            row(7, Ipv4Addr::new(192, 168, 1, 50), Some(B)),
        ];
        assert_eq!(pick(&table, 7, GW), Some(A));
        assert_eq!(pick(&table, 8, GW), Some(B));
        assert_eq!(pick(&table, 9, GW), None);
        assert_eq!(pick(&table, 7, Ipv4Addr::new(10, 0, 0, 1)), None);
    }

    #[test]
    fn an_unresolved_row_or_rows_that_disagree_are_no_answer() {
        assert_eq!(pick(&[row(7, GW, None)], 7, GW), None);
        assert_eq!(
            pick(&[row(7, GW, Some(A)), row(7, GW, Some(B))], 7, GW),
            None
        );
        assert_eq!(
            pick(&[row(7, GW, Some(A)), row(7, GW, Some(A))], 7, GW),
            Some(A)
        );
        assert_eq!(pick(&[], 7, GW), None);
    }

    /// Reads the real table of the computer this runs on: it must not fail, and every row it returns must be well formed.
    #[cfg(windows)]
    #[test]
    fn the_real_neighbour_table_can_be_read() {
        let rows = read().expect("the neighbour table is readable without any privilege");
        for r in rows {
            if let Some(mac) = r.mac {
                assert_ne!(mac, [0; 6]);
            }
        }
    }
}
