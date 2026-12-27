use super::{Interface, Way};
use std::{io, net::Ipv4Addr, ptr, slice};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GetIfTable2, GetIpForwardTable2, GetIpInterfaceTable, MIB_IF_ROW2,
            MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
            MIB_IPINTERFACE_TABLE,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::AF_INET,
};

/// A table the system made, given back when dropped.
struct Table<T>(*mut T);

impl<T> Table<T> {
    fn get(call: impl FnOnce(*mut *mut T) -> u32) -> io::Result<Self> {
        let mut table = ptr::null_mut();
        match call(&mut table) {
            0 if !table.is_null() => Ok(Self(table)),
            0 => Err(io::ErrorKind::InvalidData.into()),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

impl<T> Drop for Table<T> {
    fn drop(&mut self) {
        // SAFETY: made by one of the calls below, all documented to be freed with this one, and freed once.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

/// The rows of a table, which begin at `Table` and are `NumEntries` many.
macro_rules! rows {
    ($table:ident) => {
        // SAFETY: the call that filled it succeeded, and `$table` lives for as long as the rows are looked at.
        unsafe {
            let first = (&raw const (*$table.0).Table).cast();
            slice::from_raw_parts(first, (*$table.0).NumEntries as usize)
        }
    };
}

pub fn cards() -> io::Result<Vec<Interface>> {
    // SAFETY: a valid place for the answer.
    let table = Table::<MIB_IF_TABLE2>::get(|to| unsafe { GetIfTable2(to) })?;
    let rows: &[MIB_IF_ROW2] = rows!(table);
    let card = |row: &MIB_IF_ROW2| {
        let about = row.Description.split(|unit| *unit == 0).next();
        Interface {
            index: row.InterfaceIndex,
            kind: row.Type,
            medium: row.MediaType,
            // The first of the flags: HardwareInterface
            hardware: row.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
            up: row.OperStatus == IfOperStatusUp,
            about: String::from_utf16_lossy(about.unwrap_or_default()),
        }
    };
    Ok(rows.iter().map(card).collect())
}

/// The routes for IPv4.
pub fn routes() -> io::Result<Vec<Way>> {
    // SAFETY: a valid place for the answer.
    let table =
        Table::<MIB_IPFORWARD_TABLE2>::get(|to| unsafe { GetIpForwardTable2(AF_INET, to) })?;
    let rows: &[MIB_IPFORWARD_ROW2] = rows!(table);
    let way = |row: &MIB_IPFORWARD_ROW2| {
        // SAFETY: only routes for IPv4 were asked for, and every pattern of bits is an address.
        let first = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
        Way {
            first: Ipv4Addr::from(first.to_ne_bytes()),
            bits: row.DestinationPrefix.PrefixLength,
            interface: row.InterfaceIndex,
            cost: row.Metric,
        }
    };
    Ok(rows.iter().map(way).collect())
}

/// Each card by its index, and what it adds to the cost of its IPv4 routes.
pub fn costs() -> io::Result<Vec<(u32, u32)>> {
    // SAFETY: a valid place for the answer.
    let table =
        Table::<MIB_IPINTERFACE_TABLE>::get(|to| unsafe { GetIpInterfaceTable(AF_INET, to) })?;
    let rows: &[MIB_IPINTERFACE_ROW] = rows!(table);
    Ok(rows.iter().map(|r| (r.InterfaceIndex, r.Metric)).collect())
}
