use super::{Interface, Rule, Way};
use std::{io, net::Ipv4Addr, ptr};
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

/// Where each row of a table is; the rows begin at `Table` and are `NumEntries` many. No reference is made to a row, and
/// none is copied: `windows-sys` has fields of the type `bool` in some, and what is neither 0 nor 1 may not be one.
macro_rules! rows {
    ($table:ident) => {{
        // SAFETY: the call that filled it succeeded, and `$table` lives for as long as the rows are looked at.
        let first = unsafe { &raw const (*$table.0).Table }.cast();
        // SAFETY: as above.
        let count = unsafe { (*$table.0).NumEntries };
        // SAFETY: that many rows follow each other there.
        (0..count as usize).map(move |n| unsafe { row_at(first, n) })
    }};
}

/// # Safety
/// `first` is the first of more than `n` rows.
unsafe fn row_at<T>(first: *const T, n: usize) -> *const T {
    // SAFETY: as above.
    unsafe { first.add(n) }
}

pub fn cards() -> io::Result<Vec<Interface>> {
    // SAFETY: a valid place for the answer.
    let table = Table::<MIB_IF_TABLE2>::get(|to| unsafe { GetIfTable2(to) })?;
    let card = |row: *const MIB_IF_ROW2| {
        // SAFETY: a row of the table above. It has numbers only, for which every pattern of bits is one.
        let row = unsafe { &*row };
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
    Ok(rows!(table).map(card).collect())
}

/// The routes for IPv4.
pub fn routes() -> io::Result<Vec<Way>> {
    // SAFETY: a valid place for the answer.
    let table =
        Table::<MIB_IPFORWARD_TABLE2>::get(|to| unsafe { GetIpForwardTable2(AF_INET, to) })?;
    let way = |row: *const MIB_IPFORWARD_ROW2| {
        // SAFETY: a row of the table above, and only numbers of it are read. Only routes for IPv4 were asked for, and every
        // pattern of bits is an address.
        let (to, interface, cost) = unsafe {
            (
                (*row).DestinationPrefix,
                (*row).InterfaceIndex,
                (*row).Metric,
            )
        };
        // SAFETY: as above.
        let first = unsafe { to.Prefix.Ipv4.sin_addr.S_un.S_addr };
        Way {
            first: Ipv4Addr::from(first.to_ne_bytes()),
            bits: to.PrefixLength,
            interface,
            cost,
        }
    };
    Ok(rows!(table).map(way).collect())
}

/// What goes for the IPv4 routes of each card.
pub fn rules() -> io::Result<Vec<Rule>> {
    // SAFETY: a valid place for the answer.
    let table =
        Table::<MIB_IPINTERFACE_TABLE>::get(|to| unsafe { GetIpInterfaceTable(AF_INET, to) })?;
    let rule = |row: *const MIB_IPINTERFACE_ROW| {
        // SAFETY: a row of the table above. Two numbers are read, and the byte of a `BOOLEAN` as a number.
        let (interface, cost, no_default) = unsafe {
            let no_default = (&raw const (*row).DisableDefaultRoutes).cast::<u8>();
            ((*row).InterfaceIndex, (*row).Metric, no_default.read())
        };
        Rule {
            interface,
            cost,
            no_default: no_default != 0,
        }
    };
    Ok(rows!(table).map(rule).collect())
}
