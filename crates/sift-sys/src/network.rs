//! What the system knows of its network cards and IPv4 routes, as it gives it (SPEC 6.4). Asking sends nothing, and changes
//! nothing. What it means is decided elsewhere, in safe code.

#[cfg(target_os = "linux")]
#[path = "network/linux.rs"]
mod system;
#[cfg(target_os = "macos")]
#[path = "network/macos.rs"]
mod system;
#[cfg(windows)]
#[path = "network/windows.rs"]
mod system;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use system::*;

/// A card on Windows.
#[derive(Clone, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    /// `IF_TYPE_...`
    pub kind: u32,
    /// `NdisMedium...`
    pub medium: i32,
    pub hardware: bool,
    pub up: bool,
    /// What its driver calls it, which is not the name its owner sees and can change.
    pub about: String,
}

/// A route on Windows. The system adds the cost of the card to that of the route.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Way {
    pub first: std::net::Ipv4Addr,
    pub bits: u8,
    pub interface: u32,
    pub cost: u32,
}

/// What Windows does with the IPv4 routes of a card.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub interface: u32,
    /// Added to that of each route.
    pub cost: u32,
    /// Its default routes are not used.
    pub no_default: bool,
}

#[cfg(test)]
mod tests;
