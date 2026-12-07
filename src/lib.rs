//! Userspace IPv4/TCP stack with a virtual netdev for deterministic tests.
//!
//! Live TUN support is optional and documented in the README; CI and unit tests
//! use the in-process virtual network only (no root).

pub mod checksum;
pub mod clock;
pub mod ip;
pub mod net;
pub mod tcp;

pub use clock::{Clock, Instant, VirtualClock};
pub use net::{Endpoint, LinkConfig, VirtualPair};
pub use tcp::{SocketId, TcpError, TcpState};
