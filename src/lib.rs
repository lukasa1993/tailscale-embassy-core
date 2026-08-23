#![no_std]
#![forbid(unsafe_code)]
#![allow(async_fn_in_trait)]

//! Experimental, bounded Tailscale protocol machinery for Embassy firmware.
//!
//! The crate performs no network, clock, entropy, storage, file-system, or
//! executor operations by itself. Protocol state is separate from I/O and all
//! large packet/control buffers are supplied by the application.
//!
//! This is not production-safe. It implements one IPv4 peer and one DERP
//! relay, omits a general ACL engine, and rejects control messages that exceed
//! its fixed capacities.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod control;
pub mod derp;
pub mod keys;
pub mod packet;
pub mod traits;
pub mod tunnel;

pub use keys::{KeySet, MachinePrivateKey, MachinePublicKey, NodePrivateKey, NodePublicKey};
pub use traits::{
    Clock, Endpoint, Rng, RngError, Storage, TcpTransport, Timestamp, TlsTransport, TransportError,
    UdpTransport,
};

/// Capability version deliberately matching the audited `tailscale-rs`
/// control implementation rather than claiming newer Go-client behavior.
pub const CAPABILITY_VERSION: u16 = 130;
