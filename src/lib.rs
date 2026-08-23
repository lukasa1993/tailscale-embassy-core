#![no_std]
#![forbid(unsafe_code)]
#![allow(async_fn_in_trait)]

//! Experimental, bounded Tailscale protocol machinery for Embassy firmware.
//!
//! The crate performs no network, clock, entropy, storage, file-system, or
//! executor operations by itself. Protocol state is separate from I/O and all
//! large packet/control buffers are supplied by the application.
//!
//! This is not production-safe. It implements one active IPv4 peer and one
//! DERP relay, has only a bounded legacy IPv4 filter evaluator, and rejects
//! control messages that exceed its fixed capacities.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod control;
pub mod derp;
pub mod disco;
pub mod keys;
pub mod packet;
pub mod traits;
pub mod tunnel;

pub use keys::{
    DiscoPrivateKey, DiscoPublicKey, KeySet, MachinePrivateKey, MachinePublicKey, NodePrivateKey,
    NodePublicKey,
};
pub use traits::{
    Clock, Endpoint, Rng, RngError, Storage, TcpTransport, Timestamp, TlsTransport, TransportError,
    UdpTransport,
};

/// Highest Tailscale capability version fully claimed by this bounded client.
///
/// Version 28 is the first TS2021/Noise-capable version. Advertising a newer
/// monolithic capability would authorize control to rely on features this
/// deliberately narrow client does not implement (for example tailnet lock,
/// stateful filtering, or seamless key renewal).
pub const CAPABILITY_VERSION: u16 = 28;
