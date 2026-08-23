//! One-peer WireGuard tunnel and IPv4/UDP overlay state.
//!
//! Cryptographic protocol work is delegated to `wireguard-sans-io`, an
//! allocator-free implementation of the published WireGuard protocol. This
//! module supplies Tailscale key/address binding and a one-packet bounded
//! queue comparable to the relevant single-peer portion of `ts_tunnel`.

use core::net::Ipv4Addr;

use wireguard_sans_io::{
    Config, Encapsulated, EntropyError, EntropySource, Now, PollOutput, PublicKey, Received,
    StaticSecret, Tunnel,
};

use crate::packet::{
    IcmpEchoRequest, PacketError, UdpPacket, encode_icmp_echo_reply, encode_udp_ipv4,
    parse_icmp_echo_request, parse_udp_ipv4,
};
use crate::{Clock, NodePrivateKey, NodePublicKey, Rng};

/// Maximum inner IPv4 packet retained while a handshake completes.
pub const MAX_INNER_PACKET: usize = 1500;
/// Minimum caller output size that covers all supported WireGuard datagrams.
pub const WIREGUARD_BUFFER_SIZE: usize = 2048;

/// One-peer tunnel error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelError {
    /// Inner IPv4 packet construction or validation failed.
    Packet(PacketError),
    /// WireGuard rejected a packet, key, replay, buffer, or protocol state.
    WireGuard,
    /// One outbound packet is already waiting for its handshake.
    PendingPacket,
    /// Authenticated inner source/destination did not match the configured peer.
    WrongPeer,
    /// Caller output storage is below [`WIREGUARD_BUFFER_SIZE`].
    BufferTooSmall,
}

impl From<PacketError> for TunnelError {
    fn from(error: PacketError) -> Self {
        Self::Packet(error)
    }
}

/// Kind of datagram returned for DERP delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboundKind {
    /// Initial/retransmitted WireGuard handshake.
    Handshake,
    /// Encrypted transport data or keepalive.
    Transport,
}

/// Outbound WireGuard datagram.
#[derive(Debug, Eq, PartialEq)]
pub struct Outbound<'a> {
    /// Why the datagram was generated.
    pub kind: OutboundKind,
    /// Bytes to place in a DERP send-packet frame.
    pub datagram: &'a [u8],
}

/// Result of one incoming WireGuard datagram.
#[derive(Debug, Eq, PartialEq)]
pub enum Inbound<'a> {
    /// Decrypted and structurally validated fixed-peer UDP packet.
    Udp(UdpPacket<'a>),
    /// Decrypted and structurally validated fixed-peer ICMP echo request.
    IcmpEcho(IcmpEchoRequest<'a>),
    /// Handshake/cookie response to return to the peer through DERP.
    Reply(Outbound<'a>),
    /// Authenticated keepalive or state transition with no application payload.
    Idle,
}

/// Fixed-peer IPv4 WireGuard state.
pub struct FixedPeerTunnel {
    local_address: Ipv4Addr,
    peer_address: Ipv4Addr,
    peer_key: NodePublicKey,
    wireguard: Tunnel,
    pending: [u8; MAX_INNER_PACKET],
    pending_len: usize,
}

impl core::fmt::Debug for FixedPeerTunnel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FixedPeerTunnel")
            .field("local_address", &self.local_address)
            .field("peer_address", &self.peer_address)
            .field("peer_key", &self.peer_key)
            .field("has_pending", &(self.pending_len != 0))
            .finish()
    }
}

impl FixedPeerTunnel {
    /// Bind one local node identity to one fixed Tailscale IPv4 peer.
    pub fn new(
        local_key: &NodePrivateKey,
        local_address: Ipv4Addr,
        peer_key: NodePublicKey,
        peer_address: Ipv4Addr,
    ) -> Result<Self, TunnelError> {
        if !crate::packet::is_tailnet_ipv4(local_address)
            || !crate::packet::is_tailnet_ipv4(peer_address)
        {
            return Err(TunnelError::Packet(PacketError::NotTailnetIpv4));
        }
        let config = Config::new(
            StaticSecret::from_bytes(*local_key.storage_bytes()),
            PublicKey::from_bytes(*peer_key.as_bytes()),
        );
        let wireguard = Tunnel::new(config).map_err(|_| TunnelError::WireGuard)?;
        Ok(Self {
            local_address,
            peer_address,
            peer_key,
            wireguard,
            pending: [0; MAX_INNER_PACKET],
            pending_len: 0,
        })
    }

    /// Return the configured peer key used as the DERP destination.
    pub const fn peer_key(&self) -> NodePublicKey {
        self.peer_key
    }

    /// Return the configured fixed peer address.
    pub const fn peer_address(&self) -> Ipv4Addr {
        self.peer_address
    }

    /// Create and encrypt one overlay UDP packet.
    ///
    /// When no session exists, the packet remains in the single bounded
    /// pending slot and the returned bytes are a handshake initiation.
    pub fn send_udp<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
        out: &'a mut [u8],
    ) -> Result<Outbound<'a>, TunnelError> {
        if out.len() < WIREGUARD_BUFFER_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        if self.pending_len != 0 {
            return Err(TunnelError::PendingPacket);
        }
        let packet = encode_udp_ipv4(
            self.local_address,
            self.peer_address,
            source_port,
            destination_port,
            payload,
            &mut self.pending,
        )?;
        self.pending_len = packet.len();
        self.encapsulate_pending(clock, rng, out)
    }

    /// Build and encrypt an ICMP echo reply to a request returned by
    /// [`Self::receive`].
    pub fn send_icmp_echo_reply<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        request: IcmpEchoRequest<'_>,
        out: &'a mut [u8],
    ) -> Result<Outbound<'a>, TunnelError> {
        if request.source != self.peer_address || request.destination != self.local_address {
            return Err(TunnelError::WrongPeer);
        }
        if out.len() < WIREGUARD_BUFFER_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        if self.pending_len != 0 {
            return Err(TunnelError::PendingPacket);
        }
        let packet = encode_icmp_echo_reply(request, &mut self.pending)?;
        self.pending_len = packet.len();
        self.encapsulate_pending(clock, rng, out)
    }

    /// Process one WireGuard datagram delivered by the configured DERP peer.
    pub fn receive<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        under_load: bool,
        datagram: &[u8],
        out: &'a mut [u8],
    ) -> Result<Inbound<'a>, TunnelError> {
        if out.len() < WIREGUARD_BUFFER_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        let now = now(clock);
        let mut adapter = RngAdapter(rng);
        match self
            .wireguard
            .decapsulate(
                now,
                self.peer_key.as_bytes(),
                under_load,
                datagram,
                out,
                &mut adapter,
            )
            .map_err(|_| TunnelError::WireGuard)?
        {
            Received::Data(cleartext) => {
                let length = wireguard_sans_io::ip_packet_len(cleartext)
                    .ok_or(TunnelError::Packet(PacketError::Length))?;
                match cleartext[9] {
                    17 => {
                        let packet = parse_udp_ipv4(&cleartext[..length])?;
                        if packet.source != self.peer_address
                            || packet.destination != self.local_address
                        {
                            return Err(TunnelError::WrongPeer);
                        }
                        Ok(Inbound::Udp(packet))
                    }
                    1 => {
                        let packet = parse_icmp_echo_request(&cleartext[..length])?;
                        if packet.source != self.peer_address
                            || packet.destination != self.local_address
                        {
                            return Err(TunnelError::WrongPeer);
                        }
                        Ok(Inbound::IcmpEcho(packet))
                    }
                    _ => Err(TunnelError::Packet(PacketError::NotUdp)),
                }
            }
            Received::Reply(reply) => Ok(Inbound::Reply(Outbound {
                kind: OutboundKind::Handshake,
                datagram: reply,
            })),
            Received::HandshakeComplete => Ok(Inbound::Idle),
            Received::Keepalive | Received::CookieStored => Ok(Inbound::Idle),
        }
    }

    /// Encrypt the packet retained while the handshake was in flight.
    ///
    /// Call after [`Inbound::Idle`] reports handshake completion. Calling it
    /// without a pending packet returns `Ok(None)`.
    pub fn flush_pending<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<Option<Outbound<'a>>, TunnelError> {
        if self.pending_len == 0 {
            return Ok(None);
        }
        if out.len() < WIREGUARD_BUFFER_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        self.encapsulate_pending(clock, rng, out).map(Some)
    }

    /// Drive WireGuard timers once, returning a due datagram if any.
    pub fn poll<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<Option<Outbound<'a>>, TunnelError> {
        if out.len() < WIREGUARD_BUFFER_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        let mut adapter = RngAdapter(rng);
        match self
            .wireguard
            .poll(now(clock), out, &mut adapter)
            .map_err(|_| TunnelError::WireGuard)?
        {
            PollOutput::Send(datagram, reason) => {
                let kind = match reason {
                    wireguard_sans_io::SendReason::HandshakeInitiation
                    | wireguard_sans_io::SendReason::HandshakeRetransmit => OutboundKind::Handshake,
                    wireguard_sans_io::SendReason::Keepalive
                    | wireguard_sans_io::SendReason::PersistentKeepalive => OutboundKind::Transport,
                };
                Ok(Some(Outbound { kind, datagram }))
            }
            PollOutput::HandshakeExpired | PollOutput::SessionsExpired | PollOutput::Idle => {
                Ok(None)
            }
        }
    }

    fn encapsulate_pending<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<Outbound<'a>, TunnelError> {
        let mut adapter = RngAdapter(rng);
        match self
            .wireguard
            .encapsulate(
                now(clock),
                &self.pending[..self.pending_len],
                out,
                &mut adapter,
            )
            .map_err(|_| TunnelError::WireGuard)?
        {
            Encapsulated::Transport(datagram) => {
                self.pending_len = 0;
                Ok(Outbound {
                    kind: OutboundKind::Transport,
                    datagram,
                })
            }
            Encapsulated::HandshakeInitiation(datagram) => Ok(Outbound {
                kind: OutboundKind::Handshake,
                datagram,
            }),
        }
    }
}

fn now(clock: &impl Clock) -> Now {
    let timestamp = clock.now();
    Now::new(
        timestamp.monotonic_nanos,
        timestamp.unix_seconds,
        timestamp.unix_nanos,
    )
}

struct RngAdapter<'a, R>(&'a mut R);

impl<R: Rng> EntropySource for RngAdapter<'_, R> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0.fill(out).map_err(|_| EntropyError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RngError, Timestamp};

    struct TestClock;
    impl Clock for TestClock {
        fn now(&self) -> Timestamp {
            Timestamp {
                monotonic_nanos: 1_000_000_000,
                unix_seconds: 1_700_000_000,
                unix_nanos: 0,
            }
        }
    }

    struct TestRng(u64);
    impl Rng for TestRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            for byte in out {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = self.0 as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn two_peer_udp_handshake_and_packet() {
        let a_key = NodePrivateKey::from_bytes([1u8; 32]);
        let b_key = NodePrivateKey::from_bytes([2u8; 32]);
        let a_addr = Ipv4Addr::new(100, 64, 0, 1);
        let b_addr = Ipv4Addr::new(100, 64, 0, 2);
        let mut a = FixedPeerTunnel::new(&a_key, a_addr, b_key.public(), b_addr).unwrap();
        let mut b = FixedPeerTunnel::new(&b_key, b_addr, a_key.public(), a_addr).unwrap();
        let clock = TestClock;
        let mut rng_a = TestRng(0x1234_5678);
        let mut rng_b = TestRng(0x8765_4321);
        let mut a_out = [0u8; WIREGUARD_BUFFER_SIZE];
        let mut b_out = [0u8; WIREGUARD_BUFFER_SIZE];

        let init_len = a
            .send_udp(&clock, &mut rng_a, 40000, 7, b"hello", &mut a_out)
            .unwrap()
            .datagram
            .len();
        let response_len = match b
            .receive(&clock, &mut rng_b, false, &a_out[..init_len], &mut b_out)
            .unwrap()
        {
            Inbound::Reply(outbound) => outbound.datagram.len(),
            other => panic!("unexpected {other:?}"),
        };
        assert!(matches!(
            a.receive(
                &clock,
                &mut rng_a,
                false,
                &b_out[..response_len],
                &mut a_out,
            )
            .unwrap(),
            Inbound::Idle
        ));
        let transport_len = a
            .flush_pending(&clock, &mut rng_a, &mut a_out)
            .unwrap()
            .unwrap()
            .datagram
            .len();
        match b
            .receive(
                &clock,
                &mut rng_b,
                false,
                &a_out[..transport_len],
                &mut b_out,
            )
            .unwrap()
        {
            Inbound::Udp(packet) => {
                assert_eq!(packet.source, a_addr);
                assert_eq!(packet.destination, b_addr);
                assert_eq!(packet.destination_port, 7);
                assert_eq!(packet.payload, b"hello");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
