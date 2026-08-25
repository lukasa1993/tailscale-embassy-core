//! Bounded WireGuard peers and raw IPv4 cryptokey routing.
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

use heapless::Vec;

use crate::control::{ControlMap, MAX_PEER_ADDRESSES, PacketFilter};
use crate::packet::{
    IP_PROTOCOL_ICMP, IP_PROTOCOL_UDP, IcmpEchoRequest, Ipv4Packet, PacketError, UdpPacket,
    encode_icmp_echo_reply, encode_udp_ipv4, parse_icmp_echo_request, parse_ipv4, parse_udp_ipv4,
};
use crate::{Clock, NodePrivateKey, NodePublicKey, Rng};

/// Maximum inner IPv4 packet retained while a handshake completes.
pub const MAX_INNER_PACKET: usize = 1500;
/// Minimum caller output size that covers all supported WireGuard datagrams.
pub const WIREGUARD_BUFFER_SIZE: usize = 2048;

/// One-peer tunnel error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelError {
    /// IPv4/UDP packet construction or validation failed.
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

/// Raw IPv4 result of one authenticated WireGuard datagram.
#[derive(Debug, Eq, PartialEq)]
pub enum RawInbound<'a> {
    /// Decrypted, structurally valid IPv4 from the authenticated peer.
    Ipv4(Ipv4Packet<'a>),
    /// Handshake/cookie response to return to the peer through DERP.
    Reply(Outbound<'a>),
    /// A handshake completed and a retained packet may now be flushed.
    HandshakeComplete,
    /// Authenticated keepalive or cookie state with no application payload.
    Idle,
}

/// Fixed-peer IPv4/UDP WireGuard state.
pub struct FixedPeerTunnel {
    local_address: Ipv4Addr,
    peer_address: Ipv4Addr,
    peer_addresses: Vec<Ipv4Addr, MAX_PEER_ADDRESSES>,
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
            .field("peer_addresses", &self.peer_addresses)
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
        let mut peer_addresses = Vec::new();
        peer_addresses
            .push(peer_address)
            .map_err(|_| TunnelError::WrongPeer)?;
        Self::new_for_peer(local_key, local_address, peer_key, peer_addresses)
    }

    /// Bind one local node identity to every IPv4 address owned by one peer.
    pub fn new_for_peer(
        local_key: &NodePrivateKey,
        local_address: Ipv4Addr,
        peer_key: NodePublicKey,
        peer_addresses: Vec<Ipv4Addr, MAX_PEER_ADDRESSES>,
    ) -> Result<Self, TunnelError> {
        if !crate::packet::is_tailnet_ipv4(local_address)
            || peer_addresses.is_empty()
            || peer_addresses
                .iter()
                .any(|address| !crate::packet::is_tailnet_ipv4(*address))
        {
            return Err(TunnelError::Packet(PacketError::NotTailnetIpv4));
        }
        let peer_address = peer_addresses[0];
        let config = Config::new(
            StaticSecret::from_bytes(*local_key.storage_bytes()),
            PublicKey::from_bytes(*peer_key.as_bytes()),
        );
        let wireguard = Tunnel::new(config).map_err(|_| TunnelError::WireGuard)?;
        Ok(Self {
            local_address,
            peer_address,
            peer_addresses,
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

    /// Return whether this authenticated peer owns an inner source/destination.
    pub fn owns_address(&self, address: Ipv4Addr) -> bool {
        self.peer_addresses.contains(&address)
    }

    fn matches_route(&self, route: &PeerRoute) -> bool {
        self.peer_key == route.key && self.peer_addresses == route.addresses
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
        if !self.owns_address(request.source) || request.destination != self.local_address {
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

    /// Validate, retain, and encrypt one raw IPv4 packet from the tailnet stack.
    pub fn send_ipv4<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        packet: &[u8],
        out: &'a mut [u8],
    ) -> Result<Outbound<'a>, TunnelError> {
        if out.len() < WIREGUARD_BUFFER_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        if self.pending_len != 0 {
            return Err(TunnelError::PendingPacket);
        }
        let packet = parse_ipv4(packet)?;
        if packet.source != self.local_address || !self.owns_address(packet.destination) {
            return Err(TunnelError::WrongPeer);
        }
        if packet.bytes.len() > self.pending.len() {
            return Err(TunnelError::Packet(PacketError::Length));
        }
        self.pending[..packet.bytes.len()].copy_from_slice(packet.bytes);
        self.pending_len = packet.bytes.len();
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
        match self.receive_ipv4(clock, rng, under_load, datagram, out)? {
            RawInbound::Ipv4(packet) if packet.protocol == IP_PROTOCOL_UDP => {
                Ok(Inbound::Udp(parse_udp_ipv4(packet.bytes)?))
            }
            RawInbound::Ipv4(packet) if packet.protocol == IP_PROTOCOL_ICMP => {
                Ok(Inbound::IcmpEcho(parse_icmp_echo_request(packet.bytes)?))
            }
            RawInbound::Ipv4(_) => Err(TunnelError::Packet(PacketError::UnsupportedProtocol)),
            RawInbound::Reply(reply) => Ok(Inbound::Reply(reply)),
            RawInbound::HandshakeComplete | RawInbound::Idle => Ok(Inbound::Idle),
        }
    }

    /// Process one WireGuard datagram and return validated raw IPv4.
    pub fn receive_ipv4<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        under_load: bool,
        datagram: &[u8],
        out: &'a mut [u8],
    ) -> Result<RawInbound<'a>, TunnelError> {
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
                let packet = parse_ipv4(&cleartext[..length])?;
                if !self.owns_address(packet.source) || packet.destination != self.local_address {
                    return Err(TunnelError::WrongPeer);
                }
                Ok(RawInbound::Ipv4(packet))
            }
            Received::Reply(reply) => Ok(RawInbound::Reply(Outbound {
                kind: OutboundKind::Handshake,
                datagram: reply,
            })),
            Received::HandshakeComplete => Ok(RawInbound::HandshakeComplete),
            Received::Keepalive | Received::CookieStored => Ok(RawInbound::Idle),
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

/// A DERP-bound WireGuard datagram tagged with its destination node key.
#[derive(Debug, Eq, PartialEq)]
pub struct RoutedOutbound<'a> {
    /// Peer node key used as the DERP destination.
    pub destination: NodePublicKey,
    /// Why the WireGuard datagram was generated.
    pub kind: OutboundKind,
    /// WireGuard datagram bytes.
    pub datagram: &'a [u8],
}

/// Result of a DERP datagram processed by [`TailnetRouter`].
#[derive(Debug, Eq, PartialEq)]
pub enum RouterInbound<'a> {
    /// Authenticated, source-validated, policy-allowed raw IPv4.
    Ipv4(Ipv4Packet<'a>),
    /// Handshake/cookie response to send through DERP.
    Reply(RoutedOutbound<'a>),
    /// A handshake completed for this peer; flush its pending packet.
    HandshakeComplete(NodePublicKey),
    /// Authenticated keepalive or cookie state with no application packet.
    Idle,
}

/// Multi-peer routing or policy failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouterError {
    /// The map did not assign this node an IPv4 address.
    MissingLocalAddress,
    /// A live map attempted to replace the address configured on the IP stack.
    LocalAddressChanged,
    /// More peers were present than the configured static capacity.
    PeerCapacity,
    /// No peer owns an outbound packet's destination.
    UnknownDestination,
    /// A DERP packet claimed an unknown source node key.
    UnknownPeer,
    /// The authenticated control-plane packet filter denied the packet.
    PacketFiltered,
    /// WireGuard or inner packet validation failed.
    Tunnel(TunnelError),
}

impl From<TunnelError> for RouterError {
    fn from(error: TunnelError) -> Self {
        Self::Tunnel(error)
    }
}

impl From<PacketError> for RouterError {
    fn from(error: PacketError) -> Self {
        Self::Tunnel(TunnelError::Packet(error))
    }
}

#[derive(Clone, Debug)]
struct PeerRoute {
    key: NodePublicKey,
    addresses: Vec<Ipv4Addr, MAX_PEER_ADDRESSES>,
}

impl PeerRoute {
    fn owns_address(&self, address: Ipv4Addr) -> bool {
        self.addresses.contains(&address)
    }
}

/// Fixed-capacity cryptokey router for all peers in one authenticated netmap.
///
/// Routing metadata is retained for every authenticated peer, while expensive
/// WireGuard session state is created on demand in a small bounded cache. A
/// cache eviction can require another handshake but never weakens peer/address
/// or packet-filter validation.
pub struct TailnetRouter<const MAX: usize, const ACTIVE: usize = 2> {
    local_key: NodePrivateKey,
    local_address: Ipv4Addr,
    routes: Vec<PeerRoute, MAX>,
    active: Vec<FixedPeerTunnel, ACTIVE>,
    packet_filter: PacketFilter,
    poll_cursor: usize,
}

impl<const MAX: usize, const ACTIVE: usize> core::fmt::Debug for TailnetRouter<MAX, ACTIVE> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TailnetRouter")
            .field("local_address", &self.local_address)
            .field("peer_count", &self.routes.len())
            .field("active_sessions", &self.active.len())
            .finish()
    }
}

impl<const MAX: usize, const ACTIVE: usize> TailnetRouter<MAX, ACTIVE> {
    /// Build bounded routing metadata from an authenticated map.
    pub fn from_map(local_key: &NodePrivateKey, map: &ControlMap) -> Result<Self, RouterError> {
        if ACTIVE == 0 {
            return Err(RouterError::PeerCapacity);
        }
        let local_address = map.local_ipv4.ok_or(RouterError::MissingLocalAddress)?;
        if !crate::packet::is_tailnet_ipv4(local_address) {
            return Err(PacketError::NotTailnetIpv4.into());
        }
        let mut routes = Vec::new();
        for peer in &map.peers {
            if peer.addresses.is_empty()
                || peer
                    .addresses
                    .iter()
                    .any(|address| !crate::packet::is_tailnet_ipv4(*address))
            {
                return Err(PacketError::NotTailnetIpv4.into());
            }
            routes
                .push(PeerRoute {
                    key: peer.key,
                    addresses: peer.addresses.clone(),
                })
                .map_err(|_| RouterError::PeerCapacity)?;
        }
        Ok(Self {
            local_key: local_key.clone(),
            local_address,
            routes,
            active: Vec::new(),
            packet_filter: map.packet_filter.clone(),
            poll_cursor: 0,
        })
    }

    /// Applies newly authenticated routing and policy state.
    ///
    /// A WireGuard session is retained only when the peer node key and complete
    /// address set are unchanged. Removed peers, rotated keys, and address
    /// changes discard their session before the new map becomes visible. The
    /// local IP address must remain stable because the caller's IP stack is
    /// already configured with it.
    pub fn refresh_from_map(&mut self, map: &ControlMap) -> Result<(), RouterError> {
        let refreshed = Self::from_map(&self.local_key, map)?;
        if refreshed.local_address != self.local_address {
            return Err(RouterError::LocalAddressChanged);
        }
        self.active.retain(|tunnel| {
            refreshed
                .routes
                .iter()
                .any(|route| tunnel.matches_route(route))
        });
        self.routes = refreshed.routes;
        self.packet_filter = refreshed.packet_filter;
        self.poll_cursor = if self.active.is_empty() {
            0
        } else {
            self.poll_cursor % self.active.len()
        };
        Ok(())
    }

    /// Assigned local tailnet IPv4 address.
    pub const fn local_address(&self) -> Ipv4Addr {
        self.local_address
    }

    /// Resolve a destination address to its exact peer node key.
    pub fn peer_for_destination(&self, destination: Ipv4Addr) -> Option<NodePublicKey> {
        self.routes
            .iter()
            .find(|peer| peer.owns_address(destination))
            .map(|peer| peer.key)
    }

    /// Return whether an inner source belongs to an authenticated DERP peer.
    pub fn valid_source(&self, source_peer: NodePublicKey, source: Ipv4Addr) -> bool {
        self.routes
            .iter()
            .find(|peer| peer.key == source_peer)
            .is_some_and(|peer| peer.owns_address(source))
    }

    /// Route and encrypt one raw IPv4 packet emitted by the tailnet stack.
    pub fn send_ipv4<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        packet: &[u8],
        out: &'a mut [u8],
    ) -> Result<RoutedOutbound<'a>, RouterError> {
        let destination = parse_ipv4(packet)?.destination;
        let destination = self
            .routes
            .iter()
            .find(|peer| peer.owns_address(destination))
            .map(|peer| peer.key)
            .ok_or(RouterError::UnknownDestination)?;
        let peer = self.activate(destination)?;
        let outbound = peer.send_ipv4(clock, rng, packet, out)?;
        Ok(RoutedOutbound {
            destination,
            kind: outbound.kind,
            datagram: outbound.datagram,
        })
    }

    /// Authenticate, source-validate, policy-check, and decrypt a DERP packet.
    pub fn receive_derp<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        source_peer: NodePublicKey,
        under_load: bool,
        datagram: &[u8],
        out: &'a mut [u8],
    ) -> Result<RouterInbound<'a>, RouterError> {
        if !self.routes.iter().any(|peer| peer.key == source_peer) {
            return Err(RouterError::UnknownPeer);
        }
        let peer = self.activate(source_peer)?;
        match peer.receive_ipv4(clock, rng, under_load, datagram, out)? {
            RawInbound::Ipv4(packet) => {
                if !self.packet_filter.allows(
                    packet.source,
                    packet.destination,
                    packet.protocol,
                    packet.destination_port,
                ) {
                    return Err(RouterError::PacketFiltered);
                }
                Ok(RouterInbound::Ipv4(packet))
            }
            RawInbound::Reply(reply) => Ok(RouterInbound::Reply(RoutedOutbound {
                destination: source_peer,
                kind: reply.kind,
                datagram: reply.datagram,
            })),
            RawInbound::HandshakeComplete => Ok(RouterInbound::HandshakeComplete(source_peer)),
            RawInbound::Idle => Ok(RouterInbound::Idle),
        }
    }

    /// Encrypt a packet retained while the selected peer handshake completed.
    pub fn flush_pending<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        peer_key: NodePublicKey,
        out: &'a mut [u8],
    ) -> Result<Option<RoutedOutbound<'a>>, RouterError> {
        let peer = self
            .active
            .iter_mut()
            .find(|peer| peer.peer_key() == peer_key)
            .ok_or(RouterError::UnknownPeer)?;
        let Some(outbound) = peer.flush_pending(clock, rng, out)? else {
            return Ok(None);
        };
        Ok(Some(RoutedOutbound {
            destination: peer_key,
            kind: outbound.kind,
            datagram: outbound.datagram,
        }))
    }

    /// Poll one round-robin peer for WireGuard timers.
    pub fn poll_next<'a>(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<Option<RoutedOutbound<'a>>, RouterError> {
        if self.active.is_empty() {
            return Ok(None);
        }
        let index = self.poll_cursor % self.active.len();
        self.poll_cursor = (index + 1) % self.active.len();
        let peer = &mut self.active[index];
        let destination = peer.peer_key();
        Ok(peer.poll(clock, rng, out)?.map(|outbound| RoutedOutbound {
            destination,
            kind: outbound.kind,
            datagram: outbound.datagram,
        }))
    }

    fn activate(&mut self, peer_key: NodePublicKey) -> Result<&mut FixedPeerTunnel, RouterError> {
        if let Some(index) = self
            .active
            .iter()
            .position(|peer| peer.peer_key() == peer_key)
        {
            return Ok(&mut self.active[index]);
        }
        let route = self
            .routes
            .iter()
            .find(|route| route.key == peer_key)
            .cloned()
            .ok_or(RouterError::UnknownPeer)?;
        let tunnel = FixedPeerTunnel::new_for_peer(
            &self.local_key,
            self.local_address,
            route.key,
            route.addresses,
        )?;
        if self.active.len() == ACTIVE {
            self.active.remove(0);
            self.poll_cursor = 0;
        }
        self.active
            .push(tunnel)
            .map_err(|_| RouterError::PeerCapacity)?;
        Ok(self
            .active
            .last_mut()
            .expect("nonzero active capacity accepted a tunnel"))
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
    use crate::control::parse_map_response;
    use crate::{RngError, Timestamp};

    const ROUTER_NODE_A: &str =
        "nodekey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const ROUTER_NODE_B: &str =
        "nodekey:202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    fn one_peer_map(local: &str, peer: &str, peer_address: &str) -> ControlMap {
        let mut json: heapless::String<2048> = heapless::String::new();
        use core::fmt::Write;
        write!(
            json,
            "{{\"Node\":{{\"Addresses\":[\"{local}/32\"],\"HomeDERP\":1}},\"Peers\":[{{\"ID\":1,\"Key\":\"{peer}\",\"Addresses\":[\"{peer_address}/32\"]}}],\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"HostName\":\"derp1.example\"}}]}}}}}}}}"
        )
        .unwrap();
        parse_map_response(json.as_bytes()).unwrap()
    }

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

    #[test]
    fn source_validation_rejects_unknown_key_and_spoofed_inner_address() {
        let a_key = NodePrivateKey::from_bytes([3u8; 32]);
        let b_key = NodePrivateKey::from_bytes([4u8; 32]);
        let a_addr = Ipv4Addr::new(100, 64, 0, 10);
        let spoofed_addr = Ipv4Addr::new(100, 64, 0, 99);
        let b_addr = Ipv4Addr::new(100, 64, 0, 20);
        let mut expected_addresses = Vec::new();
        expected_addresses.push(a_addr).unwrap();
        let receiver = FixedPeerTunnel::new_for_peer(
            &b_key,
            b_addr,
            a_key.public(),
            expected_addresses.clone(),
        )
        .unwrap();
        let mut routes = Vec::new();
        routes
            .push(PeerRoute {
                key: a_key.public(),
                addresses: expected_addresses,
            })
            .unwrap();
        let mut active = Vec::new();
        active.push(receiver).unwrap();
        let mut router = TailnetRouter::<1> {
            local_key: b_key.clone(),
            local_address: b_addr,
            routes,
            active,
            packet_filter: PacketFilter::default(),
            poll_cursor: 0,
        };
        assert_eq!(router.peer_for_destination(a_addr), Some(a_key.public()));
        assert_eq!(router.peer_for_destination(spoofed_addr), None);
        assert!(router.valid_source(a_key.public(), a_addr));
        assert!(!router.valid_source(a_key.public(), spoofed_addr));
        assert_eq!(
            router.receive_derp(
                &TestClock,
                &mut TestRng(7),
                NodePrivateKey::from_bytes([9u8; 32]).public(),
                false,
                &[0; 32],
                &mut [0; WIREGUARD_BUFFER_SIZE],
            ),
            Err(RouterError::UnknownPeer)
        );

        // The WireGuard identity is A, but A deliberately encrypts a packet
        // claiming a source address that the authenticated netmap assigns to
        // nobody. Authentication succeeds; cryptokey source validation drops it.
        let mut sender =
            FixedPeerTunnel::new(&a_key, spoofed_addr, b_key.public(), b_addr).unwrap();
        let clock = TestClock;
        let mut rng_a = TestRng(0x1111_2222);
        let mut rng_b = TestRng(0x3333_4444);
        let mut a_out = [0u8; WIREGUARD_BUFFER_SIZE];
        let mut b_out = [0u8; WIREGUARD_BUFFER_SIZE];
        let init_len = sender
            .send_udp(&clock, &mut rng_a, 40000, 80, b"spoof", &mut a_out)
            .unwrap()
            .datagram
            .len();
        let response_len = match router.active[0]
            .receive_ipv4(&clock, &mut rng_b, false, &a_out[..init_len], &mut b_out)
            .unwrap()
        {
            RawInbound::Reply(reply) => reply.datagram.len(),
            other => panic!("unexpected {other:?}"),
        };
        assert!(matches!(
            sender
                .receive_ipv4(
                    &clock,
                    &mut rng_a,
                    false,
                    &b_out[..response_len],
                    &mut a_out,
                )
                .unwrap(),
            RawInbound::HandshakeComplete
        ));
        let transport_len = sender
            .flush_pending(&clock, &mut rng_a, &mut a_out)
            .unwrap()
            .unwrap()
            .datagram
            .len();
        assert_eq!(
            router.active[0].receive_ipv4(
                &clock,
                &mut rng_b,
                false,
                &a_out[..transport_len],
                &mut b_out,
            ),
            Err(TunnelError::WrongPeer)
        );
    }

    #[test]
    fn router_retains_all_routes_while_evicting_session_state() {
        let local_key = NodePrivateKey::from_bytes([10u8; 32]);
        let local_address = Ipv4Addr::new(100, 64, 0, 10);
        let peer_keys = [
            NodePrivateKey::from_bytes([11u8; 32]).public(),
            NodePrivateKey::from_bytes([12u8; 32]).public(),
            NodePrivateKey::from_bytes([13u8; 32]).public(),
        ];
        let peer_addresses = [
            Ipv4Addr::new(100, 64, 0, 11),
            Ipv4Addr::new(100, 64, 0, 12),
            Ipv4Addr::new(100, 64, 0, 13),
        ];
        let mut routes = Vec::new();
        for (key, address) in peer_keys.into_iter().zip(peer_addresses) {
            let mut addresses = Vec::new();
            addresses.push(address).unwrap();
            routes.push(PeerRoute { key, addresses }).unwrap();
        }
        let mut router = TailnetRouter::<4, 2> {
            local_key,
            local_address,
            routes,
            active: Vec::new(),
            packet_filter: PacketFilter::default(),
            poll_cursor: 0,
        };

        for peer in peer_keys {
            router.activate(peer).unwrap();
        }

        assert_eq!(router.active.len(), 2);
        assert!(
            !router
                .active
                .iter()
                .any(|peer| peer.peer_key() == peer_keys[0])
        );
        assert!(
            router
                .active
                .iter()
                .any(|peer| peer.peer_key() == peer_keys[1])
        );
        assert!(
            router
                .active
                .iter()
                .any(|peer| peer.peer_key() == peer_keys[2])
        );
        for (key, address) in peer_keys.into_iter().zip(peer_addresses) {
            assert_eq!(router.peer_for_destination(address), Some(key));
            assert!(router.valid_source(key, address));
        }
    }

    #[test]
    fn authenticated_refresh_preserves_only_exact_peer_sessions() {
        let local_key = NodePrivateKey::from_bytes([10u8; 32]);
        let initial = one_peer_map("100.64.0.10", ROUTER_NODE_A, "100.64.0.11");
        let mut router = TailnetRouter::<2>::from_map(&local_key, &initial).unwrap();
        let peer_key = NodePublicKey::parse(ROUTER_NODE_A).unwrap();
        let active = router.activate(peer_key).unwrap();
        let mut handshake = [0u8; WIREGUARD_BUFFER_SIZE];
        active
            .send_udp(
                &TestClock,
                &mut TestRng(7),
                40_000,
                80,
                b"pending",
                &mut handshake,
            )
            .unwrap();
        assert_ne!(router.active[0].pending_len, 0);

        let unchanged = one_peer_map("100.64.0.10", ROUTER_NODE_A, "100.64.0.11");
        router.refresh_from_map(&unchanged).unwrap();
        assert_eq!(router.active.len(), 1);
        assert_ne!(router.active[0].pending_len, 0);

        let changed = one_peer_map("100.64.0.10", ROUTER_NODE_B, "100.64.0.12");
        router.refresh_from_map(&changed).unwrap();
        assert_eq!(
            router.peer_for_destination(Ipv4Addr::new(100, 64, 0, 12)),
            Some(NodePublicKey::parse(ROUTER_NODE_B).unwrap())
        );
        assert_eq!(
            router.peer_for_destination(Ipv4Addr::new(100, 64, 0, 11)),
            None
        );
        assert!(router.active.is_empty());

        let moved = one_peer_map("100.64.0.99", ROUTER_NODE_B, "100.64.0.12");
        assert_eq!(
            router.refresh_from_map(&moved).unwrap_err(),
            RouterError::LocalAddressChanged
        );
    }
}
