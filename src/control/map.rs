//! Bounded control JSON types.

use core::net::Ipv4Addr;

use heapless::{String, Vec};
use serde::de::{Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::packet::is_tailnet_ipv4;
use crate::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

/// Maximum peer records retained from a control map.
///
/// The bounded embedded profile retains 24 authenticated routes without
/// growing the separate two-entry WireGuard session cache.
pub const MAX_PEERS: usize = 24;
/// Maximum Tailscale addresses retained per peer.
pub const MAX_PEER_ADDRESSES: usize = 4;
/// Maximum public DERP regions accepted in a response.
pub const MAX_DERP_REGIONS: usize = 32;
/// Maximum DERP nodes accepted in one region.
pub const MAX_DERP_NODES_PER_REGION: usize = 6;
/// Maximum callback URL retained from a control-plane ping request.
pub const MAX_PING_URL_LEN: usize = 256;
/// Maximum stable peer identifier retained from control.
pub const MAX_STABLE_ID_LEN: usize = 64;
/// Maximum legacy packet-filter rules retained from a control response.
///
/// This profile favors a few broad ACL rules. Four rules avoid duplicating
/// large per-rule source/destination arrays in both the map and router.
pub const MAX_FILTER_RULES: usize = 4;
/// Maximum IPv4 source ranges retained per packet-filter rule.
///
/// Broad ACL grants expand peer identities into individual address ranges.
/// Match the route bound so an ACL expanded to one source per routed peer fits
/// without weakening fail-closed policy enforcement.
pub const MAX_FILTER_SOURCES: usize = 24;
/// Maximum destination address/port entries retained per packet-filter rule.
pub const MAX_FILTER_DESTINATIONS: usize = 8;
/// Maximum explicit IP protocols retained per packet-filter rule.
pub const MAX_FILTER_PROTOCOLS: usize = 8;

/// Control JSON or capacity failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    /// JSON was malformed.
    Json,
    /// A JSON value had a different type than the control schema requires.
    JsonType,
    /// A JSON value ended before the authenticated frame was complete.
    JsonTruncated,
    /// A control collection exceeded its fixed retained capacity.
    Capacity,
    /// A key used the wrong prefix, length, or hexadecimal encoding.
    Key,
    /// An address or prefix was malformed or outside `100.64.0.0/10`.
    Address,
    /// A retained string exceeded its fixed capacity.
    StringTooLong,
    /// No usable public DERP node was present.
    MissingDerp,
    /// The first non-keepalive response did not contain the local node.
    MissingNode,
    /// A peer record used the reserved zero node identifier.
    InvalidNodeId,
}

/// Outcome of applying one authenticated map-stream message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MapEvent {
    /// The message carried no retained routing or policy changes.
    ///
    /// Control messages that update only unsupported, non-routing metadata are
    /// deliberately folded into this event. This prevents harmless endpoint
    /// or presence churn from forcing an embedded router rebuild.
    KeepAlive {
        /// Optional proof-of-liveness callback requested by control.
        ping_url: Option<String<MAX_PING_URL_LEN>>,
    },
    /// The current map was replaced or updated atomically.
    Changed {
        /// Optional proof-of-liveness callback requested by control.
        ping_url: Option<String<MAX_PING_URL_LEN>>,
    },
}

/// Result of a machine registration request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration {
    /// Whether the node is authorized for the tailnet.
    pub machine_authorized: bool,
    /// Whether control requires a new node key.
    pub node_key_expired: bool,
    /// Interactive authorization URL, when an auth key was not sufficient.
    pub auth_url: String<256>,
    /// Bounded control error text.
    pub error: String<128>,
}

/// One peer record relevant to IPv4 WireGuard routing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Peer {
    /// Stable control-plane node identifier used by incremental removals.
    pub id: u64,
    /// Durable control-plane identity used to select a peer independently of
    /// its current node key or assigned address.
    pub stable_id: String<MAX_STABLE_ID_LEN>,
    /// Peer's WireGuard/DERP node public key.
    pub key: NodePublicKey,
    /// Peer's process-ephemeral discovery key, when advertised.
    pub disco_key: Option<DiscoPublicKey>,
    /// Tailscale IPv4 addresses assigned to this peer.
    pub addresses: Vec<Ipv4Addr, MAX_PEER_ADDRESSES>,
}

/// One public DERP relay selected from the control map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerpNode {
    /// DERP region ID.
    pub region_id: u16,
    /// Certificate/DNS hostname.
    pub hostname: String<64>,
    /// Public IPv4 underlay address when advertised.
    pub ipv4: Option<Ipv4Addr>,
    /// TLS DERP port (443 when omitted by control).
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ipv4Range {
    first: u32,
    last: u32,
}

impl Ipv4Range {
    fn contains(self, address: Ipv4Addr) -> bool {
        let address = u32::from(address);
        address >= self.first && address <= self.last
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FilterDestination {
    addresses: Ipv4Range,
    first_port: u16,
    last_port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FilterRule {
    sources: Vec<Ipv4Range, MAX_FILTER_SOURCES>,
    destinations: Vec<FilterDestination, MAX_FILTER_DESTINATIONS>,
    protocols: Vec<u8, MAX_FILTER_PROTOCOLS>,
    default_protocols: bool,
}

/// Bounded IPv4 packet filter authenticated by the control map.
///
/// Capability-based and IPv6-only sources are ignored, which fails closed for
/// this deliberately IPv4-only client.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PacketFilter {
    rules: Vec<FilterRule, MAX_FILTER_RULES>,
}

impl PacketFilter {
    /// Return whether one inbound IPv4 flow is allowed by the map policy.
    pub fn allows(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        destination_port: u16,
    ) -> bool {
        self.rules.iter().any(|rule| {
            let protocol_matches = if rule.default_protocols {
                matches!(protocol, 1 | 6 | 17)
            } else {
                rule.protocols.contains(&protocol)
            };
            protocol_matches
                && rule.sources.iter().any(|range| range.contains(source))
                && rule.destinations.iter().any(|target| {
                    target.addresses.contains(destination)
                        && destination_port >= target.first_port
                        && destination_port <= target.last_port
                })
        })
    }
}

/// Bounded subset of a control-plane map response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlMap {
    /// Local node's primary Tailscale IPv4 address.
    pub local_ipv4: Option<Ipv4Addr>,
    /// Peer node keys and Tailscale IPv4 addresses.
    pub peers: Vec<Peer, MAX_PEERS>,
    /// First usable public DERP server.
    pub derp: DerpNode,
    /// Inbound IPv4 policy received over the authenticated map stream.
    pub packet_filter: PacketFilter,
    home_derp_region: u16,
}

impl ControlMap {
    /// Find the peer owning a fixed Tailscale address.
    pub fn peer_for(&self, address: Ipv4Addr) -> Option<&Peer> {
        self.peers
            .iter()
            .find(|peer| peer.addresses.contains(&address))
    }

    /// Find a peer by its durable control-plane identity.
    pub fn peer_by_stable_id(&self, stable_id: &str) -> Option<&Peer> {
        self.peers
            .iter()
            .find(|peer| peer.stable_id.as_str() == stable_id)
    }

    /// Control-selected home DERP region used by this bounded client.
    pub const fn home_derp_region(&self) -> u16 {
        self.home_derp_region
    }
}

/// Parse the authenticated `/key` response.
pub fn parse_control_key(json: &[u8]) -> Result<MachinePublicKey, MapError> {
    let (raw, used) =
        serde_json_core::from_slice::<RawControlKeys<'_>>(json).map_err(classify_json_error)?;
    if !json[used..].iter().all(u8::is_ascii_whitespace) {
        return Err(MapError::Json);
    }
    MachinePublicKey::parse(raw.public_key).map_err(|_| MapError::Key)
}

/// Parse the bounded result of `/machine/register`.
pub fn parse_registration_response(json: &[u8]) -> Result<Registration, MapError> {
    let (raw, used) =
        serde_json_core::from_slice::<RawRegistration<'_>>(json).map_err(classify_json_error)?;
    if !json[used..].iter().all(u8::is_ascii_whitespace) {
        return Err(MapError::Json);
    }
    Ok(Registration {
        machine_authorized: raw.machine_authorized,
        node_key_expired: raw.node_key_expired,
        auth_url: copy_string(raw.auth_url)?,
        error: copy_string(raw.error)?,
    })
}

/// Parse one full control map response.
pub fn parse_map_response(json: &[u8]) -> Result<ControlMap, MapError> {
    let raw = decode_raw_map(json)?;
    if raw.keep_alive {
        return Err(MapError::MissingNode);
    }
    let node = raw.node.as_ref().ok_or(MapError::MissingNode)?;
    let local_ipv4 = node
        .addresses
        .iter()
        .find_map(|address| parse_prefix(address).ok());
    let home_derp_region = node_home_derp(node);
    // A first map response is complete. An omitted or empty Peers field means
    // that the node currently has no IPv4 peers.
    let peers = collect_peers(raw.peers.or(raw.peers_changed).unwrap_or_default())?;
    let packet_filter = parse_packet_filter(raw.packet_filter.unwrap_or_default())?;
    let selected_derp =
        select_derp(raw.derp_map.as_ref(), home_derp_region)?.ok_or(MapError::MissingDerp)?;

    Ok(ControlMap {
        local_ipv4,
        peers,
        derp: selected_derp,
        packet_filter,
        home_derp_region,
    })
}

/// Merge one length-delimited incremental map response into an existing full
/// map. Fields absent from an incremental response retain their current value.
/// The update is transactional: malformed or oversized input leaves `current`
/// unchanged.
pub fn apply_map_response(current: &mut ControlMap, json: &[u8]) -> Result<MapEvent, MapError> {
    let raw = decode_raw_map(json)?;
    apply_decoded_map_response(current, raw)
}

// Keep the serde decoder's large bounded visitor state out of the same stack
// frame as the transactional ControlMap candidate. The two phases overlap in
// data lifetime but do not need to overlap in compiler-reserved locals.
#[inline(never)]
fn apply_decoded_map_response(
    current: &mut ControlMap,
    raw: RawMap<'_>,
) -> Result<MapEvent, MapError> {
    let ping_url = parse_ping_url(raw.ping_request.as_ref())?;
    if raw.keep_alive {
        return Ok(MapEvent::KeepAlive { ping_url });
    }

    let mut candidate = current.clone();
    let previous_home_derp = candidate.home_derp_region;

    if let Some(packet_filter) = raw.packet_filter {
        candidate.packet_filter = parse_packet_filter(packet_filter)?;
    }

    if let Some(node) = raw.node.as_ref() {
        candidate.local_ipv4 = node
            .addresses
            .iter()
            .find_map(|address| parse_prefix(address).ok());
        candidate.home_derp_region = node_home_derp(node);
    }

    // Tailscale's map session treats a non-empty Peers field as a complete
    // replacement and ignores every delta field in that same response.
    let full_peers = raw.peers.filter(|peers| !peers.is_empty());
    if let Some(peers) = full_peers {
        candidate.peers = collect_peers(peers)?;
    } else {
        apply_peer_deltas(
            &mut candidate.peers,
            raw.peers_removed,
            raw.peers_changed,
            raw.peers_changed_patch,
        )?;
    }

    if let Some(derp_map) = raw.derp_map.as_ref() {
        candidate.derp = select_derp(Some(derp_map), candidate.home_derp_region)?
            .ok_or(MapError::MissingDerp)?;
    } else if candidate.home_derp_region != 0
        && candidate.home_derp_region != previous_home_derp
        && candidate.derp.region_id != candidate.home_derp_region
    {
        // Only the selected relay is retained. If control changes HomeDERP
        // without supplying a DERP map, reconnect for a complete map instead
        // of silently using a relay that is no longer authoritative.
        return Err(MapError::MissingDerp);
    }

    if candidate == *current {
        return Ok(MapEvent::KeepAlive { ping_url });
    }

    *current = candidate;
    Ok(MapEvent::Changed { ping_url })
}

fn apply_peer_deltas(
    peers: &mut Vec<Peer, MAX_PEERS>,
    removed: Vec<u64, MAX_PEERS>,
    changed: Option<Vec<RawPeer<'_>, MAX_PEERS>>,
    patches: Vec<RawPeerChange<'_>, MAX_PEERS>,
) -> Result<(), MapError> {
    // Match upstream order: removals, full changed nodes, then lightweight
    // patches. Nodes referenced only by an unknown patch are ignored.
    for removed in removed {
        if let Some(index) = peers.iter().position(|peer| peer.id == removed) {
            peers.remove(index);
        }
    }

    for raw_peer in changed.unwrap_or_default() {
        let id = raw_peer.id;
        let existing = peers.iter().position(|peer| peer.id == id);
        match parse_peer(raw_peer)? {
            Some(peer) => {
                if let Some(index) = existing {
                    peers[index] = peer;
                } else {
                    peers.push(peer).map_err(|_| MapError::Json)?;
                }
            }
            None => {
                if let Some(index) = existing {
                    peers.remove(index);
                }
            }
        }
    }

    for patch in patches {
        if patch.node_id == 0 {
            return Err(MapError::InvalidNodeId);
        }
        let Some(index) = peers.iter().position(|peer| peer.id == patch.node_id) else {
            continue;
        };
        if let Some(key) = patch.key {
            peers[index].key = NodePublicKey::parse(key).map_err(|_| MapError::Key)?;
        }
        if let Some(disco_key) = patch.disco_key {
            peers[index].disco_key = if disco_key.is_empty() {
                None
            } else {
                Some(DiscoPublicKey::parse(disco_key).map_err(|_| MapError::Key)?)
            };
        }
    }
    Ok(())
}

fn decode_raw_map(json: &[u8]) -> Result<RawMap<'_>, MapError> {
    let (raw, used) =
        serde_json_core::from_slice::<RawMap<'_>>(json).map_err(classify_json_error)?;
    if !json[used..].iter().all(u8::is_ascii_whitespace) {
        return Err(MapError::Json);
    }
    Ok(raw)
}

fn classify_json_error(error: serde_json_core::de::Error) -> MapError {
    use serde_json_core::de::Error;

    match error {
        Error::CustomError => MapError::Capacity,
        Error::InvalidType => MapError::JsonType,
        Error::EofWhileParsingList
        | Error::EofWhileParsingObject
        | Error::EofWhileParsingString
        | Error::EofWhileParsingNumber
        | Error::EofWhileParsingValue => MapError::JsonTruncated,
        _ => MapError::Json,
    }
}

fn collect_peers(raw_peers: Vec<RawPeer<'_>, MAX_PEERS>) -> Result<Vec<Peer, MAX_PEERS>, MapError> {
    let mut peers = Vec::new();
    for raw_peer in raw_peers {
        if let Some(peer) = parse_peer(raw_peer)? {
            peers.push(peer).map_err(|_| MapError::Json)?;
        }
    }
    Ok(peers)
}

fn parse_peer(raw_peer: RawPeer<'_>) -> Result<Option<Peer>, MapError> {
    if raw_peer.id == 0 {
        return Err(MapError::InvalidNodeId);
    }
    let key = NodePublicKey::parse(raw_peer.key).map_err(|_| MapError::Key)?;
    let disco_key = if raw_peer.disco_key.is_empty() {
        None
    } else {
        Some(DiscoPublicKey::parse(raw_peer.disco_key).map_err(|_| MapError::Key)?)
    };
    let mut addresses = Vec::new();
    for address in raw_peer.addresses {
        if let Ok(address) = parse_prefix(address) {
            addresses.push(address).map_err(|_| MapError::Address)?;
        }
    }
    if addresses.is_empty() {
        return Ok(None);
    }
    Ok(Some(Peer {
        id: raw_peer.id,
        stable_id: copy_string(raw_peer.stable_id)?,
        key,
        disco_key,
        addresses,
    }))
}

fn parse_ping_url(
    ping_request: Option<&RawPingRequest<'_>>,
) -> Result<Option<String<MAX_PING_URL_LEN>>, MapError> {
    ping_request
        .filter(|request| !request.url.is_empty())
        .map(|request| copy_string(request.url))
        .transpose()
}

fn node_home_derp(node: &RawNode<'_>) -> u16 {
    if node.home_derp != 0 {
        return node.home_derp;
    }
    let Some((address, port)) = node.legacy_derp.rsplit_once(':') else {
        return 0;
    };
    if address != "127.3.3.40" {
        return 0;
    }
    port.parse().unwrap_or(0)
}

fn select_derp(
    derp_map: Option<&RawDerpMap<'_>>,
    home_region: u16,
) -> Result<Option<DerpNode>, MapError> {
    let Some(derp_map) = derp_map else {
        return Ok(None);
    };

    if home_region != 0 {
        for region in &derp_map.regions.0 {
            if region.region_id == home_region {
                if let Some(node) = &region.nodes.0 {
                    if let Some(node) = parse_derp_node(region.region_id, node)? {
                        return Ok(Some(node));
                    }
                }
            }
        }
    }

    for region in &derp_map.regions.0 {
        if let Some(node) = &region.nodes.0 {
            if let Some(node) = parse_derp_node(region.region_id, node)? {
                return Ok(Some(node));
            }
        }
    }
    Ok(None)
}

fn parse_derp_node(
    fallback_region: u16,
    node: &RawDerpNode<'_>,
) -> Result<Option<DerpNode>, MapError> {
    if !potentially_usable_derp_node(node) {
        return Ok(None);
    }
    Ok(Some(DerpNode {
        region_id: if node.region_id == 0 {
            fallback_region
        } else {
            node.region_id
        },
        hostname: copy_string(node.hostname)?,
        ipv4: if node.ipv4.is_empty() {
            None
        } else {
            Some(node.ipv4.parse().map_err(|_| MapError::Address)?)
        },
        port: if node.derp_port == 0 {
            443
        } else {
            node.derp_port as u16
        },
    }))
}

fn potentially_usable_derp_node(node: &RawDerpNode<'_>) -> bool {
    !node.stun_only
        && !node.insecure_for_tests
        && !node.force_http
        && !node.hostname.is_empty()
        && node.derp_port >= 0
        && node.derp_port <= i32::from(u16::MAX)
}

fn parse_packet_filter(
    raw_rules: Vec<RawFilterRule<'_>, MAX_FILTER_RULES>,
) -> Result<PacketFilter, MapError> {
    let mut rules = Vec::new();
    for raw in raw_rules {
        let mut sources = Vec::new();
        for source in raw.source_ips.0 {
            if let Some(range) = parse_ipv4_range(source)? {
                sources.push(range).map_err(|_| MapError::Json)?;
            }
        }

        let mut destinations = Vec::new();
        for destination in raw.destination_ports {
            if destination.ports.first > destination.ports.last {
                return Err(MapError::Address);
            }
            if destination.ip.starts_with("cap:") {
                // Upstream rejects capabilities in DstPorts rather than
                // interpreting them as an address selector.
                return Err(MapError::Address);
            }
            if let Some(addresses) = parse_ipv4_range(destination.ip)? {
                destinations
                    .push(FilterDestination {
                        addresses,
                        first_port: destination.ports.first,
                        last_port: destination.ports.last,
                    })
                    .map_err(|_| MapError::Json)?;
            }
        }

        let default_protocols = raw.ip_protocols.is_empty();
        let mut protocols = Vec::new();
        for protocol in raw.ip_protocols {
            if let Ok(protocol) = u8::try_from(protocol) {
                protocols.push(protocol).map_err(|_| MapError::Json)?;
            }
        }
        rules
            .push(FilterRule {
                sources,
                destinations,
                protocols,
                default_protocols,
            })
            .map_err(|_| MapError::Json)?;
    }
    Ok(PacketFilter { rules })
}

fn parse_ipv4_range(value: &str) -> Result<Option<Ipv4Range>, MapError> {
    if value == "*" {
        return Ok(Some(Ipv4Range {
            first: 0,
            last: u32::MAX,
        }));
    }
    // Capability sources require node-capability state that this bounded
    // client does not claim. IPv6 entries cannot match its IPv4-only path.
    if value.starts_with("cap:") || value.contains(':') {
        return Ok(None);
    }
    if let Some((first, last)) = value.split_once('-') {
        if last.contains('-') {
            return Err(MapError::Address);
        }
        let first = u32::from(first.parse::<Ipv4Addr>().map_err(|_| MapError::Address)?);
        let last = u32::from(last.parse::<Ipv4Addr>().map_err(|_| MapError::Address)?);
        if first > last {
            return Err(MapError::Address);
        }
        return Ok(Some(Ipv4Range { first, last }));
    }
    if let Some((address, prefix)) = value.split_once('/') {
        let address = u32::from(address.parse::<Ipv4Addr>().map_err(|_| MapError::Address)?);
        let prefix = prefix.parse::<u8>().map_err(|_| MapError::Address)?;
        if prefix > 32 {
            return Err(MapError::Address);
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        if address & mask != address {
            return Err(MapError::Address);
        }
        return Ok(Some(Ipv4Range {
            first: address,
            last: address | !mask,
        }));
    }
    let address = u32::from(value.parse::<Ipv4Addr>().map_err(|_| MapError::Address)?);
    Ok(Some(Ipv4Range {
        first: address,
        last: address,
    }))
}

fn parse_prefix(value: &str) -> Result<Ipv4Addr, MapError> {
    let (address, prefix) = value.split_once('/').ok_or(MapError::Address)?;
    if prefix != "32" {
        return Err(MapError::Address);
    }
    let address: Ipv4Addr = address.parse().map_err(|_| MapError::Address)?;
    if !is_tailnet_ipv4(address) {
        return Err(MapError::Address);
    }
    Ok(address)
}

fn copy_string<const N: usize>(value: &str) -> Result<String<N>, MapError> {
    String::try_from(value).map_err(|_| MapError::StringTooLong)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawControlKeys<'a> {
    #[serde(rename = "publicKey", borrow)]
    public_key: &'a str,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct RawRegistration<'a> {
    machine_authorized: bool,
    node_key_expired: bool,
    #[serde(rename = "AuthURL", borrow)]
    auth_url: &'a str,
    #[serde(borrow)]
    error: &'a str,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawMap<'a> {
    #[serde(rename = "KeepAlive")]
    keep_alive: bool,
    #[serde(rename = "PingRequest", borrow)]
    ping_request: Option<RawPingRequest<'a>>,
    #[serde(rename = "Node", borrow)]
    node: Option<RawNode<'a>>,
    #[serde(rename = "Peers", borrow)]
    peers: Option<Vec<RawPeer<'a>, MAX_PEERS>>,
    #[serde(rename = "PeersChanged", borrow)]
    peers_changed: Option<Vec<RawPeer<'a>, MAX_PEERS>>,
    #[serde(rename = "PeersRemoved")]
    peers_removed: Vec<u64, MAX_PEERS>,
    #[serde(rename = "PeersChangedPatch", borrow)]
    peers_changed_patch: Vec<RawPeerChange<'a>, MAX_PEERS>,
    #[serde(rename = "DERPMap", borrow)]
    derp_map: Option<RawDerpMap<'a>>,
    #[serde(rename = "PacketFilter", borrow)]
    packet_filter: Option<Vec<RawFilterRule<'a>, MAX_FILTER_RULES>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawFilterRule<'a> {
    #[serde(rename = "SrcIPs", borrow)]
    source_ips: RawFilterSources<'a>,
    #[serde(rename = "DstPorts", borrow)]
    destination_ports: Vec<RawNetPortRange<'a>, MAX_FILTER_DESTINATIONS>,
    #[serde(rename = "IPProto")]
    ip_protocols: Vec<i16, MAX_FILTER_PROTOCOLS>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawNetPortRange<'a> {
    #[serde(rename = "IP", borrow)]
    ip: &'a str,
    #[serde(rename = "Ports")]
    ports: RawPortRange,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPortRange {
    #[serde(rename = "First")]
    first: u16,
    #[serde(rename = "Last")]
    last: u16,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPingRequest<'a> {
    #[serde(rename = "URL", borrow)]
    url: &'a str,
}

#[derive(Default)]
struct RawFilterSources<'a>(Vec<&'a str, MAX_FILTER_SOURCES>);

impl<'de: 'a, 'a> Deserialize<'de> for RawFilterSources<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SourcesVisitor<'a>(core::marker::PhantomData<&'a ()>);

        impl<'de: 'a, 'a> Visitor<'de> for SourcesVisitor<'a> {
            type Value = RawFilterSources<'a>;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str("a bounded IPv4 packet-filter source list")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut sources = Vec::new();
                while let Some(source) = sequence.next_element::<&'de str>()? {
                    // Capability sources require state this IPv4-only client
                    // does not claim, and IPv6 can never match its data path.
                    // Discard both while streaming so they do not consume the
                    // bounded storage reserved for enforceable IPv4 ranges.
                    if source.starts_with("cap:") || source.contains(':') {
                        continue;
                    }
                    sources
                        .push(source)
                        .map_err(|_| A::Error::custom("too many IPv4 filter sources"))?;
                }
                Ok(RawFilterSources(sources))
            }
        }

        deserializer.deserialize_seq(SourcesVisitor(core::marker::PhantomData))
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawNode<'a> {
    #[serde(rename = "Addresses", borrow)]
    addresses: Vec<&'a str, MAX_PEER_ADDRESSES>,
    #[serde(rename = "HomeDERP")]
    home_derp: u16,
    #[serde(rename = "DERP", borrow)]
    legacy_derp: &'a str,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPeer<'a> {
    #[serde(rename = "ID")]
    id: u64,
    #[serde(rename = "StableID", borrow)]
    stable_id: &'a str,
    #[serde(rename = "Key", borrow)]
    key: &'a str,
    #[serde(rename = "DiscoKey", borrow)]
    disco_key: &'a str,
    #[serde(rename = "Addresses", borrow)]
    addresses: Vec<&'a str, MAX_PEER_ADDRESSES>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPeerChange<'a> {
    #[serde(rename = "NodeID")]
    node_id: u64,
    #[serde(rename = "Key", borrow)]
    key: Option<&'a str>,
    #[serde(rename = "DiscoKey", borrow)]
    disco_key: Option<&'a str>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDerpMap<'a> {
    #[serde(rename = "Regions", borrow)]
    regions: RawDerpRegions<'a>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDerpRegion<'a> {
    #[serde(rename = "RegionID")]
    region_id: u16,
    #[serde(rename = "Nodes", borrow)]
    nodes: FirstUsableDerpNode<'a>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDerpNode<'a> {
    #[serde(rename = "RegionID")]
    region_id: u16,
    #[serde(rename = "HostName", borrow)]
    hostname: &'a str,
    #[serde(rename = "IPv4", borrow)]
    ipv4: &'a str,
    #[serde(rename = "DERPPort")]
    derp_port: i32,
    #[serde(rename = "STUNOnly")]
    stun_only: bool,
    #[serde(rename = "InsecureForTests")]
    insecure_for_tests: bool,
    #[serde(rename = "ForceHTTP")]
    force_http: bool,
}

#[derive(Default)]
struct RawDerpRegions<'a>(Vec<RawDerpRegion<'a>, MAX_DERP_REGIONS>);

impl<'de: 'a, 'a> Deserialize<'de> for RawDerpRegions<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RegionsVisitor<'a>(core::marker::PhantomData<&'a ()>);

        impl<'de: 'a, 'a> Visitor<'de> for RegionsVisitor<'a> {
            type Value = RawDerpRegions<'a>;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str("a bounded DERP region map")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut regions = Vec::new();
                while map.next_key::<IgnoredAny>()?.is_some() {
                    let region = map.next_value::<RawDerpRegion<'a>>()?;
                    regions
                        .push(region)
                        .map_err(|_| A::Error::custom("too many DERP regions"))?;
                }
                Ok(RawDerpRegions(regions))
            }
        }

        deserializer.deserialize_map(RegionsVisitor(core::marker::PhantomData))
    }
}

#[derive(Default)]
struct FirstUsableDerpNode<'a>(Option<RawDerpNode<'a>>);

impl<'de: 'a, 'a> Deserialize<'de> for FirstUsableDerpNode<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NodesVisitor<'a>(core::marker::PhantomData<&'a ()>);

        impl<'de: 'a, 'a> Visitor<'de> for NodesVisitor<'a> {
            type Value = FirstUsableDerpNode<'a>;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str("a DERP node list")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut selected = None;
                let mut count = 0usize;
                while let Some(node) = sequence.next_element::<RawDerpNode<'a>>()? {
                    count += 1;
                    if count > MAX_DERP_NODES_PER_REGION {
                        return Err(A::Error::custom("too many DERP nodes in region"));
                    }
                    if selected.is_none() && potentially_usable_derp_node(&node) {
                        selected = Some(node);
                    }
                }
                Ok(FirstUsableDerpNode(selected))
            }
        }

        deserializer.deserialize_seq(NodesVisitor(core::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_A: &str = "nodekey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const NODE_B: &str = "nodekey:202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    const DISCO_A: &str =
        "discokey:404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";

    #[test]
    fn parses_key_and_registration() {
        let key = parse_control_key(
            br#"{"legacyPublicKey":"mkey:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","publicKey":"mkey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}"#,
        )
        .unwrap();
        assert_eq!(key.as_bytes()[0], 0);
        assert_eq!(key.as_bytes()[31], 31);

        let registration = parse_registration_response(
            br#"{"MachineAuthorized":true,"NodeKeyExpired":false,"AuthURL":"","Error":"","User":{"ID":1}}"#,
        )
        .unwrap();
        assert!(registration.machine_authorized);
        assert!(registration.auth_url.is_empty());
    }

    #[test]
    fn parses_relevant_full_map() {
        let mut json: String<2048> = String::new();
        use core::fmt::Write;
        write!(
            json,
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"],\"HomeDERP\":2}},\"Peers\":[{{\"ID\":7,\"Key\":\"{NODE_A}\",\"Addresses\":[\"100.100.2.3/32\"]}}],\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"RegionID\":1,\"HostName\":\"derp1.example\",\"IPv4\":\"192.0.2.10\"}}]}},\"2\":{{\"RegionID\":2,\"Nodes\":[{{\"RegionID\":2,\"HostName\":\"derp2.example\",\"IPv4\":\"192.0.2.20\"}}]}}}}}}}}"
        )
        .unwrap();
        let map = parse_map_response(json.as_bytes()).unwrap();
        assert_eq!(map.local_ipv4, Some(Ipv4Addr::new(100, 64, 1, 2)));
        assert_eq!(map.peers.len(), 1);
        assert_eq!(
            map.peer_for(Ipv4Addr::new(100, 100, 2, 3)).unwrap().key,
            NodePublicKey::parse(NODE_A).unwrap()
        );
        assert_eq!(map.derp.hostname.as_str(), "derp2.example");
        assert_eq!(map.home_derp_region(), 2);
        assert_eq!(map.derp.port, 443);
    }

    #[test]
    fn applies_upstream_peer_delta_order_atomically() {
        let mut initial: String<2048> = String::new();
        use core::fmt::Write;
        write!(
            initial,
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"],\"HomeDERP\":1}},\"Peers\":[{{\"ID\":1,\"Key\":\"{NODE_A}\",\"Addresses\":[\"100.100.2.3/32\"]}}],\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"HostName\":\"derp1.example\"}}]}}}}}}}}"
        )
        .unwrap();
        let mut map = parse_map_response(initial.as_bytes()).unwrap();

        let mut changed: String<1024> = String::new();
        write!(
            changed,
            "{{\"PeersRemoved\":[1],\"PeersChanged\":[{{\"ID\":2,\"Key\":\"{NODE_A}\",\"Addresses\":[\"100.100.2.4/32\"]}}],\"PeersChangedPatch\":[{{\"NodeID\":2,\"Key\":\"{NODE_B}\"}}]}}"
        )
        .unwrap();
        assert_eq!(
            apply_map_response(&mut map, changed.as_bytes()).unwrap(),
            MapEvent::Changed { ping_url: None }
        );
        assert_eq!(map.peers.len(), 1);
        assert_eq!(map.peers[0].id, 2);
        assert_eq!(map.peers[0].key, NodePublicKey::parse(NODE_B).unwrap());

        let before = map.clone();
        assert_eq!(
            apply_map_response(
                &mut map,
                br#"{"PeersChanged":[{"ID":3,"Key":"bad","Addresses":["100.64.0.3/32"]}]}"#,
            ),
            Err(MapError::Key)
        );
        assert_eq!(map, before);
    }

    #[test]
    fn keepalive_ignores_other_fields_and_surfaces_ping() {
        let mut initial: String<1024> = String::new();
        use core::fmt::Write;
        write!(
            initial,
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"],\"HomeDERP\":1}},\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"HostName\":\"derp1.example\"}}]}}}}}}}}"
        )
        .unwrap();
        let mut map = parse_map_response(initial.as_bytes()).unwrap();
        let before = map.clone();
        let event = apply_map_response(
            &mut map,
            br#"{"KeepAlive":true,"PeersRemoved":[1],"PingRequest":{"URL":"https://controlplane.tailscale.com/ping/test"}}"#,
        )
        .unwrap();
        match event {
            MapEvent::KeepAlive {
                ping_url: Some(url),
            } => assert_eq!(url.as_str(), "https://controlplane.tailscale.com/ping/test"),
            _ => panic!("unexpected map event"),
        }
        assert_eq!(map, before);
    }

    #[test]
    fn ignored_metadata_update_is_not_a_routing_change() {
        let mut initial: String<1024> = String::new();
        use core::fmt::Write;
        write!(
            initial,
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"],\"HomeDERP\":1}},\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"HostName\":\"derp1.example\"}}]}}}}}}}}"
        )
        .unwrap();
        let mut map = parse_map_response(initial.as_bytes()).unwrap();
        let before = map.clone();

        assert_eq!(
            apply_map_response(
                &mut map,
                br#"{"PeersChangedPatch":[{"NodeID":99,"Endpoints":["192.0.2.1:41641"],"Online":true}]}"#,
            )
            .unwrap(),
            MapEvent::KeepAlive { ping_url: None }
        );
        assert_eq!(map, before);
    }

    #[test]
    fn full_peers_preclude_delta_fields() {
        let mut initial: String<1024> = String::new();
        use core::fmt::Write;
        write!(
            initial,
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"]}},\"Peers\":[{{\"ID\":1,\"Key\":\"{NODE_A}\",\"Addresses\":[\"100.100.2.3/32\"]}}],\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"HostName\":\"derp1.example\"}}]}}}}}}}}"
        )
        .unwrap();
        let mut map = parse_map_response(initial.as_bytes()).unwrap();
        let mut response: String<1024> = String::new();
        write!(
            response,
            "{{\"Peers\":[{{\"ID\":2,\"Key\":\"{NODE_B}\",\"Addresses\":[\"100.100.2.4/32\"]}}],\"PeersRemoved\":[2]}}"
        )
        .unwrap();
        apply_map_response(&mut map, response.as_bytes()).unwrap();
        assert_eq!(map.peers.len(), 1);
        assert_eq!(map.peers[0].id, 2);
    }

    #[test]
    fn packet_filter_uses_dynamic_map_addresses_and_updates_atomically() {
        let mut initial: String<2048> = String::new();
        use core::fmt::Write;
        write!(
            initial,
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"]}},\"Peers\":[{{\"ID\":1,\"StableID\":\"n123\",\"Key\":\"{NODE_A}\",\"DiscoKey\":\"{DISCO_A}\",\"Addresses\":[\"100.100.2.3/32\"]}}],\"PacketFilter\":[{{\"SrcIPs\":[\"100.100.2.0/24\"],\"DstPorts\":[{{\"IP\":\"100.64.1.2/32\",\"Ports\":{{\"First\":0,\"Last\":65535}}}}],\"IPProto\":[1]}}],\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"HostName\":\"derp1.example\"}}]}}}}}}}}"
        )
        .unwrap();
        let mut map = parse_map_response(initial.as_bytes()).unwrap();
        assert_eq!(map.peers[0].stable_id.as_str(), "n123");
        assert_eq!(
            map.peers[0].disco_key,
            Some(DiscoPublicKey::parse(DISCO_A).unwrap())
        );
        assert!(map.packet_filter.allows(
            Ipv4Addr::new(100, 100, 2, 3),
            Ipv4Addr::new(100, 64, 1, 2),
            1,
            0
        ));
        assert!(!map.packet_filter.allows(
            Ipv4Addr::new(100, 100, 2, 3),
            Ipv4Addr::new(100, 64, 1, 2),
            17,
            7
        ));

        apply_map_response(&mut map, br#"{"PacketFilter":[]}"#).unwrap();
        assert!(!map.packet_filter.allows(
            Ipv4Addr::new(100, 100, 2, 3),
            Ipv4Addr::new(100, 64, 1, 2),
            1,
            0
        ));

        let before = map.clone();
        assert_eq!(
            apply_map_response(
                &mut map,
                br#"{"PacketFilter":[{"SrcIPs":["100.100.2.1/24"]}]}"#,
            ),
            Err(MapError::Address)
        );
        assert_eq!(map, before);
    }

    #[test]
    fn ipv6_filter_sources_do_not_consume_ipv4_capacity() {
        use core::fmt::Write;

        let mut json: String<4096> = String::new();
        json.push_str(r#"{"Node":{"Addresses":["100.64.1.2/32"]},"PacketFilter":[{"SrcIPs":["#)
            .unwrap();
        for index in 0..12 {
            if index != 0 {
                json.push(',').unwrap();
            }
            write!(json, "\"fd7a:115c:a1e0::{index}/128\"").unwrap();
        }
        for index in 0..12 {
            json.push(',').unwrap();
            write!(json, "\"100.64.{index}.0/24\"").unwrap();
        }
        json.push_str(
            r#"],"DstPorts":[{"IP":"100.64.1.2/32","Ports":{"First":80,"Last":80}}],"IPProto":[6]}],"DERPMap":{"Regions":{"1":{"RegionID":1,"Nodes":[{"HostName":"derp1.example"}]}}}}"#,
        )
        .unwrap();

        let map = parse_map_response(json.as_bytes()).unwrap();
        assert!(map.packet_filter.allows(
            Ipv4Addr::new(100, 64, 11, 42),
            Ipv4Addr::new(100, 64, 1, 2),
            6,
            80
        ));
        assert!(!map.packet_filter.allows(
            Ipv4Addr::new(100, 80, 0, 1),
            Ipv4Addr::new(100, 64, 1, 2),
            6,
            80
        ));
    }
}
