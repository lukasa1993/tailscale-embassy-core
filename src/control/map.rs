//! Bounded control JSON types.

use core::net::Ipv4Addr;

use heapless::{String, Vec, index_map::FnvIndexMap};
use serde::Deserialize;

use crate::packet::is_tailnet_ipv4;
use crate::{MachinePublicKey, NodePublicKey};

/// Maximum peer records retained from a control map.
pub const MAX_PEERS: usize = 16;
/// Maximum Tailscale addresses retained per peer.
pub const MAX_PEER_ADDRESSES: usize = 4;
/// Maximum public DERP regions accepted in a response.
pub const MAX_DERP_REGIONS: usize = 32;
/// Maximum DERP nodes accepted in one region.
pub const MAX_DERP_NODES_PER_REGION: usize = 6;

/// Control JSON or capacity failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    /// JSON was malformed or contained a collection above a fixed capacity.
    Json,
    /// A key used the wrong prefix, length, or hexadecimal encoding.
    Key,
    /// An address or prefix was malformed or outside `100.64.0.0/10`.
    Address,
    /// A retained string exceeded its fixed capacity.
    StringTooLong,
    /// No usable public DERP node was present.
    MissingDerp,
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
    /// Peer's WireGuard/DERP node public key.
    pub key: NodePublicKey,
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

/// Bounded subset of a control-plane map response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlMap {
    /// Local node's primary Tailscale IPv4 address.
    pub local_ipv4: Option<Ipv4Addr>,
    /// Peer node keys and Tailscale IPv4 addresses.
    pub peers: Vec<Peer, MAX_PEERS>,
    /// First usable public DERP server.
    pub derp: DerpNode,
}

impl ControlMap {
    /// Find the peer owning a fixed Tailscale address.
    pub fn peer_for(&self, address: Ipv4Addr) -> Option<&Peer> {
        self.peers
            .iter()
            .find(|peer| peer.addresses.contains(&address))
    }
}

/// Parse the authenticated `/key` response.
pub fn parse_control_key(json: &[u8]) -> Result<MachinePublicKey, MapError> {
    let (raw, used) =
        serde_json_core::from_slice::<RawControlKeys<'_>>(json).map_err(|_| MapError::Json)?;
    if !json[used..].iter().all(u8::is_ascii_whitespace) {
        return Err(MapError::Json);
    }
    MachinePublicKey::parse(raw.public_key).map_err(|_| MapError::Key)
}

/// Parse the bounded result of `/machine/register`.
pub fn parse_registration_response(json: &[u8]) -> Result<Registration, MapError> {
    let (raw, used) =
        serde_json_core::from_slice::<RawRegistration<'_>>(json).map_err(|_| MapError::Json)?;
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
    let (raw, used) =
        serde_json_core::from_slice::<RawMap<'_>>(json).map_err(|_| MapError::Json)?;
    if !json[used..].iter().all(u8::is_ascii_whitespace) {
        return Err(MapError::Json);
    }

    let local_ipv4 = raw.node.as_ref().and_then(|node| {
        node.addresses
            .iter()
            .find_map(|address| parse_prefix(address).ok())
    });

    let source_peers = raw.peers.or(raw.peers_changed).unwrap_or_default();
    let mut peers = Vec::new();
    for raw_peer in source_peers {
        let key = NodePublicKey::parse(raw_peer.key).map_err(|_| MapError::Key)?;
        let mut addresses = Vec::new();
        for address in raw_peer.addresses {
            if let Ok(address) = parse_prefix(address) {
                addresses.push(address).map_err(|_| MapError::Address)?;
            }
        }
        if !addresses.is_empty() {
            peers
                .push(Peer { key, addresses })
                .map_err(|_| MapError::Json)?;
        }
    }

    let mut selected_derp = None;
    if let Some(derp_map) = raw.derp_map {
        'regions: for (_, region) in derp_map.regions {
            for node in region.nodes {
                if node.stun_only || node.hostname.is_empty() {
                    continue;
                }
                let hostname = copy_string(node.hostname)?;
                let ipv4 = if node.ipv4.is_empty() {
                    None
                } else {
                    Some(node.ipv4.parse().map_err(|_| MapError::Address)?)
                };
                selected_derp = Some(DerpNode {
                    region_id: if node.region_id == 0 {
                        region.region_id
                    } else {
                        node.region_id
                    },
                    hostname,
                    ipv4,
                    port: if node.derp_port == 0 {
                        443
                    } else {
                        node.derp_port
                    },
                });
                break 'regions;
            }
        }
    }

    Ok(ControlMap {
        local_ipv4,
        peers,
        derp: selected_derp.ok_or(MapError::MissingDerp)?,
    })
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
    #[serde(rename = "Node", borrow)]
    node: Option<RawNode<'a>>,
    #[serde(rename = "Peers", borrow)]
    peers: Option<Vec<RawPeer<'a>, MAX_PEERS>>,
    #[serde(rename = "PeersChanged", borrow)]
    peers_changed: Option<Vec<RawPeer<'a>, MAX_PEERS>>,
    #[serde(rename = "DERPMap", borrow)]
    derp_map: Option<RawDerpMap<'a>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawNode<'a> {
    #[serde(rename = "Addresses", borrow)]
    addresses: Vec<&'a str, MAX_PEER_ADDRESSES>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPeer<'a> {
    #[serde(rename = "Key", borrow)]
    key: &'a str,
    #[serde(rename = "Addresses", borrow)]
    addresses: Vec<&'a str, MAX_PEER_ADDRESSES>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDerpMap<'a> {
    #[serde(rename = "Regions", borrow)]
    regions: FnvIndexMap<String<4>, RawDerpRegion<'a>, MAX_DERP_REGIONS>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDerpRegion<'a> {
    #[serde(rename = "RegionID")]
    region_id: u16,
    #[serde(rename = "Nodes", borrow)]
    nodes: Vec<RawDerpNode<'a>, MAX_DERP_NODES_PER_REGION>,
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
    derp_port: u16,
    #[serde(rename = "STUNOnly")]
    stun_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_A: &str = "nodekey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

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
            "{{\"Node\":{{\"Addresses\":[\"100.64.1.2/32\"]}},\"Peers\":[{{\"Key\":\"{NODE_A}\",\"Addresses\":[\"100.100.2.3/32\"]}}],\"DERPMap\":{{\"Regions\":{{\"1\":{{\"RegionID\":1,\"Nodes\":[{{\"RegionID\":1,\"HostName\":\"derp1.example\",\"IPv4\":\"192.0.2.10\"}}]}}}}}}}}"
        )
        .unwrap();
        let map = parse_map_response(json.as_bytes()).unwrap();
        assert_eq!(map.local_ipv4, Some(Ipv4Addr::new(100, 64, 1, 2)));
        assert_eq!(map.peers.len(), 1);
        assert_eq!(
            map.peer_for(Ipv4Addr::new(100, 100, 2, 3)).unwrap().key,
            NodePublicKey::parse(NODE_A).unwrap()
        );
        assert_eq!(map.derp.hostname.as_str(), "derp1.example");
        assert_eq!(map.derp.port, 443);
    }
}
