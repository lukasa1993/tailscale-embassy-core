//! Strict, allocation-free IPv4 packet validation and UDP construction.

use core::net::Ipv4Addr;

/// IPv4 header length emitted by this crate.
pub const IPV4_HEADER_LEN: usize = 20;
/// UDP header length.
pub const UDP_HEADER_LEN: usize = 8;
/// ICMPv4 echo header length.
pub const ICMP_ECHO_HEADER_LEN: usize = 8;
/// Combined IPv4 and UDP overhead.
pub const IPV4_UDP_OVERHEAD: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN;
/// ICMPv4 protocol number.
pub const IP_PROTOCOL_ICMP: u8 = 1;
/// TCP protocol number.
pub const IP_PROTOCOL_TCP: u8 = 6;
/// UDP protocol number.
pub const IP_PROTOCOL_UDP: u8 = 17;

/// Packet construction or validation error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    /// A buffer is too small or a wire length is inconsistent.
    Length,
    /// Only IPv4 without options is supported.
    UnsupportedIpHeader,
    /// Fragmented IPv4 packets are outside this client's scope.
    Fragmented,
    /// The packet is not UDP.
    NotUdp,
    /// The packet is not ICMPv4.
    NotIcmp,
    /// The ICMPv4 message is not an echo request.
    UnsupportedIcmp,
    /// The inner IPv4 protocol is outside the supported ICMP/TCP/UDP subset.
    UnsupportedProtocol,
    /// An IPv4 or UDP checksum failed validation.
    Checksum,
    /// A source/destination address is not in Tailscale's CGNAT range.
    NotTailnetIpv4,
}

/// A validated borrowed IPv4 packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Packet<'a> {
    /// IPv4 source.
    pub source: Ipv4Addr,
    /// IPv4 destination.
    pub destination: Ipv4Addr,
    /// IP protocol number.
    pub protocol: u8,
    /// Source port for TCP/UDP, otherwise zero.
    pub source_port: u16,
    /// Destination port for TCP/UDP, otherwise zero.
    pub destination_port: u16,
    /// Exact IPv4 datagram, without WireGuard padding.
    pub bytes: &'a [u8],
}

/// A parsed borrowed UDP datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpPacket<'a> {
    /// IPv4 source.
    pub source: Ipv4Addr,
    /// IPv4 destination.
    pub destination: Ipv4Addr,
    /// UDP source port.
    pub source_port: u16,
    /// UDP destination port.
    pub destination_port: u16,
    /// UDP payload.
    pub payload: &'a [u8],
}

/// A validated, borrowed ICMPv4 echo request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpEchoRequest<'a> {
    /// IPv4 source.
    pub source: Ipv4Addr,
    /// IPv4 destination.
    pub destination: Ipv4Addr,
    /// Echo identifier.
    pub identifier: u16,
    /// Echo sequence number.
    pub sequence: u16,
    /// Echo payload.
    pub payload: &'a [u8],
}

/// Return whether an address is within `100.64.0.0/10`.
pub const fn is_tailnet_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 0x40
}

/// Build one IPv4 UDP packet in caller-owned storage.
pub fn encode_udp_ipv4<'a>(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8], PacketError> {
    if !is_tailnet_ipv4(source) || !is_tailnet_ipv4(destination) {
        return Err(PacketError::NotTailnetIpv4);
    }
    let (total_len, total_u16, udp_len) = udp_packet_lengths(payload.len(), out.len())?;

    let packet = &mut out[..total_len];
    initialize_ipv4_packet(packet, source, destination, IP_PROTOCOL_UDP, total_u16);

    let udp = &mut packet[IPV4_HEADER_LEN..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let udp_checksum = udp_checksum(source, destination, udp);
    // RFC 768 transmits an all-zero computed checksum as all ones.
    let udp_checksum = if udp_checksum == 0 {
        0xffff
    } else {
        udp_checksum
    };
    udp[6..8].copy_from_slice(&udp_checksum.to_be_bytes());

    Ok(packet)
}

fn udp_packet_lengths(
    payload_len: usize,
    output_len: usize,
) -> Result<(usize, u16, u16), PacketError> {
    let total_len = IPV4_UDP_OVERHEAD
        .checked_add(payload_len)
        .ok_or(PacketError::Length)?;
    let total_u16 = u16::try_from(total_len).map_err(|_| PacketError::Length)?;
    let udp_len = u16::try_from(UDP_HEADER_LEN + payload_len).map_err(|_| PacketError::Length)?;
    if output_len < total_len {
        return Err(PacketError::Length);
    }
    Ok((total_len, total_u16, udp_len))
}

/// Parse one raw IPv4 packet and validate its supported transport checksum.
///
/// IPv4 options and fragments are rejected. TCP, UDP, and ICMPv4 are accepted;
/// all other protocols fail closed before reaching the tailnet stack.
pub fn parse_ipv4(packet: &[u8]) -> Result<Ipv4Packet<'_>, PacketError> {
    let total_len = ipv4_total_len(packet)?;
    validate_ipv4_integrity(packet)?;
    let (source, destination) = tailnet_endpoints(packet)?;

    let bytes = &packet[..total_len];
    let transport = &bytes[IPV4_HEADER_LEN..];
    let protocol = packet[9];
    let (source_port, destination_port) =
        validate_transport(protocol, source, destination, transport)?;

    Ok(Ipv4Packet {
        source,
        destination,
        protocol,
        source_port,
        destination_port,
        bytes,
    })
}

fn ipv4_total_len(packet: &[u8]) -> Result<usize, PacketError> {
    if packet.len() < IPV4_HEADER_LEN {
        return Err(PacketError::Length);
    }
    if packet[0] != 0x45 {
        return Err(PacketError::UnsupportedIpHeader);
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < IPV4_HEADER_LEN || total_len > packet.len() {
        return Err(PacketError::Length);
    }
    Ok(total_len)
}

fn validate_ipv4_integrity(packet: &[u8]) -> Result<(), PacketError> {
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return Err(PacketError::Fragmented);
    }
    if checksum(&packet[..IPV4_HEADER_LEN]) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok(())
}

fn tailnet_endpoints(packet: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr), PacketError> {
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if !is_tailnet_ipv4(source) || !is_tailnet_ipv4(destination) {
        return Err(PacketError::NotTailnetIpv4);
    }
    Ok((source, destination))
}

fn validate_transport(
    protocol: u8,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    transport: &[u8],
) -> Result<(u16, u16), PacketError> {
    match protocol {
        IP_PROTOCOL_TCP => validate_tcp(source, destination, transport),
        IP_PROTOCOL_UDP => validate_udp(source, destination, transport),
        IP_PROTOCOL_ICMP => validate_icmp(transport),
        _ => Err(PacketError::UnsupportedProtocol),
    }
}

fn validate_tcp(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    transport: &[u8],
) -> Result<(u16, u16), PacketError> {
    if transport.len() < 20 {
        return Err(PacketError::Length);
    }
    let header_len = usize::from(transport[12] >> 4) * 4;
    if header_len < 20 || header_len > transport.len() {
        return Err(PacketError::Length);
    }
    if transport_checksum(source, destination, IP_PROTOCOL_TCP, transport) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok(transport_ports(transport))
}

fn validate_udp(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    transport: &[u8],
) -> Result<(u16, u16), PacketError> {
    if transport.len() < UDP_HEADER_LEN {
        return Err(PacketError::Length);
    }
    let udp_len = u16::from_be_bytes([transport[4], transport[5]]) as usize;
    if udp_len < UDP_HEADER_LEN || udp_len != transport.len() {
        return Err(PacketError::Length);
    }
    let advertised_checksum = u16::from_be_bytes([transport[6], transport[7]]);
    if advertised_checksum != 0
        && transport_checksum(source, destination, IP_PROTOCOL_UDP, transport) != 0
    {
        return Err(PacketError::Checksum);
    }
    Ok(transport_ports(transport))
}

fn validate_icmp(transport: &[u8]) -> Result<(u16, u16), PacketError> {
    if transport.len() < 4 {
        return Err(PacketError::Length);
    }
    if checksum(transport) != 0 {
        return Err(PacketError::Checksum);
    }
    Ok((0, 0))
}

fn transport_ports(transport: &[u8]) -> (u16, u16) {
    (
        u16::from_be_bytes([transport[0], transport[1]]),
        u16::from_be_bytes([transport[2], transport[3]]),
    )
}

/// Parse and authenticate structural IPv4/UDP checksums.
pub fn parse_udp_ipv4(packet: &[u8]) -> Result<UdpPacket<'_>, PacketError> {
    let ipv4 = parse_protocol(packet, IP_PROTOCOL_UDP, PacketError::NotUdp)?;
    let udp = &ipv4.bytes[IPV4_HEADER_LEN..];

    Ok(UdpPacket {
        source: ipv4.source,
        destination: ipv4.destination,
        source_port: ipv4.source_port,
        destination_port: ipv4.destination_port,
        payload: &udp[UDP_HEADER_LEN..],
    })
}

/// Parse a strict, unfragmented Tailscale IPv4 ICMP echo request.
pub fn parse_icmp_echo_request(packet: &[u8]) -> Result<IcmpEchoRequest<'_>, PacketError> {
    let ipv4 = parse_protocol(packet, IP_PROTOCOL_ICMP, PacketError::NotIcmp)?;
    let icmp = &ipv4.bytes[IPV4_HEADER_LEN..];
    if icmp.len() < ICMP_ECHO_HEADER_LEN {
        return Err(PacketError::Length);
    }
    if icmp[0] != 8 || icmp[1] != 0 {
        return Err(PacketError::UnsupportedIcmp);
    }
    Ok(IcmpEchoRequest {
        source: ipv4.source,
        destination: ipv4.destination,
        identifier: u16::from_be_bytes([icmp[4], icmp[5]]),
        sequence: u16::from_be_bytes([icmp[6], icmp[7]]),
        payload: &icmp[ICMP_ECHO_HEADER_LEN..],
    })
}

/// Build an ICMPv4 echo reply for one validated request.
pub fn encode_icmp_echo_reply<'a>(
    request: IcmpEchoRequest<'_>,
    out: &'a mut [u8],
) -> Result<&'a [u8], PacketError> {
    if !is_tailnet_ipv4(request.source) || !is_tailnet_ipv4(request.destination) {
        return Err(PacketError::NotTailnetIpv4);
    }
    let total_len = IPV4_HEADER_LEN
        .checked_add(ICMP_ECHO_HEADER_LEN)
        .and_then(|length| length.checked_add(request.payload.len()))
        .ok_or(PacketError::Length)?;
    let total_u16 = u16::try_from(total_len).map_err(|_| PacketError::Length)?;
    if out.len() < total_len {
        return Err(PacketError::Length);
    }

    let packet = &mut out[..total_len];
    initialize_ipv4_packet(
        packet,
        request.destination,
        request.source,
        IP_PROTOCOL_ICMP,
        total_u16,
    );

    let icmp = &mut packet[IPV4_HEADER_LEN..];
    icmp[4..6].copy_from_slice(&request.identifier.to_be_bytes());
    icmp[6..8].copy_from_slice(&request.sequence.to_be_bytes());
    icmp[ICMP_ECHO_HEADER_LEN..].copy_from_slice(request.payload);
    let icmp_checksum = checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());
    Ok(packet)
}

fn initialize_ipv4_packet(
    packet: &mut [u8],
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    total_len: u16,
) {
    packet.fill(0);
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment.
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
}

fn parse_protocol(
    packet: &[u8],
    expected_protocol: u8,
    mismatch: PacketError,
) -> Result<Ipv4Packet<'_>, PacketError> {
    let ipv4 = parse_ipv4(packet)?;
    if ipv4.protocol != expected_protocol {
        return Err(mismatch);
    }
    Ok(ipv4)
}

fn checksum(data: &[u8]) -> u16 {
    finalize_sum(add_bytes(0, data))
}

fn udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    transport_checksum(source, destination, IP_PROTOCOL_UDP, udp)
}

fn transport_checksum(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    transport: &[u8],
) -> u16 {
    let mut sum = 0u32;
    sum = add_bytes(sum, &source.octets());
    sum = add_bytes(sum, &destination.octets());
    sum = sum.wrapping_add(u32::from(protocol));
    sum = sum.wrapping_add(transport.len() as u32);
    finalize_sum(add_bytes(sum, transport))
}

fn add_bytes(mut sum: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        sum = sum.wrapping_add(u16::from_be_bytes([pair[0], pair[1]]) as u32);
    }
    if let Some(last) = chunks.remainder().first() {
        sum = sum.wrapping_add((*last as u32) << 8);
    }
    sum
}

fn finalize_sum(sum: u32) -> u16 {
    let folded = (sum & 0xffff) + (sum >> 16);
    let folded = (folded & 0xffff) + (folded >> 16);
    !(folded as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_ipv4_checksum(packet: &mut [u8]) {
        packet[10..12].fill(0);
        let value = checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn udp_roundtrip_and_checksum_rejection() {
        let src = Ipv4Addr::new(100, 64, 1, 2);
        let dst = Ipv4Addr::new(100, 100, 2, 3);
        let mut storage = [0u8; 128];
        let encoded = encode_udp_ipv4(src, dst, 32100, 7, b"hello", &mut storage)
            .unwrap()
            .len();
        let parsed = parse_udp_ipv4(&storage[..encoded]).unwrap();
        assert_eq!(parsed.source, src);
        assert_eq!(parsed.destination, dst);
        assert_eq!(parsed.source_port, 32100);
        assert_eq!(parsed.destination_port, 7);
        assert_eq!(parsed.payload, b"hello");

        storage[encoded - 1] ^= 1;
        assert_eq!(
            parse_udp_ipv4(&storage[..encoded]),
            Err(PacketError::Checksum)
        );
    }

    #[test]
    fn rejects_non_tailnet_address() {
        let mut storage = [0u8; 64];
        assert_eq!(
            encode_udp_ipv4(
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(100, 64, 0, 1),
                1,
                2,
                &[],
                &mut storage
            ),
            Err(PacketError::NotTailnetIpv4)
        );
    }

    #[test]
    fn tailnet_prefix_and_ipv4_length_checks_are_independent() {
        assert!(is_tailnet_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_tailnet_ipv4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_tailnet_ipv4(Ipv4Addr::new(99, 64, 0, 1)));
        assert!(!is_tailnet_ipv4(Ipv4Addr::new(100, 128, 0, 1)));

        let source = Ipv4Addr::new(100, 64, 1, 2);
        let destination = Ipv4Addr::new(100, 100, 2, 3);
        let mut storage = [0u8; 64];
        let length = encode_udp_ipv4(source, destination, 1, 2, &[], &mut storage)
            .unwrap()
            .len();

        storage[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert_eq!(parse_ipv4(&storage[..length]), Err(PacketError::Length));
        storage[2..4].copy_from_slice(&((length + 1) as u16).to_be_bytes());
        assert_eq!(parse_ipv4(&storage[..length]), Err(PacketError::Length));
    }

    #[test]
    fn source_and_destination_tailnet_checks_are_independent() {
        let source = Ipv4Addr::new(100, 64, 1, 2);
        let destination = Ipv4Addr::new(100, 100, 2, 3);
        let mut storage = [0u8; 64];
        let length = encode_udp_ipv4(source, destination, 1, 2, &[], &mut storage)
            .unwrap()
            .len();

        storage[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
        set_ipv4_checksum(&mut storage);
        assert_eq!(
            parse_ipv4(&storage[..length]),
            Err(PacketError::NotTailnetIpv4)
        );

        storage[12..16].copy_from_slice(&source.octets());
        storage[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 2).octets());
        set_ipv4_checksum(&mut storage);
        assert_eq!(
            parse_ipv4(&storage[..length]),
            Err(PacketError::NotTailnetIpv4)
        );
    }

    #[test]
    fn tcp_header_length_checksum_and_ports_are_validated() {
        let source = Ipv4Addr::new(100, 64, 1, 2);
        let destination = Ipv4Addr::new(100, 100, 2, 3);
        assert_eq!(
            validate_tcp(source, destination, &[0; 19]),
            Err(PacketError::Length)
        );

        let mut tcp = [0u8; 20];
        tcp[0..2].copy_from_slice(&32100u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 5 << 4;
        let value = transport_checksum(source, destination, IP_PROTOCOL_TCP, &tcp);
        tcp[16..18].copy_from_slice(&value.to_be_bytes());
        assert_eq!(validate_tcp(source, destination, &tcp), Ok((32100, 443)));

        let mut short_header = tcp;
        short_header[12] = 4 << 4;
        assert_eq!(
            validate_tcp(source, destination, &short_header),
            Err(PacketError::Length)
        );
        let mut oversized_header = tcp;
        oversized_header[12] = 6 << 4;
        assert_eq!(
            validate_tcp(source, destination, &oversized_header),
            Err(PacketError::Length)
        );

        tcp[19] ^= 1;
        assert_eq!(
            validate_tcp(source, destination, &tcp),
            Err(PacketError::Checksum)
        );
    }

    #[test]
    fn udp_wire_length_must_cover_the_exact_transport() {
        let source = Ipv4Addr::new(100, 64, 1, 2);
        let destination = Ipv4Addr::new(100, 100, 2, 3);
        assert_eq!(
            validate_udp(source, destination, &[0; UDP_HEADER_LEN - 1]),
            Err(PacketError::Length)
        );
        let mut udp = [0u8; UDP_HEADER_LEN + 1];
        udp[4..6].copy_from_slice(&(UDP_HEADER_LEN as u16).to_be_bytes());
        assert_eq!(
            validate_udp(source, destination, &udp),
            Err(PacketError::Length)
        );

        let mut unchecked = [0u8; UDP_HEADER_LEN];
        unchecked[0..2].copy_from_slice(&1u16.to_be_bytes());
        unchecked[2..4].copy_from_slice(&2u16.to_be_bytes());
        unchecked[4..6].copy_from_slice(&(UDP_HEADER_LEN as u16).to_be_bytes());
        assert_eq!(validate_udp(source, destination, &unchecked), Ok((1, 2)));
    }

    #[test]
    fn udp_output_lengths_reject_each_capacity_boundary() {
        assert_eq!(
            udp_packet_lengths(0, IPV4_UDP_OVERHEAD - 1),
            Err(PacketError::Length)
        );
        assert_eq!(
            udp_packet_lengths(usize::MAX, usize::MAX),
            Err(PacketError::Length)
        );
        assert_eq!(
            udp_packet_lengths(usize::from(u16::MAX), usize::MAX),
            Err(PacketError::Length)
        );
    }

    #[test]
    fn icmp_echo_request_and_reply_roundtrip() {
        let local = Ipv4Addr::new(100, 64, 1, 2);
        let peer = Ipv4Addr::new(100, 100, 2, 3);
        let mut storage = [0u8; 128];
        let reply = encode_icmp_echo_reply(
            IcmpEchoRequest {
                source: local,
                destination: peer,
                identifier: 0x1234,
                sequence: 7,
                payload: b"echo payload",
            },
            &mut storage,
        )
        .unwrap();
        let length = reply.len();

        storage[IPV4_HEADER_LEN] = 8;
        storage[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4].fill(0);
        let checksum_value = checksum(&storage[IPV4_HEADER_LEN..length]);
        storage[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4]
            .copy_from_slice(&checksum_value.to_be_bytes());
        let request = parse_icmp_echo_request(&storage[..length]).unwrap();
        assert_eq!(request.source, peer);
        assert_eq!(request.destination, local);
        assert_eq!(request.identifier, 0x1234);
        assert_eq!(request.sequence, 7);
        assert_eq!(request.payload, b"echo payload");

        let mut response = [0u8; 128];
        let response = encode_icmp_echo_reply(request, &mut response).unwrap();
        assert_eq!(response[9], IP_PROTOCOL_ICMP);
        assert_eq!(response[IPV4_HEADER_LEN], 0);
        assert_eq!(checksum(&response[..IPV4_HEADER_LEN]), 0);
        assert_eq!(checksum(&response[IPV4_HEADER_LEN..]), 0);
        assert_eq!(&response[12..16], &local.octets());
        assert_eq!(&response[16..20], &peer.octets());
    }

    #[test]
    fn icmp_echo_type_and_code_are_rejected_independently() {
        let source = Ipv4Addr::new(100, 64, 1, 2);
        let destination = Ipv4Addr::new(100, 100, 2, 3);
        let request = IcmpEchoRequest {
            source,
            destination,
            identifier: 1,
            sequence: 2,
            payload: b"x",
        };

        for (message_type, code) in [(0, 0), (8, 1)] {
            let mut storage = [0u8; 64];
            let length = encode_icmp_echo_reply(request, &mut storage).unwrap().len();
            storage[IPV4_HEADER_LEN] = message_type;
            storage[IPV4_HEADER_LEN + 1] = code;
            storage[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4].fill(0);
            let value = checksum(&storage[IPV4_HEADER_LEN..length]);
            storage[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4].copy_from_slice(&value.to_be_bytes());
            assert_eq!(
                parse_icmp_echo_request(&storage[..length]),
                Err(PacketError::UnsupportedIcmp)
            );
        }
    }

    #[test]
    fn icmp_parser_rejects_other_protocols_and_short_echo_headers() {
        let source = Ipv4Addr::new(100, 64, 1, 2);
        let destination = Ipv4Addr::new(100, 100, 2, 3);
        let mut udp = [0u8; 64];
        let udp_length = encode_udp_ipv4(source, destination, 1, 2, &[], &mut udp)
            .unwrap()
            .len();
        assert_eq!(
            parse_icmp_echo_request(&udp[..udp_length]),
            Err(PacketError::NotIcmp)
        );

        let mut short = [0u8; IPV4_HEADER_LEN + 4];
        short[0] = 0x45;
        short[2..4].copy_from_slice(&((IPV4_HEADER_LEN + 4) as u16).to_be_bytes());
        short[8] = 64;
        short[9] = IP_PROTOCOL_ICMP;
        short[12..16].copy_from_slice(&source.octets());
        short[16..20].copy_from_slice(&destination.octets());
        short[IPV4_HEADER_LEN] = 8;
        let icmp_checksum = checksum(&short[IPV4_HEADER_LEN..]);
        short[IPV4_HEADER_LEN + 2..IPV4_HEADER_LEN + 4]
            .copy_from_slice(&icmp_checksum.to_be_bytes());
        set_ipv4_checksum(&mut short);
        assert_eq!(parse_icmp_echo_request(&short), Err(PacketError::Length));
    }

    #[test]
    fn icmp_reply_rejects_each_non_tailnet_endpoint() {
        let valid = Ipv4Addr::new(100, 64, 1, 2);
        let invalid = Ipv4Addr::new(192, 0, 2, 1);
        let mut storage = [0u8; 64];
        for (source, destination) in [(invalid, valid), (valid, invalid)] {
            assert_eq!(
                encode_icmp_echo_reply(
                    IcmpEchoRequest {
                        source,
                        destination,
                        identifier: 1,
                        sequence: 2,
                        payload: &[],
                    },
                    &mut storage,
                ),
                Err(PacketError::NotTailnetIpv4)
            );
        }
        assert_eq!(
            encode_icmp_echo_reply(
                IcmpEchoRequest {
                    source: valid,
                    destination: valid,
                    identifier: 1,
                    sequence: 2,
                    payload: &[],
                },
                &mut [0; IPV4_HEADER_LEN + ICMP_ECHO_HEADER_LEN - 1],
            ),
            Err(PacketError::Length)
        );
    }

    #[test]
    fn checksum_carry_is_folded_before_complementing() {
        assert_eq!(finalize_sum(0x1_0000), 0xfffe);
        assert_eq!(finalize_sum(u32::MAX), 0);
    }
}
