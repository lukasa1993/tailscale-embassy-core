//! Bounded DERP v2 framing and client identity handshake.
//!
//! Frame layout and handshake flow are adapted from `ts_derp` and Tailscale's
//! Go DERP implementation (BSD-3-Clause, Tailscale Inc.). NaCl box operations
//! are provided by RustCrypto `crypto_box`; WireGuard packets are already
//! end-to-end encrypted before DERP sees them.

use crypto_box::aead::{AeadInPlace, heapless::Vec as AeadVec};
use crypto_box::{PublicKey, SalsaBox, SecretKey};

use crate::traits::{tls_read_exact, tls_write_all};
use crate::{Endpoint, NodePrivateKey, NodePublicKey, Rng, TlsTransport, TransportError};

/// Bytes in a DERP frame header.
pub const FRAME_HEADER_LEN: usize = 5;
/// Maximum WireGuard datagram accepted by this embedded client.
pub const MAX_DERP_PACKET: usize = 2048;
/// Minimum caller-owned frame buffer for the supported DERP subset.
pub const MIN_DERP_FRAME_BUFFER: usize = FRAME_HEADER_LEN + MAX_DERP_PACKET + 64;
/// DERP v2 protocol version.
pub const PROTOCOL_VERSION: u8 = 2;
const SERVER_KEY_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
// Matches Tailscale's `derp.ClientInfo`: advertising CanAckPings is valid only
// because `DerpClient::receive` answers every server ping synchronously.
const CLIENT_INFO_JSON: &[u8] = b"{\"version\":2,\"CanAckPings\":true}";

/// DERP frame type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FrameType {
    /// Server greeting: magic and relay public key.
    ServerKey = 0x01,
    /// Client node key and encrypted client metadata.
    ClientInfo = 0x02,
    /// Encrypted server metadata.
    ServerInfo = 0x03,
    /// Destination node key followed by a WireGuard datagram.
    SendPacket = 0x04,
    /// Source node key followed by a WireGuard datagram.
    RecvPacket = 0x05,
    /// Legacy one-way keepalive.
    KeepAlive = 0x06,
    /// Whether this is the client's preferred/home relay.
    NotePreferred = 0x07,
    /// Peer has disconnected.
    PeerGone = 0x08,
    /// Eight-byte ping.
    Ping = 0x12,
    /// Eight-byte pong.
    Pong = 0x13,
    /// Server health text.
    Health = 0x14,
    /// Server is restarting.
    Restarting = 0x15,
}

impl TryFrom<u8> for FrameType {
    type Error = DerpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::ServerKey),
            0x02 => Ok(Self::ClientInfo),
            0x03 => Ok(Self::ServerInfo),
            0x04 => Ok(Self::SendPacket),
            0x05 => Ok(Self::RecvPacket),
            0x06 => Ok(Self::KeepAlive),
            0x07 => Ok(Self::NotePreferred),
            0x08 => Ok(Self::PeerGone),
            0x12 => Ok(Self::Ping),
            0x13 => Ok(Self::Pong),
            0x14 => Ok(Self::Health),
            0x15 => Ok(Self::Restarting),
            _ => Err(DerpError::FrameType),
        }
    }
}

/// DERP protocol error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerpError {
    /// A frame type is unknown or unexpected in the current state.
    FrameType,
    /// A frame length is invalid or exceeds a fixed capacity.
    Length,
    /// Server key greeting has the wrong magic.
    Magic,
    /// Secure entropy failed.
    Entropy,
    /// NaCl box authentication/encryption failed.
    Crypto,
    /// Server metadata did not advertise DERP v2.
    Version,
    /// Operation requires a completed DERP identity handshake.
    State,
    /// Verified TLS or its underlying TCP connection failed.
    Transport(TransportError),
    /// The HTTP upgrade response was malformed or unsuccessful.
    Http,
}

impl From<TransportError> for DerpError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

/// Parsed complete DERP frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// Frame kind.
    pub frame_type: FrameType,
    /// Frame payload excluding the five-byte header.
    pub payload: &'a [u8],
}

/// Incoming DERP event.
#[derive(Debug, Eq, PartialEq)]
pub enum DerpEvent<'frame, 'reply> {
    /// Server metadata completed the identity handshake.
    Ready,
    /// An end-to-end encrypted WireGuard datagram from a peer.
    Packet {
        /// Source peer's node public key.
        source: NodePublicKey,
        /// WireGuard datagram bytes.
        datagram: &'frame [u8],
    },
    /// A pong frame must be written to the relay.
    Reply(&'reply [u8]),
    /// Keepalive or pong requiring no application action.
    Idle,
    /// Relay health state; an empty payload restores healthy status.
    Health(&'frame [u8]),
    /// The relay reports that a peer is gone.
    PeerGone(NodePublicKey),
    /// Relay is restarting and the connection should be recreated.
    Restarting {
        /// Server-advised delay before reconnecting.
        reconnect_in_ms: u32,
        /// Server-advised interval during which reconnects should be retried.
        try_for_ms: u32,
    },
}

/// Fixed-state DERP identity and frame codec.
pub struct DerpSession {
    node: NodePrivateKey,
    server: Option<[u8; 32]>,
    ready: bool,
}

/// An event returned by the asynchronous relay connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerpIncoming {
    /// A keepalive, pong, or answered ping proved the relay connection alive.
    Activity,
    /// A WireGuard datagram was copied into the caller's output buffer.
    Packet {
        /// Source node public key.
        source: NodePublicKey,
        /// Number of datagram bytes copied.
        len: usize,
    },
    /// The relay reported that a peer disconnected.
    PeerGone(NodePublicKey),
    /// Relay health text was copied into the caller's output buffer.
    Health {
        /// Number of health-message bytes copied.
        len: usize,
    },
    /// The relay is restarting; the caller must reconnect after the advised
    /// delay and honor the bounded retry window.
    Restarting {
        /// Server-advised delay before reconnecting.
        reconnect_in_ms: u32,
        /// Server-advised retry interval.
        try_for_ms: u32,
    },
}

/// One authenticated, fixed-buffer DERP connection.
///
/// The connection owns its replaceable verified TLS transport, while the
/// largest frame buffer stays owned by the application.
pub struct DerpClient<'a, T> {
    transport: T,
    session: DerpSession,
    frame_buffer: &'a mut [u8],
    frame_read: usize,
    frame_total: Option<usize>,
}

impl<'a, T: TlsTransport> DerpClient<'a, T> {
    /// Authenticate TLS, upgrade to DERP, and complete the DERP node identity
    /// handshake. `frame_buffer` must be at least
    /// [`MIN_DERP_FRAME_BUFFER`] bytes.
    pub async fn connect(
        mut transport: T,
        endpoint: Endpoint,
        hostname: &str,
        node: NodePrivateKey,
        rng: &mut impl Rng,
        http_scratch: &mut [u8],
        frame_buffer: &'a mut [u8],
    ) -> Result<Self, DerpError> {
        if frame_buffer.len() < MIN_DERP_FRAME_BUFFER {
            return Err(DerpError::Length);
        }
        transport.connect_verified(endpoint, hostname).await?;
        let request = encode_upgrade_request(hostname, http_scratch)?;
        tls_write_all(&mut transport, request).await?;
        let header_len = read_http1_headers(&mut transport, http_scratch).await?;
        if !http_status_is(&http_scratch[..header_len], 101) {
            return Err(DerpError::Http);
        }

        let mut client = Self {
            transport,
            session: DerpSession::new(node),
            frame_buffer,
            frame_read: 0,
            frame_total: None,
        };
        let greeting_len = client.read_next_frame().await?;
        client
            .session
            .accept_server_key(parse_frame(&client.frame_buffer[..greeting_len])?)?;

        let client_info_len = client
            .session
            .build_client_info(rng, client.frame_buffer)?
            .len();
        tls_write_all(
            &mut client.transport,
            &client.frame_buffer[..client_info_len],
        )
        .await?;

        let mut reply = [0u8; FRAME_HEADER_LEN + 8];
        while !client.session.is_ready() {
            let len = client.read_next_frame().await?;
            match client
                .session
                .receive(parse_frame(&client.frame_buffer[..len])?, &mut reply)?
            {
                DerpEvent::Ready | DerpEvent::Idle => {}
                DerpEvent::Reply(bytes) => {
                    tls_write_all(&mut client.transport, bytes).await?;
                }
                DerpEvent::Restarting { .. } => return Err(DerpError::State),
                DerpEvent::Health(_) => return Err(DerpError::FrameType),
                DerpEvent::Packet { .. } | DerpEvent::PeerGone(_) => {
                    return Err(DerpError::FrameType);
                }
            }
        }
        Ok(client)
    }

    /// Send one already-encrypted WireGuard datagram to a node through DERP.
    pub async fn send(
        &mut self,
        destination: NodePublicKey,
        datagram: &[u8],
    ) -> Result<(), DerpError> {
        let len = self
            .session
            .build_send_packet(destination, datagram, self.frame_buffer)?
            .len();
        tls_write_all(&mut self.transport, &self.frame_buffer[..len]).await?;
        Ok(())
    }

    /// Tell the relay whether it is the client's control-selected home DERP.
    pub async fn note_preferred(&mut self, preferred: bool) -> Result<(), DerpError> {
        let mut frame = [0u8; FRAME_HEADER_LEN + 1];
        encode_header(FrameType::NotePreferred, 1, &mut frame)?;
        frame[FRAME_HEADER_LEN] = u8::from(preferred);
        tls_write_all(&mut self.transport, &frame).await?;
        Ok(())
    }

    /// Receive the next relay event. Pings are answered before
    /// [`DerpIncoming::Activity`] is returned. Packet or health bytes are
    /// copied into `out`.
    pub async fn receive(&mut self, out: &mut [u8]) -> Result<DerpIncoming, DerpError> {
        let mut reply = [0u8; FRAME_HEADER_LEN + 8];
        loop {
            let len = self.read_next_frame().await?;
            match self
                .session
                .receive(parse_frame(&self.frame_buffer[..len])?, &mut reply)?
            {
                DerpEvent::Packet { source, datagram } => {
                    if out.len() < datagram.len() {
                        return Err(DerpError::Length);
                    }
                    out[..datagram.len()].copy_from_slice(datagram);
                    return Ok(DerpIncoming::Packet {
                        source,
                        len: datagram.len(),
                    });
                }
                DerpEvent::Reply(bytes) => {
                    tls_write_all(&mut self.transport, bytes).await?;
                }
                DerpEvent::PeerGone(peer) => return Ok(DerpIncoming::PeerGone(peer)),
                DerpEvent::Health(problem) => {
                    if out.len() < problem.len() {
                        return Err(DerpError::Length);
                    }
                    out[..problem.len()].copy_from_slice(problem);
                    return Ok(DerpIncoming::Health { len: problem.len() });
                }
                DerpEvent::Restarting {
                    reconnect_in_ms,
                    try_for_ms,
                } => {
                    return Ok(DerpIncoming::Restarting {
                        reconnect_in_ms,
                        try_for_ms,
                    });
                }
                DerpEvent::Ready | DerpEvent::Idle => return Ok(DerpIncoming::Activity),
            }
        }
    }

    /// Close the verified TLS connection.
    pub async fn close(&mut self) -> Result<(), DerpError> {
        self.transport.close().await.map_err(Into::into)
    }

    /// Consume a dead or closed connection and return its caller-owned frame
    /// storage for a reconnect attempt.
    pub fn release_frame_buffer(self) -> &'a mut [u8] {
        self.frame_buffer
    }

    /// Whether the DERP identity handshake completed successfully.
    pub const fn is_ready(&self) -> bool {
        self.session.is_ready()
    }

    async fn read_next_frame(&mut self) -> Result<usize, DerpError> {
        while self.frame_read < FRAME_HEADER_LEN {
            let read = self
                .transport
                .read(&mut self.frame_buffer[self.frame_read..FRAME_HEADER_LEN])
                .await?;
            if read == 0 || self.frame_read + read > FRAME_HEADER_LEN {
                return Err(DerpError::Transport(TransportError::Read));
            }
            self.frame_read += read;
        }

        let total = match self.frame_total {
            Some(total) => total,
            None => {
                let body_len = u32::from_be_bytes([
                    self.frame_buffer[1],
                    self.frame_buffer[2],
                    self.frame_buffer[3],
                    self.frame_buffer[4],
                ]) as usize;
                let total = FRAME_HEADER_LEN
                    .checked_add(body_len)
                    .ok_or(DerpError::Length)?;
                if total > self.frame_buffer.len() || body_len > MAX_DERP_PACKET + 64 {
                    return Err(DerpError::Length);
                }
                self.frame_total = Some(total);
                total
            }
        };

        while self.frame_read < total {
            let read = self
                .transport
                .read(&mut self.frame_buffer[self.frame_read..total])
                .await?;
            if read == 0 || self.frame_read + read > total {
                return Err(DerpError::Transport(TransportError::Read));
            }
            self.frame_read += read;
        }
        self.frame_read = 0;
        self.frame_total = None;
        Ok(total)
    }
}

impl core::fmt::Debug for DerpSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerpSession")
            .field("server_key", &self.server.is_some())
            .field("ready", &self.ready)
            .finish()
    }
}

impl DerpSession {
    /// Construct a disconnected DERP protocol state.
    pub fn new(node: NodePrivateKey) -> Self {
        Self {
            node,
            server: None,
            ready: false,
        }
    }

    /// Consume the relay's server-key greeting.
    pub fn accept_server_key(&mut self, frame: Frame<'_>) -> Result<(), DerpError> {
        if frame.frame_type != FrameType::ServerKey || frame.payload.len() < 40 {
            return Err(DerpError::FrameType);
        }
        if frame.payload[..8] != SERVER_KEY_MAGIC {
            return Err(DerpError::Magic);
        }
        self.server = Some(
            frame.payload[8..40]
                .try_into()
                .map_err(|_| DerpError::Length)?,
        );
        Ok(())
    }

    /// Build the client-info identity frame after receiving a server key.
    pub fn build_client_info<'a>(
        &self,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<&'a [u8], DerpError> {
        let server = self.server.ok_or(DerpError::State)?;
        let mut nonce = [0u8; 24];
        rng.fill(&mut nonce).map_err(|_| DerpError::Entropy)?;
        let secret = SecretKey::from(*self.node.storage_bytes());
        let public = PublicKey::from(server);
        let cipher = SalsaBox::new(&public, &secret);
        let mut sealed: AeadVec<u8, 64> = AeadVec::new();
        sealed
            .extend_from_slice(CLIENT_INFO_JSON)
            .map_err(|_| DerpError::Length)?;
        cipher
            .encrypt_in_place((&nonce).into(), &[], &mut sealed)
            .map_err(|_| DerpError::Crypto)?;

        let body_len = 32 + 24 + sealed.len();
        let total = FRAME_HEADER_LEN + body_len;
        if out.len() < total {
            return Err(DerpError::Length);
        }
        encode_header(FrameType::ClientInfo, body_len, out)?;
        out[5..37].copy_from_slice(self.node.public().as_bytes());
        out[37..61].copy_from_slice(&nonce);
        out[61..total].copy_from_slice(&sealed);
        Ok(&out[..total])
    }

    /// Process a steady-state server frame and optionally build a pong.
    pub fn receive<'frame, 'reply>(
        &mut self,
        frame: Frame<'frame>,
        reply: &'reply mut [u8],
    ) -> Result<DerpEvent<'frame, 'reply>, DerpError> {
        match frame.frame_type {
            FrameType::ServerInfo => {
                self.accept_server_info(frame.payload)?;
                self.ready = true;
                Ok(DerpEvent::Ready)
            }
            FrameType::RecvPacket if self.ready => {
                if frame.payload.len() < 32 || frame.payload.len() > 32 + MAX_DERP_PACKET {
                    return Err(DerpError::Length);
                }
                let source = NodePublicKey::from_bytes(
                    frame.payload[..32]
                        .try_into()
                        .map_err(|_| DerpError::Length)?,
                );
                Ok(DerpEvent::Packet {
                    source,
                    datagram: &frame.payload[32..],
                })
            }
            FrameType::Ping if self.ready => {
                if frame.payload.len() != 8 || reply.len() < FRAME_HEADER_LEN + 8 {
                    return Err(DerpError::Length);
                }
                encode_header(FrameType::Pong, 8, reply)?;
                reply[5..13].copy_from_slice(frame.payload);
                Ok(DerpEvent::Reply(&reply[..13]))
            }
            FrameType::KeepAlive | FrameType::Pong if self.ready => Ok(DerpEvent::Idle),
            FrameType::Health if self.ready => Ok(DerpEvent::Health(frame.payload)),
            FrameType::PeerGone if self.ready => {
                if frame.payload.len() < 32 {
                    return Err(DerpError::Length);
                }
                Ok(DerpEvent::PeerGone(NodePublicKey::from_bytes(
                    frame.payload[..32]
                        .try_into()
                        .map_err(|_| DerpError::Length)?,
                )))
            }
            FrameType::Restarting if self.ready => {
                if frame.payload.len() < 8 {
                    return Err(DerpError::Length);
                }
                Ok(DerpEvent::Restarting {
                    reconnect_in_ms: u32::from_be_bytes(
                        frame.payload[..4]
                            .try_into()
                            .map_err(|_| DerpError::Length)?,
                    ),
                    try_for_ms: u32::from_be_bytes(
                        frame.payload[4..8]
                            .try_into()
                            .map_err(|_| DerpError::Length)?,
                    ),
                })
            }
            _ => Err(DerpError::FrameType),
        }
    }

    /// Wrap a WireGuard datagram for one destination peer.
    pub fn build_send_packet<'a>(
        &self,
        destination: NodePublicKey,
        datagram: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], DerpError> {
        if !self.ready {
            return Err(DerpError::State);
        }
        if datagram.len() > MAX_DERP_PACKET {
            return Err(DerpError::Length);
        }
        let body_len = 32 + datagram.len();
        let total = FRAME_HEADER_LEN + body_len;
        if out.len() < total {
            return Err(DerpError::Length);
        }
        encode_header(FrameType::SendPacket, body_len, out)?;
        out[5..37].copy_from_slice(destination.as_bytes());
        out[37..total].copy_from_slice(datagram);
        Ok(&out[..total])
    }

    /// Whether encrypted server metadata has completed the handshake.
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    fn accept_server_info(&self, payload: &[u8]) -> Result<(), DerpError> {
        if payload.len() < 24 + 16 || payload.len() > 24 + 512 {
            return Err(DerpError::Length);
        }
        let server = self.server.ok_or(DerpError::State)?;
        let nonce: [u8; 24] = payload[..24].try_into().map_err(|_| DerpError::Length)?;
        let secret = SecretKey::from(*self.node.storage_bytes());
        let public = PublicKey::from(server);
        let cipher = SalsaBox::new(&public, &secret);
        let mut sealed: AeadVec<u8, 512> = AeadVec::new();
        sealed
            .extend_from_slice(&payload[24..])
            .map_err(|_| DerpError::Length)?;
        cipher
            .decrypt_in_place((&nonce).into(), &[], &mut sealed)
            .map_err(|_| DerpError::Crypto)?;
        if !json_has_version_two(&sealed) {
            return Err(DerpError::Version);
        }
        Ok(())
    }
}

/// Parse exactly one complete DERP frame from `input`.
pub fn parse_frame(input: &[u8]) -> Result<Frame<'_>, DerpError> {
    if input.len() < FRAME_HEADER_LEN {
        return Err(DerpError::Length);
    }
    let length = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
    if length > MAX_DERP_PACKET + 64 || input.len() != FRAME_HEADER_LEN + length {
        return Err(DerpError::Length);
    }
    Ok(Frame {
        frame_type: FrameType::try_from(input[0])?,
        payload: &input[FRAME_HEADER_LEN..],
    })
}

/// Encode a DERP-over-HTTPS upgrade request.
pub fn encode_upgrade_request<'a>(host: &str, out: &'a mut [u8]) -> Result<&'a [u8], DerpError> {
    let prefix = b"GET /derp HTTP/1.1\r\nHost: ";
    let suffix = b"\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n";
    let total = prefix.len() + host.len() + suffix.len();
    if out.len() < total || !valid_http_host(host) {
        return Err(DerpError::Length);
    }
    out[..prefix.len()].copy_from_slice(prefix);
    out[prefix.len()..prefix.len() + host.len()].copy_from_slice(host.as_bytes());
    out[prefix.len() + host.len()..total].copy_from_slice(suffix);
    Ok(&out[..total])
}

async fn read_http1_headers<T: TlsTransport>(
    transport: &mut T,
    scratch: &mut [u8],
) -> Result<usize, DerpError> {
    if scratch.len() < 32 {
        return Err(DerpError::Length);
    }
    let mut used = 0;
    while used < scratch.len() {
        tls_read_exact(transport, &mut scratch[used..used + 1]).await?;
        used += 1;
        if used >= 4 && &scratch[used - 4..used] == b"\r\n\r\n" {
            return Ok(used);
        }
    }
    Err(DerpError::Http)
}

fn http_status_is(headers: &[u8], expected: u16) -> bool {
    let Some(line_end) = headers.windows(2).position(|bytes| bytes == b"\r\n") else {
        return false;
    };
    let line = &headers[..line_end];
    if !(line.starts_with(b"HTTP/1.1 ") || line.starts_with(b"HTTP/1.0 ")) || line.len() < 12 {
        return false;
    }
    let digits = &line[9..12];
    digits.iter().all(u8::is_ascii_digit)
        && u16::from(digits[0] - b'0') * 100
            + u16::from(digits[1] - b'0') * 10
            + u16::from(digits[2] - b'0')
            == expected
}

fn encode_header(frame_type: FrameType, body_len: usize, out: &mut [u8]) -> Result<(), DerpError> {
    let len = u32::try_from(body_len).map_err(|_| DerpError::Length)?;
    if out.len() < FRAME_HEADER_LEN {
        return Err(DerpError::Length);
    }
    out[0] = frame_type as u8;
    out[1..5].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

fn json_has_version_two(json: &[u8]) -> bool {
    json.windows(11).any(|window| window == b"\"version\":2")
        || json.windows(12).any(|window| window == b"\"Version\": 2")
        || json.windows(11).any(|window| window == b"\"Version\":2")
}

fn valid_http_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RngError;
    use std::future::Future;
    use std::task::{Context, Poll};
    use std::vec::Vec;

    struct TestRng(u8);

    impl Rng for TestRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            for byte in out {
                self.0 = self.0.wrapping_mul(17).wrapping_add(29);
                *byte = self.0;
            }
            Ok(())
        }
    }

    /// Deliberately non-verifying transport, confined to this synthetic test.
    struct MockTls {
        input: Vec<u8>,
        cursor: usize,
        output: Vec<u8>,
    }

    impl TlsTransport for MockTls {
        async fn connect_verified(
            &mut self,
            _endpoint: Endpoint,
            server_name: &str,
        ) -> Result<(), TransportError> {
            if server_name == "derp.test" {
                Ok(())
            } else {
                Err(TransportError::Authentication)
            }
        }

        async fn read(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
            let count = out.len().min(self.input.len().saturating_sub(self.cursor));
            out[..count].copy_from_slice(&self.input[self.cursor..self.cursor + count]);
            self.cursor += count;
            Ok(count)
        }

        async fn write(&mut self, data: &[u8]) -> Result<usize, TransportError> {
            self.output.extend_from_slice(data);
            Ok(data.len())
        }

        async fn flush(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    struct YieldingTls {
        input: Vec<u8>,
        cursor: usize,
        yield_next: bool,
    }

    impl TlsTransport for YieldingTls {
        async fn connect_verified(
            &mut self,
            _endpoint: Endpoint,
            _server_name: &str,
        ) -> Result<(), TransportError> {
            Ok(())
        }

        async fn read(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
            std::future::poll_fn(|context| {
                if self.yield_next {
                    self.yield_next = false;
                    context.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.yield_next = true;
                let count = 2
                    .min(out.len())
                    .min(self.input.len().saturating_sub(self.cursor));
                out[..count].copy_from_slice(&self.input[self.cursor..self.cursor + count]);
                self.cursor += count;
                Poll::Ready(Ok(count))
            })
            .await
        }

        async fn write(&mut self, data: &[u8]) -> Result<usize, TransportError> {
            Ok(data.len())
        }

        async fn flush(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        let mut future = std::pin::pin!(future);
        loop {
            match Future::poll(future.as_mut(), &mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    #[test]
    fn frame_parsing_and_send_packet() {
        let node = NodePrivateKey::from_bytes([7u8; 32]);
        let mut session = DerpSession::new(node);
        session.ready = true;
        let peer = NodePublicKey::from_bytes([9u8; 32]);
        let mut out = [0u8; 128];
        let len = session
            .build_send_packet(peer, b"wireguard", &mut out)
            .unwrap()
            .len();
        let frame = parse_frame(&out[..len]).unwrap();
        assert_eq!(frame.frame_type, FrameType::SendPacket);
        assert_eq!(&frame.payload[..32], peer.as_bytes());
        assert_eq!(&frame.payload[32..], b"wireguard");
    }

    #[test]
    fn cancelled_receive_resumes_partial_frame() {
        let peer = NodePublicKey::from_bytes([9u8; 32]);
        let mut frame = [0u8; FRAME_HEADER_LEN + 32 + 4];
        encode_header(FrameType::RecvPacket, 36, &mut frame).unwrap();
        frame[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 32].copy_from_slice(peer.as_bytes());
        frame[FRAME_HEADER_LEN + 32..].copy_from_slice(b"data");

        let mut session = DerpSession::new(NodePrivateKey::from_bytes([7u8; 32]));
        session.ready = true;
        let mut frame_buffer = [0u8; 128];
        let mut client = DerpClient {
            transport: YieldingTls {
                input: frame.to_vec(),
                cursor: 0,
                yield_next: false,
            },
            session,
            frame_buffer: &mut frame_buffer,
            frame_read: 0,
            frame_total: None,
        };
        let mut output = [0u8; 16];

        {
            let mut receive = std::pin::pin!(client.receive(&mut output));
            let waker = std::task::Waker::noop();
            let mut context = Context::from_waker(waker);
            assert!(matches!(receive.as_mut().poll(&mut context), Poll::Pending));
        }
        assert_eq!(client.frame_read, 2);

        assert_eq!(
            block_on(client.receive(&mut output)),
            Ok(DerpIncoming::Packet {
                source: peer,
                len: 4,
            })
        );
        assert_eq!(&output[..4], b"data");
        assert_eq!(client.frame_read, 0);
        assert_eq!(client.frame_total, None);
    }

    #[test]
    fn server_key_magic_and_ping_pong() {
        let node = NodePrivateKey::from_bytes([7u8; 32]);
        let mut session = DerpSession::new(node);
        let mut greeting = [0u8; 45];
        encode_header(FrameType::ServerKey, 40, &mut greeting).unwrap();
        greeting[5..13].copy_from_slice(&SERVER_KEY_MAGIC);
        greeting[13..45].copy_from_slice(&[4u8; 32]);
        session
            .accept_server_key(parse_frame(&greeting).unwrap())
            .unwrap();
        session.ready = true;

        let frame = Frame {
            frame_type: FrameType::Ping,
            payload: b"12345678",
        };
        let mut pong = [0u8; 13];
        let DerpEvent::Reply(reply) = session.receive(frame, &mut pong).unwrap() else {
            panic!("expected pong");
        };
        assert_eq!(reply[0], FrameType::Pong as u8);
        assert_eq!(&reply[5..], b"12345678");
    }

    #[test]
    fn upgrade_request_contains_no_secret() {
        let mut out = [0u8; 128];
        let request = encode_upgrade_request("derp1.tailscale.com", &mut out).unwrap();
        assert!(request.starts_with(b"GET /derp HTTP/1.1\r\n"));
        assert!(request.windows(13).any(|w| w == b"Upgrade: DERP"));
    }

    #[test]
    fn async_derp_connection_completes_identity_handshake() {
        let node = NodePrivateKey::from_bytes([7u8; 32]);
        let server_secret = SecretKey::from([4u8; 32]);
        let server_public = server_secret.public_key();

        let mut input = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n".to_vec();
        let mut greeting = [0u8; 45];
        encode_header(FrameType::ServerKey, 40, &mut greeting).unwrap();
        greeting[5..13].copy_from_slice(&SERVER_KEY_MAGIC);
        greeting[13..45].copy_from_slice(server_public.as_bytes());
        input.extend_from_slice(&greeting);

        let nonce = [3u8; 24];
        let node_public = PublicKey::from(*node.public().as_bytes());
        let cipher = SalsaBox::new(&node_public, &server_secret);
        let mut sealed: AeadVec<u8, 64> = AeadVec::new();
        sealed.extend_from_slice(b"{\"version\":2}").unwrap();
        cipher
            .encrypt_in_place((&nonce).into(), &[], &mut sealed)
            .unwrap();
        let body_len = nonce.len() + sealed.len();
        let mut server_info = [0u8; 128];
        encode_header(FrameType::ServerInfo, body_len, &mut server_info).unwrap();
        server_info[5..29].copy_from_slice(&nonce);
        server_info[29..29 + sealed.len()].copy_from_slice(&sealed);
        input.extend_from_slice(&server_info[..FRAME_HEADER_LEN + body_len]);

        let transport = MockTls {
            input,
            cursor: 0,
            output: Vec::new(),
        };
        let endpoint = Endpoint::new(core::net::Ipv4Addr::new(192, 0, 2, 9), 443);
        let mut rng = TestRng(1);
        let mut http = [0u8; 256];
        let mut frame = [0u8; MIN_DERP_FRAME_BUFFER];
        let client = block_on(DerpClient::connect(
            transport,
            endpoint,
            "derp.test",
            node,
            &mut rng,
            &mut http,
            &mut frame,
        ))
        .unwrap();
        assert!(client.is_ready());
    }
}
