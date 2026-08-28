//! Async TS2021 registration and map-stream orchestration.

use core::fmt::Write as _;
use core::num::NonZeroUsize;
use core::str;

use heapless::{String, Vec};
use serde::Serialize;

use crate::control::h2::{CLIENT_PREFACE, H2_FRAME_HEADER_LEN, H2FrameHeader};
use crate::control::{
    CONTROL_INIT_BASE64_LEN, ControlHandshake, ControlMap, ControlNoiseBuffers, ControlNoiseIo,
    H2Error, MapError, MapEvent, NoiseError, OwnedControlNoiseBuffers, Registration,
    apply_map_response, encode_request_headers, parse_control_key, parse_map_response,
    parse_registration_response,
};
use crate::traits::{tls_read_exact, tls_write_all};
use crate::{
    CAPABILITY_VERSION, DiscoPrivateKey, Endpoint, KeySet, MachinePublicKey, Rng, TlsTransport,
    TransportError,
};

/// Minimum scratch space for HTTP headers, request JSON, and HPACK blocks.
pub const MIN_HTTP_SCRATCH: usize = 2048;
/// Maximum underlay UDP endpoints advertised by this bounded client.
pub const MAX_CONTROL_ENDPOINTS: usize = 4;
const MAX_CONTROL_ENDPOINT_TEXT: usize = 21;
const CONTROL_PROLOGUE_PREFIX: &[u8] = b"Tailscale Control Protocol v";
const CHALLENGE_MAGIC: [u8; 5] = [0xff, 0xff, 0xff, b'T', b'S'];
const MAX_CHALLENGE: usize = 1024;

/// Parsed target of an authenticated control-plane HTTPS ping callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlPingTarget<'a> {
    /// DNS hostname authenticated by the TLS certificate.
    pub hostname: &'a str,
    /// HTTPS port, normally 443.
    pub port: u16,
    /// HTTP authority, including an explicit non-default port when present.
    pub authority: &'a str,
    /// Request target beginning with `/`, or an empty string for `/`.
    pub request_target: &'a str,
}

/// Parse the bounded HTTPS URL carried in a control `PingRequest`.
///
/// Only certificate-authenticated DNS HTTPS endpoints are accepted. Userinfo,
/// fragments, IPv6 literals, whitespace, and control characters are rejected.
pub fn parse_control_ping_url(url: &str) -> Result<ControlPingTarget<'_>, ControlError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(ControlError::Configuration)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let request_target = &rest[authority_end..];
    validate_ping_url_parts(authority, request_target)?;
    let (hostname, port) = parse_ping_authority(authority)?;
    Ok(ControlPingTarget {
        hostname,
        port,
        authority,
        request_target,
    })
}

fn validate_ping_url_parts(authority: &str, request_target: &str) -> Result<(), ControlError> {
    let unsafe_authority = [
        authority.is_empty(),
        authority.contains('@'),
        authority.contains('['),
        authority.contains(']'),
    ]
    .into_iter()
    .any(core::convert::identity);
    let unsafe_target = [
        request_target.starts_with('#'),
        request_target.contains('#'),
        request_target.bytes().any(unsafe_url_byte),
    ]
    .into_iter()
    .any(core::convert::identity);
    if unsafe_authority || unsafe_target {
        return Err(ControlError::Configuration);
    }
    Ok(())
}

fn parse_ping_authority(authority: &str) -> Result<(&str, u16), ControlError> {
    match authority.rsplit_once(':') {
        Some((hostname, port)) => parse_explicit_ping_authority(hostname, port),
        None => validate_ping_hostname(authority).map(|hostname| (hostname, 443)),
    }
}

fn parse_explicit_ping_authority<'a>(
    hostname: &'a str,
    port: &str,
) -> Result<(&'a str, u16), ControlError> {
    let port = port
        .parse::<u16>()
        .map_err(|_| ControlError::Configuration)?;
    if port == 0 {
        return Err(ControlError::Configuration);
    }
    Ok((validate_ping_hostname(hostname)?, port))
}

fn validate_ping_hostname(hostname: &str) -> Result<&str, ControlError> {
    if valid_hostname(hostname) {
        Ok(hostname)
    } else {
        Err(ControlError::Configuration)
    }
}

fn unsafe_url_byte(byte: u8) -> bool {
    byte.is_ascii_control() || byte.is_ascii_whitespace()
}

/// Answer a control-plane ping callback with a verified HTTPS `HEAD` request.
///
/// The transport is intentionally consumed: callers can reuse its backing
/// buffers after this one-shot request completes or fails.
pub async fn answer_control_ping_and_abort<K: TlsTransport>(
    mut transport: K,
    endpoint: Endpoint,
    target: ControlPingTarget<'_>,
    scratch: &mut [u8],
) -> Result<(), ControlError> {
    transport
        .connect_verified(endpoint, target.hostname)
        .await?;
    let request_len = build_control_ping_request(target, scratch)?;
    tls_write_all(&mut transport, &scratch[..request_len]).await?;
    let header_len = read_http1_headers(&mut transport, scratch).await?;
    let code = status_code(&scratch[..header_len])?;
    validate_ping_status(code)
}

fn validate_ping_status(code: u16) -> Result<(), ControlError> {
    (100..=599)
        .contains(&code)
        .then_some(())
        .ok_or(ControlError::Http1)
}

/// Fetch and parse the control-plane Noise public key over verified TLS.
///
/// This phase is separate so constrained callers can drop its TLS client
/// before constructing the long-lived control TLS client. [`ControlClient::connect`]
/// remains the convenient combined workflow.
pub async fn fetch_control_key<K: TlsTransport>(
    mut transport: K,
    endpoint: Endpoint,
    hostname: &str,
    scratch: &mut [u8],
) -> Result<MachinePublicKey, ControlError> {
    let control_key = read_control_key(&mut transport, endpoint, hostname, scratch).await?;
    transport.close().await?;
    Ok(control_key)
}

/// Fetch the authenticated control key and then abort the one-shot transport.
///
/// The complete length-delimited HTTP response is read before this returns, so
/// a constrained caller may discard the connection instead of carrying the
/// much larger consuming TLS close future. This does not weaken certificate,
/// hostname, response framing, or control-key validation.
pub async fn fetch_control_key_and_abort<K: TlsTransport>(
    mut transport: K,
    endpoint: Endpoint,
    hostname: &str,
    scratch: &mut [u8],
) -> Result<MachinePublicKey, ControlError> {
    read_control_key(&mut transport, endpoint, hostname, scratch).await
}

async fn read_control_key<K: TlsTransport>(
    transport: &mut K,
    endpoint: Endpoint,
    hostname: &str,
    scratch: &mut [u8],
) -> Result<MachinePublicKey, ControlError> {
    validate_control_key_request(hostname, scratch.len())?;
    transport.connect_verified(endpoint, hostname).await?;
    send_control_key_request(transport, hostname, scratch).await?;
    receive_control_key_response(transport, scratch).await
}

fn validate_control_key_request(hostname: &str, scratch_len: usize) -> Result<(), ControlError> {
    [scratch_len >= MIN_HTTP_SCRATCH, valid_hostname(hostname)]
        .into_iter()
        .all(core::convert::identity)
        .then_some(())
        .ok_or(ControlError::Configuration)
}

async fn send_control_key_request<K: TlsTransport>(
    transport: &mut K,
    hostname: &str,
    scratch: &mut [u8],
) -> Result<(), ControlError> {
    let request_len = build_key_request(hostname, CAPABILITY_VERSION, scratch)?;
    tls_write_all(transport, &scratch[..request_len]).await?;
    Ok(())
}

async fn receive_control_key_response<K: TlsTransport>(
    transport: &mut K,
    scratch: &mut [u8],
) -> Result<MachinePublicKey, ControlError> {
    let header_len = read_http1_headers(transport, scratch).await?;
    let content_len = control_key_content_length(&scratch[..header_len], scratch.len())?;
    tls_read_exact(transport, &mut scratch[..content_len]).await?;
    parse_control_key(&scratch[..content_len]).map_err(Into::into)
}

fn control_key_content_length(headers: &[u8], capacity: usize) -> Result<usize, ControlError> {
    if status_code(headers)? != 200 {
        return Err(ControlError::Http1);
    }
    let content_len = content_length(headers)?;
    if content_len > capacity {
        return Err(ControlError::BufferTooSmall);
    }
    Ok(content_len)
}

/// Resolved and authenticated control endpoint configuration.
#[derive(Clone, Copy, Debug)]
pub struct ControlConfig<'a> {
    /// Certificate and HTTP authority name.
    pub hostname: &'a str,
    /// Pre-resolved public control endpoint, normally port 443.
    pub endpoint: Endpoint,
    /// Bounded device hostname sent to control.
    pub device_hostname: &'a str,
    /// Process-ephemeral discovery key advertised for DERP disco messages.
    pub disco_key: &'a DiscoPrivateKey,
}

/// End-to-end control workflow failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlError {
    /// Caller scratch/body buffer is too small.
    BufferTooSmall,
    /// A length-prefixed map body does not fit the caller's buffer.
    MapBodyTooLarge {
        /// Authenticated map-body length advertised by the control stream.
        required: usize,
        /// Bytes available in the caller's map buffer.
        available: usize,
    },
    /// Hostname or request field cannot be encoded safely.
    Configuration,
    /// Verified TLS transport failed.
    Transport(TransportError),
    /// HTTP/1 response or upgrade was malformed/unsuccessful.
    Http1,
    /// Noise IK handshake or record failed.
    Noise(NoiseError),
    /// HTTP/2 state/frame failed.
    H2(H2Error),
    /// Control JSON/key/address failed validation.
    Map(MapError),
    /// The map stream ended.
    MapClosed,
}

impl From<TransportError> for ControlError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<NoiseError> for ControlError {
    fn from(error: NoiseError) -> Self {
        Self::Noise(error)
    }
}

impl From<H2Error> for ControlError {
    fn from(error: H2Error) -> Self {
        Self::H2(error)
    }
}

impl From<MapError> for ControlError {
    fn from(error: MapError) -> Self {
        Self::Map(error)
    }
}

fn validate_control_connection(
    config: &ControlConfig<'_>,
    scratch_len: usize,
) -> Result<(), ControlError> {
    [
        scratch_len >= MIN_HTTP_SCRATCH,
        valid_hostname(config.hostname),
        valid_device_hostname(config.device_hostname),
    ]
    .into_iter()
    .all(core::convert::identity)
    .then_some(())
    .ok_or(ControlError::Configuration)
}

async fn establish_control_noise<T, B>(
    mut transport: T,
    config: &ControlConfig<'_>,
    keys: &KeySet,
    control_key: MachinePublicKey,
    rng: &mut impl Rng,
    scratch: &mut [u8],
    buffers: B,
) -> Result<ControlNoiseIo<T, B>, ControlError>
where
    T: TlsTransport,
    B: ControlNoiseBuffers,
{
    let (handshake, request_len) =
        build_upgrade_handshake(config.hostname, keys, control_key, rng, scratch)?;
    let mut response =
        exchange_control_upgrade(&mut transport, config, request_len, scratch).await?;
    let session = handshake.finish(&keys.machine, &mut response)?;
    Ok(ControlNoiseIo::new(transport, session, buffers))
}

fn build_upgrade_handshake(
    hostname: &str,
    keys: &KeySet,
    control_key: MachinePublicKey,
    rng: &mut impl Rng,
    scratch: &mut [u8],
) -> Result<(ControlHandshake, usize), ControlError> {
    let mut prologue = [0u8; 64];
    let prologue_len = build_control_prologue(CAPABILITY_VERSION, &mut prologue)?;
    let (handshake, initiation) =
        ControlHandshake::start(&prologue[..prologue_len], &keys.machine, control_key, rng)?;
    let mut encoded = [0u8; CONTROL_INIT_BASE64_LEN];
    let encoded_len = ControlHandshake::encode_http_header(&initiation, &mut encoded)?;
    let request_len = build_upgrade_request(hostname, &encoded[..encoded_len], scratch)?;
    Ok((handshake, request_len))
}

async fn exchange_control_upgrade<T: TlsTransport>(
    transport: &mut T,
    config: &ControlConfig<'_>,
    request_len: usize,
    scratch: &mut [u8],
) -> Result<[u8; 51], ControlError> {
    send_control_upgrade(transport, config, request_len, scratch).await?;
    receive_control_upgrade(transport, scratch).await
}

async fn send_control_upgrade<T: TlsTransport>(
    transport: &mut T,
    config: &ControlConfig<'_>,
    request_len: usize,
    scratch: &[u8],
) -> Result<(), ControlError> {
    transport
        .connect_verified(config.endpoint, config.hostname)
        .await?;
    tls_write_all(transport, &scratch[..request_len]).await?;
    Ok(())
}

async fn receive_control_upgrade<T: TlsTransport>(
    transport: &mut T,
    scratch: &mut [u8],
) -> Result<[u8; 51], ControlError> {
    let header_len = read_http1_headers(transport, scratch).await?;
    require_upgrade_status(&scratch[..header_len])?;
    let mut response = [0u8; 51];
    tls_read_exact(transport, &mut response).await?;
    Ok(response)
}

fn require_upgrade_status(headers: &[u8]) -> Result<(), ControlError> {
    (status_code(headers)? == 101)
        .then_some(())
        .ok_or(ControlError::Http1)
}

/// Long-lived authenticated control connection.
pub struct ControlClient<T, B = OwnedControlNoiseBuffers> {
    io: ControlNoiseIo<T, B>,
    authority: heapless::String<64>,
    device_hostname: heapless::String<64>,
    node_key_text: [u8; 72],
    node_key_len: usize,
    disco_key_text: [u8; 73],
    disco_key_len: usize,
    next_stream_id: u32,
    map_stream_id: Option<u32>,
    map_headers_seen: bool,
    preferred_derp: u16,
    prefetched: [u8; 5],
    prefetched_start: usize,
    prefetched_end: usize,
    data_stream: u32,
    data_remaining: usize,
    data_padding: usize,
    data_flow_len: usize,
    data_end_stream: bool,
}

impl<T: TlsTransport> ControlClient<T, OwnedControlNoiseBuffers> {
    /// Fetch the control key over verified TLS, perform TS2021 Noise IK, and
    /// initialize a bounded HTTP/2 connection.
    pub async fn connect<K: TlsTransport>(
        key_transport: K,
        transport: T,
        config: ControlConfig<'_>,
        keys: &KeySet,
        rng: &mut impl Rng,
        scratch: &mut [u8],
    ) -> Result<Self, ControlError> {
        let control_key =
            fetch_control_key(key_transport, config.endpoint, config.hostname, scratch).await?;
        Self::connect_with_key(transport, config, keys, control_key, rng, scratch).await
    }

    /// Perform TS2021 Noise IK using an authenticated key fetched by
    /// [`fetch_control_key`], then initialize the bounded HTTP/2 connection.
    pub async fn connect_with_key(
        transport: T,
        config: ControlConfig<'_>,
        keys: &KeySet,
        control_key: MachinePublicKey,
        rng: &mut impl Rng,
        scratch: &mut [u8],
    ) -> Result<Self, ControlError> {
        Self::connect_with_key_and_buffers(
            transport,
            config,
            keys,
            control_key,
            rng,
            scratch,
            OwnedControlNoiseBuffers::default(),
        )
        .await
    }
}

impl<T: TlsTransport, B: ControlNoiseBuffers> ControlClient<T, B> {
    /// Perform TS2021 Noise IK using caller-selected record storage.
    ///
    /// Embedded callers can provide borrowed static buffers so the large
    /// records are not moved through async future state or poll results.
    pub async fn connect_with_key_and_buffers(
        transport: T,
        config: ControlConfig<'_>,
        keys: &KeySet,
        control_key: MachinePublicKey,
        rng: &mut impl Rng,
        scratch: &mut [u8],
        buffers: B,
    ) -> Result<Self, ControlError> {
        validate_control_connection(&config, scratch.len())?;
        let io =
            establish_control_noise(transport, &config, keys, control_key, rng, scratch, buffers)
                .await?;
        let mut client = Self::from_connected_io(io, &config, keys)?;
        client.initialize_h2().await?;
        Ok(client)
    }

    fn from_connected_io(
        io: ControlNoiseIo<T, B>,
        config: &ControlConfig<'_>,
        keys: &KeySet,
    ) -> Result<Self, ControlError> {
        let authority =
            heapless::String::try_from(config.hostname).map_err(|_| ControlError::Configuration)?;
        let device_hostname = heapless::String::try_from(config.device_hostname)
            .map_err(|_| ControlError::Configuration)?;
        let mut client = Self {
            io,
            authority,
            device_hostname,
            node_key_text: [0; 72],
            node_key_len: 0,
            disco_key_text: [0; 73],
            disco_key_len: 0,
            next_stream_id: 1,
            map_stream_id: None,
            map_headers_seen: false,
            preferred_derp: 0,
            prefetched: [0; 5],
            prefetched_start: 0,
            prefetched_end: 0,
            data_stream: 0,
            data_remaining: 0,
            data_padding: 0,
            data_flow_len: 0,
            data_end_stream: false,
        };
        client.node_key_len = keys
            .node
            .public()
            .write_prefixed(&mut client.node_key_text)
            .map_err(|_| ControlError::Configuration)?;
        client.disco_key_len = config
            .disco_key
            .public()
            .write_prefixed(&mut client.disco_key_text)
            .map_err(|_| ControlError::Configuration)?;
        Ok(client)
    }

    async fn initialize_h2(&mut self) -> Result<(), ControlError> {
        self.io.write_all(CLIENT_PREFACE).await?;
        self.send_frame(
            H2FrameHeader {
                length: 0,
                frame_type: 4,
                flags: 0,
                stream_id: 0,
            },
            &[],
        )
        .await?;
        self.read_optional_challenge().await
    }

    /// Register the node with a caller-supplied Tailscale auth key.
    ///
    /// The auth key is written only into `scratch` for the duration of this
    /// request. The caller should zeroize that buffer after this returns.
    pub async fn register(
        &mut self,
        auth_key: &str,
        ephemeral: bool,
        scratch: &mut [u8],
        response: &mut [u8],
    ) -> Result<Registration, ControlError> {
        if scratch.len() < MIN_HTTP_SCRATCH || auth_key.is_empty() {
            return Err(ControlError::BufferTooSmall);
        }
        let body_len = build_registration_json(
            CAPABILITY_VERSION,
            self.node_key(),
            auth_key,
            &self.device_hostname,
            ephemeral,
            scratch,
        )?;
        let hpack_len = 512.min(response.len());
        let stream = self
            .send_post(
                "/machine/register",
                &scratch[..body_len],
                &mut response[..hpack_len],
            )
            .await?;
        let response_len = self.read_complete_response(stream, response).await?;
        parse_registration_response(&response[..response_len]).map_err(Into::into)
    }

    /// Start the long-lived map request. Only one map stream may be active.
    pub async fn start_map(&mut self, scratch: &mut [u8]) -> Result<(), ControlError> {
        self.start_map_with_endpoints(scratch, &[]).await
    }

    /// Start the long-lived map request while advertising bounded IPv4 UDP
    /// endpoints on which this node is already listening.
    pub async fn start_map_with_endpoints(
        &mut self,
        scratch: &mut [u8],
        endpoints: &[Endpoint],
    ) -> Result<(), ControlError> {
        validate_map_start(self.map_stream_id.is_some(), scratch.len())?;
        let body_len = build_map_json(
            CAPABILITY_VERSION,
            self.node_key(),
            self.disco_key(),
            &self.device_hostname,
            self.preferred_derp,
            endpoints,
            scratch,
        )?;
        let mut hpack = [0u8; 512];
        let stream = self
            .send_post("/machine/map", &scratch[..body_len], &mut hpack)
            .await?;
        self.map_stream_id = Some(stream);
        self.await_headers(stream).await?;
        self.map_headers_seen = true;
        Ok(())
    }

    /// Report the DERP region on which this node is actively listening.
    ///
    /// This endpoint update must be sent before starting the long-lived map
    /// stream because this bounded HTTP/2 client deliberately processes only
    /// one response body at a time.
    pub async fn update_home_derp(
        &mut self,
        region: u16,
        scratch: &mut [u8],
        response: &mut [u8],
    ) -> Result<(), ControlError> {
        self.update_endpoints(region, &[], scratch, response).await
    }

    /// Report the active DERP region and bounded IPv4 UDP endpoints before
    /// starting the long-lived map stream.
    pub async fn update_endpoints(
        &mut self,
        region: u16,
        endpoints: &[Endpoint],
        scratch: &mut [u8],
        response: &mut [u8],
    ) -> Result<(), ControlError> {
        validate_endpoint_update(
            self.map_stream_id.is_some(),
            region,
            scratch.len(),
            response.len(),
        )?;
        let body_len = build_endpoint_update_json(
            CAPABILITY_VERSION,
            self.node_key(),
            self.disco_key(),
            &self.device_hostname,
            region,
            endpoints,
            scratch,
        )?;
        let hpack_len = 512.min(response.len());
        let stream = self
            .send_post(
                "/machine/map",
                &scratch[..body_len],
                &mut response[..hpack_len],
            )
            .await?;
        let _ = self.read_complete_response(stream, response).await?;
        self.preferred_derp = region;
        Ok(())
    }

    /// Read and parse the first complete length-prefixed map response.
    pub async fn next_map(&mut self, json: &mut [u8]) -> Result<ControlMap, ControlError> {
        let length = self.read_map_json(json).await?;
        parse_map_response(&json[..length]).map_err(Into::into)
    }

    /// Read the next keepalive or incremental map response and apply it
    /// atomically to `current`.
    pub async fn next_map_update(
        &mut self,
        current: &mut ControlMap,
        json: &mut [u8],
    ) -> Result<MapEvent, ControlError> {
        let length = self.read_map_json(json).await?;
        apply_map_response(current, &json[..length]).map_err(Into::into)
    }

    /// Close the authenticated channel.
    pub async fn close(&mut self) -> Result<(), ControlError> {
        self.io.close().await.map_err(Into::into)
    }

    fn node_key(&self) -> &str {
        str::from_utf8(&self.node_key_text[..self.node_key_len])
            .expect("canonical node key is ASCII")
    }

    fn disco_key(&self) -> &str {
        str::from_utf8(&self.disco_key_text[..self.disco_key_len])
            .expect("canonical disco key is ASCII")
    }

    /// Read one complete length-prefixed JSON message from the active map
    /// stream without parsing it.
    ///
    /// Constrained targets can use this boundary to parse into static storage
    /// outside the async poll frame. [`Self::next_map`] and
    /// [`Self::next_map_update`] remain the convenient combined operations.
    pub async fn read_map_json(&mut self, json: &mut [u8]) -> Result<usize, ControlError> {
        let stream = self.map_stream_id.ok_or(ControlError::Configuration)?;
        self.ensure_map_headers(stream).await?;
        let mut length = [0u8; 4];
        self.read_stream_exact(stream, &mut length).await?;
        let length = u32::from_le_bytes(length) as usize;
        validate_map_body_length(length, json.len())?;
        self.read_stream_exact(stream, &mut json[..length]).await?;
        Ok(length)
    }

    async fn ensure_map_headers(&mut self, stream: u32) -> Result<(), ControlError> {
        if self.map_headers_seen {
            return Ok(());
        }
        self.await_headers(stream).await?;
        self.map_headers_seen = true;
        Ok(())
    }

    async fn send_post(
        &mut self,
        path: &str,
        body: &[u8],
        hpack: &mut [u8],
    ) -> Result<u32, ControlError> {
        let stream = self.next_stream_id;
        self.next_stream_id = self
            .next_stream_id
            .checked_add(2)
            .ok_or(ControlError::H2(H2Error::Stream))?;
        let header_len =
            encode_request_headers(&self.authority, path, body.len(), self.node_key(), hpack)?;
        self.send_frame(
            H2FrameHeader {
                length: header_len,
                frame_type: 1,
                flags: 0x04,
                stream_id: stream,
            },
            &hpack[..header_len],
        )
        .await?;
        self.send_frame(
            H2FrameHeader {
                length: body.len(),
                frame_type: 0,
                flags: 0x01,
                stream_id: stream,
            },
            body,
        )
        .await?;
        Ok(stream)
    }

    async fn read_complete_response(
        &mut self,
        stream: u32,
        out: &mut [u8],
    ) -> Result<usize, ControlError> {
        let mut used = 0usize;
        loop {
            let header = self.read_frame_header().await?;
            let complete = self
                .read_response_frame(stream, header, &mut used, out)
                .await?;
            if let Some(length) = complete {
                return Ok(length);
            }
        }
    }

    async fn read_response_frame(
        &mut self,
        stream: u32,
        header: H2FrameHeader,
        used: &mut usize,
        out: &mut [u8],
    ) -> Result<Option<usize>, ControlError> {
        match response_frame_kind(header, stream) {
            ResponseFrameKind::Data => self.read_response_data(stream, header, used, out).await,
            ResponseFrameKind::Headers => self.read_response_headers(header, *used).await,
            ResponseFrameKind::Control => self.handle_control_frame(header).await.map(|()| None),
        }
    }

    async fn read_response_data(
        &mut self,
        stream: u32,
        header: H2FrameHeader,
        used: &mut usize,
        out: &mut [u8],
    ) -> Result<Option<usize>, ControlError> {
        let (data_len, padding) = self.data_lengths(header).await?;
        let end = used
            .checked_add(data_len)
            .filter(|end| *end <= out.len())
            .ok_or(ControlError::BufferTooSmall)?;
        self.read_exact(&mut out[*used..end]).await?;
        *used = end;
        self.discard(padding).await?;
        self.send_window_updates(stream, header.length).await?;
        Ok(end_stream(header).then_some(*used))
    }

    async fn read_response_headers(
        &mut self,
        header: H2FrameHeader,
        used: usize,
    ) -> Result<Option<usize>, ControlError> {
        require_end_headers(header)?;
        self.discard(header.length).await?;
        Ok(end_stream(header).then_some(used))
    }

    async fn await_headers(&mut self, stream: u32) -> Result<(), ControlError> {
        loop {
            let header = self.read_frame_header().await?;
            if is_stream_frame(header, 1, stream) {
                return self.accept_map_headers(header).await;
            }
            self.handle_control_frame(header).await?;
        }
    }

    async fn accept_map_headers(&mut self, header: H2FrameHeader) -> Result<(), ControlError> {
        require_end_headers(header)?;
        self.discard(header.length).await?;
        if end_stream(header) {
            return Err(ControlError::MapClosed);
        }
        Ok(())
    }

    async fn read_stream_exact(
        &mut self,
        stream: u32,
        mut out: &mut [u8],
    ) -> Result<(), ControlError> {
        while !out.is_empty() {
            let Some(take) = self.stream_take(out.len()) else {
                self.prepare_next_data(stream).await?;
                continue;
            };
            self.read_exact(&mut out[..take]).await?;
            self.data_remaining -= take;
            out = &mut out[take..];
        }
        Ok(())
    }

    fn stream_take(&self, wanted: usize) -> Option<usize> {
        NonZeroUsize::new(self.data_remaining).map(|remaining| wanted.min(remaining.get()))
    }

    async fn prepare_next_data(&mut self, stream: u32) -> Result<(), ControlError> {
        if self.data_padding != 0 {
            self.finish_data_frame().await?;
        }
        if self.data_end_stream {
            return Err(ControlError::MapClosed);
        }
        self.load_next_data(stream).await
    }

    async fn finish_data_frame(&mut self) -> Result<(), ControlError> {
        self.discard(self.data_padding).await?;
        self.data_padding = 0;
        self.send_window_updates(self.data_stream, self.data_flow_len)
            .await?;
        self.data_flow_len = 0;
        Ok(())
    }

    async fn load_next_data(&mut self, stream: u32) -> Result<(), ControlError> {
        loop {
            let header = self.read_frame_header().await?;
            if is_stream_frame(header, 0, stream) {
                return self.accept_data_frame(stream, header).await;
            }
            self.handle_control_frame(header).await?;
        }
    }

    async fn accept_data_frame(
        &mut self,
        stream: u32,
        header: H2FrameHeader,
    ) -> Result<(), ControlError> {
        let (data_len, padding) = self.data_lengths(header).await?;
        self.data_stream = stream;
        self.data_remaining = data_len;
        self.data_padding = padding;
        self.data_flow_len = header.length;
        self.data_end_stream = end_stream(header);
        Ok(())
    }

    async fn data_lengths(
        &mut self,
        header: H2FrameHeader,
    ) -> Result<(usize, usize), ControlError> {
        if header.flags & 0x08 == 0 {
            return Ok((header.length, 0));
        }
        if header.length == 0 {
            return Err(ControlError::H2(H2Error::Unsupported));
        }
        let mut pad = [0u8; 1];
        self.read_exact(&mut pad).await?;
        let padding = pad[0] as usize;
        if padding + 1 > header.length {
            return Err(ControlError::H2(H2Error::Unsupported));
        }
        Ok((header.length - padding - 1, padding))
    }

    async fn handle_control_frame(&mut self, header: H2FrameHeader) -> Result<(), ControlError> {
        match control_frame_kind(header.frame_type) {
            ControlFrameKind::Settings => self.handle_settings(header).await,
            ControlFrameKind::Ping => self.handle_ping(header).await,
            ControlFrameKind::WindowUpdate => self.discard(header.length).await,
            ControlFrameKind::Closed => self.close_frame(header.length).await,
            ControlFrameKind::Unsupported => self.reject_frame(header.length).await,
        }
    }

    async fn handle_settings(&mut self, header: H2FrameHeader) -> Result<(), ControlError> {
        if header.stream_id != 0 {
            return self.reject_frame(header.length).await;
        }
        if header.flags & 0x01 != 0 {
            return require_empty_frame(header);
        }
        if !header.length.is_multiple_of(6) {
            return Err(ControlError::H2(H2Error::Unsupported));
        }
        self.discard(header.length).await?;
        self.send_frame(
            H2FrameHeader {
                length: 0,
                frame_type: 4,
                flags: 0x01,
                stream_id: 0,
            },
            &[],
        )
        .await
    }

    async fn handle_ping(&mut self, header: H2FrameHeader) -> Result<(), ControlError> {
        if header.stream_id != 0 || header.length != 8 {
            return self.reject_frame(header.length).await;
        }
        let mut opaque = [0u8; 8];
        self.read_exact(&mut opaque).await?;
        if header.flags & 0x01 == 0 {
            self.send_ping_ack(&opaque).await?;
        }
        Ok(())
    }

    async fn send_ping_ack(&mut self, opaque: &[u8; 8]) -> Result<(), ControlError> {
        self.send_frame(
            H2FrameHeader {
                length: opaque.len(),
                frame_type: 6,
                flags: 0x01,
                stream_id: 0,
            },
            opaque,
        )
        .await
    }

    async fn reject_frame(&mut self, length: usize) -> Result<(), ControlError> {
        self.discard(length).await?;
        Err(ControlError::H2(H2Error::Unsupported))
    }

    async fn close_frame(&mut self, length: usize) -> Result<(), ControlError> {
        self.discard(length).await?;
        Err(ControlError::MapClosed)
    }

    async fn send_window_updates(
        &mut self,
        stream: u32,
        consumed: usize,
    ) -> Result<(), ControlError> {
        if consumed == 0 || consumed > 0x7fff_ffff {
            return Ok(());
        }
        let increment = (consumed as u32).to_be_bytes();
        for stream_id in [0, stream] {
            self.send_frame(
                H2FrameHeader {
                    length: 4,
                    frame_type: 8,
                    flags: 0,
                    stream_id,
                },
                &increment,
            )
            .await?;
        }
        Ok(())
    }

    async fn send_frame(
        &mut self,
        header: H2FrameHeader,
        payload: &[u8],
    ) -> Result<(), ControlError> {
        if header.length != payload.len() {
            return Err(ControlError::H2(H2Error::FrameTooLarge));
        }
        self.io.write_all(&header.encode()?).await?;
        if !payload.is_empty() {
            self.io.write_all(payload).await?;
        }
        Ok(())
    }

    async fn read_frame_header(&mut self) -> Result<H2FrameHeader, ControlError> {
        let mut bytes = [0u8; H2_FRAME_HEADER_LEN];
        self.read_exact(&mut bytes).await?;
        H2FrameHeader::parse(&bytes).map_err(Into::into)
    }

    async fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), ControlError> {
        if self.prefetched_start < self.prefetched_end {
            let take = out.len().min(self.prefetched_end - self.prefetched_start);
            out[..take].copy_from_slice(
                &self.prefetched[self.prefetched_start..self.prefetched_start + take],
            );
            self.prefetched_start += take;
            out = &mut out[take..];
        }
        if !out.is_empty() {
            self.io.read_exact(out).await?;
        }
        Ok(())
    }

    async fn discard(&mut self, mut length: usize) -> Result<(), ControlError> {
        let mut scratch = [0u8; 128];
        while let Some(remaining) = NonZeroUsize::new(length) {
            let take = remaining.get().min(scratch.len());
            self.read_exact(&mut scratch[..take]).await?;
            length -= take;
        }
        Ok(())
    }

    async fn read_optional_challenge(&mut self) -> Result<(), ControlError> {
        let mut magic = [0u8; 5];
        self.io.read_exact(&mut magic).await?;
        if magic != CHALLENGE_MAGIC {
            self.prefetched = magic;
            self.prefetched_start = 0;
            self.prefetched_end = magic.len();
            return Ok(());
        }
        let mut length = [0u8; 4];
        self.io.read_exact(&mut length).await?;
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_CHALLENGE {
            return Err(ControlError::H2(H2Error::Unsupported));
        }
        self.discard(length).await
    }
}

fn is_stream_frame(header: H2FrameHeader, frame_type: u8, stream: u32) -> bool {
    header.frame_type == frame_type && header.stream_id == stream
}

#[derive(Clone, Copy)]
enum ResponseFrameKind {
    Data,
    Headers,
    Control,
}

fn response_frame_kind(header: H2FrameHeader, stream: u32) -> ResponseFrameKind {
    if header.stream_id != stream {
        return ResponseFrameKind::Control;
    }
    match header.frame_type {
        0 => ResponseFrameKind::Data,
        1 => ResponseFrameKind::Headers,
        _ => ResponseFrameKind::Control,
    }
}

#[derive(Clone, Copy)]
enum ControlFrameKind {
    Settings,
    Ping,
    WindowUpdate,
    Closed,
    Unsupported,
}

fn control_frame_kind(frame_type: u8) -> ControlFrameKind {
    match frame_type {
        4 => ControlFrameKind::Settings,
        6 => ControlFrameKind::Ping,
        8 => ControlFrameKind::WindowUpdate,
        3 | 7 => ControlFrameKind::Closed,
        _ => ControlFrameKind::Unsupported,
    }
}

fn end_stream(header: H2FrameHeader) -> bool {
    header.flags & 0x01 != 0
}

fn require_end_headers(header: H2FrameHeader) -> Result<(), ControlError> {
    (header.flags & 0x04 != 0)
        .then_some(())
        .ok_or(ControlError::H2(H2Error::Unsupported))
}

fn require_empty_frame(header: H2FrameHeader) -> Result<(), ControlError> {
    (header.length == 0)
        .then_some(())
        .ok_or(ControlError::H2(H2Error::Unsupported))
}

fn validate_map_body_length(length: usize, capacity: usize) -> Result<(), ControlError> {
    if length == 0 {
        return Err(ControlError::BufferTooSmall);
    }
    if length > capacity {
        return Err(ControlError::MapBodyTooLarge {
            required: length,
            available: capacity,
        });
    }
    Ok(())
}

fn validate_map_start(map_active: bool, scratch_len: usize) -> Result<(), ControlError> {
    if map_active || scratch_len < MIN_HTTP_SCRATCH {
        return Err(ControlError::Configuration);
    }
    Ok(())
}

fn validate_endpoint_update(
    map_active: bool,
    region: u16,
    scratch_len: usize,
    response_len: usize,
) -> Result<(), ControlError> {
    if map_active || region == 0 || scratch_len < MIN_HTTP_SCRATCH || response_len < 512 {
        return Err(ControlError::Configuration);
    }
    Ok(())
}

fn build_control_prologue(version: u16, out: &mut [u8]) -> Result<usize, ControlError> {
    let mut writer = Writer::new(out);
    writer.bytes(CONTROL_PROLOGUE_PREFIX)?;
    writer.decimal(version as usize)?;
    Ok(writer.len)
}

fn build_key_request(host: &str, version: u16, out: &mut [u8]) -> Result<usize, ControlError> {
    let mut writer = Writer::new(out);
    writer.bytes(b"GET /key?v=")?;
    writer.decimal(version as usize)?;
    writer.bytes(b" HTTP/1.1\r\nHost: ")?;
    writer.bytes(host.as_bytes())?;
    writer.bytes(b"\r\nConnection: close\r\nAccept: application/json\r\n\r\n")?;
    Ok(writer.len)
}

fn build_control_ping_request(
    target: ControlPingTarget<'_>,
    out: &mut [u8],
) -> Result<usize, ControlError> {
    let mut writer = Writer::new(out);
    write_ping_request_target(&mut writer, target.request_target)?;
    write_ping_request_authority(&mut writer, target.authority)?;
    Ok(writer.len)
}

fn write_ping_request_target(
    writer: &mut Writer<'_>,
    request_target: &str,
) -> Result<(), ControlError> {
    writer.bytes(b"HEAD ")?;
    write_ping_request_path(writer, request_target)
}

fn write_ping_request_path(
    writer: &mut Writer<'_>,
    request_target: &str,
) -> Result<(), ControlError> {
    if request_target.is_empty() {
        writer.byte(b'/')
    } else if request_target.starts_with('?') {
        writer.byte(b'/')?;
        writer.bytes(request_target.as_bytes())
    } else {
        writer.bytes(request_target.as_bytes())
    }
}

fn write_ping_request_authority(
    writer: &mut Writer<'_>,
    authority: &str,
) -> Result<(), ControlError> {
    writer.bytes(b" HTTP/1.1\r\nHost: ")?;
    writer.bytes(authority.as_bytes())?;
    writer.bytes(b"\r\nConnection: close\r\n\r\n")?;
    Ok(())
}

fn build_upgrade_request(
    host: &str,
    initiation: &[u8],
    out: &mut [u8],
) -> Result<usize, ControlError> {
    let mut writer = Writer::new(out);
    writer.bytes(b"POST /ts2021 HTTP/1.1\r\nHost: ")?;
    writer.bytes(host.as_bytes())?;
    writer.bytes(b"\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: ")?;
    writer.bytes(initiation)?;
    writer.bytes(b"\r\n\r\n")?;
    Ok(writer.len)
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct RegistrationAuth<'a> {
    auth_key: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct NetInfoRequest {
    #[serde(rename = "PreferredDERP")]
    preferred_derp: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct HostinfoRequest<'a> {
    hostname: &'a str,
    #[serde(rename = "OS")]
    os: &'static str,
    app: &'static str,
    #[serde(rename = "IPNVersion")]
    ipn_version: &'static str,
    #[serde(rename = "BackendLogID")]
    backend_log_id: &'a str,
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none")]
    net_info: Option<NetInfoRequest>,
}

impl<'a> HostinfoRequest<'a> {
    fn new(node_key: &'a str, hostname: &'a str, preferred_derp: u16) -> Self {
        Self {
            hostname,
            os: "BlueNordic",
            app: "bluenordic-embassy",
            ipn_version: "0.1.0",
            backend_log_id: node_key.strip_prefix("nodekey:").unwrap_or(node_key),
            net_info: (preferred_derp != 0).then_some(NetInfoRequest { preferred_derp }),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct RegistrationRequest<'a> {
    version: u16,
    node_key: &'a str,
    auth: RegistrationAuth<'a>,
    hostinfo: HostinfoRequest<'a>,
    ephemeral: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct MapRequest<'a> {
    version: u16,
    keep_alive: bool,
    node_key: &'a str,
    disco_key: &'a str,
    endpoints: &'a [String<MAX_CONTROL_ENDPOINT_TEXT>],
    stream: bool,
    omit_peers: bool,
    hostinfo: HostinfoRequest<'a>,
}

fn serialize_json(value: &impl Serialize, out: &mut [u8]) -> Result<usize, ControlError> {
    serde_json_core::to_slice(value, out).map_err(|_| ControlError::BufferTooSmall)
}

fn build_registration_json(
    version: u16,
    node_key: &str,
    auth_key: &str,
    hostname: &str,
    ephemeral: bool,
    out: &mut [u8],
) -> Result<usize, ControlError> {
    serialize_json(
        &RegistrationRequest {
            version,
            node_key,
            auth: RegistrationAuth { auth_key },
            hostinfo: HostinfoRequest::new(node_key, hostname, 0),
            ephemeral,
        },
        out,
    )
}

fn build_map_json(
    version: u16,
    node_key: &str,
    disco_key: &str,
    hostname: &str,
    preferred_derp: u16,
    endpoints: &[Endpoint],
    out: &mut [u8],
) -> Result<usize, ControlError> {
    build_map_request_json(
        version,
        node_key,
        disco_key,
        hostname,
        preferred_derp,
        endpoints,
        MapRequestKind::Streaming,
        out,
    )
}

fn build_endpoint_update_json(
    version: u16,
    node_key: &str,
    disco_key: &str,
    hostname: &str,
    preferred_derp: u16,
    endpoints: &[Endpoint],
    out: &mut [u8],
) -> Result<usize, ControlError> {
    build_map_request_json(
        version,
        node_key,
        disco_key,
        hostname,
        preferred_derp,
        endpoints,
        MapRequestKind::EndpointUpdate,
        out,
    )
}

#[derive(Clone, Copy)]
enum MapRequestKind {
    Streaming,
    EndpointUpdate,
}

#[allow(clippy::too_many_arguments)]
fn build_map_request_json(
    version: u16,
    node_key: &str,
    disco_key: &str,
    hostname: &str,
    preferred_derp: u16,
    endpoints: &[Endpoint],
    kind: MapRequestKind,
    out: &mut [u8],
) -> Result<usize, ControlError> {
    let endpoints = encode_endpoints(endpoints)?;
    let (stream, omit_peers) = match kind {
        MapRequestKind::Streaming => (true, false),
        MapRequestKind::EndpointUpdate => (false, true),
    };
    serialize_json(
        &MapRequest {
            version,
            keep_alive: true,
            node_key,
            disco_key,
            endpoints: &endpoints,
            stream,
            omit_peers,
            hostinfo: HostinfoRequest::new(node_key, hostname, preferred_derp),
        },
        out,
    )
}

fn encode_endpoints(
    endpoints: &[Endpoint],
) -> Result<Vec<String<MAX_CONTROL_ENDPOINT_TEXT>, MAX_CONTROL_ENDPOINTS>, ControlError> {
    let mut encoded = Vec::new();
    for endpoint in endpoints {
        if endpoint.port == 0 {
            return Err(ControlError::Configuration);
        }
        let mut text = String::new();
        write!(&mut text, "{}:{}", endpoint.address, endpoint.port)
            .map_err(|_| ControlError::Configuration)?;
        encoded
            .push(text)
            .map_err(|_| ControlError::Configuration)?;
    }
    Ok(encoded)
}

async fn read_http1_headers<T: TlsTransport>(
    transport: &mut T,
    out: &mut [u8],
) -> Result<usize, ControlError> {
    let mut len = 0usize;
    while len < out.len() {
        tls_read_exact(transport, &mut out[len..len + 1]).await?;
        len += 1;
        if len >= 4 && &out[len - 4..len] == b"\r\n\r\n" {
            return Ok(len);
        }
    }
    Err(ControlError::BufferTooSmall)
}

fn status_code(headers: &[u8]) -> Result<u16, ControlError> {
    let line_end = headers
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or(ControlError::Http1)?;
    let line = str::from_utf8(&headers[..line_end]).map_err(|_| ControlError::Http1)?;
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().ok_or(ControlError::Http1)?;
    let code = parts.next().ok_or(ControlError::Http1)?;
    if version != "HTTP/1.1" {
        return Err(ControlError::Http1);
    }
    code.parse().map_err(|_| ControlError::Http1)
}

fn content_length(headers: &[u8]) -> Result<usize, ControlError> {
    let text = str::from_utf8(headers).map_err(|_| ControlError::Http1)?;
    for line in text.split("\r\n") {
        if let Some(value) = content_length_value(line) {
            return value.trim().parse().map_err(|_| ControlError::Http1);
        }
    }
    Err(ControlError::Http1)
}

fn content_length_value(line: &str) -> Option<&str> {
    let (name, value) = line.split_once(':')?;
    name.eq_ignore_ascii_case("content-length").then_some(value)
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 63
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn valid_device_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 63
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-'))
}

struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }

    fn byte(&mut self, byte: u8) -> Result<(), ControlError> {
        *self
            .out
            .get_mut(self.len)
            .ok_or(ControlError::BufferTooSmall)? = byte;
        self.len += 1;
        Ok(())
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<(), ControlError> {
        let end = self
            .len
            .checked_add(bytes.len())
            .ok_or(ControlError::BufferTooSmall)?;
        self.out
            .get_mut(self.len..end)
            .ok_or(ControlError::BufferTooSmall)?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn decimal(&mut self, mut value: usize) -> Result<(), ControlError> {
        let mut digits = [0u8; 20];
        let mut len = 0usize;
        if value == 0 {
            return self.byte(b'0');
        }
        while value != 0 {
            digits[len] = b'0' + (value % 10) as u8;
            len += 1;
            value /= 10;
        }
        digits[..len].reverse();
        self.bytes(&digits[..len])
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::net::Ipv4Addr;
    use core::task::Poll;
    use std::vec;
    use std::vec::Vec as StdVec;

    use crate::control::noise::{encrypt_test_record, test_session};

    use super::*;

    const TX_KEY: [u8; 32] = [0x31; 32];
    const RX_KEY: [u8; 32] = [0x52; 32];

    struct TestRng(u8);

    impl Rng for TestRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), crate::RngError> {
            for byte in out {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct TestTls {
        incoming: StdVec<u8>,
        cursor: usize,
        written: StdVec<u8>,
        connected: Option<(Endpoint, StdVec<u8>)>,
        closed: bool,
        read_chunk: Option<usize>,
        write_chunk: Option<usize>,
    }

    impl TestTls {
        fn with_plain_control_input(cleartext: &[u8]) -> Self {
            Self {
                incoming: encrypt_test_record(RX_KEY, cleartext),
                ..Self::default()
            }
        }

        fn with_http_input(input: &[u8]) -> Self {
            Self {
                incoming: input.to_vec(),
                ..Self::default()
            }
        }
    }

    impl TlsTransport for TestTls {
        async fn connect_verified(
            &mut self,
            endpoint: Endpoint,
            server_name: &str,
        ) -> Result<(), TransportError> {
            self.connected = Some((endpoint, server_name.as_bytes().to_vec()));
            Ok(())
        }

        async fn read(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
            let available = self.incoming.len().saturating_sub(self.cursor);
            let count = out
                .len()
                .min(available)
                .min(self.read_chunk.unwrap_or(usize::MAX));
            out[..count].copy_from_slice(&self.incoming[self.cursor..self.cursor + count]);
            self.cursor += count;
            Ok(count)
        }

        async fn write(&mut self, data: &[u8]) -> Result<usize, TransportError> {
            let count = data.len().min(self.write_chunk.unwrap_or(usize::MAX));
            self.written.extend_from_slice(&data[..count]);
            Ok(count)
        }

        async fn flush(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            self.closed = true;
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

    fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> StdVec<u8> {
        let mut frame = H2FrameHeader {
            length: payload.len(),
            frame_type,
            flags,
            stream_id,
        }
        .encode()
        .unwrap()
        .to_vec();
        frame.extend_from_slice(payload);
        frame
    }

    fn append_frame(
        frames: &mut StdVec<u8>,
        frame_type: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) {
        frames.extend_from_slice(&h2_frame(frame_type, flags, stream_id, payload));
    }

    fn test_client(cleartext: &[u8]) -> ControlClient<TestTls> {
        let node = b"nodekey:0011";
        let disco = b"discokey:2233";
        let mut node_key_text = [0u8; 72];
        node_key_text[..node.len()].copy_from_slice(node);
        let mut disco_key_text = [0u8; 73];
        disco_key_text[..disco.len()].copy_from_slice(disco);
        ControlClient {
            io: ControlNoiseIo::new(
                TestTls::with_plain_control_input(cleartext),
                test_session(TX_KEY, RX_KEY),
                OwnedControlNoiseBuffers::default(),
            ),
            authority: String::try_from("control.example.com").unwrap(),
            device_hostname: String::try_from("sensor-1").unwrap(),
            node_key_text,
            node_key_len: node.len(),
            disco_key_text,
            disco_key_len: disco.len(),
            next_stream_id: 1,
            map_stream_id: None,
            map_headers_seen: false,
            preferred_derp: 0,
            prefetched: [0; 5],
            prefetched_start: 0,
            prefetched_end: 0,
            data_stream: 0,
            data_remaining: 0,
            data_padding: 0,
            data_flow_len: 0,
            data_end_stream: false,
        }
    }

    fn endpoint() -> Endpoint {
        Endpoint::new(Ipv4Addr::new(192, 0, 2, 1), 443)
    }

    fn keys() -> KeySet {
        KeySet {
            machine: crate::MachinePrivateKey::from_bytes([3; 32]),
            node: crate::NodePrivateKey::from_bytes([5; 32]),
        }
    }

    fn written_len(client: ControlClient<TestTls>) -> usize {
        client.io.into_inner().written.len()
    }

    #[test]
    fn registration_json_escapes_values_and_does_not_allocate() {
        let mut out = [0u8; 512];
        let len = build_registration_json(
            CAPABILITY_VERSION,
            "nodekey:0011",
            "runtime-credential-test\"x",
            "sensor-1",
            false,
            &mut out,
        )
        .unwrap();
        let text = str::from_utf8(&out[..len]).unwrap();
        assert!(text.contains("runtime-credential-test\\\"x"));
        assert!(text.contains("\"Version\":28"));
        assert!(!text.contains("tokio"));
    }

    #[test]
    fn complete_h2_response_handles_headers_data_and_control_frames() {
        let mut frames = StdVec::new();
        append_frame(&mut frames, 4, 0, 0, &[0; 6]);
        append_frame(&mut frames, 1, 0x04, 1, b"headers");
        append_frame(&mut frames, 0, 0, 1, b"he");
        append_frame(&mut frames, 0, 0x01, 1, b"llo");
        let mut client = test_client(&frames);
        let mut out = [0u8; 8];
        assert_eq!(block_on(client.read_complete_response(1, &mut out)), Ok(5));
        assert_eq!(&out[..5], b"hello");
        assert!(written_len(client) > 0);

        let mut client = test_client(&h2_frame(1, 0x01, 1, b""));
        let mut out = [0u8; 1];
        assert_eq!(
            block_on(client.read_complete_response(1, &mut out)),
            Err(ControlError::H2(H2Error::Unsupported))
        );

        let mut client = test_client(&h2_frame(1, 0x05, 1, b""));
        assert_eq!(block_on(client.read_complete_response(1, &mut out)), Ok(0));

        let mut client = test_client(&h2_frame(0, 0x01, 1, b"ab"));
        assert_eq!(
            block_on(client.read_complete_response(1, &mut out)),
            Err(ControlError::BufferTooSmall)
        );
    }

    #[test]
    fn control_frame_dispatch_checks_every_supported_shape() {
        let data = H2FrameHeader {
            length: 0,
            frame_type: 0,
            flags: 0,
            stream_id: 1,
        };
        assert!(is_stream_frame(data, 0, 1));
        assert!(!is_stream_frame(data, 1, 1));
        assert!(!is_stream_frame(data, 0, 3));

        let settings_ack = H2FrameHeader {
            length: 0,
            frame_type: 4,
            flags: 1,
            stream_id: 0,
        };
        let mut client = test_client(&[]);
        assert_eq!(block_on(client.handle_control_frame(settings_ack)), Ok(()));
        assert_eq!(written_len(client), 0);

        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.handle_control_frame(H2FrameHeader {
                length: 1,
                ..settings_ack
            })),
            Err(ControlError::H2(H2Error::Unsupported))
        );
        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.handle_control_frame(H2FrameHeader {
                length: 5,
                flags: 0,
                ..settings_ack
            })),
            Err(ControlError::H2(H2Error::Unsupported))
        );

        let ping = H2FrameHeader {
            length: 8,
            frame_type: 6,
            flags: 0,
            stream_id: 0,
        };
        let mut client = test_client(b"12345678");
        assert_eq!(block_on(client.handle_control_frame(ping)), Ok(()));
        assert!(written_len(client) > 0);
        let mut client = test_client(b"12345678");
        assert_eq!(
            block_on(client.handle_control_frame(H2FrameHeader { flags: 1, ..ping })),
            Ok(())
        );
        assert_eq!(written_len(client), 0);

        for (stream_id, length) in [(1, 8), (0, 7)] {
            let payload = vec![0u8; length];
            let mut client = test_client(&payload);
            assert_eq!(
                block_on(client.handle_control_frame(H2FrameHeader {
                    length,
                    frame_type: 6,
                    flags: 0,
                    stream_id,
                })),
                Err(ControlError::H2(H2Error::Unsupported))
            );
        }

        for (frame_type, expected) in [
            (8, Ok(())),
            (3, Err(ControlError::MapClosed)),
            (7, Err(ControlError::MapClosed)),
            (9, Err(ControlError::H2(H2Error::Unsupported))),
        ] {
            let mut client = test_client(b"body");
            assert_eq!(
                block_on(client.handle_control_frame(H2FrameHeader {
                    length: 4,
                    frame_type,
                    flags: 0,
                    stream_id: 1,
                })),
                expected
            );
        }
    }

    #[test]
    fn data_lengths_stream_reads_and_map_bodies_are_bounded() {
        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.data_lengths(H2FrameHeader {
                length: 7,
                frame_type: 0,
                flags: 0,
                stream_id: 1,
            })),
            Ok((7, 0))
        );
        assert_eq!(
            block_on(client.data_lengths(H2FrameHeader {
                length: 0,
                frame_type: 0,
                flags: 8,
                stream_id: 1,
            })),
            Err(ControlError::H2(H2Error::Unsupported))
        );
        let mut client = test_client(&[4]);
        assert_eq!(
            block_on(client.data_lengths(H2FrameHeader {
                length: 4,
                frame_type: 0,
                flags: 8,
                stream_id: 1,
            })),
            Err(ControlError::H2(H2Error::Unsupported))
        );

        let padded = h2_frame(0, 0x09, 3, &[2, b'o', b'k', 0, 0]);
        let mut client = test_client(&padded);
        let mut out = [0u8; 2];
        assert_eq!(block_on(client.read_stream_exact(3, &mut out)), Ok(()));
        assert_eq!(&out, b"ok");
        assert_eq!(client.data_remaining, 0);
        assert_eq!(client.data_padding, 2);
        assert_eq!(client.data_flow_len, 5);
        assert!(client.data_end_stream);
        assert_eq!(
            block_on(client.read_stream_exact(3, &mut [0u8; 1])),
            Err(ControlError::MapClosed)
        );
        assert_eq!(client.data_padding, 0);
        assert_eq!(client.data_flow_len, 0);
        assert!(written_len(client) > 0);

        let mut map_payload = (2u32).to_le_bytes().to_vec();
        map_payload.extend_from_slice(b"{}");
        let mut map_frames = h2_frame(1, 4, 1, &[]);
        append_frame(&mut map_frames, 0, 0, 1, &map_payload);
        let mut client = test_client(&map_frames);
        client.map_stream_id = Some(1);
        let mut json = [0u8; 8];
        assert_eq!(block_on(client.read_map_json(&mut json)), Ok(2));
        assert_eq!(&json[..2], b"{}");
        assert!(client.map_headers_seen);

        let mut client = test_client(&h2_frame(0, 0, 1, &0u32.to_le_bytes()));
        client.map_stream_id = Some(1);
        client.map_headers_seen = true;
        assert_eq!(
            block_on(client.read_map_json(&mut json)),
            Err(ControlError::BufferTooSmall)
        );

        let mut client = test_client(&h2_frame(0, 0, 1, &9u32.to_le_bytes()));
        client.map_stream_id = Some(1);
        client.map_headers_seen = true;
        assert_eq!(
            block_on(client.read_map_json(&mut json)),
            Err(ControlError::MapBodyTooLarge {
                required: 9,
                available: 8,
            })
        );
    }

    #[test]
    fn headers_window_updates_and_frame_writes_preserve_h2_invariants() {
        let mut frames = h2_frame(4, 1, 0, &[]);
        append_frame(&mut frames, 1, 4, 3, b"ok");
        let mut client = test_client(&frames);
        assert_eq!(block_on(client.await_headers(3)), Ok(()));

        for flags in [0, 5] {
            let mut client = test_client(&h2_frame(1, flags, 3, &[]));
            let expected = if flags == 0 {
                ControlError::H2(H2Error::Unsupported)
            } else {
                ControlError::MapClosed
            };
            assert_eq!(block_on(client.await_headers(3)), Err(expected));
        }

        for consumed in [0, 0x8000_0000] {
            let mut client = test_client(&[]);
            assert_eq!(block_on(client.send_window_updates(3, consumed)), Ok(()));
            assert_eq!(written_len(client), 0);
        }
        let mut client = test_client(&[]);
        assert_eq!(block_on(client.send_window_updates(3, 9)), Ok(()));
        assert!(written_len(client) > 0);

        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.send_frame(
                H2FrameHeader {
                    length: 1,
                    frame_type: 8,
                    flags: 0,
                    stream_id: 0,
                },
                &[],
            )),
            Err(ControlError::H2(H2Error::FrameTooLarge))
        );
        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.send_frame(
                H2FrameHeader {
                    length: 0,
                    frame_type: 4,
                    flags: 1,
                    stream_id: 0,
                },
                &[],
            )),
            Ok(())
        );
        let header_only = written_len(client);
        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.send_frame(
                H2FrameHeader {
                    length: 1,
                    frame_type: 8,
                    flags: 0,
                    stream_id: 0,
                },
                &[1],
            )),
            Ok(())
        );
        assert!(written_len(client) > header_only);
    }

    #[test]
    fn prefetched_reads_discard_and_optional_challenges_are_exact() {
        let mut client = test_client(b"world");
        client.prefetched = *b"abcde";
        client.prefetched_start = 1;
        client.prefetched_end = 4;
        let mut out = [0u8; 5];
        assert_eq!(block_on(client.read_exact(&mut out)), Ok(()));
        assert_eq!(&out, b"bcdwo");
        assert_eq!(client.prefetched_start, 4);

        let clear = vec![7u8; 257];
        let mut client = test_client(&clear);
        assert_eq!(block_on(client.discard(clear.len())), Ok(()));
        assert_eq!(block_on(client.discard(0)), Ok(()));

        let mut client = test_client(b"hello");
        assert_eq!(block_on(client.read_optional_challenge()), Ok(()));
        assert_eq!(&client.prefetched, b"hello");
        assert_eq!(client.prefetched_start, 0);
        assert_eq!(client.prefetched_end, 5);
        let mut recovered = [0u8; 5];
        assert_eq!(block_on(client.read_exact(&mut recovered)), Ok(()));
        assert_eq!(&recovered, b"hello");

        let mut challenge = CHALLENGE_MAGIC.to_vec();
        challenge.extend_from_slice(&3u32.to_be_bytes());
        challenge.extend_from_slice(b"abc");
        let mut client = test_client(&challenge);
        assert_eq!(block_on(client.read_optional_challenge()), Ok(()));
        assert_eq!(client.prefetched_end, 0);

        let mut oversized = CHALLENGE_MAGIC.to_vec();
        oversized.extend_from_slice(&((MAX_CHALLENGE + 1) as u32).to_be_bytes());
        let mut client = test_client(&oversized);
        assert_eq!(
            block_on(client.read_optional_challenge()),
            Err(ControlError::H2(H2Error::Unsupported))
        );
    }

    #[test]
    fn map_registration_and_endpoint_workflows_update_state_only_on_success() {
        let mut client = test_client(&h2_frame(1, 4, 1, &[]));
        let mut scratch = [0u8; MIN_HTTP_SCRATCH];
        assert_eq!(
            block_on(client.start_map_with_endpoints(
                &mut scratch,
                &[Endpoint::new(Ipv4Addr::LOCALHOST, 41641)],
            )),
            Ok(())
        );
        assert_eq!(client.map_stream_id, Some(1));
        assert!(client.map_headers_seen);
        assert_eq!(client.next_stream_id, 3);
        assert!(written_len(client) > 0);

        let registration =
            br#"{"MachineAuthorized":true,"NodeKeyExpired":false,"AuthURL":"","Error":""}"#;
        let mut frames = h2_frame(1, 4, 1, &[]);
        append_frame(&mut frames, 0, 1, 1, registration);
        let mut client = test_client(&frames);
        let mut response = [0u8; 512];
        let result =
            block_on(client.register("tskey-auth-test", false, &mut scratch, &mut response))
                .unwrap();
        assert!(result.machine_authorized);
        assert!(!result.node_key_expired);

        let mut client = test_client(&[]);
        assert_eq!(
            block_on(client.register("", false, &mut scratch, &mut response)),
            Err(ControlError::BufferTooSmall)
        );
        assert_eq!(
            block_on(client.register(
                "key",
                false,
                &mut scratch[..MIN_HTTP_SCRATCH - 1],
                &mut response,
            )),
            Err(ControlError::BufferTooSmall)
        );

        let mut client = test_client(&h2_frame(1, 5, 1, &[]));
        assert_eq!(
            block_on(client.update_endpoints(12, &[], &mut scratch, &mut response)),
            Ok(())
        );
        assert_eq!(client.preferred_derp, 12);

        let mut client = test_client(&[]);
        client.map_stream_id = Some(1);
        assert_eq!(
            block_on(client.update_home_derp(12, &mut scratch, &mut response)),
            Err(ControlError::Configuration)
        );
        assert_eq!(client.preferred_derp, 0);
    }

    #[test]
    fn parses_strict_http1_metadata() {
        let headers =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 182\r\n\r\n";
        assert_eq!(status_code(headers).unwrap(), 200);
        assert_eq!(content_length(headers).unwrap(), 182);
        assert_eq!(
            status_code(b"HTTP/1.0 200 OK\r\n\r\n"),
            Err(ControlError::Http1)
        );
    }

    #[test]
    fn http1_reading_control_key_and_ping_enforce_exact_boundaries() {
        const KEY_JSON: &[u8] = br#"{"publicKey":"mkey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}"#;
        let mut response = std::format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            KEY_JSON.len()
        )
        .into_bytes();
        response.extend_from_slice(KEY_JSON);
        let mut transport = TestTls::with_http_input(&response);
        transport.read_chunk = Some(1);
        transport.write_chunk = Some(7);
        let mut scratch = [0u8; MIN_HTTP_SCRATCH];
        let key = block_on(fetch_control_key(
            transport,
            endpoint(),
            "control.example.com",
            &mut scratch,
        ))
        .unwrap();
        assert_eq!(key.as_bytes()[0], 0);
        assert_eq!(key.as_bytes()[31], 31);

        let mut transport = TestTls::with_http_input(b"HTTP/1.1 204 OK\r\n\r\n");
        let target = parse_control_ping_url("https://ping.example.com/check").unwrap();
        let mut ping_scratch = [0u8; 256];
        block_on(answer_control_ping_and_abort(
            transport,
            endpoint(),
            target,
            &mut ping_scratch,
        ))
        .unwrap();

        for status in [99, 600] {
            let response = std::format!("HTTP/1.1 {status} Bad\r\n\r\n");
            transport = TestTls::with_http_input(response.as_bytes());
            assert_eq!(
                block_on(answer_control_ping_and_abort(
                    transport,
                    endpoint(),
                    target,
                    &mut ping_scratch,
                )),
                Err(ControlError::Http1)
            );
        }

        let mut exact = TestTls::with_http_input(b"HTTP/1.1 200 OK\r\n\r\n");
        let mut header = [0u8; 19];
        assert_eq!(
            block_on(read_http1_headers(&mut exact, &mut header)),
            Ok(19)
        );
        let mut short = TestTls::with_http_input(b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(
            block_on(read_http1_headers(&mut short, &mut header[..18])),
            Err(ControlError::BufferTooSmall)
        );
    }

    #[test]
    fn control_key_fetch_rejects_each_configuration_and_http_boundary() {
        let mut scratch = [0u8; MIN_HTTP_SCRATCH];
        assert_eq!(
            block_on(fetch_control_key_and_abort(
                TestTls::default(),
                endpoint(),
                "control.example.com",
                &mut scratch[..MIN_HTTP_SCRATCH - 1],
            )),
            Err(ControlError::Configuration)
        );
        assert_eq!(
            block_on(fetch_control_key_and_abort(
                TestTls::default(),
                endpoint(),
                "bad host",
                &mut scratch,
            )),
            Err(ControlError::Configuration)
        );

        let mut not_ok =
            TestTls::with_http_input(b"HTTP/1.1 201 Nope\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(
            block_on(read_control_key(
                &mut not_ok,
                endpoint(),
                "control.example.com",
                &mut scratch,
            )),
            Err(ControlError::Http1)
        );
        let mut too_large =
            TestTls::with_http_input(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n");
        assert_eq!(
            block_on(read_control_key(
                &mut too_large,
                endpoint(),
                "control.example.com",
                &mut scratch,
            )),
            Err(ControlError::BufferTooSmall)
        );
    }

    #[test]
    fn map_request_does_not_claim_unsupported_features() {
        let mut out = [0u8; 512];
        let len = build_map_json(
            CAPABILITY_VERSION,
            "nodekey:0011",
            "discokey:2233",
            "sensor-1",
            12,
            &[],
            &mut out,
        )
        .unwrap();
        let text = str::from_utf8(&out[..len]).unwrap();
        assert!(text.contains("\"Stream\":true"));
        assert!(text.contains("\"OmitPeers\":false"));
        assert!(text.contains("\"KeepAlive\":true"));
        assert!(text.contains("\"PreferredDERP\":12"));
        assert!(text.contains("\"Endpoints\":[]"));
        assert!(text.contains("\"DiscoKey\":\"discokey:2233\""));
        assert!(text.contains("\"OS\":\"BlueNordic\""));
        assert!(!text.contains("Compress"));
    }

    #[test]
    fn endpoint_update_reports_the_connected_derp_without_fixed_addresses() {
        let mut out = [0u8; 512];
        let len = build_endpoint_update_json(
            CAPABILITY_VERSION,
            "nodekey:0011",
            "discokey:2233",
            "sensor-1",
            12,
            &[],
            &mut out,
        )
        .unwrap();
        let text = str::from_utf8(&out[..len]).unwrap();
        assert!(text.contains("\"PreferredDERP\":12"));
        assert!(text.contains("\"OmitPeers\":true"));
        assert!(text.contains("\"Stream\":false"));
        assert!(text.contains("\"KeepAlive\":true"));
        assert!(!text.contains("100."));
        assert!(text.contains("\"Endpoints\":[]"));
    }

    #[test]
    fn map_request_advertises_bounded_ipv4_udp_endpoints() {
        let endpoints = [
            Endpoint::new(core::net::Ipv4Addr::new(192, 168, 19, 58), 41641),
            Endpoint::new(core::net::Ipv4Addr::new(203, 0, 113, 9), 65535),
        ];
        let mut out = [0u8; 512];
        let len = build_map_json(
            CAPABILITY_VERSION,
            "nodekey:0011",
            "discokey:2233",
            "sensor-1",
            12,
            &endpoints,
            &mut out,
        )
        .unwrap();
        let text = str::from_utf8(&out[..len]).unwrap();
        assert!(text.contains("\"Endpoints\":[\"192.168.19.58:41641\",\"203.0.113.9:65535\"]"));
        assert_eq!(
            encode_endpoints(&[
                Endpoint::new(core::net::Ipv4Addr::LOCALHOST, 1),
                Endpoint::new(core::net::Ipv4Addr::LOCALHOST, 2),
                Endpoint::new(core::net::Ipv4Addr::LOCALHOST, 3),
                Endpoint::new(core::net::Ipv4Addr::LOCALHOST, 4),
                Endpoint::new(core::net::Ipv4Addr::LOCALHOST, 5),
            ]),
            Err(ControlError::Configuration)
        );
        assert_eq!(
            encode_endpoints(&[Endpoint::new(core::net::Ipv4Addr::LOCALHOST, 0)]),
            Err(ControlError::Configuration)
        );
    }

    #[test]
    fn map_request_state_guards_accept_only_exact_valid_boundaries() {
        assert_eq!(validate_map_start(false, MIN_HTTP_SCRATCH), Ok(()));
        assert_eq!(
            validate_map_start(true, MIN_HTTP_SCRATCH),
            Err(ControlError::Configuration)
        );
        assert_eq!(
            validate_map_start(false, MIN_HTTP_SCRATCH - 1),
            Err(ControlError::Configuration)
        );

        assert_eq!(
            validate_endpoint_update(false, 1, MIN_HTTP_SCRATCH, 512),
            Ok(())
        );
        for result in [
            validate_endpoint_update(true, 1, MIN_HTTP_SCRATCH, 512),
            validate_endpoint_update(false, 0, MIN_HTTP_SCRATCH, 512),
            validate_endpoint_update(false, 1, MIN_HTTP_SCRATCH - 1, 512),
            validate_endpoint_update(false, 1, MIN_HTTP_SCRATCH, 511),
        ] {
            assert_eq!(result, Err(ControlError::Configuration));
        }
    }

    #[test]
    fn control_key_and_noise_prologue_use_same_capability() {
        let mut out = [0u8; 128];
        let len =
            build_key_request("controlplane.tailscale.com", CAPABILITY_VERSION, &mut out).unwrap();
        let text = str::from_utf8(&out[..len]).unwrap();
        assert!(text.starts_with("GET /key?v=28 HTTP/1.1"));

        let len = build_control_prologue(CAPABILITY_VERSION, &mut out).unwrap();
        assert_eq!(&out[..len], b"Tailscale Control Protocol v28");

        let mut upgrade = [0u8; 256];
        let len = build_upgrade_request("control.example.com", b"abc", &mut upgrade).unwrap();
        assert_eq!(
            &upgrade[..len],
            b"POST /ts2021 HTTP/1.1\r\nHost: control.example.com\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: abc\r\n\r\n"
        );
        assert_eq!(
            build_upgrade_request("control.example.com", b"abc", &mut upgrade[..8]),
            Err(ControlError::BufferTooSmall)
        );
    }

    #[test]
    fn connection_setup_helpers_validate_initialize_and_reject_bad_handshake() {
        let keys = keys();
        let disco = DiscoPrivateKey::from_bytes([7; 32]);
        let config = ControlConfig {
            hostname: "control.example.com",
            endpoint: endpoint(),
            device_hostname: "sensor-1",
            disco_key: &disco,
        };
        assert_eq!(
            validate_control_connection(&config, MIN_HTTP_SCRATCH),
            Ok(())
        );
        for invalid in [
            ControlConfig {
                hostname: "bad host",
                ..config
            },
            ControlConfig {
                device_hostname: "bad.host",
                ..config
            },
        ] {
            assert_eq!(
                validate_control_connection(&invalid, MIN_HTTP_SCRATCH),
                Err(ControlError::Configuration)
            );
        }
        assert_eq!(
            validate_control_connection(&config, MIN_HTTP_SCRATCH - 1),
            Err(ControlError::Configuration)
        );

        let io = ControlNoiseIo::new(
            TestTls::with_plain_control_input(b"hello"),
            test_session(TX_KEY, RX_KEY),
            OwnedControlNoiseBuffers::default(),
        );
        let mut client = ControlClient::from_connected_io(io, &config, &keys).unwrap();
        assert_eq!(client.next_stream_id, 1);
        assert_eq!(client.map_stream_id, None);
        assert!(!client.map_headers_seen);
        assert_eq!(client.preferred_derp, 0);
        assert_eq!(client.prefetched_start, 0);
        assert_eq!(client.prefetched_end, 0);
        assert_eq!(client.data_stream, 0);
        assert_eq!(client.data_remaining, 0);
        assert_eq!(client.data_padding, 0);
        assert_eq!(client.data_flow_len, 0);
        assert!(!client.data_end_stream);
        assert_eq!(block_on(client.initialize_h2()), Ok(()));
        assert_eq!(&client.prefetched, b"hello");
        assert!(written_len(client) > 0);

        let mut scratch = [0u8; MIN_HTTP_SCRATCH];
        let control_key = crate::MachinePrivateKey::from_bytes([9; 32]).public();
        let (handshake, request_len) = build_upgrade_handshake(
            config.hostname,
            &keys,
            control_key,
            &mut TestRng(1),
            &mut scratch,
        )
        .unwrap();
        let _ = handshake;
        assert!(request_len > 100);
        assert!(scratch[..request_len].starts_with(b"POST /ts2021 HTTP/1.1\r\n"));

        let mut upgrade = b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec();
        upgrade.extend_from_slice(&[0; 51]);
        let mut transport = TestTls::with_http_input(&upgrade);
        let response = block_on(exchange_control_upgrade(
            &mut transport,
            &config,
            request_len,
            &mut scratch,
        ))
        .unwrap();
        assert_eq!(response, [0; 51]);
        assert_eq!(
            transport.connected,
            Some((endpoint(), b"control.example.com".to_vec()))
        );

        let mut bad_transport = TestTls::with_http_input(&upgrade);
        let result = block_on(ControlClient::connect_with_key_and_buffers(
            bad_transport,
            config,
            &keys,
            control_key,
            &mut TestRng(1),
            &mut scratch,
            OwnedControlNoiseBuffers::default(),
        ));
        assert!(matches!(
            result,
            Err(ControlError::Noise(NoiseError::Handshake))
        ));

        bad_transport = TestTls::default();
        let mut client = test_client(&[]);
        assert_eq!(block_on(client.close()), Ok(()));
        let ControlClient { io, .. } = client;
        assert!(io.into_inner().closed);
        assert!(!bad_transport.closed);
    }

    #[test]
    fn control_ping_url_and_head_request_are_bounded() {
        let target =
            parse_control_ping_url("https://controlplane.tailscale.com/machine/ping?id=abc")
                .unwrap();
        assert_eq!(target.hostname, "controlplane.tailscale.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.request_target, "/machine/ping?id=abc");

        let mut out = [0u8; 256];
        let len = build_control_ping_request(target, &mut out).unwrap();
        assert_eq!(
            &out[..len],
            b"HEAD /machine/ping?id=abc HTTP/1.1\r\nHost: controlplane.tailscale.com\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn control_ping_url_handles_ports_and_rejects_unsafe_urls() {
        let target = parse_control_ping_url("https://example.com:8443?nonce=1").unwrap();
        assert_eq!(target.hostname, "example.com");
        assert_eq!(target.port, 8443);

        let root = parse_control_ping_url("https://example.com").unwrap();
        assert_eq!(root.request_target, "");
        let mut root_request = [0u8; 128];
        let root_len = build_control_ping_request(root, &mut root_request).unwrap();
        assert!(root_request[..root_len].starts_with(b"HEAD / HTTP/1.1\r\n"));

        let mut out = [0u8; 128];
        let len = build_control_ping_request(target, &mut out).unwrap();
        assert!(
            str::from_utf8(&out[..len])
                .unwrap()
                .starts_with("HEAD /?nonce=1 HTTP/1.1\r\nHost: example.com:8443\r\n")
        );

        for url in [
            "http://example.com/ping",
            "https:///ping",
            "https://user@example.com/ping",
            "https://[example.com/ping",
            "https://example.com]/ping",
            "https://example.com#fragment",
            "https://example.com/ping#fragment",
            "https://example.com/ping\r\nInjected: yes",
            "https://example.com/white space",
            "https://[::1]/ping",
            "https://example.com:/ping",
            "https://example.com:abc/ping",
            "https://example.com:0/ping",
            "https://bad_host/ping",
        ] {
            assert_eq!(
                parse_control_ping_url(url),
                Err(ControlError::Configuration),
                "accepted {url}"
            );
        }

        assert!(valid_hostname("a"));
        assert!(valid_hostname("a-b.example"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname(&"a".repeat(64)));
        assert!(!valid_hostname("bad_host"));
        assert!(valid_device_hostname("sensor-1"));
        assert!(!valid_device_hostname(""));
        assert!(!valid_device_hostname(&"a".repeat(64)));
        assert!(!valid_device_hostname("sensor.example"));
    }
}
