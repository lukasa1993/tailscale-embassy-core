//! Platform boundaries used by the protocol core.

use core::net::Ipv4Addr;

use crate::keys::KeySet;

/// A monotonic and wall-clock observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    /// Nanoseconds since an arbitrary boot-local monotonic epoch.
    pub monotonic_nanos: u64,
    /// Authenticated seconds since the Unix epoch.
    pub unix_seconds: u64,
    /// Sub-second nanoseconds, clamped by consumers to less than one second.
    pub unix_nanos: u32,
}

/// Clock source supplied by the firmware.
pub trait Clock {
    /// Return the current monotonic and wall-clock readings.
    ///
    /// WireGuard handshakes require approximately correct wall time. TLS
    /// implementations should use the same authenticated time source.
    fn now(&self) -> Timestamp;
}

/// Entropy-source failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RngError;

/// Cryptographically secure random-byte source.
pub trait Rng {
    /// Fill all of `out`, failing rather than returning weak bytes.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError>;
}

/// Persistent key storage.
///
/// Implementations normally use a power-safe flash journal. Storage must
/// protect the returned private material at rest and must never log it.
pub trait Storage {
    /// Backend-specific error.
    type Error;

    /// Load both machine and node keys atomically.
    async fn load_keys(&mut self) -> Result<Option<KeySet>, Self::Error>;

    /// Atomically replace the stored machine and node keys.
    async fn store_keys(&mut self, keys: &KeySet) -> Result<(), Self::Error>;
}

/// An IPv4 Internet endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    /// Destination address.
    pub address: Ipv4Addr,
    /// Destination port.
    pub port: u16,
}

impl Endpoint {
    /// Construct an endpoint.
    pub const fn new(address: Ipv4Addr, port: u16) -> Self {
        Self { address, port }
    }
}

/// Transport-layer failure category that is independent of a particular HAL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    /// A connection could not be established.
    Connect,
    /// A read failed or reached EOF before the protocol was complete.
    Read,
    /// A write or flush failed.
    Write,
    /// The peer's TLS certificate or identity was not authenticated.
    Authentication,
    /// DNS resolution failed.
    Dns,
    /// The transport is in the wrong state for the requested operation.
    State,
}

/// Replaceable async TCP byte stream.
pub trait TcpTransport {
    /// Connect to a resolved Internet endpoint.
    async fn connect(&mut self, endpoint: Endpoint) -> Result<(), TransportError>;

    /// Read decrypted/plain TCP bytes. Returning zero means EOF.
    async fn read(&mut self, out: &mut [u8]) -> Result<usize, TransportError>;

    /// Write some TCP bytes. Returning zero is an error at the protocol layer.
    async fn write(&mut self, data: &[u8]) -> Result<usize, TransportError>;

    /// Flush buffered bytes.
    async fn flush(&mut self) -> Result<(), TransportError>;

    /// Close/reset the connection. Calling this on a closed stream is allowed.
    async fn close(&mut self) -> Result<(), TransportError>;
}

/// Replaceable, certificate-verifying TLS byte stream.
///
/// There is intentionally no `insecure` argument. A production implementation
/// must validate the certificate path, validity time, and `server_name`.
pub trait TlsTransport {
    /// Connect and authenticate `server_name` at the resolved endpoint.
    async fn connect_verified(
        &mut self,
        endpoint: Endpoint,
        server_name: &str,
    ) -> Result<(), TransportError>;

    /// Read TLS application data. Returning zero means EOF.
    async fn read(&mut self, out: &mut [u8]) -> Result<usize, TransportError>;

    /// Write some TLS application data.
    async fn write(&mut self, data: &[u8]) -> Result<usize, TransportError>;

    /// Flush pending TLS records.
    async fn flush(&mut self) -> Result<(), TransportError>;

    /// Send close-notify when possible and reset the connection.
    async fn close(&mut self) -> Result<(), TransportError>;
}

/// Replaceable UDP datagram transport used for optional underlay integration.
pub trait UdpTransport {
    /// Bind a local IPv4 UDP port (`0` asks the backend to choose one).
    async fn bind(&mut self, local_port: u16) -> Result<u16, TransportError>;

    /// Send one complete datagram.
    async fn send_to(&mut self, endpoint: Endpoint, data: &[u8]) -> Result<(), TransportError>;

    /// Receive one complete datagram, returning its size and source.
    async fn recv_from(&mut self, out: &mut [u8]) -> Result<(usize, Endpoint), TransportError>;
}

/// Write all bytes through a TLS transport without allocating.
pub(crate) async fn tls_write_all<T: TlsTransport>(
    io: &mut T,
    mut data: &[u8],
) -> Result<(), TransportError> {
    while !data.is_empty() {
        let n = io.write(data).await?;
        if n == 0 || n > data.len() {
            return Err(TransportError::Write);
        }
        data = &data[n..];
    }
    io.flush().await
}

/// Read an exact number of TLS bytes without allocating.
pub(crate) async fn tls_read_exact<T: TlsTransport>(
    io: &mut T,
    mut out: &mut [u8],
) -> Result<(), TransportError> {
    while !out.is_empty() {
        let n = io.read(out).await?;
        if n == 0 || n > out.len() {
            return Err(TransportError::Read);
        }
        out = &mut out[n..];
    }
    Ok(())
}
