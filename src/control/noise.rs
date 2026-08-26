//! Fixed-buffer Noise IK and TS2021 record framing.
//!
//! The handshake operation ordering is adapted from `ts_noise` and
//! `ts_control_noise` in tailscale-rs (BSD-3-Clause, Tailscale Inc.). Crypto
//! primitives are supplied by RustCrypto crates.

use aead::AeadInPlace;
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::SimpleHkdf;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::traits::{tls_read_exact, tls_write_all};
use crate::{CAPABILITY_VERSION, MachinePrivateKey, MachinePublicKey, Rng, RngError, TlsTransport};

const PROTOCOL: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const HANDSHAKE_PAYLOAD_LEN: usize = 96;
const HANDSHAKE_RESPONSE_LEN: usize = 48;
const CONTROL_HEADER_LEN: usize = 3;
const RECORD_TAG_LEN: usize = 16;
/// Maximum complete TS2021 message including its three-byte header.
pub const MAX_MESSAGE_SIZE: usize = 4096;
/// Largest cleartext carried by one record.
pub const MAX_RECORD_PLAINTEXT: usize = MAX_MESSAGE_SIZE - CONTROL_HEADER_LEN - RECORD_TAG_LEN;
pub const MAX_RECORD_BODY: usize = MAX_MESSAGE_SIZE - CONTROL_HEADER_LEN;

/// Length of the binary control initiation message.
pub const CONTROL_INIT_WIRE_LEN: usize = 2 + CONTROL_HEADER_LEN + HANDSHAKE_PAYLOAD_LEN;
/// Length of the base64-encoded initiation HTTP header value.
pub const CONTROL_INIT_BASE64_LEN: usize = CONTROL_INIT_WIRE_LEN.div_ceil(3) * 4;

/// Noise/control framing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoiseError {
    /// Caller entropy failed.
    Entropy,
    /// A handshake message is malformed or unauthenticated.
    Handshake,
    /// A record is malformed, oversized, or unauthenticated.
    Record,
    /// A cipher nonce would be reused.
    NonceExhausted,
    /// The provided fixed buffer is too small.
    BufferTooSmall,
    /// Underlying verified TLS transport failed.
    Transport(crate::TransportError),
}

impl From<RngError> for NoiseError {
    fn from(_: RngError) -> Self {
        Self::Entropy
    }
}

impl From<crate::TransportError> for NoiseError {
    fn from(error: crate::TransportError) -> Self {
        Self::Transport(error)
    }
}

/// Directional keys produced by the Noise IK handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NoiseSession {
    initiator_to_responder: [u8; 32],
    responder_to_initiator: [u8; 32],
}

impl core::fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NoiseSession(REDACTED)")
    }
}

/// In-progress client-side control Noise handshake.
pub struct ControlHandshake {
    state: State,
    ephemeral: StaticSecret,
}

impl core::fmt::Debug for ControlHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ControlHandshake(REDACTED)")
    }
}

impl ControlHandshake {
    /// Start a TS2021 handshake and return binary initiation bytes.
    pub fn start(
        prologue: &[u8],
        machine: &MachinePrivateKey,
        control: MachinePublicKey,
        rng: &mut impl Rng,
    ) -> Result<(Self, [u8; CONTROL_INIT_WIRE_LEN]), NoiseError> {
        let mut ephemeral_bytes = [0u8; 32];
        rng.fill(&mut ephemeral_bytes)?;
        let ephemeral = StaticSecret::from(ephemeral_bytes);
        ephemeral_bytes.zeroize();
        let ephemeral_public = X25519Public::from(&ephemeral);

        let machine_secret = StaticSecret::from(*machine.storage_bytes());
        let machine_public = X25519Public::from(&machine_secret);
        let control_public = X25519Public::from(*control.as_bytes());

        let mut payload = [0u8; HANDSHAKE_PAYLOAD_LEN];
        payload[..32].copy_from_slice(ephemeral_public.as_bytes());
        payload[32..64].copy_from_slice(machine_public.as_bytes());

        let (message, tags) = payload.split_at_mut(64);
        let (static_tag, payload_tag) = tags.split_at_mut(16);
        let state = State::new(PROTOCOL)
            .mix_hash(prologue)
            .mix_hash(control_public.as_bytes())
            .mix_hash(ephemeral_public.as_bytes())
            .mix_dh(&ephemeral, &control_public)
            .seal(&mut message[32..64], mut_array_16(static_tag)?)
            .mix_dh(&machine_secret, &control_public)
            .seal(&mut [], mut_array_16(payload_tag)?);

        let mut wire = [0u8; CONTROL_INIT_WIRE_LEN];
        wire[..2].copy_from_slice(&CAPABILITY_VERSION.to_be_bytes());
        wire[2] = 0x01;
        wire[3..5].copy_from_slice(&(HANDSHAKE_PAYLOAD_LEN as u16).to_be_bytes());
        wire[5..].copy_from_slice(&payload);
        payload.zeroize();

        Ok((Self { state, ephemeral }, wire))
    }

    /// Base64-encode the complete binary initiation for the HTTP header.
    pub fn encode_http_header(
        wire: &[u8; CONTROL_INIT_WIRE_LEN],
        out: &mut [u8],
    ) -> Result<usize, NoiseError> {
        encode_base64(wire, out)
    }

    /// Authenticate the 3-byte TS2021 response header and 48-byte payload.
    pub fn finish(
        self,
        machine: &MachinePrivateKey,
        response: &mut [u8],
    ) -> Result<NoiseSession, NoiseError> {
        if response.len() != CONTROL_HEADER_LEN + HANDSHAKE_RESPONSE_LEN
            || response[0] != 0x02
            || u16::from_be_bytes([response[1], response[2]]) as usize != HANDSHAKE_RESPONSE_LEN
        {
            return Err(NoiseError::Handshake);
        }
        let body = &mut response[CONTROL_HEADER_LEN..];
        let peer_ephemeral = X25519Public::from(*array_32(&body[..32])?);
        let auth_tag = *array_16(&body[32..48])?;
        let machine_secret = StaticSecret::from(*machine.storage_bytes());

        let final_state = self
            .state
            .mix_hash(peer_ephemeral.as_bytes())
            .mix_dh(&self.ephemeral, &peer_ephemeral)
            .mix_dh(&machine_secret, &peer_ephemeral)
            .open(&mut [], &auth_tag)
            .ok_or(NoiseError::Handshake)?;
        let [tx, rx] = hkdf::<2>(&final_state.chaining_key, &[]);
        Ok(NoiseSession {
            initiator_to_responder: tx,
            responder_to_initiator: rx,
        })
    }
}

/// Storage used for encrypted TS2021 records.
pub trait ControlNoiseBuffers {
    /// Mutable transmission record storage.
    fn tx_wire(&mut self) -> &mut [u8; MAX_MESSAGE_SIZE];

    /// Mutable reception record storage.
    fn rx_wire(&mut self) -> &mut [u8; MAX_RECORD_BODY];
}

/// Owned record storage used by host-side and unconstrained callers.
pub struct OwnedControlNoiseBuffers {
    tx_wire: [u8; MAX_MESSAGE_SIZE],
    rx_wire: [u8; MAX_RECORD_BODY],
}

impl Default for OwnedControlNoiseBuffers {
    fn default() -> Self {
        Self {
            tx_wire: [0; MAX_MESSAGE_SIZE],
            rx_wire: [0; MAX_RECORD_BODY],
        }
    }
}

impl ControlNoiseBuffers for OwnedControlNoiseBuffers {
    fn tx_wire(&mut self) -> &mut [u8; MAX_MESSAGE_SIZE] {
        &mut self.tx_wire
    }

    fn rx_wire(&mut self) -> &mut [u8; MAX_RECORD_BODY] {
        &mut self.rx_wire
    }
}

/// Borrowed record storage for targets that allocate large buffers statically.
pub struct BorrowedControlNoiseBuffers<'a> {
    tx_wire: &'a mut [u8; MAX_MESSAGE_SIZE],
    rx_wire: &'a mut [u8; MAX_RECORD_BODY],
}

impl<'a> BorrowedControlNoiseBuffers<'a> {
    /// Borrow caller-owned record buffers for the connection lifetime.
    pub fn new(
        tx_wire: &'a mut [u8; MAX_MESSAGE_SIZE],
        rx_wire: &'a mut [u8; MAX_RECORD_BODY],
    ) -> Self {
        Self { tx_wire, rx_wire }
    }
}

impl ControlNoiseBuffers for BorrowedControlNoiseBuffers<'_> {
    fn tx_wire(&mut self) -> &mut [u8; MAX_MESSAGE_SIZE] {
        self.tx_wire
    }

    fn rx_wire(&mut self) -> &mut [u8; MAX_RECORD_BODY] {
        self.rx_wire
    }
}

/// An authenticated TS2021 byte stream over a replaceable TLS transport.
pub struct ControlNoiseIo<T, B = OwnedControlNoiseBuffers> {
    transport: T,
    tx: RecordCipher,
    rx: RecordCipher,
    buffers: B,
    rx_start: usize,
    rx_end: usize,
}

impl<T: TlsTransport, B: ControlNoiseBuffers> ControlNoiseIo<T, B> {
    /// Wrap an already upgraded TLS connection with established session keys.
    pub fn new(transport: T, session: NoiseSession, buffers: B) -> Self {
        Self {
            transport,
            tx: RecordCipher::new(session.initiator_to_responder),
            rx: RecordCipher::new(session.responder_to_initiator),
            buffers,
            rx_start: 0,
            rx_end: 0,
        }
    }

    /// Write arbitrary application bytes as one or more Noise records.
    pub async fn write_all(&mut self, mut cleartext: &[u8]) -> Result<(), NoiseError> {
        while !cleartext.is_empty() {
            let take = cleartext.len().min(MAX_RECORD_PLAINTEXT);
            let len = self
                .tx
                .encrypt(&cleartext[..take], self.buffers.tx_wire())?;
            tls_write_all(&mut self.transport, &self.buffers.tx_wire()[..len]).await?;
            cleartext = &cleartext[take..];
        }
        Ok(())
    }

    /// Read exactly `out.len()` decrypted application bytes.
    pub async fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), NoiseError> {
        while !out.is_empty() {
            if self.rx_start == self.rx_end {
                self.read_record().await?;
            }
            let available = self.rx_end - self.rx_start;
            let take = available.min(out.len());
            out[..take]
                .copy_from_slice(&self.buffers.rx_wire()[self.rx_start..self.rx_start + take]);
            self.rx_start += take;
            out = &mut out[take..];
        }
        Ok(())
    }

    /// Close the underlying verified TLS transport.
    pub async fn close(&mut self) -> Result<(), NoiseError> {
        self.transport.close().await.map_err(NoiseError::Transport)
    }

    /// Recover the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }

    async fn read_record(&mut self) -> Result<(), NoiseError> {
        let mut header = [0u8; CONTROL_HEADER_LEN];
        tls_read_exact(&mut self.transport, &mut header).await?;
        if header[0] != 0x04 {
            return Err(NoiseError::Record);
        }
        let body_len = u16::from_be_bytes([header[1], header[2]]) as usize;
        if !(RECORD_TAG_LEN..=MAX_RECORD_BODY).contains(&body_len) {
            return Err(NoiseError::Record);
        }
        tls_read_exact(&mut self.transport, &mut self.buffers.rx_wire()[..body_len]).await?;
        let clear_len = self.rx.decrypt(&mut self.buffers.rx_wire()[..body_len])?;
        self.rx_start = 0;
        self.rx_end = clear_len;
        Ok(())
    }
}

struct RecordCipher {
    cipher: ChaCha20Poly1305,
    next_nonce: u64,
}

#[cfg(test)]
pub(crate) fn test_session(tx_key: [u8; 32], rx_key: [u8; 32]) -> NoiseSession {
    NoiseSession {
        initiator_to_responder: tx_key,
        responder_to_initiator: rx_key,
    }
}

#[cfg(test)]
pub(crate) fn encrypt_test_record(key: [u8; 32], cleartext: &[u8]) -> std::vec::Vec<u8> {
    let mut wire = std::vec![0u8; MAX_MESSAGE_SIZE];
    let len = RecordCipher::new(key)
        .encrypt(cleartext, &mut wire)
        .expect("bounded test cleartext must encrypt");
    wire.truncate(len);
    wire
}

impl RecordCipher {
    fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new((&key).into()),
            next_nonce: 0,
        }
    }

    fn nonce(&mut self) -> Result<[u8; 12], NoiseError> {
        if self.next_nonce == u64::MAX {
            return Err(NoiseError::NonceExhausted);
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.next_nonce.to_be_bytes());
        self.next_nonce += 1;
        Ok(nonce)
    }

    fn encrypt(&mut self, cleartext: &[u8], out: &mut [u8]) -> Result<usize, NoiseError> {
        if cleartext.len() > MAX_RECORD_PLAINTEXT {
            return Err(NoiseError::Record);
        }
        let body_len = cleartext.len() + RECORD_TAG_LEN;
        let total = CONTROL_HEADER_LEN + body_len;
        if out.len() < total {
            return Err(NoiseError::BufferTooSmall);
        }
        out[0] = 0x04;
        out[1..3].copy_from_slice(&(body_len as u16).to_be_bytes());
        out[3..3 + cleartext.len()].copy_from_slice(cleartext);
        let nonce = self.nonce()?;
        let tag = self
            .cipher
            .encrypt_in_place_detached((&nonce).into(), &[], &mut out[3..3 + cleartext.len()])
            .map_err(|_| NoiseError::Record)?;
        out[3 + cleartext.len()..total].copy_from_slice(&tag);
        Ok(total)
    }

    fn decrypt(&mut self, body: &mut [u8]) -> Result<usize, NoiseError> {
        if body.len() < RECORD_TAG_LEN {
            return Err(NoiseError::Record);
        }
        let clear_len = body.len() - RECORD_TAG_LEN;
        let (clear, tag) = body.split_at_mut(clear_len);
        let nonce = self.nonce()?;
        self.cipher
            .decrypt_in_place_detached((&nonce).into(), &[], clear, (&*tag).into())
            .map_err(|_| NoiseError::Record)?;
        Ok(clear_len)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct State {
    hash: [u8; 32],
    chaining_key: [u8; 32],
}

impl State {
    fn new(protocol: &[u8]) -> Self {
        let init: [u8; 32] = Blake2s256::digest(protocol).into();
        Self {
            hash: init,
            chaining_key: init,
        }
    }

    fn mix_hash(mut self, data: &[u8]) -> Self {
        let mut digest = Blake2s256::new();
        digest.update(self.hash);
        digest.update(data);
        self.hash = digest.finalize().into();
        self
    }

    fn mix_dh(self, private: &StaticSecret, public: &X25519Public) -> StateWithAead {
        let shared = private.diffie_hellman(public);
        let [ck, key] = hkdf::<2>(&self.chaining_key, shared.as_bytes());
        StateWithAead {
            state: Self {
                hash: self.hash,
                chaining_key: ck,
            },
            cipher: ChaCha20Poly1305::new((&key).into()),
        }
    }
}

struct StateWithAead {
    state: State,
    cipher: ChaCha20Poly1305,
}

impl StateWithAead {
    fn mix_dh(self, private: &StaticSecret, public: &X25519Public) -> Self {
        self.state.mix_dh(private, public)
    }

    fn seal(self, cleartext: &mut [u8], tag: &mut [u8; 16]) -> State {
        let nonce = [0u8; 12];
        let generated = self
            .cipher
            .encrypt_in_place_detached((&nonce).into(), &self.state.hash, cleartext)
            .expect("fixed-size Noise encryption cannot fail");
        tag.copy_from_slice(&generated);
        let mut digest = Blake2s256::new();
        digest.update(self.state.hash);
        digest.update(cleartext);
        digest.update(tag);
        State {
            hash: digest.finalize().into(),
            chaining_key: self.state.chaining_key,
        }
    }

    fn open(self, ciphertext: &mut [u8], tag: &[u8; 16]) -> Option<State> {
        let mut digest = Blake2s256::new();
        digest.update(self.state.hash);
        digest.update(&*ciphertext);
        digest.update(tag);
        let next_hash: [u8; 32] = digest.finalize().into();
        let nonce = [0u8; 12];
        self.cipher
            .decrypt_in_place_detached((&nonce).into(), &self.state.hash, ciphertext, tag.into())
            .ok()?;
        Some(State {
            hash: next_hash,
            chaining_key: self.state.chaining_key,
        })
    }
}

fn hkdf<const N: usize>(chaining_key: &[u8; 32], input: &[u8]) -> [[u8; 32]; N] {
    let kdf = SimpleHkdf::<Blake2s256>::new(Some(chaining_key), input);
    let mut output = [[0u8; 32]; N];
    // Noise uses at most three 32-byte outputs, far below HKDF's limit.
    kdf.expand(&[], output.as_flattened_mut())
        .expect("Noise HKDF output is bounded");
    output
}

fn array_16(value: &[u8]) -> Result<&[u8; 16], NoiseError> {
    value.try_into().map_err(|_| NoiseError::Handshake)
}

fn mut_array_16(value: &mut [u8]) -> Result<&mut [u8; 16], NoiseError> {
    value.try_into().map_err(|_| NoiseError::Handshake)
}

fn array_32(value: &[u8]) -> Result<&[u8; 32], NoiseError> {
    value.try_into().map_err(|_| NoiseError::Handshake)
}

fn encode_base64(input: &[u8], out: &mut [u8]) -> Result<usize, NoiseError> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let required = input.len().div_ceil(3) * 4;
    if out.len() < required {
        return Err(NoiseError::BufferTooSmall);
    }
    let mut source = 0usize;
    let mut target = 0usize;
    while source + 3 <= input.len() {
        let n = ((input[source] as u32) << 16)
            | ((input[source + 1] as u32) << 8)
            | input[source + 2] as u32;
        out[target] = TABLE[((n >> 18) & 63) as usize];
        out[target + 1] = TABLE[((n >> 12) & 63) as usize];
        out[target + 2] = TABLE[((n >> 6) & 63) as usize];
        out[target + 3] = TABLE[(n & 63) as usize];
        source += 3;
        target += 4;
    }
    match input.len() - source {
        1 => {
            let n = (input[source] as u32) << 16;
            out[target] = TABLE[((n >> 18) & 63) as usize];
            out[target + 1] = TABLE[((n >> 12) & 63) as usize];
            out[target + 2] = b'=';
            out[target + 3] = b'=';
        }
        2 => {
            let n = ((input[source] as u32) << 16) | ((input[source + 1] as u32) << 8);
            out[target] = TABLE[((n >> 18) & 63) as usize];
            out[target + 1] = TABLE[((n >> 12) & 63) as usize];
            out[target + 2] = TABLE[((n >> 6) & 63) as usize];
            out[target + 3] = b'=';
        }
        _ => {}
    }
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestRng(u8);
    impl Rng for TestRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            for byte in out {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn base64_rfc4648_vectors() {
        let mut out = [0u8; 16];
        let len = encode_base64(b"f", &mut out).unwrap();
        assert_eq!(&out[..len], b"Zg==");
        let len = encode_base64(b"fo", &mut out).unwrap();
        assert_eq!(&out[..len], b"Zm8=");
        let len = encode_base64(b"foo", &mut out).unwrap();
        assert_eq!(&out[..len], b"Zm9v");
    }

    #[test]
    fn record_roundtrip_and_tamper_rejection() {
        let key = [7u8; 32];
        let mut tx = RecordCipher::new(key);
        let mut rx = RecordCipher::new(key);
        let mut wire = [0u8; 128];
        let len = tx.encrypt(b"control", &mut wire).unwrap();
        let clear = rx.decrypt(&mut wire[3..len]).unwrap();
        assert_eq!(&wire[3..3 + clear], b"control");

        let mut tx = RecordCipher::new(key);
        let mut rx = RecordCipher::new(key);
        let len = tx.encrypt(b"control", &mut wire).unwrap();
        wire[len - 1] ^= 1;
        assert_eq!(rx.decrypt(&mut wire[3..len]), Err(NoiseError::Record));
    }

    #[test]
    fn initiation_is_fixed_and_prefixed_with_capability() {
        let machine = MachinePrivateKey::from_bytes([9u8; 32]);
        let control_secret = StaticSecret::from([11u8; 32]);
        let control = MachinePublicKey::from_bytes(X25519Public::from(&control_secret).to_bytes());
        let (_, wire) = ControlHandshake::start(
            b"Tailscale Control Protocol v28",
            &machine,
            control,
            &mut TestRng(1),
        )
        .unwrap();
        assert_eq!(&wire[..2], &CAPABILITY_VERSION.to_be_bytes());
        assert_eq!(wire[2], 1);
        assert_eq!(u16::from_be_bytes([wire[3], wire[4]]), 96);
        let mut encoded = [0u8; CONTROL_INIT_BASE64_LEN];
        assert_eq!(
            ControlHandshake::encode_http_header(&wire, &mut encoded).unwrap(),
            CONTROL_INIT_BASE64_LEN
        );
    }
}
