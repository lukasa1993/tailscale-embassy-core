//! Minimal encrypted Tailscale discovery messages required on a DERP-only path.
//!
//! The framing and Ping/Pong payloads are ported from Tailscale's BSD-licensed
//! `disco` and `types/key` packages. Cryptography is provided by RustCrypto's
//! NaCl-compatible `SalsaBox`; this module defines no cryptographic primitive.

use core::net::Ipv4Addr;

use crypto_box::aead::{AeadInPlace, heapless::Vec as AeadVec};
use crypto_box::{PublicKey, SalsaBox, SecretKey};

use crate::{DiscoPrivateKey, DiscoPublicKey, Endpoint, NodePublicKey, Rng};

/// Tailscale's six-byte discovery wrapper marker (`TS` plus a speech emoji).
pub const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];
const DISCO_HEADER_LEN: usize = DISCO_MAGIC.len() + 32 + 24;
const BOX_TAG_LEN: usize = 16;
const MESSAGE_HEADER_LEN: usize = 2;
const PING_TYPE: u8 = 0x01;
const PONG_TYPE: u8 = 0x02;
const TX_ID_LEN: usize = 12;
const PONG_MESSAGE_LEN: usize = MESSAGE_HEADER_LEN + TX_ID_LEN + 16 + 2;
const MAX_SEALED_MESSAGE: usize = 1536;

/// Discovery framing, authentication, or capacity failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoError {
    /// Packet or output length is invalid or exceeds a fixed capacity.
    Length,
    /// The packet is not a supported discovery message.
    Message,
    /// NaCl-box authentication failed.
    Crypto,
    /// Caller entropy failed.
    Entropy,
}

/// Authenticated discovery ping received from a peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoPing {
    /// Sender discovery public key from the authenticated wrapper.
    pub source: DiscoPublicKey,
    /// Transaction identifier copied into the Pong.
    pub tx_id: [u8; TX_ID_LEN],
    /// Optional node key claimed inside newer Ping messages.
    pub node_key: Option<NodePublicKey>,
}

/// Process-ephemeral discovery protocol state.
#[derive(Clone)]
pub struct DiscoSession {
    private: DiscoPrivateKey,
}

impl DiscoSession {
    /// Bind discovery framing to a process-ephemeral private key.
    pub const fn new(private: DiscoPrivateKey) -> Self {
        Self { private }
    }

    /// Public discovery identity advertised in the control map request.
    pub fn public(&self) -> DiscoPublicKey {
        self.private.public()
    }

    /// Authenticate and parse one wrapped discovery Ping.
    pub fn receive_ping(&self, packet: &[u8]) -> Result<DiscoPing, DiscoError> {
        let (source, nonce, sealed) = split_wrapper(packet)?;
        let plaintext = self.open(source, &nonce, sealed)?;
        parse_ping(source, &plaintext)
    }

    fn open(
        &self,
        source: DiscoPublicKey,
        nonce: &[u8; 24],
        sealed: &[u8],
    ) -> Result<AeadVec<u8, MAX_SEALED_MESSAGE>, DiscoError> {
        let mut plaintext = AeadVec::new();
        plaintext
            .extend_from_slice(sealed)
            .map_err(|_| DiscoError::Length)?;
        let cipher = SalsaBox::new(
            &PublicKey::from(*source.as_bytes()),
            &SecretKey::from(*self.private.storage_bytes()),
        );
        cipher
            .decrypt_in_place(nonce.into(), &[], &mut plaintext)
            .map_err(|_| DiscoError::Crypto)?;
        Ok(plaintext)
    }

    /// Build an authenticated Pong for delivery through one DERP region.
    pub fn build_derp_pong<'a>(
        &self,
        destination: DiscoPublicKey,
        tx_id: [u8; TX_ID_LEN],
        derp_region: u16,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<&'a [u8], DiscoError> {
        if derp_region == 0 {
            return Err(DiscoError::Message);
        }
        self.build_pong(
            destination,
            tx_id,
            Endpoint::new(Ipv4Addr::new(127, 3, 3, 40), derp_region),
            rng,
            out,
        )
    }

    /// Build an authenticated Pong reporting the sender endpoint observed by
    /// the receiving UDP socket.
    pub fn build_pong<'a>(
        &self,
        destination: DiscoPublicKey,
        tx_id: [u8; TX_ID_LEN],
        observed_source: Endpoint,
        rng: &mut impl Rng,
        out: &'a mut [u8],
    ) -> Result<&'a [u8], DiscoError> {
        if observed_source.port == 0 {
            return Err(DiscoError::Message);
        }
        let mut nonce = [0u8; 24];
        rng.fill(&mut nonce).map_err(|_| DiscoError::Entropy)?;
        let message = pong_message(tx_id, observed_source);
        let sealed = self.seal(destination, &nonce, &message)?;

        let total = DISCO_HEADER_LEN + sealed.len();
        if out.len() < total {
            return Err(DiscoError::Length);
        }
        out[..DISCO_MAGIC.len()].copy_from_slice(&DISCO_MAGIC);
        out[DISCO_MAGIC.len()..DISCO_MAGIC.len() + 32].copy_from_slice(self.public().as_bytes());
        out[DISCO_MAGIC.len() + 32..DISCO_HEADER_LEN].copy_from_slice(&nonce);
        out[DISCO_HEADER_LEN..total].copy_from_slice(&sealed);
        Ok(&out[..total])
    }

    fn seal(
        &self,
        destination: DiscoPublicKey,
        nonce: &[u8; 24],
        message: &[u8],
    ) -> Result<AeadVec<u8, MAX_SEALED_MESSAGE>, DiscoError> {
        let mut sealed = AeadVec::new();
        sealed
            .extend_from_slice(message)
            .map_err(|_| DiscoError::Length)?;
        SalsaBox::new(
            &PublicKey::from(*destination.as_bytes()),
            &SecretKey::from(*self.private.storage_bytes()),
        )
        .encrypt_in_place(nonce.into(), &[], &mut sealed)
        .map_err(|_| DiscoError::Crypto)?;
        Ok(sealed)
    }
}

fn split_wrapper(packet: &[u8]) -> Result<(DiscoPublicKey, [u8; 24], &[u8]), DiscoError> {
    if !looks_like_disco(packet)
        || packet.len() < DISCO_HEADER_LEN + BOX_TAG_LEN + MESSAGE_HEADER_LEN + TX_ID_LEN
    {
        return Err(DiscoError::Length);
    }
    let mut source = [0; 32];
    source.copy_from_slice(&packet[DISCO_MAGIC.len()..DISCO_MAGIC.len() + 32]);
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&packet[DISCO_MAGIC.len() + 32..DISCO_HEADER_LEN]);
    Ok((
        DiscoPublicKey::from_bytes(source),
        nonce,
        &packet[DISCO_HEADER_LEN..],
    ))
}

fn parse_ping(source: DiscoPublicKey, plaintext: &[u8]) -> Result<DiscoPing, DiscoError> {
    if plaintext.len() < MESSAGE_HEADER_LEN + TX_ID_LEN || plaintext[0] != PING_TYPE {
        return Err(DiscoError::Message);
    }
    let mut tx_id = [0; TX_ID_LEN];
    tx_id.copy_from_slice(&plaintext[MESSAGE_HEADER_LEN..MESSAGE_HEADER_LEN + TX_ID_LEN]);
    let node_start = MESSAGE_HEADER_LEN + TX_ID_LEN;
    let node_key = if plaintext.len() >= node_start + 32 {
        let mut node = [0; 32];
        node.copy_from_slice(&plaintext[node_start..node_start + 32]);
        Some(NodePublicKey::from_bytes(node))
    } else {
        None
    };
    Ok(DiscoPing {
        source,
        tx_id,
        node_key,
    })
}

fn pong_message(tx_id: [u8; TX_ID_LEN], observed_source: Endpoint) -> [u8; PONG_MESSAGE_LEN] {
    let mut message = [0; PONG_MESSAGE_LEN];
    message[0] = PONG_TYPE;
    message[MESSAGE_HEADER_LEN..MESSAGE_HEADER_LEN + TX_ID_LEN].copy_from_slice(&tx_id);
    // netip.Addr.As16 encodes IPv4 as an IPv4-mapped IPv6 address.
    let address_start = MESSAGE_HEADER_LEN + TX_ID_LEN;
    message[address_start + 10..address_start + 12].copy_from_slice(&[0xff, 0xff]);
    message[address_start + 12..address_start + 16]
        .copy_from_slice(&observed_source.address.octets());
    message[address_start + 16..].copy_from_slice(&observed_source.port.to_be_bytes());
    message
}

/// Return whether a datagram has the complete fixed discovery wrapper header.
pub fn looks_like_disco(packet: &[u8]) -> bool {
    packet.len() >= DISCO_HEADER_LEN && packet.starts_with(&DISCO_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RngError;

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

    struct FailingRng;

    impl Rng for FailingRng {
        fn fill(&mut self, _out: &mut [u8]) -> Result<(), RngError> {
            Err(RngError)
        }
    }

    fn build_ping(
        sender: &DiscoPrivateKey,
        destination: DiscoPublicKey,
        node_key: NodePublicKey,
        tx_id: [u8; 12],
        out: &mut [u8],
    ) -> usize {
        let nonce = [7u8; 24];
        let mut sealed: AeadVec<u8, 128> = AeadVec::new();
        sealed.extend_from_slice(&[PING_TYPE, 0]).unwrap();
        sealed.extend_from_slice(&tx_id).unwrap();
        sealed.extend_from_slice(node_key.as_bytes()).unwrap();
        SalsaBox::new(
            &PublicKey::from(*destination.as_bytes()),
            &SecretKey::from(*sender.storage_bytes()),
        )
        .encrypt_in_place((&nonce).into(), &[], &mut sealed)
        .unwrap();
        let total = DISCO_HEADER_LEN + sealed.len();
        out[..6].copy_from_slice(&DISCO_MAGIC);
        out[6..38].copy_from_slice(sender.public().as_bytes());
        out[38..62].copy_from_slice(&nonce);
        out[62..total].copy_from_slice(&sealed);
        total
    }

    #[test]
    fn encrypted_ping_and_derp_pong_interoperate() {
        let mut rng = TestRng(1);
        let local = DiscoPrivateKey::generate(&mut rng).unwrap();
        let peer = DiscoPrivateKey::generate(&mut rng).unwrap();
        let node = NodePublicKey::from_bytes([9; 32]);
        let tx_id = [5; 12];
        let mut ping = [0u8; 256];
        let ping_len = build_ping(&peer, local.public(), node, tx_id, &mut ping);
        assert_eq!(ping_len, 124);

        let session = DiscoSession::new(local);
        let parsed = session.receive_ping(&ping[..ping_len]).unwrap();
        assert_eq!(parsed.source, peer.public());
        assert_eq!(parsed.node_key, Some(node));
        assert_eq!(parsed.tx_id, tx_id);

        let mut pong = [0u8; 256];
        let pong = session
            .build_derp_pong(peer.public(), tx_id, 12, &mut rng, &mut pong)
            .unwrap();
        assert!(looks_like_disco(pong));
        assert_eq!(pong.len(), DISCO_HEADER_LEN + BOX_TAG_LEN + 32);

        let nonce: [u8; 24] = pong[38..62].try_into().unwrap();
        let mut plaintext: AeadVec<u8, 128> = AeadVec::new();
        plaintext.extend_from_slice(&pong[62..]).unwrap();
        SalsaBox::new(
            &PublicKey::from(*session.public().as_bytes()),
            &SecretKey::from(*peer.storage_bytes()),
        )
        .decrypt_in_place((&nonce).into(), &[], &mut plaintext)
        .unwrap();
        assert_eq!(plaintext[0], PONG_TYPE);
        assert_eq!(&plaintext[2..14], &tx_id);
        assert_eq!(&plaintext[30..32], &12u16.to_be_bytes());
    }

    #[test]
    fn direct_pong_reports_observed_udp_source() {
        let mut rng = TestRng(1);
        let local = DiscoPrivateKey::generate(&mut rng).unwrap();
        let peer = DiscoPrivateKey::generate(&mut rng).unwrap();
        let session = DiscoSession::new(local);
        let tx_id = [8; 12];
        let observed = Endpoint::new(Ipv4Addr::new(192, 0, 2, 44), 41641);
        let mut pong = [0u8; 256];
        let pong = session
            .build_pong(peer.public(), tx_id, observed, &mut rng, &mut pong)
            .unwrap();

        let nonce: [u8; 24] = pong[38..62].try_into().unwrap();
        let mut plaintext: AeadVec<u8, 128> = AeadVec::new();
        plaintext.extend_from_slice(&pong[62..]).unwrap();
        SalsaBox::new(
            &PublicKey::from(*session.public().as_bytes()),
            &SecretKey::from(*peer.storage_bytes()),
        )
        .decrypt_in_place((&nonce).into(), &[], &mut plaintext)
        .unwrap();
        assert_eq!(plaintext[0], PONG_TYPE);
        assert_eq!(&plaintext[2..14], &tx_id);
        assert_eq!(&plaintext[26..30], &observed.address.octets());
        assert_eq!(&plaintext[30..32], &observed.port.to_be_bytes());
    }

    #[test]
    fn pong_rejects_invalid_endpoint_entropy_and_capacity() {
        let mut rng = TestRng(1);
        let local = DiscoPrivateKey::generate(&mut rng).unwrap();
        let peer = DiscoPrivateKey::generate(&mut rng).unwrap();
        let session = DiscoSession::new(local);
        let destination = peer.public();
        let tx_id = [8; TX_ID_LEN];
        let valid = Endpoint::new(Ipv4Addr::new(192, 0, 2, 44), 41641);
        let mut out = [0u8; 256];

        assert_eq!(
            session.build_derp_pong(destination, tx_id, 0, &mut rng, &mut out),
            Err(DiscoError::Message)
        );
        assert_eq!(
            session.build_pong(
                destination,
                tx_id,
                Endpoint::new(valid.address, 0),
                &mut rng,
                &mut out,
            ),
            Err(DiscoError::Message)
        );
        assert_eq!(
            session.build_pong(destination, tx_id, valid, &mut FailingRng, &mut out),
            Err(DiscoError::Entropy)
        );
        assert_eq!(
            session.build_pong(destination, tx_id, valid, &mut rng, &mut [0; 1]),
            Err(DiscoError::Length)
        );
    }

    #[test]
    fn wrapper_and_ping_boundaries_fail_closed() {
        let minimum = DISCO_HEADER_LEN + BOX_TAG_LEN + MESSAGE_HEADER_LEN + TX_ID_LEN;
        let mut packet = [0u8; 128];
        packet[..DISCO_MAGIC.len()].copy_from_slice(&DISCO_MAGIC);
        assert!(split_wrapper(&packet[..minimum]).is_ok());
        assert_eq!(
            split_wrapper(&packet[..minimum - 1]),
            Err(DiscoError::Length)
        );

        packet[0] ^= 1;
        assert_eq!(split_wrapper(&packet), Err(DiscoError::Length));
        assert!(!looks_like_disco(&packet));
        assert!(!looks_like_disco(&DISCO_MAGIC));

        let source = DiscoPublicKey::from_bytes([1; 32]);
        assert_eq!(
            parse_ping(source, &[PING_TYPE; MESSAGE_HEADER_LEN + TX_ID_LEN - 1]),
            Err(DiscoError::Message)
        );
        let mut wrong_type = [0; MESSAGE_HEADER_LEN + TX_ID_LEN];
        wrong_type[0] = PONG_TYPE;
        assert_eq!(parse_ping(source, &wrong_type), Err(DiscoError::Message));

        let mut minimal = [0; MESSAGE_HEADER_LEN + TX_ID_LEN];
        minimal[0] = PING_TYPE;
        minimal[MESSAGE_HEADER_LEN..].fill(7);
        assert_eq!(
            parse_ping(source, &minimal),
            Ok(DiscoPing {
                source,
                tx_id: [7; TX_ID_LEN],
                node_key: None,
            })
        );
    }
}
