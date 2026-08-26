//! Tailscale TS2021 control-plane protocol.

mod client;
mod h2;
mod map;
mod noise;

pub use client::{
    ControlClient, ControlConfig, ControlError, ControlPingTarget, MAX_CONTROL_ENDPOINTS,
    MIN_HTTP_SCRATCH, answer_control_ping_and_abort, fetch_control_key,
    fetch_control_key_and_abort, parse_control_ping_url,
};
pub use h2::{H2_FRAME_HEADER_LEN, H2Error, H2FrameHeader, encode_request_headers};
pub use map::{
    ControlMap, DerpNode, MAX_FILTER_DESTINATIONS, MAX_FILTER_PROTOCOLS, MAX_FILTER_RULES,
    MAX_FILTER_SOURCES, MAX_PEER_ADDRESSES, MAX_PEERS, MAX_PING_URL_LEN, MapError, MapEvent,
    PacketFilter, Peer, Registration, apply_map_response, parse_control_key, parse_map_response,
    parse_registration_response,
};
pub use noise::{
    BorrowedControlNoiseBuffers, CONTROL_INIT_BASE64_LEN, CONTROL_INIT_WIRE_LEN, ControlHandshake,
    ControlNoiseBuffers, ControlNoiseIo, MAX_MESSAGE_SIZE, MAX_RECORD_BODY, NoiseError,
    NoiseSession, OwnedControlNoiseBuffers,
};
