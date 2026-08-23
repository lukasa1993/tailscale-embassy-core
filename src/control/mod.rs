//! Tailscale TS2021 control-plane protocol.

mod client;
mod h2;
mod map;
mod noise;

pub use client::{ControlClient, ControlConfig, ControlError, MIN_HTTP_SCRATCH};
pub use h2::{H2_FRAME_HEADER_LEN, H2Error, H2FrameHeader, encode_request_headers};
pub use map::{
    ControlMap, DerpNode, MapError, MapEvent, PacketFilter, Peer, Registration, apply_map_response,
    parse_control_key, parse_map_response, parse_registration_response,
};
pub use noise::{
    CONTROL_INIT_BASE64_LEN, CONTROL_INIT_WIRE_LEN, ControlHandshake, ControlNoiseIo, NoiseError,
    NoiseSession,
};
