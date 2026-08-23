//! Minimal bounded HTTP/2 framing and HPACK request encoding.
//!
//! This is intentionally not a general HTTP/2 implementation. It emits the
//! fixed request header set used by control POSTs and parses frame headers so
//! the higher-level state machine can reject unsupported behavior.

/// HTTP/2 connection preface.
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Bytes in an HTTP/2 frame header.
pub const H2_FRAME_HEADER_LEN: usize = 9;

/// HTTP/2/HPACK encoding error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2Error {
    /// Fixed output storage is too small.
    BufferTooSmall,
    /// A frame length exceeds HTTP/2's 24-bit representation.
    FrameTooLarge,
    /// A reserved stream-id bit or invalid zero/non-zero stream was used.
    Stream,
    /// This bounded implementation does not support the received form.
    Unsupported,
}

/// Decoded nine-byte HTTP/2 frame header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2FrameHeader {
    /// Payload length.
    pub length: usize,
    /// Frame type byte.
    pub frame_type: u8,
    /// Type-specific flags.
    pub flags: u8,
    /// 31-bit stream ID.
    pub stream_id: u32,
}

impl H2FrameHeader {
    /// Parse a complete frame header.
    pub fn parse(bytes: &[u8; H2_FRAME_HEADER_LEN]) -> Result<Self, H2Error> {
        if bytes[5] & 0x80 != 0 {
            return Err(H2Error::Stream);
        }
        Ok(Self {
            length: ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize,
            frame_type: bytes[3],
            flags: bytes[4],
            stream_id: u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]),
        })
    }

    /// Encode a frame header.
    pub fn encode(self) -> Result<[u8; H2_FRAME_HEADER_LEN], H2Error> {
        if self.length > 0x00ff_ffff {
            return Err(H2Error::FrameTooLarge);
        }
        if self.stream_id & 0x8000_0000 != 0 {
            return Err(H2Error::Stream);
        }
        let len = self.length as u32;
        let stream = self.stream_id.to_be_bytes();
        Ok([
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
            self.frame_type,
            self.flags,
            stream[0],
            stream[1],
            stream[2],
            stream[3],
        ])
    }
}

/// Encode the HPACK block for one Tailscale control POST.
///
/// Strings are deliberately sent without Huffman coding or dynamic-table
/// insertion. The server may maintain its own decoder table, while the device
/// never has to retain one for requests.
pub fn encode_request_headers(
    authority: &str,
    path: &str,
    content_length: usize,
    node_key: &str,
    out: &mut [u8],
) -> Result<usize, H2Error> {
    let mut writer = Writer::new(out);
    writer.byte(0x83)?; // :method: POST (static index 3)
    writer.byte(0x87)?; // :scheme: https (static index 7)
    literal_indexed_name(&mut writer, 4, path.as_bytes())?; // :path
    literal_indexed_name(&mut writer, 1, authority.as_bytes())?; // :authority
    literal_indexed_name(&mut writer, 31, b"application/json")?; // content-type

    let mut decimal = [0u8; 20];
    let decimal_len = write_decimal(content_length, &mut decimal);
    literal_indexed_name(&mut writer, 28, &decimal[..decimal_len])?; // content-length
    literal_new_name(&mut writer, b"ts-lb", node_key.as_bytes())?;
    Ok(writer.len)
}

fn literal_indexed_name(
    writer: &mut Writer<'_>,
    name_index: usize,
    value: &[u8],
) -> Result<(), H2Error> {
    encode_integer(writer, name_index, 4, 0)?; // literal without indexing
    encode_string(writer, value)
}

fn literal_new_name(writer: &mut Writer<'_>, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
    writer.byte(0)?;
    encode_string(writer, name)?;
    encode_string(writer, value)
}

fn encode_string(writer: &mut Writer<'_>, value: &[u8]) -> Result<(), H2Error> {
    // High bit clear: no HPACK Huffman coding.
    encode_integer(writer, value.len(), 7, 0)?;
    writer.bytes(value)
}

fn encode_integer(
    writer: &mut Writer<'_>,
    mut value: usize,
    prefix_bits: u8,
    prefix: u8,
) -> Result<(), H2Error> {
    let maximum = (1usize << prefix_bits) - 1;
    if value < maximum {
        return writer.byte(prefix | value as u8);
    }
    writer.byte(prefix | maximum as u8)?;
    value -= maximum;
    while value >= 128 {
        writer.byte((value as u8 & 0x7f) | 0x80)?;
        value >>= 7;
    }
    writer.byte(value as u8)
}

fn write_decimal(mut value: usize, out: &mut [u8; 20]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut len = 0usize;
    while value != 0 {
        out[len] = b'0' + (value % 10) as u8;
        len += 1;
        value /= 10;
    }
    out[..len].reverse();
    len
}

struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }

    fn byte(&mut self, byte: u8) -> Result<(), H2Error> {
        let target = self.out.get_mut(self.len).ok_or(H2Error::BufferTooSmall)?;
        *target = byte;
        self.len += 1;
        Ok(())
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<(), H2Error> {
        let end = self
            .len
            .checked_add(bytes.len())
            .ok_or(H2Error::BufferTooSmall)?;
        self.out
            .get_mut(self.len..end)
            .ok_or(H2Error::BufferTooSmall)?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_roundtrip() {
        let header = H2FrameHeader {
            length: 0x010203,
            frame_type: 1,
            flags: 5,
            stream_id: 3,
        };
        assert_eq!(
            H2FrameHeader::parse(&header.encode().unwrap()).unwrap(),
            header
        );
    }

    #[test]
    fn request_hpack_is_bounded_and_deterministic() {
        let mut out = [0u8; 256];
        let len = encode_request_headers(
            "controlplane.tailscale.com",
            "/machine/register",
            123,
            "nodekey:000102",
            &mut out,
        )
        .unwrap();
        assert_eq!(&out[..2], &[0x83, 0x87]);
        assert!(out[..len].windows(17).any(|w| w == b"/machine/register"));
        assert!(out[..len].windows(5).any(|w| w == b"ts-lb"));
        assert!(out[..len].windows(3).any(|w| w == b"123"));
    }
}
