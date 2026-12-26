//! CCSDS 913.1-B-2 Transport Mapping Layer (TML) framing.
//!
//! Every TML message begins with an 8-byte header:
//! - Byte `0`: message type (`0x01` SLE PDU, `0x02` Context Message, `0x03` Heartbeat)
//! - Bytes `1..4`: reserved (must be `0x00, 0x00, 0x00`)
//! - Bytes `4..8`: unsigned big-endian payload length in bytes

use std::io::{Read, Write};

use crate::error::SleError;

/// Fixed size of the CCSDS TML message header in bytes.
pub const TML_HEADER_LEN: usize = 8;

/// Length of a TML Context Message payload in bytes (`"ISP1"` + version + heartbeat + dead factor).
pub const TML_CONTEXT_PAYLOAD_LEN: usize = 12;

/// Maximum permitted TML payload size in bytes (4 MiB).
pub const MAX_TML_PAYLOAD_LEN: usize = 4 * 1024 * 1024;

/// Default protocol identifier carried in TML Context Messages.
pub const ISP1_PROTOCOL_ID: &[u8; 4] = b"ISP1";

/// Default ISP-1 protocol version.
pub const ISP1_VERSION: u32 = 1;

const MSG_TYPE_SLE_PDU: u8 = 0x01;
const MSG_TYPE_CONTEXT: u8 = 0x02;
const MSG_TYPE_HEARTBEAT: u8 = 0x03;

/// TML message type discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TmlMessageKind {
    /// Carries an ASN.1 BER-encoded SLE PDU.
    SlePdu,
    /// ISP-1 context handshake message (`"ISP1"`, version, heartbeat interval, dead factor).
    ContextMessage,
    /// Zero-length keepalive heartbeat.
    Heartbeat,
}

impl TmlMessageKind {
    const fn to_wire(self) -> u8 {
        match self {
            Self::SlePdu => MSG_TYPE_SLE_PDU,
            Self::ContextMessage => MSG_TYPE_CONTEXT,
            Self::Heartbeat => MSG_TYPE_HEARTBEAT,
        }
    }

    fn from_wire(byte: u8) -> Result<Self, SleError> {
        match byte {
            MSG_TYPE_SLE_PDU => Ok(Self::SlePdu),
            MSG_TYPE_CONTEXT => Ok(Self::ContextMessage),
            MSG_TYPE_HEARTBEAT => Ok(Self::Heartbeat),
            other => Err(SleError::invalid_tml(format!(
                "unknown TML message type 0x{other:02x}"
            ))),
        }
    }
}

/// Decoded payload of a CCSDS 913.1-B-2 TML Context Message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmlContext {
    /// Four-byte ASCII protocol identifier (must be `"ISP1"`).
    pub protocol_id: [u8; 4],
    /// ISP-1 version number (typically `1`).
    pub version: u32,
    /// Heartbeat interval in seconds (`0` disables heartbeats).
    pub heartbeat_interval_secs: u16,
    /// Dead factor multiplier (`0` disables dead-link timeout).
    pub dead_factor: u16,
}

impl TmlContext {
    /// Constructs a standard `"ISP1"` version 1 context message.
    #[must_use]
    pub const fn isp1(heartbeat_interval_secs: u16, dead_factor: u16) -> Self {
        Self {
            protocol_id: *ISP1_PROTOCOL_ID,
            version: ISP1_VERSION,
            heartbeat_interval_secs,
            dead_factor,
        }
    }

    /// Serializes this context message into a 12-byte wire payload.
    #[must_use]
    pub fn to_bytes(self) -> [u8; TML_CONTEXT_PAYLOAD_LEN] {
        let mut out = [0_u8; TML_CONTEXT_PAYLOAD_LEN];
        out[0..4].copy_from_slice(&self.protocol_id);
        out[4..8].copy_from_slice(&self.version.to_be_bytes());
        out[8..10].copy_from_slice(&self.heartbeat_interval_secs.to_be_bytes());
        out[10..12].copy_from_slice(&self.dead_factor.to_be_bytes());
        out
    }

    /// Parses and validates a 12-byte TML context message payload.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidTml`] if the slice is not 12 bytes or the
    /// protocol identifier is not `"ISP1"`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SleError> {
        if bytes.len() != TML_CONTEXT_PAYLOAD_LEN {
            return Err(SleError::invalid_tml(format!(
                "context message payload must be {TML_CONTEXT_PAYLOAD_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let protocol_id = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if &protocol_id != ISP1_PROTOCOL_ID {
            return Err(SleError::invalid_tml(format!(
                "unsupported TML protocol id: {protocol_id:?}"
            )));
        }
        let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let heartbeat_interval_secs = u16::from_be_bytes([bytes[8], bytes[9]]);
        let dead_factor = u16::from_be_bytes([bytes[10], bytes[11]]);
        Ok(Self {
            protocol_id,
            version,
            heartbeat_interval_secs,
            dead_factor,
        })
    }
}

/// Complete decoded TML message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmlMessage {
    /// ISP-1 context handshake message.
    Context(TmlContext),
    /// Zero-length heartbeat keepalive.
    Heartbeat,
    /// Raw BER-encoded SLE PDU bytes.
    SlePdu(Vec<u8>),
}

/// Encodes an 8-byte TML header for the given message kind and payload length.
///
/// # Errors
///
/// Returns [`SleError::TmlPayloadTooLarge`] if `payload_len` exceeds
/// [`MAX_TML_PAYLOAD_LEN`] or does not fit in `u32`.
pub fn encode_header(
    kind: TmlMessageKind,
    payload_len: usize,
) -> Result<[u8; TML_HEADER_LEN], SleError> {
    if payload_len > MAX_TML_PAYLOAD_LEN {
        return Err(SleError::TmlPayloadTooLarge {
            len: payload_len,
            max: MAX_TML_PAYLOAD_LEN,
        });
    }
    let len_u32 = u32::try_from(payload_len).map_err(|_| SleError::TmlPayloadTooLarge {
        len: payload_len,
        max: MAX_TML_PAYLOAD_LEN,
    })?;
    let mut header = [0_u8; TML_HEADER_LEN];
    header[0] = kind.to_wire();
    header[4..8].copy_from_slice(&len_u32.to_be_bytes());
    Ok(header)
}

/// Decodes and validates an 8-byte TML header.
///
/// # Errors
///
/// Returns [`SleError::InvalidTml`] if the type or reserved bytes are invalid,
/// or [`SleError::TmlPayloadTooLarge`] if the declared length exceeds
/// [`MAX_TML_PAYLOAD_LEN`].
pub fn decode_header(header: [u8; TML_HEADER_LEN]) -> Result<(TmlMessageKind, usize), SleError> {
    let kind = TmlMessageKind::from_wire(header[0])?;
    if header[1] != 0 || header[2] != 0 || header[3] != 0 {
        return Err(SleError::invalid_tml(format!(
            "reserved header bytes must be zero, got [{:02x}, {:02x}, {:02x}]",
            header[1], header[2], header[3]
        )));
    }
    let len_u32 = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let len = usize::try_from(len_u32).map_err(|_| SleError::TmlPayloadTooLarge {
        len: usize::MAX,
        max: MAX_TML_PAYLOAD_LEN,
    })?;
    if len > MAX_TML_PAYLOAD_LEN {
        return Err(SleError::TmlPayloadTooLarge {
            len,
            max: MAX_TML_PAYLOAD_LEN,
        });
    }
    if kind == TmlMessageKind::Heartbeat && len != 0 {
        return Err(SleError::invalid_tml(format!(
            "heartbeat payload length must be 0, got {len}"
        )));
    }
    if kind == TmlMessageKind::ContextMessage && len != TML_CONTEXT_PAYLOAD_LEN {
        return Err(SleError::invalid_tml(format!(
            "context message payload length must be {TML_CONTEXT_PAYLOAD_LEN}, got {len}"
        )));
    }
    Ok((kind, len))
}

/// Writes a raw TML message header followed by `payload` without allocating.
///
/// # Errors
///
/// Returns an error if the header fails validation or writing to `writer` fails.
pub fn write_message_raw<W: Write>(
    writer: &mut W,
    kind: TmlMessageKind,
    payload: &[u8],
) -> Result<(), SleError> {
    if kind == TmlMessageKind::Heartbeat && !payload.is_empty() {
        return Err(SleError::invalid_tml("heartbeat payload must be empty"));
    }
    if kind == TmlMessageKind::ContextMessage && payload.len() != TML_CONTEXT_PAYLOAD_LEN {
        return Err(SleError::invalid_tml(format!(
            "context message payload must be {TML_CONTEXT_PAYLOAD_LEN} bytes"
        )));
    }
    let header = encode_header(kind, payload.len())?;
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

/// Writes a typed [`TmlMessage`] to `writer`.
///
/// # Errors
///
/// Returns an error if encoding or writing fails.
pub fn write_message<W: Write>(writer: &mut W, msg: &TmlMessage) -> Result<(), SleError> {
    match msg {
        TmlMessage::Context(ctx) => {
            let payload = ctx.to_bytes();
            write_message_raw(writer, TmlMessageKind::ContextMessage, &payload)
        }
        TmlMessage::Heartbeat => write_message_raw(writer, TmlMessageKind::Heartbeat, &[]),
        TmlMessage::SlePdu(bytes) => write_message_raw(writer, TmlMessageKind::SlePdu, bytes),
    }
}

/// Reads the next TML message from `reader` into a caller-supplied reusable buffer.
///
/// After returning `Ok(kind)`, `buf` contains the exact payload bytes of the message
/// (empty for [`TmlMessageKind::Heartbeat`], 12 bytes for [`TmlMessageKind::ContextMessage`]).
///
/// # Errors
///
/// Returns an error on EOF, invalid header/payload framing, oversized payload,
/// or underlying I/O failure.
pub fn read_message_into<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<TmlMessageKind, SleError> {
    let mut header = [0_u8; TML_HEADER_LEN];
    reader.read_exact(&mut header)?;
    let (kind, payload_len) = decode_header(header)?;
    buf.resize(payload_len, 0);
    if payload_len > 0 {
        reader.read_exact(buf)?;
    }
    if kind == TmlMessageKind::ContextMessage {
        let _ = TmlContext::from_bytes(buf)?;
    }
    Ok(kind)
}

/// Reads the next TML message from `reader`, returning an owned [`TmlMessage`].
///
/// # Errors
///
/// Returns an error on EOF, invalid framing, oversized payload, or I/O failure.
pub fn read_message<R: Read>(reader: &mut R) -> Result<TmlMessage, SleError> {
    let mut buf = Vec::new();
    let kind = read_message_into(reader, &mut buf)?;
    match kind {
        TmlMessageKind::ContextMessage => Ok(TmlMessage::Context(TmlContext::from_bytes(&buf)?)),
        TmlMessageKind::Heartbeat => Ok(TmlMessage::Heartbeat),
        TmlMessageKind::SlePdu => Ok(TmlMessage::SlePdu(buf)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn context_message_roundtrip() {
        let ctx = TmlContext::isp1(30, 5);
        let msg = TmlMessage::Context(ctx);
        let mut wire = Vec::new();
        assert!(write_message(&mut wire, &msg).is_ok());
        assert_eq!(wire.len(), TML_HEADER_LEN + TML_CONTEXT_PAYLOAD_LEN);
        assert_eq!(&wire[8..12], b"ISP1");

        let mut cursor = Cursor::new(wire);
        let decoded = read_message(&mut cursor);
        assert_eq!(decoded.ok(), Some(msg));
    }

    #[test]
    fn heartbeat_and_pdu_roundtrip() {
        let mut wire = Vec::new();
        assert!(write_message(&mut wire, &TmlMessage::Heartbeat).is_ok());
        let pdu = TmlMessage::SlePdu(vec![0xA0, 0x03, 0x02, 0x01, 0x2A]);
        assert!(write_message(&mut wire, &pdu).is_ok());

        let mut cursor = Cursor::new(wire);
        let mut buf = Vec::new();
        assert_eq!(
            read_message_into(&mut cursor, &mut buf).ok(),
            Some(TmlMessageKind::Heartbeat)
        );
        assert_eq!(buf, [] as [u8; 0]);
        assert_eq!(
            read_message_into(&mut cursor, &mut buf).ok(),
            Some(TmlMessageKind::SlePdu)
        );
        assert_eq!(buf, vec![0xA0, 0x03, 0x02, 0x01, 0x2A]);
    }

    #[test]
    fn rejects_invalid_reserved_bytes_and_oversized_length() {
        let mut bad_reserved = [0_u8; TML_HEADER_LEN];
        bad_reserved[0] = MSG_TYPE_HEARTBEAT;
        bad_reserved[2] = 0x01;
        assert!(decode_header(bad_reserved).is_err());

        let mut too_large = [0_u8; TML_HEADER_LEN];
        too_large[0] = MSG_TYPE_SLE_PDU;
        let oversize = u32::try_from(MAX_TML_PAYLOAD_LEN + 1).unwrap_or(u32::MAX);
        too_large[4..8].copy_from_slice(&oversize.to_be_bytes());
        assert!(matches!(
            decode_header(too_large),
            Err(SleError::TmlPayloadTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_bad_context_protocol_id() {
        let mut payload = TmlContext::isp1(10, 3).to_bytes();
        payload[0] = b'X';
        assert!(TmlContext::from_bytes(&payload).is_err());
    }
}
