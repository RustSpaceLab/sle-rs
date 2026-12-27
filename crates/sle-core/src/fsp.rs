//! CCSDS 912.3-B-3 Forward Space Packet (FSP) service PDUs and state machines.

use crate::auth::CdsTime;
use crate::ber::{BerDecoder, BerEncoder, BerTag, decode_u64_bytes};
use crate::common::{
    CommonPdu, Credentials, Diagnostic, TAG_BIND_INVOCATION, TAG_BIND_RETURN, TAG_PEER_ABORT,
    TAG_UNBIND_INVOCATION, TAG_UNBIND_RETURN, decode_optional_time, decode_result_unit,
    encode_optional_time, encode_result_unit,
};
use crate::error::SleError;

const TAG_FSP_START_INV: u32 = 0;
const TAG_FSP_START_RET: u32 = 1;
const TAG_FSP_STOP_INV: u32 = 2;
const TAG_FSP_STOP_RET: u32 = 3;
const TAG_FSP_STATUS_REPORT: u32 = 7;
const TAG_FSP_TRANSFER_INV: u32 = 10;
const TAG_FSP_TRANSFER_RET: u32 = 11;
const TAG_FSP_ASYNC_NOTIFY: u32 = 12;

/// Minimum CCSDS 133.0-B-2 Space Packet primary header length in bytes.
pub const SPACE_PACKET_PRIMARY_HEADER_LEN: usize = 6;

/// Maximum valid TC MAP Identifier (6 bits: `0..=63`).
const MAX_MAP_ID: u8 = 63;

/// Validates that `packet` contains a CCSDS 133.0-B-2 Space Packet primary header
/// and that its total length matches the declared Packet Data Length field
/// (`packet.len() == 6 + data_len + 1`).
///
/// # Errors
///
/// Returns [`SleError::InvalidField`] if the packet is shorter than 6 bytes or
/// its length does not match `6 + data_len + 1`.
pub fn validate_space_packet_framing(packet: &[u8]) -> Result<(), SleError> {
    if packet.len() < SPACE_PACKET_PRIMARY_HEADER_LEN {
        return Err(packet_too_short_err(packet.len()));
    }
    let data_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let expected_len = SPACE_PACKET_PRIMARY_HEADER_LEN + data_len + 1;
    if packet.len() != expected_len {
        return Err(packet_length_mismatch_err(packet.len(), expected_len));
    }
    Ok(())
}

/// Validates an optional TC MAP identifier (`0..=63`).
///
/// # Errors
///
/// Returns [`SleError::InvalidField`] if `map_id` exceeds `63`.
pub fn validate_map_id(map_id: Option<u8>) -> Result<(), SleError> {
    if let Some(id) = map_id {
        if id > MAX_MAP_ID {
            return Err(invalid_map_id_err(id));
        }
    }
    Ok(())
}

/// FSP packet transmission mode (`CCSDS 912.3-B-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FspTransmissionMode {
    /// Sequence-controlled AD service (`0`).
    SequenceControlled = 0,
    /// Expedited BD service (`1`).
    Expedited = 1,
}

impl FspTransmissionMode {
    /// Encodes this transmission mode to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        self as u64
    }

    /// Decodes a CCSDS FSP transmission mode code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::SequenceControlled),
            1 => Ok(Self::Expedited),
            other => Err(invalid_transmission_mode_err(other)),
        }
    }
}

/// FSP production status values (`CCSDS 912.3-B-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FspProductionStatus {
    /// Configured (`0`).
    Configured = 0,
    /// Operational for BD (expedited) mode only (`1`).
    OperationalBd = 1,
    /// Operational for AD and BD modes (`2`).
    OperationalAdAndBd = 2,
    /// Operational with AD suspended (`3`).
    OperationalAdSuspended = 3,
    /// Production interrupted (`4`).
    Interrupted = 4,
    /// Production halted (`5`).
    Halted = 5,
}

impl FspProductionStatus {
    /// Encodes this production status to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        self as u64
    }

    /// Decodes a CCSDS FSP production status code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::Configured),
            1 => Ok(Self::OperationalBd),
            2 => Ok(Self::OperationalAdAndBd),
            3 => Ok(Self::OperationalAdSuspended),
            4 => Ok(Self::Interrupted),
            5 => Ok(Self::Halted),
            other => Err(invalid_production_status_err(other)),
        }
    }
}

/// Notification kind reported in `FSP-ASYNC-NOTIFY` (`CCSDS 912.3-B-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FspNotification {
    /// Packet processing started (`0`).
    PacketProcessingStarted = 0,
    /// Packet was radiated (`1`).
    PacketRadiated = 1,
    /// Packet delivery was acknowledged (`2`).
    PacketAcknowledged = 2,
    /// Provider packet buffer is empty (`3`).
    BufferEmpty = 3,
    /// Production interrupted (`4`).
    ProductionInterrupted = 4,
    /// Production halted (`5`).
    ProductionHalted = 5,
    /// Production operational (`6`).
    ProductionOperational = 6,
}

impl FspNotification {
    /// Encodes this notification to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        self as u64
    }

    /// Decodes a CCSDS FSP notification code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::PacketProcessingStarted),
            1 => Ok(Self::PacketRadiated),
            2 => Ok(Self::PacketAcknowledged),
            3 => Ok(Self::BufferEmpty),
            4 => Ok(Self::ProductionInterrupted),
            5 => Ok(Self::ProductionHalted),
            6 => Ok(Self::ProductionOperational),
            other => Err(invalid_notification_err(other)),
        }
    }
}

/// `FSP-START` invocation PDU (`[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspStartInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
    /// Expected first packet identification number.
    pub first_packet_id: u32,
}

/// `FSP-START` return PDU (`[1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspStartReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// `Ok((start_time, stop_time))` on success or `Err(diagnostic)` on rejection.
    pub result: Result<(CdsTime, Option<CdsTime>), Diagnostic>,
}

/// `FSP-STOP` invocation PDU (`[2]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspStopInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
}

/// `FSP-STOP` return PDU (`[3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspStopReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `FSP-TRANSFER-DATA` invocation PDU (`[10]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspTransferDataInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
    /// Sequential packet identifier.
    pub packet_id: u32,
    /// Optional earliest transmission time.
    pub earliest_transmission_time: Option<CdsTime>,
    /// Optional latest transmission time.
    pub latest_transmission_time: Option<CdsTime>,
    /// Delay time in microseconds.
    pub delay_time: u32,
    /// Requested transmission mode (sequence-controlled or expedited).
    pub transmission_mode: FspTransmissionMode,
    /// Optional TC MAP identifier (`0..=63`).
    pub map_id: Option<u8>,
    /// Whether packet blocking into TC frames is permitted.
    pub blocking_usage: bool,
    /// Raw CCSDS Space Packet bytes.
    pub packet_data: Vec<u8>,
}

/// `FSP-TRANSFER-DATA` return PDU (`[11]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspTransferDataReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Next expected packet identification number.
    pub packet_id: u32,
    /// Available provider packet buffer in bytes.
    pub packet_buffer_available: u64,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `FSP-ASYNC-NOTIFY` invocation PDU (`[12]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspAsyncNotifyInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Event notification.
    pub notification: FspNotification,
    /// Last processed packet ID, if any.
    pub packet_last_processed: Option<u32>,
    /// Last successfully radiated/acknowledged packet ID, if any.
    pub packet_last_ok: Option<u32>,
    /// Current production status.
    pub production_status: FspProductionStatus,
}

/// `FSP-STATUS-REPORT` invocation PDU (`[7]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FspStatusReportInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Last processed packet ID, if any.
    pub packet_last_processed: Option<u32>,
    /// Last successfully radiated/acknowledged packet ID, if any.
    pub packet_last_ok: Option<u32>,
    /// Current production status.
    pub production_status: FspProductionStatus,
    /// Total packets received.
    pub number_of_packets_received: u64,
    /// Total packets processed.
    pub number_of_packets_processed: u64,
    /// Total packets radiated.
    pub number_of_packets_radiated: u64,
    /// Total packets acknowledged.
    pub number_of_packets_acknowledged: u64,
    /// Available provider packet buffer size in bytes.
    pub packet_buffer_available: u64,
}

/// Top-level Forward Space Packet (FSP) PDU union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FspPdu {
    /// Association management PDU (`BIND`, `UNBIND`, `PEER-ABORT`).
    Common(CommonPdu),
    /// `FSP-START` invocation.
    StartInvocation(FspStartInvocation),
    /// `FSP-START` return.
    StartReturn(FspStartReturn),
    /// `FSP-STOP` invocation.
    StopInvocation(FspStopInvocation),
    /// `FSP-STOP` return.
    StopReturn(FspStopReturn),
    /// `FSP-TRANSFER-DATA` invocation.
    TransferData(FspTransferDataInvocation),
    /// `FSP-TRANSFER-DATA` return.
    TransferDataReturn(FspTransferDataReturn),
    /// `FSP-ASYNC-NOTIFY` invocation.
    AsyncNotify(FspAsyncNotifyInvocation),
    /// `FSP-STATUS-REPORT` invocation.
    StatusReport(FspStatusReportInvocation),
}

/// Parameters for zero-copy encoding of an `FSP-TRANSFER-DATA` invocation.
pub(crate) struct TransferDataParts<'a> {
    pub invoker_credentials: &'a Credentials,
    pub invoke_id: u16,
    pub packet_id: u32,
    pub earliest_transmission_time: Option<CdsTime>,
    pub latest_transmission_time: Option<CdsTime>,
    pub delay_time: u32,
    pub transmission_mode: FspTransmissionMode,
    pub map_id: Option<u8>,
    pub blocking_usage: bool,
    pub packet_data: &'a [u8],
}

pub(crate) fn encode_transfer_data_parts(
    enc: &mut BerEncoder,
    parts: &TransferDataParts<'_>,
) -> Result<(), SleError> {
    enc.write_constructed(BerTag::context_constructed(TAG_FSP_TRANSFER_INV), |s| {
        parts.invoker_credentials.encode_into(s)?;
        s.write_u64(u64::from(parts.invoke_id));
        s.write_u64(u64::from(parts.packet_id));
        encode_optional_time(s, 0, parts.earliest_transmission_time);
        encode_optional_time(s, 2, parts.latest_transmission_time);
        s.write_u64(u64::from(parts.delay_time));
        s.write_u64(parts.transmission_mode.to_wire());
        encode_optional_map_id(s, 4, parts.map_id);
        s.write_bool(parts.blocking_usage);
        s.write_octet_string(parts.packet_data);
        Ok(())
    })
}

impl FspPdu {
    /// Encodes this FSP PDU into the reusable `enc` buffer.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::Common(common) => common.encode_into(enc),
            Self::StartInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_START_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    s.write_u64(u64::from(inv.first_packet_id));
                    Ok(())
                })
            }
            Self::StartReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_START_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    match ret.result {
                        Ok((start, stop)) => {
                            s.write_constructed(BerTag::context_constructed(0), |pos| {
                                pos.write_octet_string(&start.to_bytes());
                                encode_optional_time(pos, 0, stop);
                                Ok(())
                            })?;
                        }
                        Err(diag) => s.write_u64_with_tag(BerTag::context(1), diag.to_wire()),
                    }
                    Ok(())
                })
            }
            Self::StopInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_STOP_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    Ok(())
                })
            }
            Self::StopReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_STOP_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::TransferData(td) => encode_transfer_data_parts(
                enc,
                &TransferDataParts {
                    invoker_credentials: &td.invoker_credentials,
                    invoke_id: td.invoke_id,
                    packet_id: td.packet_id,
                    earliest_transmission_time: td.earliest_transmission_time,
                    latest_transmission_time: td.latest_transmission_time,
                    delay_time: td.delay_time,
                    transmission_mode: td.transmission_mode,
                    map_id: td.map_id,
                    blocking_usage: td.blocking_usage,
                    packet_data: &td.packet_data,
                },
            ),
            Self::TransferDataReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_TRANSFER_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    s.write_u64(u64::from(ret.packet_id));
                    s.write_u64(ret.packet_buffer_available);
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::AsyncNotify(an) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_ASYNC_NOTIFY), |s| {
                    an.invoker_credentials.encode_into(s)?;
                    s.write_u64(an.notification.to_wire());
                    encode_optional_u32(s, 0, an.packet_last_processed);
                    encode_optional_u32(s, 2, an.packet_last_ok);
                    s.write_u64(an.production_status.to_wire());
                    Ok(())
                })
            }
            Self::StatusReport(sr) => {
                enc.write_constructed(BerTag::context_constructed(TAG_FSP_STATUS_REPORT), |s| {
                    sr.invoker_credentials.encode_into(s)?;
                    encode_optional_u32(s, 0, sr.packet_last_processed);
                    encode_optional_u32(s, 2, sr.packet_last_ok);
                    s.write_u64(sr.production_status.to_wire());
                    s.write_u64(sr.number_of_packets_received);
                    s.write_u64(sr.number_of_packets_processed);
                    s.write_u64(sr.number_of_packets_radiated);
                    s.write_u64(sr.number_of_packets_acknowledged);
                    s.write_u64(sr.packet_buffer_available);
                    Ok(())
                })
            }
        }
    }

    /// Encodes this FSP PDU into an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(256);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes an FSP PDU from a BER byte slice.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag is unrecognized or any field fails validation.
    pub fn decode(bytes: &[u8]) -> Result<Self, SleError> {
        let mut dec = BerDecoder::new(bytes);
        let tag = dec.peek_tag()?;
        let pdu = match tag.number {
            TAG_BIND_INVOCATION
            | TAG_BIND_RETURN
            | TAG_UNBIND_INVOCATION
            | TAG_UNBIND_RETURN
            | TAG_PEER_ABORT => Self::Common(CommonPdu::decode_from(&mut dec)?),
            TAG_FSP_START_INV => Self::StartInvocation(decode_start_inv(&mut dec, tag)?),
            TAG_FSP_START_RET => Self::StartReturn(decode_start_ret(&mut dec, tag)?),
            TAG_FSP_STOP_INV => Self::StopInvocation(decode_stop_inv(&mut dec, tag)?),
            TAG_FSP_STOP_RET => Self::StopReturn(decode_stop_ret(&mut dec, tag)?),
            TAG_FSP_TRANSFER_INV => Self::TransferData(decode_transfer_inv(&mut dec, tag)?),
            TAG_FSP_TRANSFER_RET => Self::TransferDataReturn(decode_transfer_ret(&mut dec, tag)?),
            TAG_FSP_ASYNC_NOTIFY => Self::AsyncNotify(decode_async_notify(&mut dec, tag)?),
            TAG_FSP_STATUS_REPORT => Self::StatusReport(decode_status_report(&mut dec, tag)?),
            _ => return Err(unexpected_tag_err("FSP PDU tag", tag)),
        };
        dec.expect_end()?;
        Ok(pdu)
    }
}

fn encode_optional_u32(enc: &mut BerEncoder, none_tag: u32, value: Option<u32>) {
    match value {
        None => enc.write_tlv(BerTag::context(none_tag), &[]),
        Some(v) => enc.write_u64_with_tag(BerTag::context(none_tag + 1), u64::from(v)),
    }
}

fn decode_optional_u32(dec: &mut BerDecoder<'_>, none_tag: u32) -> Result<Option<u32>, SleError> {
    let tlv = dec.read_tlv()?;
    if tlv.tag == BerTag::context(none_tag) {
        if !tlv.value.is_empty() {
            return Err(non_empty_none_err("optional packet id"));
        }
        Ok(None)
    } else if tlv.tag == BerTag::context(none_tag + 1) {
        let v = decode_u64_bytes(tlv.value)?;
        Ok(Some(
            u32::try_from(v).map_err(|_| overflow_err("packetId", "u32"))?,
        ))
    } else {
        Err(unexpected_opt_tag_err(
            "optional packet id",
            none_tag,
            tlv.tag,
        ))
    }
}

fn encode_optional_map_id(enc: &mut BerEncoder, none_tag: u32, value: Option<u8>) {
    match value {
        None => enc.write_tlv(BerTag::context(none_tag), &[]),
        Some(v) => enc.write_u64_with_tag(BerTag::context(none_tag + 1), u64::from(v)),
    }
}

fn decode_optional_map_id(dec: &mut BerDecoder<'_>, none_tag: u32) -> Result<Option<u8>, SleError> {
    let tlv = dec.read_tlv()?;
    if tlv.tag == BerTag::context(none_tag) {
        if !tlv.value.is_empty() {
            return Err(non_empty_none_err("optional mapId"));
        }
        Ok(None)
    } else if tlv.tag == BerTag::context(none_tag + 1) {
        let v = decode_u64_bytes(tlv.value)?;
        let id = u8::try_from(v).map_err(|_| overflow_err("mapId", "u8"))?;
        validate_map_id(Some(id))?;
        Ok(Some(id))
    } else {
        Err(unexpected_opt_tag_err("optional mapId", none_tag, tlv.tag))
    }
}

fn read_u16_field(dec: &mut BerDecoder<'_>, field: &'static str) -> Result<u16, SleError> {
    u16::try_from(dec.read_u64()?).map_err(|_| overflow_err(field, "u16"))
}

fn read_u32_field(dec: &mut BerDecoder<'_>, field: &'static str) -> Result<u32, SleError> {
    u32::try_from(dec.read_u64()?).map_err(|_| overflow_err(field, "u32"))
}

fn decode_start_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<FspStartInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = read_u16_field(&mut s, "invokeId")?;
    let first_packet_id = read_u32_field(&mut s, "firstPacketId")?;
    s.expect_end()?;
    Ok(FspStartInvocation {
        invoker_credentials,
        invoke_id,
        first_packet_id,
    })
}

fn decode_start_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<FspStartReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = read_u16_field(&mut s, "invokeId")?;
    let next_tag = s.peek_tag()?;
    let result = if next_tag == BerTag::context_constructed(0) {
        let mut pos = s.enter_constructed(next_tag)?;
        let start_time = CdsTime::try_from_slice(pos.read_octet_string()?)?;
        let stop_time = decode_optional_time(&mut pos, 0)?;
        pos.expect_end()?;
        Ok((start_time, stop_time))
    } else if next_tag == BerTag::context(1) {
        let code = s.read_u64_with_tag(next_tag)?;
        Err(Diagnostic::from_wire(code)?)
    } else {
        return Err(unexpected_tag_err("FSP-START result [0] or [1]", next_tag));
    };
    s.expect_end()?;
    Ok(FspStartReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_stop_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<FspStopInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = read_u16_field(&mut s, "invokeId")?;
    s.expect_end()?;
    Ok(FspStopInvocation {
        invoker_credentials,
        invoke_id,
    })
}

fn decode_stop_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<FspStopReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = read_u16_field(&mut s, "invokeId")?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(FspStopReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_transfer_inv(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<FspTransferDataInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = read_u16_field(&mut s, "invokeId")?;
    let packet_id = read_u32_field(&mut s, "packetId")?;
    let earliest_transmission_time = decode_optional_time(&mut s, 0)?;
    let latest_transmission_time = decode_optional_time(&mut s, 2)?;
    let delay_time = read_u32_field(&mut s, "delayTime")?;
    let transmission_mode = FspTransmissionMode::from_wire(s.read_u64()?)?;
    let map_id = decode_optional_map_id(&mut s, 4)?;
    let blocking_usage = s.read_bool()?;
    let packet_data = s.read_octet_string()?.to_vec();
    s.expect_end()?;
    Ok(FspTransferDataInvocation {
        invoker_credentials,
        invoke_id,
        packet_id,
        earliest_transmission_time,
        latest_transmission_time,
        delay_time,
        transmission_mode,
        map_id,
        blocking_usage,
        packet_data,
    })
}

fn decode_transfer_ret(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<FspTransferDataReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = read_u16_field(&mut s, "invokeId")?;
    let packet_id = read_u32_field(&mut s, "packetId")?;
    let packet_buffer_available = s.read_u64()?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(FspTransferDataReturn {
        performer_credentials,
        invoke_id,
        packet_id,
        packet_buffer_available,
        result,
    })
}

fn decode_async_notify(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<FspAsyncNotifyInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let notification = FspNotification::from_wire(s.read_u64()?)?;
    let packet_last_processed = decode_optional_u32(&mut s, 0)?;
    let packet_last_ok = decode_optional_u32(&mut s, 2)?;
    let production_status = FspProductionStatus::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(FspAsyncNotifyInvocation {
        invoker_credentials,
        notification,
        packet_last_processed,
        packet_last_ok,
        production_status,
    })
}

fn decode_status_report(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<FspStatusReportInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let packet_last_processed = decode_optional_u32(&mut s, 0)?;
    let packet_last_ok = decode_optional_u32(&mut s, 2)?;
    let production_status = FspProductionStatus::from_wire(s.read_u64()?)?;
    let number_of_packets_received = s.read_u64()?;
    let number_of_packets_processed = s.read_u64()?;
    let number_of_packets_radiated = s.read_u64()?;
    let number_of_packets_acknowledged = s.read_u64()?;
    let packet_buffer_available = s.read_u64()?;
    s.expect_end()?;
    Ok(FspStatusReportInvocation {
        invoker_credentials,
        packet_last_processed,
        packet_last_ok,
        production_status,
        number_of_packets_received,
        number_of_packets_processed,
        number_of_packets_radiated,
        number_of_packets_acknowledged,
        packet_buffer_available,
    })
}

/// Core association state shared by FSP service endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FspState {
    /// No active SLE association.
    #[default]
    Unbound,
    /// Bound and ready to accept `FSP-START` or `UNBIND`.
    Ready,
    /// Actively accepting and forwarding Space Packets.
    Active,
}

impl FspState {
    /// Returns a static name for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unbound => "Unbound",
            Self::Ready => "Ready",
            Self::Active => "Active",
        }
    }
}

/// FSP service-user state machine enforcing legal CCSDS 912.3-B-3 transitions
/// and CCSDS Space Packet framing consistency.
#[derive(Debug, Clone, Default)]
pub struct FspUserState {
    state: FspState,
}

impl FspUserState {
    /// Creates a new state machine in [`FspState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: FspState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> FspState {
        self.state
    }

    /// Validates and records a `BIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != FspState::Unbound {
            return Err(illegal_fsp(self.state, "BIND-RETURN"));
        }
        if positive {
            self.state = FspState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `FSP-START` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != FspState::Ready {
            return Err(illegal_fsp(self.state, "START-RETURN"));
        }
        if positive {
            self.state = FspState::Active;
        }
        Ok(())
    }

    /// Validates sending an `FSP-TRANSFER-DATA` PDU, including CCSDS Space Packet
    /// primary header length consistency (`packet_len == 6 + data_len + 1`).
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`, or
    /// [`SleError::InvalidField`] if `packet_data` is malformed.
    pub fn on_transfer_data(&self, packet_data: &[u8]) -> Result<(), SleError> {
        if self.state != FspState::Active {
            return Err(illegal_fsp(self.state, "TRANSFER-DATA"));
        }
        validate_space_packet_framing(packet_data)
    }

    /// Validates receiving an `FSP-TRANSFER-DATA-RETURN` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data_return(&self) -> Result<(), SleError> {
        if self.state != FspState::Active {
            return Err(illegal_fsp(self.state, "TRANSFER-DATA-RETURN"));
        }
        Ok(())
    }

    /// Validates and records an `FSP-STOP` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != FspState::Active {
            return Err(illegal_fsp(self.state, "STOP-RETURN"));
        }
        if positive {
            self.state = FspState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `UNBIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_return(&mut self) -> Result<(), SleError> {
        if self.state != FspState::Ready {
            return Err(illegal_fsp(self.state, "UNBIND-RETURN"));
        }
        self.state = FspState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = FspState::Unbound;
    }
}

/// FSP service-provider state machine enforcing legal CCSDS 912.3-B-3 transitions
/// and CCSDS Space Packet framing consistency.
#[derive(Debug, Clone, Default)]
pub struct FspProviderState {
    state: FspState,
}

impl FspProviderState {
    /// Creates a new state machine in [`FspState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: FspState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> FspState {
        self.state
    }

    /// Validates and records a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != FspState::Unbound {
            return Err(illegal_fsp(self.state, "BIND-INVOCATION"));
        }
        if accepted {
            self.state = FspState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `FSP-START` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != FspState::Ready {
            return Err(illegal_fsp(self.state, "START-INVOCATION"));
        }
        if accepted {
            self.state = FspState::Active;
        }
        Ok(())
    }

    /// Validates receiving an `FSP-TRANSFER-DATA` PDU, including CCSDS Space Packet
    /// primary header length consistency (`packet_len == 6 + data_len + 1`).
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`, or
    /// [`SleError::InvalidField`] if `packet_data` is malformed.
    pub fn on_transfer_data(&self, packet_data: &[u8]) -> Result<(), SleError> {
        if self.state != FspState::Active {
            return Err(illegal_fsp(self.state, "TRANSFER-DATA"));
        }
        validate_space_packet_framing(packet_data)
    }

    /// Validates and records an `FSP-STOP` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_invocation(&mut self) -> Result<(), SleError> {
        if self.state != FspState::Active {
            return Err(illegal_fsp(self.state, "STOP-INVOCATION"));
        }
        self.state = FspState::Ready;
        Ok(())
    }

    /// Validates and records an `UNBIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_invocation(&mut self) -> Result<(), SleError> {
        if self.state != FspState::Ready {
            return Err(illegal_fsp(self.state, "UNBIND-INVOCATION"));
        }
        self.state = FspState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = FspState::Unbound;
    }
}

#[cold]
const fn illegal_fsp(current: FspState, event: &'static str) -> SleError {
    SleError::InvalidStateTransition {
        service: "FSP",
        current: current.as_str(),
        event,
    }
}

#[cold]
fn packet_too_short_err(len: usize) -> SleError {
    SleError::invalid_field(
        "packetData",
        format!(
            "Space Packet length {len} shorter than {SPACE_PACKET_PRIMARY_HEADER_LEN}-byte primary header"
        ),
    )
}

#[cold]
fn packet_length_mismatch_err(actual: usize, expected: usize) -> SleError {
    SleError::invalid_field(
        "packetData",
        format!(
            "Space Packet length {actual} does not match declared length {expected} (6 + data_len + 1)"
        ),
    )
}

#[cold]
fn invalid_map_id_err(id: u8) -> SleError {
    SleError::invalid_field("mapId", format!("MAP ID {id} exceeds maximum {MAX_MAP_ID}"))
}

#[cold]
fn invalid_transmission_mode_err(other: u64) -> SleError {
    SleError::invalid_field(
        "fspTransmissionMode",
        format!("unknown FSP transmission mode {other}"),
    )
}

#[cold]
fn invalid_production_status_err(other: u64) -> SleError {
    SleError::invalid_field(
        "fspProductionStatus",
        format!("unknown FSP production status {other}"),
    )
}

#[cold]
fn invalid_notification_err(other: u64) -> SleError {
    SleError::invalid_field(
        "fspNotification",
        format!("unknown FSP notification {other}"),
    )
}

#[cold]
fn non_empty_none_err(field: &'static str) -> SleError {
    SleError::invalid_ber(format!("{field} absent tag must be empty"))
}

#[cold]
fn overflow_err(field: &'static str, ty: &'static str) -> SleError {
    SleError::invalid_field(field, format!("overflows {ty}"))
}

#[cold]
fn unexpected_tag_err(expected: &'static str, actual: BerTag) -> SleError {
    SleError::UnexpectedTag {
        expected: expected.to_owned(),
        actual: format!("{actual:?}"),
    }
}

#[cold]
fn unexpected_opt_tag_err(field: &'static str, none_tag: u32, actual: BerTag) -> SleError {
    SleError::UnexpectedTag {
        expected: format!("{field} [{none_tag}] or [{}]", none_tag + 1),
        actual: format!("{actual:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_space_packet(apid: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let data_len = u16::try_from(payload.len().saturating_sub(1)).unwrap_or(0);
        let p0 = 0x18 | (((apid >> 8) & 0x07) as u8); // TC packet (type=1), sec_hdr=1
        let p1 = (apid & 0xFF) as u8;
        let p2 = 0xC0 | (((seq >> 8) & 0x3F) as u8);
        let p3 = (seq & 0xFF) as u8;
        let len_bytes = data_len.to_be_bytes();
        let mut pkt = Vec::with_capacity(SPACE_PACKET_PRIMARY_HEADER_LEN + payload.len());
        pkt.extend_from_slice(&[p0, p1, p2, p3, len_bytes[0], len_bytes[1]]);
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn space_packet_framing_validation() {
        let valid = make_space_packet(0x02A, 1, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(valid.len(), 10);
        assert!(validate_space_packet_framing(&valid).is_ok());

        // Minimum valid packet: 6-byte header + 1-byte data (data_len field = 0)
        let min_pkt = [0x18, 0x01, 0xC0, 0x00, 0x00, 0x00, 0x42];
        assert!(validate_space_packet_framing(&min_pkt).is_ok());

        // Too short (< 6 bytes)
        assert!(validate_space_packet_framing(&[]).is_err());
        assert!(validate_space_packet_framing(&[0x18, 0x01, 0xC0, 0x00, 0x00]).is_err());

        // Header only (6 bytes) declares 1 byte of data (expected 7)
        assert!(validate_space_packet_framing(&[0x18, 0x01, 0xC0, 0x00, 0x00, 0x00]).is_err());

        // Truncated payload
        let mut truncated = valid.clone();
        let _ = truncated.pop();
        assert!(validate_space_packet_framing(&truncated).is_err());

        // Extra trailing byte
        let mut extra = valid;
        extra.push(0xFF);
        assert!(validate_space_packet_framing(&extra).is_err());
    }

    #[test]
    fn fsp_enum_wire_roundtrips() {
        for mode in [
            FspTransmissionMode::SequenceControlled,
            FspTransmissionMode::Expedited,
        ] {
            assert_eq!(
                FspTransmissionMode::from_wire(mode.to_wire()).ok(),
                Some(mode)
            );
        }
        assert!(FspTransmissionMode::from_wire(2).is_err());

        for notif in [
            FspNotification::PacketProcessingStarted,
            FspNotification::PacketRadiated,
            FspNotification::PacketAcknowledged,
            FspNotification::BufferEmpty,
            FspNotification::ProductionInterrupted,
            FspNotification::ProductionHalted,
            FspNotification::ProductionOperational,
        ] {
            assert_eq!(
                FspNotification::from_wire(notif.to_wire()).ok(),
                Some(notif)
            );
        }
        assert!(FspNotification::from_wire(7).is_err());

        for status in [
            FspProductionStatus::Configured,
            FspProductionStatus::OperationalBd,
            FspProductionStatus::OperationalAdAndBd,
            FspProductionStatus::OperationalAdSuspended,
            FspProductionStatus::Interrupted,
            FspProductionStatus::Halted,
        ] {
            assert_eq!(
                FspProductionStatus::from_wire(status.to_wire()).ok(),
                Some(status)
            );
        }
        assert!(FspProductionStatus::from_wire(6).is_err());
    }

    #[test]
    fn fsp_pdu_roundtrips() {
        let pkt = make_space_packet(0x042, 7, &[0x01, 0x02, 0x03, 0x04]);
        let pdus = vec![
            FspPdu::StartInvocation(FspStartInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 1,
                first_packet_id: 10,
            }),
            FspPdu::StartReturn(FspStartReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 1,
                result: Ok((CdsTime::from_unix(1_700_000_000, 0), None)),
            }),
            FspPdu::StartReturn(FspStartReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 1,
                result: Err(Diagnostic::UnableToComply),
            }),
            FspPdu::StopInvocation(FspStopInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 2,
            }),
            FspPdu::StopReturn(FspStopReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 2,
                result: Ok(()),
            }),
            FspPdu::TransferData(FspTransferDataInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 3,
                packet_id: 10,
                earliest_transmission_time: None,
                latest_transmission_time: Some(CdsTime::from_unix(1_700_000_060, 0)),
                delay_time: 250,
                transmission_mode: FspTransmissionMode::SequenceControlled,
                map_id: Some(5),
                blocking_usage: true,
                packet_data: pkt,
            }),
            FspPdu::TransferDataReturn(FspTransferDataReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 3,
                packet_id: 11,
                packet_buffer_available: 65_536,
                result: Ok(()),
            }),
            FspPdu::TransferDataReturn(FspTransferDataReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 4,
                packet_id: 11,
                packet_buffer_available: 0,
                result: Err(Diagnostic::OutOfService),
            }),
            FspPdu::AsyncNotify(FspAsyncNotifyInvocation {
                invoker_credentials: Credentials::Unused,
                notification: FspNotification::PacketAcknowledged,
                packet_last_processed: Some(10),
                packet_last_ok: Some(10),
                production_status: FspProductionStatus::OperationalAdAndBd,
            }),
            FspPdu::StatusReport(FspStatusReportInvocation {
                invoker_credentials: Credentials::Unused,
                packet_last_processed: Some(10),
                packet_last_ok: Some(10),
                production_status: FspProductionStatus::OperationalAdAndBd,
                number_of_packets_received: 1,
                number_of_packets_processed: 1,
                number_of_packets_radiated: 1,
                number_of_packets_acknowledged: 1,
                packet_buffer_available: 65_536,
            }),
        ];

        for pdu in pdus {
            let encoded = pdu.encode().unwrap_or_default();
            assert_eq!(FspPdu::decode(&encoded).ok(), Some(pdu));
        }
    }

    #[test]
    fn fsp_state_machines_enforce_transitions_and_packet_length() {
        let pkt = make_space_packet(0x010, 1, &[0xAA, 0xBB]);
        let bad_pkt = [0x18, 0x10, 0xC0, 0x01, 0x00, 0x05, 0xAA];

        let mut user = FspUserState::new();
        assert_eq!(user.state(), FspState::Unbound);
        assert!(user.on_transfer_data(&pkt).is_err());
        assert!(user.on_start_return(true).is_err());
        assert!(user.on_bind_return(false).is_ok());
        assert_eq!(user.state(), FspState::Unbound);
        assert!(user.on_bind_return(true).is_ok());
        assert_eq!(user.state(), FspState::Ready);
        assert!(user.on_start_return(true).is_ok());
        assert_eq!(user.state(), FspState::Active);
        assert!(user.on_transfer_data(&pkt).is_ok());
        assert!(user.on_transfer_data(&bad_pkt).is_err());
        assert!(user.on_transfer_data_return().is_ok());
        assert!(user.on_stop_return(true).is_ok());
        assert_eq!(user.state(), FspState::Ready);
        assert!(user.on_unbind_return().is_ok());
        assert_eq!(user.state(), FspState::Unbound);

        let mut prov = FspProviderState::new();
        assert!(prov.on_bind_invocation(true).is_ok());
        assert!(prov.on_start_invocation(true).is_ok());
        assert!(prov.on_transfer_data(&pkt).is_ok());
        assert!(prov.on_transfer_data(&bad_pkt).is_err());
        assert!(prov.on_stop_invocation().is_ok());
        assert!(prov.on_unbind_invocation().is_ok());
        assert_eq!(prov.state(), FspState::Unbound);

        prov.on_peer_abort();
        assert_eq!(prov.state(), FspState::Unbound);
    }

    #[test]
    fn fsp_rejects_invalid_map_id_on_decode() {
        let pkt = make_space_packet(0x010, 1, &[0xAA]);
        let pdu = FspPdu::TransferData(FspTransferDataInvocation {
            invoker_credentials: Credentials::Unused,
            invoke_id: 1,
            packet_id: 1,
            earliest_transmission_time: None,
            latest_transmission_time: None,
            delay_time: 0,
            transmission_mode: FspTransmissionMode::Expedited,
            map_id: Some(64),
            blocking_usage: false,
            packet_data: pkt,
        });
        let encoded = pdu.encode().unwrap_or_default();
        assert!(FspPdu::decode(&encoded).is_err());
    }
}
