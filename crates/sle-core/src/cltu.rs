//! CCSDS 912.1-B-4 Forward CLTU (F-CLTU) service PDUs and state machines.

use crate::auth::CdsTime;
use crate::ber::{BerDecoder, BerEncoder, BerTag};
use crate::common::{
    CommonPdu, Credentials, Diagnostic, TAG_BIND_INVOCATION, TAG_BIND_RETURN, TAG_PEER_ABORT,
    TAG_UNBIND_INVOCATION, TAG_UNBIND_RETURN, decode_optional_time, decode_result_unit,
    encode_optional_time, encode_result_unit,
};
use crate::error::SleError;

const TAG_CLTU_START_INV: u32 = 0;
const TAG_CLTU_START_RET: u32 = 1;
const TAG_CLTU_STOP_INV: u32 = 2;
const TAG_CLTU_STOP_RET: u32 = 3;
const TAG_CLTU_STATUS_REPORT: u32 = 7;
const TAG_CLTU_TRANSFER_INV: u32 = 10;
const TAG_CLTU_TRANSFER_RET: u32 = 11;
const TAG_CLTU_ASYNC_NOTIFY: u32 = 12;

/// Standard CCSDS 231.0-B CLTU start sequence (`EB 90`).
pub const CLTU_START_SEQUENCE: [u8; 2] = [0xEB, 0x90];

/// Standard CCSDS 231.0-B CLTU tail sequence (`C5 C5 C5 C5 C5 C5 C5 79`).
pub const CLTU_TAIL_SEQUENCE: [u8; 8] = [0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0x79];

/// Validates that `cltu` begins with [`CLTU_START_SEQUENCE`] and ends with [`CLTU_TAIL_SEQUENCE`].
///
/// # Errors
///
/// Returns [`SleError::InvalidField`] if the start or tail sequence is missing.
pub fn validate_cltu_framing(cltu: &[u8]) -> Result<(), SleError> {
    if cltu.len() < CLTU_START_SEQUENCE.len() + CLTU_TAIL_SEQUENCE.len() {
        return Err(SleError::invalid_field(
            "cltuData",
            "CLTU shorter than start + tail sequence (10 bytes)",
        ));
    }
    if !cltu.starts_with(&CLTU_START_SEQUENCE) {
        return Err(SleError::invalid_field(
            "cltuData",
            "missing CCSDS CLTU start sequence EB 90",
        ));
    }
    if !cltu.ends_with(&CLTU_TAIL_SEQUENCE) {
        return Err(SleError::invalid_field(
            "cltuData",
            "missing CCSDS CLTU tail sequence C5 C5 C5 C5 C5 C5 C5 79",
        ));
    }
    Ok(())
}

/// F-CLTU production status values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CltuProductionStatus {
    /// Operational and ready to radiate (`0`).
    Operational,
    /// Configured (`1`).
    Configured,
    /// Interrupted (`2`).
    Interrupted,
    /// Halted (`3`).
    Halted,
}

impl CltuProductionStatus {
    /// Encodes this production status to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Operational => 0,
            Self::Configured => 1,
            Self::Interrupted => 2,
            Self::Halted => 3,
        }
    }

    /// Decodes a CCSDS F-CLTU production status code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::Operational),
            1 => Ok(Self::Configured),
            2 => Ok(Self::Interrupted),
            3 => Ok(Self::Halted),
            other => Err(SleError::invalid_field(
                "cltuProductionStatus",
                format!("unknown CLTU production status {other}"),
            )),
        }
    }
}

/// F-CLTU uplink status values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CltuUplinkStatus {
    /// Not available (`0`).
    NotAvailable,
    /// No RF carrier available (`1`).
    NoRfAvailable,
    /// No bit lock (`2`).
    NoBitLock,
    /// Nominal uplink ready (`3`).
    Nominal,
}

impl CltuUplinkStatus {
    /// Encodes this uplink status to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::NotAvailable => 0,
            Self::NoRfAvailable => 1,
            Self::NoBitLock => 2,
            Self::Nominal => 3,
        }
    }

    /// Decodes a CCSDS F-CLTU uplink status code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::NotAvailable),
            1 => Ok(Self::NoRfAvailable),
            2 => Ok(Self::NoBitLock),
            3 => Ok(Self::Nominal),
            other => Err(SleError::invalid_field(
                "uplinkStatus",
                format!("unknown uplink status {other}"),
            )),
        }
    }
}

/// Notification kind reported in `CLTU-ASYNC-NOTIFY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CltuNotification {
    /// CLTU was radiated (`0`).
    CltuRadiated,
    /// Forward link suspended (`1`).
    SlduExpired,
    /// Production interrupted (`2`).
    ProductionInterrupted,
    /// Production halted (`3`).
    ProductionHalted,
    /// Production operational (`4`).
    ProductionOperational,
    /// Buffer empty (`5`).
    BufferEmpty,
    /// Action list completed (`6`).
    ActionListCompleted,
}

impl CltuNotification {
    /// Encodes this notification to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::CltuRadiated => 0,
            Self::SlduExpired => 1,
            Self::ProductionInterrupted => 2,
            Self::ProductionHalted => 3,
            Self::ProductionOperational => 4,
            Self::BufferEmpty => 5,
            Self::ActionListCompleted => 6,
        }
    }

    /// Decodes a CCSDS F-CLTU notification code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::CltuRadiated),
            1 => Ok(Self::SlduExpired),
            2 => Ok(Self::ProductionInterrupted),
            3 => Ok(Self::ProductionHalted),
            4 => Ok(Self::ProductionOperational),
            5 => Ok(Self::BufferEmpty),
            6 => Ok(Self::ActionListCompleted),
            other => Err(SleError::invalid_field(
                "cltuNotification",
                format!("unknown CLTU notification {other}"),
            )),
        }
    }
}

/// `CLTU-START` invocation PDU (`[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuStartInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
    /// Expected first CLTU identification number.
    pub first_cltu_identification: u32,
}

/// `CLTU-START` return PDU (`[1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuStartReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// `Ok((start_time, stop_time))` on success or `Err(diagnostic)` on rejection.
    pub result: Result<(CdsTime, Option<CdsTime>), Diagnostic>,
}

/// `CLTU-STOP` invocation PDU (`[2]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuStopInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
}

/// `CLTU-STOP` return PDU (`[3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuStopReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `CLTU-TRANSFER-DATA` invocation PDU (`[10]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuTransferDataInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
    /// Sequential CLTU identifier.
    pub cltu_identification: u32,
    /// Optional earliest transmission time.
    pub earliest_transmission_time: Option<CdsTime>,
    /// Optional latest transmission time.
    pub latest_transmission_time: Option<CdsTime>,
    /// Delay time in microseconds.
    pub delay_time: u32,
    /// Request radiation notification.
    pub sldu_radiation_notification: bool,
    /// Raw CLTU bytes to radiate.
    pub cltu_data: Vec<u8>,
}

/// `CLTU-TRANSFER-DATA` return PDU (`[11]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuTransferDataReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Next expected CLTU identification number.
    pub cltu_identification: u32,
    /// Available provider CLTU buffer in bytes.
    pub cltu_buffer_available: u64,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `CLTU-ASYNC-NOTIFY` invocation PDU (`[12]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuAsyncNotifyInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Event notification.
    pub notification: CltuNotification,
    /// Last processed CLTU ID, if any.
    pub cltu_last_processed: Option<u32>,
    /// Last successfully radiated CLTU ID, if any.
    pub cltu_last_ok: Option<u32>,
    /// Current production status.
    pub production_status: CltuProductionStatus,
    /// Current uplink status.
    pub uplink_status: CltuUplinkStatus,
}

/// `CLTU-STATUS-REPORT` invocation PDU (`[7]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuStatusReportInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Last processed CLTU ID, if any.
    pub cltu_last_processed: Option<u32>,
    /// Last successfully radiated CLTU ID, if any.
    pub cltu_last_ok: Option<u32>,
    /// Current production status.
    pub production_status: CltuProductionStatus,
    /// Current uplink status.
    pub uplink_status: CltuUplinkStatus,
    /// Total CLTUs received.
    pub number_of_cltus_received: u64,
    /// Total CLTUs processed.
    pub number_of_cltus_processed: u64,
    /// Total CLTUs radiated.
    pub number_of_cltus_radiated: u64,
    /// Available provider buffer size in bytes.
    pub cltu_buffer_available: u64,
}

/// Top-level Forward CLTU (F-CLTU) PDU union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CltuPdu {
    /// Association management PDU (`BIND`, `UNBIND`, `PEER-ABORT`).
    Common(CommonPdu),
    /// `CLTU-START` invocation.
    StartInvocation(CltuStartInvocation),
    /// `CLTU-START` return.
    StartReturn(CltuStartReturn),
    /// `CLTU-STOP` invocation.
    StopInvocation(CltuStopInvocation),
    /// `CLTU-STOP` return.
    StopReturn(CltuStopReturn),
    /// `CLTU-TRANSFER-DATA` invocation.
    TransferData(CltuTransferDataInvocation),
    /// `CLTU-TRANSFER-DATA` return.
    TransferDataReturn(CltuTransferDataReturn),
    /// `CLTU-ASYNC-NOTIFY` invocation.
    AsyncNotify(CltuAsyncNotifyInvocation),
    /// `CLTU-STATUS-REPORT` invocation.
    StatusReport(CltuStatusReportInvocation),
}

impl CltuPdu {
    /// Encodes this F-CLTU PDU into the reusable `enc` buffer.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::Common(common) => common.encode_into(enc),
            Self::StartInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_START_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    s.write_u64(u64::from(inv.first_cltu_identification));
                    Ok(())
                })
            }
            Self::StartReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_START_RET), |s| {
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
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_STOP_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    Ok(())
                })
            }
            Self::StopReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_STOP_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::TransferData(td) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_TRANSFER_INV), |s| {
                    td.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(td.invoke_id));
                    s.write_u64(u64::from(td.cltu_identification));
                    encode_optional_time(s, 0, td.earliest_transmission_time);
                    encode_optional_time(s, 2, td.latest_transmission_time);
                    s.write_u64(u64::from(td.delay_time));
                    s.write_bool(td.sldu_radiation_notification);
                    s.write_octet_string(&td.cltu_data);
                    Ok(())
                })
            }
            Self::TransferDataReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_TRANSFER_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    s.write_u64(u64::from(ret.cltu_identification));
                    s.write_u64(ret.cltu_buffer_available);
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::AsyncNotify(an) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_ASYNC_NOTIFY), |s| {
                    an.invoker_credentials.encode_into(s)?;
                    s.write_u64(an.notification.to_wire());
                    encode_optional_u32(s, 0, an.cltu_last_processed);
                    encode_optional_u32(s, 2, an.cltu_last_ok);
                    s.write_u64(an.production_status.to_wire());
                    s.write_u64(an.uplink_status.to_wire());
                    Ok(())
                })
            }
            Self::StatusReport(sr) => {
                enc.write_constructed(BerTag::context_constructed(TAG_CLTU_STATUS_REPORT), |s| {
                    sr.invoker_credentials.encode_into(s)?;
                    encode_optional_u32(s, 0, sr.cltu_last_processed);
                    encode_optional_u32(s, 2, sr.cltu_last_ok);
                    s.write_u64(sr.production_status.to_wire());
                    s.write_u64(sr.uplink_status.to_wire());
                    s.write_u64(sr.number_of_cltus_received);
                    s.write_u64(sr.number_of_cltus_processed);
                    s.write_u64(sr.number_of_cltus_radiated);
                    s.write_u64(sr.cltu_buffer_available);
                    Ok(())
                })
            }
        }
    }

    /// Encodes this F-CLTU PDU into an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(256);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes an F-CLTU PDU from a BER byte slice.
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
            TAG_CLTU_START_INV => Self::StartInvocation(decode_start_inv(&mut dec, tag)?),
            TAG_CLTU_START_RET => Self::StartReturn(decode_start_ret(&mut dec, tag)?),
            TAG_CLTU_STOP_INV => Self::StopInvocation(decode_stop_inv(&mut dec, tag)?),
            TAG_CLTU_STOP_RET => Self::StopReturn(decode_stop_ret(&mut dec, tag)?),
            TAG_CLTU_TRANSFER_INV => Self::TransferData(decode_transfer_inv(&mut dec, tag)?),
            TAG_CLTU_TRANSFER_RET => Self::TransferDataReturn(decode_transfer_ret(&mut dec, tag)?),
            TAG_CLTU_ASYNC_NOTIFY => Self::AsyncNotify(decode_async_notify(&mut dec, tag)?),
            TAG_CLTU_STATUS_REPORT => Self::StatusReport(decode_status_report(&mut dec, tag)?),
            _ => {
                return Err(SleError::UnexpectedTag {
                    expected: "F-CLTU PDU tag".to_owned(),
                    actual: format!("{tag:?}"),
                });
            }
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
        Ok(None)
    } else if tlv.tag == BerTag::context(none_tag + 1) {
        let v = crate::ber::decode_u64_bytes(tlv.value)?;
        Ok(Some(u32::try_from(v).map_err(|_| {
            SleError::invalid_field("cltuId", "overflows u32")
        })?))
    } else {
        Err(SleError::UnexpectedTag {
            expected: format!("optional CLTU id [{none_tag}] or [{}]", none_tag + 1),
            actual: format!("{:?}", tlv.tag),
        })
    }
}

fn decode_start_inv(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<CltuStartInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let first_cltu_identification = u32::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("firstCltuIdentification", "overflows u32"))?;
    s.expect_end()?;
    Ok(CltuStartInvocation {
        invoker_credentials,
        invoke_id,
        first_cltu_identification,
    })
}

fn decode_start_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<CltuStartReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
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
        return Err(SleError::UnexpectedTag {
            expected: "CLTU-START result [0] or [1]".to_owned(),
            actual: format!("{next_tag:?}"),
        });
    };
    s.expect_end()?;
    Ok(CltuStartReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_stop_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<CltuStopInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    s.expect_end()?;
    Ok(CltuStopInvocation {
        invoker_credentials,
        invoke_id,
    })
}

fn decode_stop_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<CltuStopReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(CltuStopReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_transfer_inv(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<CltuTransferDataInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let cltu_identification = u32::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("cltuIdentification", "overflows u32"))?;
    let earliest_transmission_time = decode_optional_time(&mut s, 0)?;
    let latest_transmission_time = decode_optional_time(&mut s, 2)?;
    let delay_time = u32::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("delayTime", "overflows u32"))?;
    let sldu_radiation_notification = s.read_bool()?;
    let cltu_data = s.read_octet_string()?.to_vec();
    s.expect_end()?;
    Ok(CltuTransferDataInvocation {
        invoker_credentials,
        invoke_id,
        cltu_identification,
        earliest_transmission_time,
        latest_transmission_time,
        delay_time,
        sldu_radiation_notification,
        cltu_data,
    })
}

fn decode_transfer_ret(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<CltuTransferDataReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let cltu_identification = u32::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("cltuIdentification", "overflows u32"))?;
    let cltu_buffer_available = s.read_u64()?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(CltuTransferDataReturn {
        performer_credentials,
        invoke_id,
        cltu_identification,
        cltu_buffer_available,
        result,
    })
}

fn decode_async_notify(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<CltuAsyncNotifyInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let notification = CltuNotification::from_wire(s.read_u64()?)?;
    let cltu_last_processed = decode_optional_u32(&mut s, 0)?;
    let cltu_last_ok = decode_optional_u32(&mut s, 2)?;
    let production_status = CltuProductionStatus::from_wire(s.read_u64()?)?;
    let uplink_status = CltuUplinkStatus::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(CltuAsyncNotifyInvocation {
        invoker_credentials,
        notification,
        cltu_last_processed,
        cltu_last_ok,
        production_status,
        uplink_status,
    })
}

fn decode_status_report(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<CltuStatusReportInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let cltu_last_processed = decode_optional_u32(&mut s, 0)?;
    let cltu_last_ok = decode_optional_u32(&mut s, 2)?;
    let production_status = CltuProductionStatus::from_wire(s.read_u64()?)?;
    let uplink_status = CltuUplinkStatus::from_wire(s.read_u64()?)?;
    let number_of_cltus_received = s.read_u64()?;
    let number_of_cltus_processed = s.read_u64()?;
    let number_of_cltus_radiated = s.read_u64()?;
    let cltu_buffer_available = s.read_u64()?;
    s.expect_end()?;
    Ok(CltuStatusReportInvocation {
        invoker_credentials,
        cltu_last_processed,
        cltu_last_ok,
        production_status,
        uplink_status,
        number_of_cltus_received,
        number_of_cltus_processed,
        number_of_cltus_radiated,
        cltu_buffer_available,
    })
}

/// Core association state shared by F-CLTU service endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CltuState {
    /// No active SLE association.
    #[default]
    Unbound,
    /// Bound and ready to accept `CLTU-START` or `UNBIND`.
    Ready,
    /// Actively accepting and radiating CLTUs.
    Active,
}

impl CltuState {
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

/// F-CLTU service-user state machine enforcing legal CCSDS 912.1-B-4 transitions.
#[derive(Debug, Clone, Default)]
pub struct CltuUserState {
    state: CltuState,
}

impl CltuUserState {
    /// Creates a new state machine in [`CltuState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CltuState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> CltuState {
        self.state
    }

    /// Validates and records a `BIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != CltuState::Unbound {
            return Err(illegal_cltu(self.state, "BIND-RETURN"));
        }
        if positive {
            self.state = CltuState::Ready;
        }
        Ok(())
    }

    /// Validates and records a `CLTU-START` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != CltuState::Ready {
            return Err(illegal_cltu(self.state, "START-RETURN"));
        }
        if positive {
            self.state = CltuState::Active;
        }
        Ok(())
    }

    /// Validates sending or acknowledging a `CLTU-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != CltuState::Active {
            return Err(illegal_cltu(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records a `CLTU-STOP` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != CltuState::Active {
            return Err(illegal_cltu(self.state, "STOP-RETURN"));
        }
        if positive {
            self.state = CltuState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `UNBIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_return(&mut self) -> Result<(), SleError> {
        if self.state != CltuState::Ready {
            return Err(illegal_cltu(self.state, "UNBIND-RETURN"));
        }
        self.state = CltuState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = CltuState::Unbound;
    }
}

/// F-CLTU service-provider state machine enforcing legal CCSDS 912.1-B-4 transitions.
#[derive(Debug, Clone, Default)]
pub struct CltuProviderState {
    state: CltuState,
}

impl CltuProviderState {
    /// Creates a new state machine in [`CltuState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CltuState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> CltuState {
        self.state
    }

    /// Validates and records a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != CltuState::Unbound {
            return Err(illegal_cltu(self.state, "BIND-INVOCATION"));
        }
        if accepted {
            self.state = CltuState::Ready;
        }
        Ok(())
    }

    /// Validates and records a `CLTU-START` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != CltuState::Ready {
            return Err(illegal_cltu(self.state, "START-INVOCATION"));
        }
        if accepted {
            self.state = CltuState::Active;
        }
        Ok(())
    }

    /// Validates receiving a `CLTU-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != CltuState::Active {
            return Err(illegal_cltu(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records a `CLTU-STOP` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_invocation(&mut self) -> Result<(), SleError> {
        if self.state != CltuState::Active {
            return Err(illegal_cltu(self.state, "STOP-INVOCATION"));
        }
        self.state = CltuState::Ready;
        Ok(())
    }

    /// Validates and records an `UNBIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_invocation(&mut self) -> Result<(), SleError> {
        if self.state != CltuState::Ready {
            return Err(illegal_cltu(self.state, "UNBIND-INVOCATION"));
        }
        self.state = CltuState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = CltuState::Unbound;
    }
}

const fn illegal_cltu(current: CltuState, event: &'static str) -> SleError {
    SleError::InvalidStateTransition {
        service: "F-CLTU",
        current: current.as_str(),
        event,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cltu_pdu_roundtrips_and_framing_validation() {
        let mut cltu = vec![0xEB, 0x90, 0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        cltu.extend_from_slice(&CLTU_TAIL_SEQUENCE);
        assert!(validate_cltu_framing(&cltu).is_ok());
        assert!(validate_cltu_framing(&[0x00, 0x01, 0x02]).is_err());

        let pdus = vec![
            CltuPdu::StartInvocation(CltuStartInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 1,
                first_cltu_identification: 1,
            }),
            CltuPdu::StartReturn(CltuStartReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 1,
                result: Ok((CdsTime::from_unix(1_700_000_000, 0), None)),
            }),
            CltuPdu::TransferData(CltuTransferDataInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 2,
                cltu_identification: 1,
                earliest_transmission_time: None,
                latest_transmission_time: None,
                delay_time: 0,
                sldu_radiation_notification: true,
                cltu_data: cltu,
            }),
            CltuPdu::TransferDataReturn(CltuTransferDataReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 2,
                cltu_identification: 2,
                cltu_buffer_available: 65_536,
                result: Ok(()),
            }),
            CltuPdu::AsyncNotify(CltuAsyncNotifyInvocation {
                invoker_credentials: Credentials::Unused,
                notification: CltuNotification::CltuRadiated,
                cltu_last_processed: Some(1),
                cltu_last_ok: Some(1),
                production_status: CltuProductionStatus::Operational,
                uplink_status: CltuUplinkStatus::Nominal,
            }),
            CltuPdu::StatusReport(CltuStatusReportInvocation {
                invoker_credentials: Credentials::Unused,
                cltu_last_processed: Some(1),
                cltu_last_ok: Some(1),
                production_status: CltuProductionStatus::Operational,
                uplink_status: CltuUplinkStatus::Nominal,
                number_of_cltus_received: 1,
                number_of_cltus_processed: 1,
                number_of_cltus_radiated: 1,
                cltu_buffer_available: 65_536,
            }),
        ];

        for pdu in pdus {
            let encoded = pdu.encode().unwrap_or_default();
            assert_eq!(CltuPdu::decode(&encoded).ok(), Some(pdu));
        }
    }
}
