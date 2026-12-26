//! CCSDS 911.5-B-3 Return Operational Control Fields (ROCF) service PDUs and state machines.

use crate::auth::CdsTime;
use crate::ber::{BerDecoder, BerEncoder, BerTag};
use crate::common::{
    CommonPdu, Credentials, Diagnostic, LockStatus, ProductionStatus, TAG_BIND_INVOCATION,
    TAG_BIND_RETURN, TAG_PEER_ABORT, TAG_UNBIND_INVOCATION, TAG_UNBIND_RETURN,
    decode_optional_time, decode_result_unit, encode_optional_time, encode_result_unit,
};
use crate::error::SleError;
use crate::rcf::GlobalVcId;

const TAG_ROCF_START_INV: u32 = 0;
const TAG_ROCF_START_RET: u32 = 1;
const TAG_ROCF_STOP_INV: u32 = 2;
const TAG_ROCF_STOP_RET: u32 = 3;
const TAG_ROCF_TRANSFER_DATA: u32 = 8;
const TAG_ROCF_STATUS_REPORT: u32 = 10;

/// Fixed length of a CCSDS Operational Control Field (OCF) in bytes.
pub const OCF_LEN: usize = 4;

/// Maximum valid TC Virtual Channel Identifier (6 bits: `0..=63`).
const MAX_TC_VCID: u8 = 63;

/// Control word type filter for `ROCF-START` (`CCSDS 911.5-B-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RocfControlWordType {
    /// Deliver all Operational Control Fields (`0`).
    AllControlWords = 0,
    /// Deliver only Type-1 CLCWs where MSB of byte 0 is `0` (`1`).
    Clcw = 1,
    /// Deliver only Type-2 non-CLCW words where MSB of byte 0 is `1` (`2`).
    NotClcw = 2,
}

impl RocfControlWordType {
    /// Encodes this filter to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        self as u64
    }

    /// Decodes a CCSDS ROCF control word type code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::AllControlWords),
            1 => Ok(Self::Clcw),
            2 => Ok(Self::NotClcw),
            other => Err(invalid_control_word_type(other)),
        }
    }

    /// Returns `true` if a 4-byte OCF matches this control word type filter.
    ///
    /// Per CCSDS 132.0-B, bit 0 (MSB of byte 0) is `0` for Type-1 CLCW reports
    /// and `1` for Type-2 non-CLCW reports.
    #[must_use]
    pub const fn matches_ocf(self, ocf: [u8; OCF_LEN]) -> bool {
        let is_clcw = (ocf[0] & 0x80) == 0;
        match self {
            Self::AllControlWords => true,
            Self::Clcw => is_clcw,
            Self::NotClcw => !is_clcw,
        }
    }
}

/// Update mode requested in `ROCF-START` (`CCSDS 911.5-B-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RocfUpdateMode {
    /// Deliver every matching OCF (`0`).
    Continuous = 0,
    /// Deliver only when the 4-byte OCF value differs from the last delivered OCF (`1`).
    ChangeBased = 1,
}

impl RocfUpdateMode {
    /// Encodes this update mode to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        self as u64
    }

    /// Decodes a CCSDS ROCF update mode code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::Continuous),
            1 => Ok(Self::ChangeBased),
            other => Err(invalid_update_mode(other)),
        }
    }
}

/// `ROCF-START` invocation PDU (`[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RocfStartInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
    /// Optional start time bound (UTC CDS).
    pub start_time: Option<CdsTime>,
    /// Optional stop time bound (UTC CDS).
    pub stop_time: Option<CdsTime>,
    /// Requested Global Virtual Channel ID filter.
    pub requested_gvcid: GlobalVcId,
    /// Requested control word type filter.
    pub control_word_type: RocfControlWordType,
    /// Optional TC Virtual Channel ID filter (`0..=63`, applied to CLCWs).
    pub tc_vcid: Option<u8>,
    /// Requested delivery update mode.
    pub update_mode: RocfUpdateMode,
}

/// `ROCF-START` return PDU (`[1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RocfStartReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `ROCF-STOP` invocation PDU (`[2]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RocfStopInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
}

/// `ROCF-STOP` return PDU (`[3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RocfStopReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `ROCF-TRANSFER-DATA` invocation PDU (`[8]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RocfTransferDataInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Earth receive time (CDS).
    pub earth_receive_time: CdsTime,
    /// Antenna identifier.
    pub antenna_id: String,
    /// Data link continuity counter (`-1` if not determined).
    pub data_link_continuity: i32,
    /// Optional private annotation bytes.
    pub private_annotation: Option<Vec<u8>>,
    /// Delivered 4-byte CCSDS Operational Control Field.
    pub ocf: [u8; OCF_LEN],
}

/// `ROCF-STATUS-REPORT` invocation PDU (`[10]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RocfStatusReportInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Total source frames processed.
    pub processed_frame_count: u64,
    /// Total Operational Control Fields delivered.
    pub delivered_ocf_count: u64,
    /// Frame synchronization lock status.
    pub frame_sync_lock_status: LockStatus,
    /// Symbol synchronization lock status.
    pub symbol_sync_lock_status: LockStatus,
    /// Subcarrier lock status.
    pub subcarrier_lock_status: LockStatus,
    /// Carrier lock status.
    pub carrier_lock_status: LockStatus,
    /// Overall production status.
    pub production_status: ProductionStatus,
}

/// Top-level Return Operational Control Fields (ROCF) PDU union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RocfPdu {
    /// Association management PDU (`BIND`, `UNBIND`, `PEER-ABORT`).
    Common(CommonPdu),
    /// `ROCF-START` invocation.
    StartInvocation(RocfStartInvocation),
    /// `ROCF-START` return.
    StartReturn(RocfStartReturn),
    /// `ROCF-STOP` invocation.
    StopInvocation(RocfStopInvocation),
    /// `ROCF-STOP` return.
    StopReturn(RocfStopReturn),
    /// `ROCF-TRANSFER-DATA` invocation.
    TransferData(RocfTransferDataInvocation),
    /// `ROCF-STATUS-REPORT` invocation.
    StatusReport(RocfStatusReportInvocation),
}

impl RocfPdu {
    /// Encodes this ROCF PDU into the reusable `enc` buffer.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error or invalid `tc_vcid`.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::Common(common) => common.encode_into(enc),
            Self::StartInvocation(inv) => {
                if let Some(vcid) = inv.tc_vcid {
                    if vcid > MAX_TC_VCID {
                        return Err(invalid_tc_vcid(vcid));
                    }
                }
                enc.write_constructed(BerTag::context_constructed(TAG_ROCF_START_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    encode_optional_time(s, 0, inv.start_time);
                    encode_optional_time(s, 2, inv.stop_time);
                    inv.requested_gvcid.encode_into(s)?;
                    s.write_u64(inv.control_word_type.to_wire());
                    encode_optional_tc_vcid(s, inv.tc_vcid);
                    s.write_u64(inv.update_mode.to_wire());
                    Ok(())
                })
            }
            Self::StartReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_ROCF_START_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::StopInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_ROCF_STOP_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    Ok(())
                })
            }
            Self::StopReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_ROCF_STOP_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::TransferData(td) => encode_transfer_data_parts(
                enc,
                &td.invoker_credentials,
                td.earth_receive_time,
                &td.antenna_id,
                td.data_link_continuity,
                td.private_annotation.as_deref(),
                td.ocf,
            ),
            Self::StatusReport(sr) => {
                enc.write_constructed(BerTag::context_constructed(TAG_ROCF_STATUS_REPORT), |s| {
                    sr.invoker_credentials.encode_into(s)?;
                    s.write_u64(sr.processed_frame_count);
                    s.write_u64(sr.delivered_ocf_count);
                    s.write_u64(sr.frame_sync_lock_status.to_wire());
                    s.write_u64(sr.symbol_sync_lock_status.to_wire());
                    s.write_u64(sr.subcarrier_lock_status.to_wire());
                    s.write_u64(sr.carrier_lock_status.to_wire());
                    s.write_u64(sr.production_status.to_wire());
                    Ok(())
                })
            }
        }
    }

    /// Encodes this ROCF PDU into an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(256);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes an ROCF PDU from a BER byte slice.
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
            TAG_ROCF_START_INV => Self::StartInvocation(decode_start_inv(&mut dec, tag)?),
            TAG_ROCF_START_RET => Self::StartReturn(decode_start_ret(&mut dec, tag)?),
            TAG_ROCF_STOP_INV => Self::StopInvocation(decode_stop_inv(&mut dec, tag)?),
            TAG_ROCF_STOP_RET => Self::StopReturn(decode_stop_ret(&mut dec, tag)?),
            TAG_ROCF_TRANSFER_DATA => Self::TransferData(decode_transfer_data(&mut dec, tag)?),
            TAG_ROCF_STATUS_REPORT => Self::StatusReport(decode_status_report(&mut dec, tag)?),
            _ => return Err(unexpected_rocf_tag(tag)),
        };
        dec.expect_end()?;
        Ok(pdu)
    }
}

pub(crate) fn encode_transfer_data_parts(
    enc: &mut BerEncoder,
    creds: &Credentials,
    earth_receive_time: CdsTime,
    antenna_id: &str,
    data_link_continuity: i32,
    private_annotation: Option<&[u8]>,
    ocf: [u8; OCF_LEN],
) -> Result<(), SleError> {
    enc.write_constructed(BerTag::context_constructed(TAG_ROCF_TRANSFER_DATA), |s| {
        creds.encode_into(s)?;
        s.write_octet_string(&earth_receive_time.to_bytes());
        s.write_visible_string(antenna_id)?;
        s.write_i64(i64::from(data_link_continuity));
        match private_annotation {
            None => s.write_tlv(BerTag::context(0), &[]),
            Some(bytes) => s.write_octet_string_with_tag(BerTag::context(1), bytes),
        }
        s.write_octet_string(&ocf);
        Ok(())
    })
}

fn encode_optional_tc_vcid(enc: &mut BerEncoder, tc_vcid: Option<u8>) {
    match tc_vcid {
        None => enc.write_tlv(BerTag::context(0), &[]),
        Some(vcid) => enc.write_u64_with_tag(BerTag::context(1), u64::from(vcid)),
    }
}

fn decode_optional_tc_vcid(dec: &mut BerDecoder<'_>) -> Result<Option<u8>, SleError> {
    let tlv = dec.read_tlv()?;
    if tlv.tag == BerTag::context(0) {
        if !tlv.value.is_empty() {
            return Err(non_empty_void_tag("tcVcid [0]"));
        }
        Ok(None)
    } else if tlv.tag == BerTag::context(1) {
        let v = crate::ber::decode_u64_bytes(tlv.value)?;
        let vcid = u8::try_from(v).map_err(|_| tc_vcid_overflow())?;
        if vcid > MAX_TC_VCID {
            return Err(invalid_tc_vcid(vcid));
        }
        Ok(Some(vcid))
    } else {
        Err(unexpected_tc_vcid_tag(tlv.tag))
    }
}

fn decode_start_inv(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RocfStartInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?).map_err(|_| invoke_id_overflow())?;
    let start_time = decode_optional_time(&mut s, 0)?;
    let stop_time = decode_optional_time(&mut s, 2)?;
    let requested_gvcid = GlobalVcId::decode(&mut s)?;
    let control_word_type = RocfControlWordType::from_wire(s.read_u64()?)?;
    let tc_vcid = decode_optional_tc_vcid(&mut s)?;
    let update_mode = RocfUpdateMode::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(RocfStartInvocation {
        invoker_credentials,
        invoke_id,
        start_time,
        stop_time,
        requested_gvcid,
        control_word_type,
        tc_vcid,
        update_mode,
    })
}

fn decode_start_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RocfStartReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?).map_err(|_| invoke_id_overflow())?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(RocfStartReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_stop_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RocfStopInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?).map_err(|_| invoke_id_overflow())?;
    s.expect_end()?;
    Ok(RocfStopInvocation {
        invoker_credentials,
        invoke_id,
    })
}

fn decode_stop_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RocfStopReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?).map_err(|_| invoke_id_overflow())?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(RocfStopReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_transfer_data(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RocfTransferDataInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let earth_receive_time = CdsTime::try_from_slice(s.read_octet_string()?)?;
    let antenna_id = s.read_visible_string()?.to_owned();
    let data_link_continuity = i32::try_from(s.read_i64()?).map_err(|_| continuity_overflow())?;
    let ann_tlv = s.read_tlv()?;
    let private_annotation = if ann_tlv.tag == BerTag::context(0) {
        if !ann_tlv.value.is_empty() {
            return Err(non_empty_void_tag("privateAnnotation [0]"));
        }
        None
    } else if ann_tlv.tag == BerTag::context(1) {
        Some(ann_tlv.value.to_vec())
    } else {
        return Err(unexpected_annotation_tag(ann_tlv.tag));
    };
    let ocf_slice = s.read_octet_string()?;
    let ocf: [u8; OCF_LEN] = ocf_slice
        .try_into()
        .map_err(|_| invalid_ocf_len(ocf_slice.len()))?;
    s.expect_end()?;
    Ok(RocfTransferDataInvocation {
        invoker_credentials,
        earth_receive_time,
        antenna_id,
        data_link_continuity,
        private_annotation,
        ocf,
    })
}

fn decode_status_report(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RocfStatusReportInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let processed_frame_count = s.read_u64()?;
    let delivered_ocf_count = s.read_u64()?;
    let frame_sync_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let symbol_sync_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let subcarrier_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let carrier_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let production_status = ProductionStatus::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(RocfStatusReportInvocation {
        invoker_credentials,
        processed_frame_count,
        delivered_ocf_count,
        frame_sync_lock_status,
        symbol_sync_lock_status,
        subcarrier_lock_status,
        carrier_lock_status,
        production_status,
    })
}

/// Core association state shared by ROCF service endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RocfState {
    /// No active SLE association.
    #[default]
    Unbound,
    /// Bound and ready to accept `ROCF-START` or `UNBIND`.
    Ready,
    /// Actively streaming filtered Operational Control Fields.
    Active,
}

impl RocfState {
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

/// Active ROCF delivery filter parameters negotiated at `ROCF-START`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RocfFilter {
    gvcid: GlobalVcId,
    control_word_type: RocfControlWordType,
    tc_vcid: Option<u8>,
    update_mode: RocfUpdateMode,
    last_ocf: Option<[u8; OCF_LEN]>,
}

/// Extracts the 6-bit TC Virtual Channel ID from a Type-1 CLCW (bits 8..=13).
const fn clcw_tc_vcid(ocf: [u8; OCF_LEN]) -> u8 {
    (ocf[1] >> 2) & MAX_TC_VCID
}

/// ROCF service-user state machine enforcing legal CCSDS 911.5-B-3 transitions.
#[derive(Debug, Clone, Default)]
pub struct RocfUserState {
    state: RocfState,
}

impl RocfUserState {
    /// Creates a new state machine in [`RocfState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RocfState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> RocfState {
        self.state
    }

    /// Validates and records a `BIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RocfState::Unbound {
            return Err(illegal_rocf(self.state, "BIND-RETURN"));
        }
        if positive {
            self.state = RocfState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `ROCF-START` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RocfState::Ready {
            return Err(illegal_rocf(self.state, "START-RETURN"));
        }
        if positive {
            self.state = RocfState::Active;
        }
        Ok(())
    }

    /// Validates receipt of an `ROCF-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != RocfState::Active {
            return Err(illegal_rocf(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records an `ROCF-STOP` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RocfState::Active {
            return Err(illegal_rocf(self.state, "STOP-RETURN"));
        }
        if positive {
            self.state = RocfState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `UNBIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_return(&mut self) -> Result<(), SleError> {
        if self.state != RocfState::Ready {
            return Err(illegal_rocf(self.state, "UNBIND-RETURN"));
        }
        self.state = RocfState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = RocfState::Unbound;
    }
}

/// ROCF service-provider state machine enforcing legal CCSDS 911.5-B-3 transitions
/// and `GlobalVcId` / `ControlWordType` / `tc_vcid` / `ChangeBased` filtering.
#[derive(Debug, Clone, Default)]
pub struct RocfProviderState {
    state: RocfState,
    filter: Option<RocfFilter>,
}

impl RocfProviderState {
    /// Creates a new state machine in [`RocfState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RocfState::Unbound,
            filter: None,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> RocfState {
        self.state
    }

    /// Validates and records a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != RocfState::Unbound {
            return Err(illegal_rocf(self.state, "BIND-INVOCATION"));
        }
        if accepted {
            self.state = RocfState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `ROCF-START` invocation without configuring a filter.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != RocfState::Ready {
            return Err(illegal_rocf(self.state, "START-INVOCATION"));
        }
        if accepted {
            self.state = RocfState::Active;
            self.filter = None;
        }
        Ok(())
    }

    /// Validates an `ROCF-START` invocation, activates the negotiated filter,
    /// and resets change-based OCF deduplication state.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`, or
    /// [`SleError::InvalidField`] if `tc_vcid` exceeds `63`.
    pub fn start_with_filter(&mut self, inv: &RocfStartInvocation) -> Result<(), SleError> {
        if self.state != RocfState::Ready {
            return Err(illegal_rocf(self.state, "START-INVOCATION"));
        }
        if let Some(vcid) = inv.tc_vcid {
            if vcid > MAX_TC_VCID {
                return Err(invalid_tc_vcid(vcid));
            }
        }
        self.state = RocfState::Active;
        self.filter = Some(RocfFilter {
            gvcid: inv.requested_gvcid,
            control_word_type: inv.control_word_type,
            tc_vcid: inv.tc_vcid,
            update_mode: inv.update_mode,
            last_ocf: None,
        });
        Ok(())
    }

    /// Validates sending an `ROCF-TRANSFER-DATA` PDU without applying filtering.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != RocfState::Active {
            return Err(illegal_rocf(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Checks whether `(frame, ocf)` should be delivered under the active ROCF filter.
    ///
    /// Enforces `GlobalVcId`, [`RocfControlWordType`], optional CLCW `tc_vcid`, and
    /// [`RocfUpdateMode::ChangeBased`] deduplication. Updates `last_ocf` only when
    /// returning `Ok(true)`.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn should_deliver(&mut self, frame: &[u8], ocf: [u8; OCF_LEN]) -> Result<bool, SleError> {
        if self.state != RocfState::Active {
            return Err(illegal_rocf(self.state, "TRANSFER-DATA"));
        }
        let Some(filter) = self.filter.as_mut() else {
            return Ok(true);
        };
        if !filter.gvcid.matches_frame(frame) {
            return Ok(false);
        }
        if !filter.control_word_type.matches_ocf(ocf) {
            return Ok(false);
        }
        if let Some(expected_tc_vcid) = filter.tc_vcid {
            let is_clcw = (ocf[0] & 0x80) == 0;
            if is_clcw && clcw_tc_vcid(ocf) != expected_tc_vcid {
                return Ok(false);
            }
        }
        if filter.update_mode == RocfUpdateMode::ChangeBased && filter.last_ocf == Some(ocf) {
            return Ok(false);
        }
        filter.last_ocf = Some(ocf);
        Ok(true)
    }

    /// Validates and records an `ROCF-STOP` invocation and clears active filter state.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_invocation(&mut self) -> Result<(), SleError> {
        if self.state != RocfState::Active {
            return Err(illegal_rocf(self.state, "STOP-INVOCATION"));
        }
        self.state = RocfState::Ready;
        self.filter = None;
        Ok(())
    }

    /// Validates and records an `UNBIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_invocation(&mut self) -> Result<(), SleError> {
        if self.state != RocfState::Ready {
            return Err(illegal_rocf(self.state, "UNBIND-INVOCATION"));
        }
        self.state = RocfState::Unbound;
        self.filter = None;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = RocfState::Unbound;
        self.filter = None;
    }
}

#[cold]
const fn illegal_rocf(current: RocfState, event: &'static str) -> SleError {
    SleError::InvalidStateTransition {
        service: "ROCF",
        current: current.as_str(),
        event,
    }
}

#[cold]
fn invalid_control_word_type(other: u64) -> SleError {
    SleError::invalid_field(
        "controlWordType",
        format!("unknown control word type {other}"),
    )
}

#[cold]
fn invalid_update_mode(other: u64) -> SleError {
    SleError::invalid_field("updateMode", format!("unknown update mode {other}"))
}

#[cold]
fn invalid_tc_vcid(vcid: u8) -> SleError {
    SleError::invalid_field("tcVcid", format!("TC VCID {vcid} must be 0..=63"))
}

#[cold]
fn tc_vcid_overflow() -> SleError {
    SleError::invalid_field("tcVcid", "overflows u8")
}

#[cold]
fn invoke_id_overflow() -> SleError {
    SleError::invalid_field("invokeId", "overflows u16")
}

#[cold]
fn continuity_overflow() -> SleError {
    SleError::invalid_field("dataLinkContinuity", "overflows i32")
}

#[cold]
fn non_empty_void_tag(field: &str) -> SleError {
    SleError::invalid_ber(format!("{field} must be empty"))
}

#[cold]
fn invalid_ocf_len(len: usize) -> SleError {
    SleError::invalid_field("ocf", format!("OCF must be {OCF_LEN} bytes, got {len}"))
}

#[cold]
fn unexpected_rocf_tag(tag: BerTag) -> SleError {
    SleError::UnexpectedTag {
        expected: "ROCF PDU tag".to_owned(),
        actual: format!("{tag:?}"),
    }
}

#[cold]
fn unexpected_tc_vcid_tag(tag: BerTag) -> SleError {
    SleError::UnexpectedTag {
        expected: "tcVcid [0] or [1]".to_owned(),
        actual: format!("{tag:?}"),
    }
}

#[cold]
fn unexpected_annotation_tag(tag: BerTag) -> SleError {
    SleError::UnexpectedTag {
        expected: "privateAnnotation [0] or [1]".to_owned(),
        actual: format!("{tag:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{BindInvocation, ServiceInstanceId, ServiceType};

    fn tm_frame(scid: u16, vcid: u8) -> [u8; 6] {
        let b0 = ((scid >> 4) & 0x3F) as u8;
        let b1 = (((scid & 0x0F) as u8) << 4) | ((vcid & 0x07) << 1);
        [b0, b1, 0x00, 0x00, 0x00, 0x00]
    }

    fn make_clcw(tc_vcid: u8, report_value: u8) -> [u8; OCF_LEN] {
        [0x00, (tc_vcid & MAX_TC_VCID) << 2, 0x00, report_value]
    }

    #[test]
    fn rocf_pdu_roundtrips() {
        let Ok(siid) = ServiceInstanceId::new("sagr=L10.spack=SP1.rocf=onlc1") else {
            return;
        };
        let Ok(gvcid) = GlobalVcId::new(42, 0, Some(3)) else {
            return;
        };
        let pdus = vec![
            RocfPdu::Common(CommonPdu::BindInvocation(BindInvocation {
                invoker_credentials: Credentials::Unused,
                initiator_identifier: "USER1".to_owned(),
                responder_port_identifier: "PORT1".to_owned(),
                service_type: ServiceType::Rocf,
                version_number: 5,
                service_instance_identifier: siid,
            })),
            RocfPdu::StartInvocation(RocfStartInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 1,
                start_time: Some(CdsTime::from_unix(1_700_000_000, 0)),
                stop_time: None,
                requested_gvcid: gvcid,
                control_word_type: RocfControlWordType::Clcw,
                tc_vcid: Some(7),
                update_mode: RocfUpdateMode::ChangeBased,
            }),
            RocfPdu::StartReturn(RocfStartReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 1,
                result: Ok(()),
            }),
            RocfPdu::TransferData(RocfTransferDataInvocation {
                invoker_credentials: Credentials::Unused,
                earth_receive_time: CdsTime::from_unix(1_700_000_001, 250_000),
                antenna_id: "DSS-14".to_owned(),
                data_link_continuity: -1,
                private_annotation: Some(vec![0xAA, 0xBB]),
                ocf: make_clcw(7, 0x15),
            }),
            RocfPdu::StatusReport(RocfStatusReportInvocation {
                invoker_credentials: Credentials::Unused,
                processed_frame_count: 100,
                delivered_ocf_count: 12,
                frame_sync_lock_status: LockStatus::InLock,
                symbol_sync_lock_status: LockStatus::InLock,
                subcarrier_lock_status: LockStatus::NotInUse,
                carrier_lock_status: LockStatus::InLock,
                production_status: ProductionStatus::Running,
            }),
            RocfPdu::StopInvocation(RocfStopInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 2,
            }),
            RocfPdu::StopReturn(RocfStopReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 2,
                result: Ok(()),
            }),
        ];

        for pdu in pdus {
            let encoded = pdu.encode().unwrap_or_default();
            assert_eq!(RocfPdu::decode(&encoded).ok(), Some(pdu));
        }
    }

    #[test]
    fn rocf_state_machines_and_filters() {
        let Ok(gvcid) = GlobalVcId::new(42, 0, Some(3)) else {
            return;
        };
        let mut provider = RocfProviderState::new();
        assert!(provider.on_transfer_data().is_err());
        assert!(provider.on_bind_invocation(true).is_ok());
        assert_eq!(provider.state(), RocfState::Ready);
        assert!(provider.on_bind_invocation(true).is_err());

        let start = RocfStartInvocation {
            invoker_credentials: Credentials::Unused,
            invoke_id: 1,
            start_time: None,
            stop_time: None,
            requested_gvcid: gvcid,
            control_word_type: RocfControlWordType::Clcw,
            tc_vcid: Some(5),
            update_mode: RocfUpdateMode::ChangeBased,
        };
        assert!(provider.start_with_filter(&start).is_ok());
        assert_eq!(provider.state(), RocfState::Active);

        let good_frame = tm_frame(42, 3);
        let wrong_vc = tm_frame(42, 1);
        let clcw_a = make_clcw(5, 0x01);
        let clcw_b = make_clcw(5, 0x02);
        let clcw_other_tc = make_clcw(6, 0x01);
        let not_clcw = [0x80, 0x01, 0x02, 0x03];

        // Wrong GVCID, non-CLCW, and wrong TC VCID are filtered out.
        assert_eq!(provider.should_deliver(&wrong_vc, clcw_a).ok(), Some(false));
        assert_eq!(
            provider.should_deliver(&good_frame, not_clcw).ok(),
            Some(false)
        );
        assert_eq!(
            provider.should_deliver(&good_frame, clcw_other_tc).ok(),
            Some(false)
        );

        // First matching CLCW delivered; identical repeat deduped; changed CLCW delivered.
        assert_eq!(
            provider.should_deliver(&good_frame, clcw_a).ok(),
            Some(true)
        );
        assert_eq!(
            provider.should_deliver(&good_frame, clcw_a).ok(),
            Some(false)
        );
        assert_eq!(
            provider.should_deliver(&good_frame, clcw_b).ok(),
            Some(true)
        );
        assert_eq!(
            provider.should_deliver(&good_frame, clcw_b).ok(),
            Some(false)
        );

        assert!(provider.on_unbind_invocation().is_err());
        assert!(provider.on_stop_invocation().is_ok());
        assert!(provider.on_unbind_invocation().is_ok());
        assert_eq!(provider.state(), RocfState::Unbound);

        let mut user = RocfUserState::new();
        assert!(user.on_transfer_data().is_err());
        assert!(user.on_start_return(true).is_err());
        assert!(user.on_bind_return(true).is_ok());
        assert!(user.on_start_return(true).is_ok());
        assert!(user.on_transfer_data().is_ok());
        assert!(user.on_stop_return(true).is_ok());
        assert!(user.on_unbind_return().is_ok());
        assert_eq!(user.state(), RocfState::Unbound);
    }

    #[test]
    fn rocf_not_clcw_and_continuous_filter() {
        let Ok(gvcid) = GlobalVcId::new(42, 0, None) else {
            return;
        };
        let mut provider = RocfProviderState::new();
        assert!(provider.on_bind_invocation(true).is_ok());
        let start = RocfStartInvocation {
            invoker_credentials: Credentials::Unused,
            invoke_id: 1,
            start_time: None,
            stop_time: None,
            requested_gvcid: gvcid,
            control_word_type: RocfControlWordType::NotClcw,
            tc_vcid: None,
            update_mode: RocfUpdateMode::Continuous,
        };
        assert!(provider.start_with_filter(&start).is_ok());
        let frame = tm_frame(42, 2);
        let type2 = [0x85, 0x00, 0x11, 0x22];
        assert_eq!(
            provider.should_deliver(&frame, make_clcw(0, 1)).ok(),
            Some(false)
        );
        assert_eq!(provider.should_deliver(&frame, type2).ok(), Some(true));
        assert_eq!(provider.should_deliver(&frame, type2).ok(), Some(true));
    }

    #[test]
    fn rocf_rejects_invalid_ocf_length_and_enums() {
        assert!(RocfControlWordType::from_wire(3).is_err());
        assert!(RocfUpdateMode::from_wire(2).is_err());

        // Construct an ROCF-TRANSFER-DATA with a 3-byte OCF instead of 4 bytes.
        let mut enc = BerEncoder::new();
        let _ = enc.write_constructed(BerTag::context_constructed(TAG_ROCF_TRANSFER_DATA), |s| {
            Credentials::Unused.encode_into(s)?;
            s.write_octet_string(&CdsTime::from_unix(1_700_000_000, 0).to_bytes());
            s.write_visible_string("ANT-1")?;
            s.write_i64(-1);
            s.write_tlv(BerTag::context(0), &[]);
            s.write_octet_string(&[0x00, 0x01, 0x02]);
            Ok(())
        });
        assert!(RocfPdu::decode(enc.as_slice()).is_err());
    }
}
