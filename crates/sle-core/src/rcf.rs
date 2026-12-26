//! CCSDS 911.2-B-3 Return Channel Frames (RCF) service PDUs and state machines.

use crate::auth::CdsTime;
use crate::ber::{BerDecoder, BerEncoder, BerTag};
use crate::common::{
    CommonPdu, Credentials, Diagnostic, FrameQuality, LockStatus, ProductionStatus,
    TAG_BIND_INVOCATION, TAG_BIND_RETURN, TAG_PEER_ABORT, TAG_UNBIND_INVOCATION, TAG_UNBIND_RETURN,
    decode_optional_time, decode_result_unit, encode_optional_time, encode_result_unit,
};
use crate::error::SleError;

const TAG_RCF_START_INV: u32 = 0;
const TAG_RCF_START_RET: u32 = 1;
const TAG_RCF_STOP_INV: u32 = 2;
const TAG_RCF_STOP_RET: u32 = 3;
const TAG_RCF_TRANSFER_DATA: u32 = 8;
const TAG_RCF_STATUS_REPORT: u32 = 10;

/// CCSDS Global Virtual Channel Identifier (`GVCID`) used to filter RCF streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalVcId {
    /// Spacecraft ID (10-bit for TM version `0`, 8-bit for AOS version `1`).
    pub spacecraft_id: u16,
    /// Transfer frame version number (`0` = TM, `1` = AOS).
    pub version_number: u8,
    /// Optional Virtual Channel ID (`None` selects the master channel).
    pub virtual_channel_id: Option<u8>,
}

impl GlobalVcId {
    /// Creates a validated [`GlobalVcId`].
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] if the version, SCID, or VCID is out of range.
    pub fn new(
        spacecraft_id: u16,
        version_number: u8,
        virtual_channel_id: Option<u8>,
    ) -> Result<Self, SleError> {
        match version_number {
            0 => {
                if spacecraft_id > 0x03FF {
                    return Err(SleError::invalid_field(
                        "spacecraftId",
                        "TM SCID must be 0..=1023",
                    ));
                }
                if let Some(vcid) = virtual_channel_id {
                    if vcid > 7 {
                        return Err(SleError::invalid_field(
                            "virtualChannelId",
                            "TM VCID must be 0..=7",
                        ));
                    }
                }
            }
            1 => {
                if spacecraft_id > 0x00FF {
                    return Err(SleError::invalid_field(
                        "spacecraftId",
                        "AOS SCID must be 0..=255",
                    ));
                }
                if let Some(vcid) = virtual_channel_id {
                    if vcid > 63 {
                        return Err(SleError::invalid_field(
                            "virtualChannelId",
                            "AOS VCID must be 0..=63",
                        ));
                    }
                }
            }
            other => {
                return Err(SleError::invalid_field(
                    "versionNumber",
                    format!("unsupported frame version {other} (expected 0=TM or 1=AOS)"),
                ));
            }
        }
        Ok(Self {
            spacecraft_id,
            version_number,
            virtual_channel_id,
        })
    }

    /// Returns `true` if a raw CCSDS TM or AOS transfer frame header matches this GVCID.
    #[must_use]
    pub fn matches_frame(&self, frame: &[u8]) -> bool {
        if frame.len() < 2 {
            return false;
        }
        let b0 = frame[0];
        let b1 = frame[1];
        let version = b0 >> 6;
        if version != self.version_number {
            return false;
        }
        let (scid, vcid) = if version == 0 {
            // TM: 2b version | 10b SCID | 3b VCID | 1b OCF
            let s = (u16::from(b0 & 0x3F) << 4) | u16::from(b1 >> 4);
            let v = (b1 >> 1) & 0x07;
            (s, v)
        } else {
            // AOS: 2b version | 8b SCID | 6b VCID
            let s = (u16::from(b0 & 0x3F) << 2) | u16::from(b1 >> 6);
            let v = b1 & 0x3F;
            (s, v)
        };
        if scid != self.spacecraft_id {
            return false;
        }
        match self.virtual_channel_id {
            None => true,
            Some(expected) => vcid == expected,
        }
    }

    pub(crate) fn encode_into(self, enc: &mut BerEncoder) -> Result<(), SleError> {
        enc.write_sequence(|s| {
            s.write_u64(u64::from(self.spacecraft_id));
            s.write_u64(u64::from(self.version_number));
            match self.virtual_channel_id {
                None => s.write_tlv(BerTag::context(0), &[]),
                Some(vcid) => s.write_u64_with_tag(BerTag::context(1), u64::from(vcid)),
            }
            Ok(())
        })
    }

    pub(crate) fn decode(dec: &mut BerDecoder<'_>) -> Result<Self, SleError> {
        let mut s = dec.enter_sequence()?;
        let scid = u16::try_from(s.read_u64()?)
            .map_err(|_| SleError::invalid_field("spacecraftId", "overflows u16"))?;
        let ver = u8::try_from(s.read_u64()?)
            .map_err(|_| SleError::invalid_field("versionNumber", "overflows u8"))?;
        let vcid_tlv = s.read_tlv()?;
        let vcid = if vcid_tlv.tag == BerTag::context(0) {
            None
        } else if vcid_tlv.tag == BerTag::context(1) {
            let v = crate::ber::decode_u64_bytes(vcid_tlv.value)?;
            Some(
                u8::try_from(v)
                    .map_err(|_| SleError::invalid_field("virtualChannelId", "overflows u8"))?,
            )
        } else {
            return Err(SleError::UnexpectedTag {
                expected: "vcid [0] (master) or [1] (virtual)".to_owned(),
                actual: format!("{:?}", vcid_tlv.tag),
            });
        };
        s.expect_end()?;
        Self::new(scid, ver, vcid)
    }
}

/// `RCF-START` invocation PDU (`[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcfStartInvocation {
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
}

/// `RCF-START` return PDU (`[1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcfStartReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `RCF-STOP` invocation PDU (`[2]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcfStopInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
}

/// `RCF-STOP` return PDU (`[3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcfStopReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `RCF-TRANSFER-DATA` invocation PDU (`[8]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcfTransferDataInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Earth receive time (CDS).
    pub earth_receive_time: CdsTime,
    /// Antenna identifier.
    pub antenna_id: String,
    /// Data link continuity counter (`-1` if not determined).
    pub data_link_continuity: i32,
    /// Delivered frame quality.
    pub delivered_frame_quality: FrameQuality,
    /// Optional private annotation bytes.
    pub private_annotation: Option<Vec<u8>>,
    /// Raw CCSDS TM/AOS transfer frame bytes.
    pub data: Vec<u8>,
}

/// `RCF-STATUS-REPORT` invocation PDU (`[10]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcfStatusReportInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Total frames delivered on the requested channel.
    pub delivered_frame_count: u64,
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

/// Top-level Return Channel Frames (RCF) PDU union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RcfPdu {
    /// Association management PDU (`BIND`, `UNBIND`, `PEER-ABORT`).
    Common(CommonPdu),
    /// `RCF-START` invocation.
    StartInvocation(RcfStartInvocation),
    /// `RCF-START` return.
    StartReturn(RcfStartReturn),
    /// `RCF-STOP` invocation.
    StopInvocation(RcfStopInvocation),
    /// `RCF-STOP` return.
    StopReturn(RcfStopReturn),
    /// `RCF-TRANSFER-DATA` invocation.
    TransferData(RcfTransferDataInvocation),
    /// `RCF-STATUS-REPORT` invocation.
    StatusReport(RcfStatusReportInvocation),
}

impl RcfPdu {
    /// Encodes this RCF PDU into the reusable `enc` buffer.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::Common(common) => common.encode_into(enc),
            Self::StartInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RCF_START_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    encode_optional_time(s, 0, inv.start_time);
                    encode_optional_time(s, 2, inv.stop_time);
                    inv.requested_gvcid.encode_into(s)?;
                    Ok(())
                })
            }
            Self::StartReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RCF_START_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::StopInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RCF_STOP_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    Ok(())
                })
            }
            Self::StopReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RCF_STOP_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::TransferData(td) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RCF_TRANSFER_DATA), |s| {
                    td.invoker_credentials.encode_into(s)?;
                    s.write_octet_string(&td.earth_receive_time.to_bytes());
                    s.write_visible_string(&td.antenna_id)?;
                    s.write_i64(i64::from(td.data_link_continuity));
                    s.write_u64(td.delivered_frame_quality.to_wire());
                    match &td.private_annotation {
                        None => s.write_tlv(BerTag::context(0), &[]),
                        Some(bytes) => s.write_octet_string_with_tag(BerTag::context(1), bytes),
                    }
                    s.write_octet_string(&td.data);
                    Ok(())
                })
            }
            Self::StatusReport(sr) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RCF_STATUS_REPORT), |s| {
                    sr.invoker_credentials.encode_into(s)?;
                    s.write_u64(sr.delivered_frame_count);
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

    /// Encodes this RCF PDU into an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(256);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes an RCF PDU from a BER byte slice.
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
            TAG_RCF_START_INV => Self::StartInvocation(decode_start_inv(&mut dec, tag)?),
            TAG_RCF_START_RET => Self::StartReturn(decode_start_ret(&mut dec, tag)?),
            TAG_RCF_STOP_INV => Self::StopInvocation(decode_stop_inv(&mut dec, tag)?),
            TAG_RCF_STOP_RET => Self::StopReturn(decode_stop_ret(&mut dec, tag)?),
            TAG_RCF_TRANSFER_DATA => Self::TransferData(decode_transfer_data(&mut dec, tag)?),
            TAG_RCF_STATUS_REPORT => Self::StatusReport(decode_status_report(&mut dec, tag)?),
            _ => {
                return Err(SleError::UnexpectedTag {
                    expected: "RCF PDU tag".to_owned(),
                    actual: format!("{tag:?}"),
                });
            }
        };
        dec.expect_end()?;
        Ok(pdu)
    }
}

fn decode_start_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RcfStartInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let start_time = decode_optional_time(&mut s, 0)?;
    let stop_time = decode_optional_time(&mut s, 2)?;
    let requested_gvcid = GlobalVcId::decode(&mut s)?;
    s.expect_end()?;
    Ok(RcfStartInvocation {
        invoker_credentials,
        invoke_id,
        start_time,
        stop_time,
        requested_gvcid,
    })
}

fn decode_start_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RcfStartReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(RcfStartReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_stop_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RcfStopInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    s.expect_end()?;
    Ok(RcfStopInvocation {
        invoker_credentials,
        invoke_id,
    })
}

fn decode_stop_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RcfStopReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(RcfStopReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_transfer_data(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RcfTransferDataInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let earth_receive_time = CdsTime::try_from_slice(s.read_octet_string()?)?;
    let antenna_id = s.read_visible_string()?.to_owned();
    let data_link_continuity = i32::try_from(s.read_i64()?)
        .map_err(|_| SleError::invalid_field("dataLinkContinuity", "overflows i32"))?;
    let delivered_frame_quality = FrameQuality::from_wire(s.read_u64()?)?;
    let ann_tlv = s.read_tlv()?;
    let private_annotation = if ann_tlv.tag == BerTag::context(0) {
        None
    } else if ann_tlv.tag == BerTag::context(1) {
        Some(ann_tlv.value.to_vec())
    } else {
        return Err(SleError::UnexpectedTag {
            expected: "privateAnnotation [0] or [1]".to_owned(),
            actual: format!("{:?}", ann_tlv.tag),
        });
    };
    let data = s.read_octet_string()?.to_vec();
    s.expect_end()?;
    Ok(RcfTransferDataInvocation {
        invoker_credentials,
        earth_receive_time,
        antenna_id,
        data_link_continuity,
        delivered_frame_quality,
        private_annotation,
        data,
    })
}

fn decode_status_report(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RcfStatusReportInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let delivered_frame_count = s.read_u64()?;
    let frame_sync_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let symbol_sync_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let subcarrier_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let carrier_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let production_status = ProductionStatus::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(RcfStatusReportInvocation {
        invoker_credentials,
        delivered_frame_count,
        frame_sync_lock_status,
        symbol_sync_lock_status,
        subcarrier_lock_status,
        carrier_lock_status,
        production_status,
    })
}

/// Core association state shared by RCF service endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RcfState {
    /// No active SLE association.
    #[default]
    Unbound,
    /// Bound and ready to accept `RCF-START` or `UNBIND`.
    Ready,
    /// Actively streaming filtered channel frames.
    Active,
}

impl RcfState {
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

/// RCF service-user state machine enforcing legal CCSDS 911.2-B-3 transitions.
#[derive(Debug, Clone, Default)]
pub struct RcfUserState {
    state: RcfState,
}

impl RcfUserState {
    /// Creates a new state machine in [`RcfState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RcfState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> RcfState {
        self.state
    }

    /// Validates and records a `BIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RcfState::Unbound {
            return Err(illegal_rcf(self.state, "BIND-RETURN"));
        }
        if positive {
            self.state = RcfState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `RCF-START` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RcfState::Ready {
            return Err(illegal_rcf(self.state, "START-RETURN"));
        }
        if positive {
            self.state = RcfState::Active;
        }
        Ok(())
    }

    /// Validates receipt of an `RCF-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != RcfState::Active {
            return Err(illegal_rcf(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records an `RCF-STOP` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RcfState::Active {
            return Err(illegal_rcf(self.state, "STOP-RETURN"));
        }
        if positive {
            self.state = RcfState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `UNBIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_return(&mut self) -> Result<(), SleError> {
        if self.state != RcfState::Ready {
            return Err(illegal_rcf(self.state, "UNBIND-RETURN"));
        }
        self.state = RcfState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = RcfState::Unbound;
    }
}

/// RCF service-provider state machine enforcing legal CCSDS 911.2-B-3 transitions.
#[derive(Debug, Clone, Default)]
pub struct RcfProviderState {
    state: RcfState,
}

impl RcfProviderState {
    /// Creates a new state machine in [`RcfState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RcfState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> RcfState {
        self.state
    }

    /// Validates and records a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != RcfState::Unbound {
            return Err(illegal_rcf(self.state, "BIND-INVOCATION"));
        }
        if accepted {
            self.state = RcfState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `RCF-START` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != RcfState::Ready {
            return Err(illegal_rcf(self.state, "START-INVOCATION"));
        }
        if accepted {
            self.state = RcfState::Active;
        }
        Ok(())
    }

    /// Validates sending an `RCF-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != RcfState::Active {
            return Err(illegal_rcf(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records an `RCF-STOP` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_invocation(&mut self) -> Result<(), SleError> {
        if self.state != RcfState::Active {
            return Err(illegal_rcf(self.state, "STOP-INVOCATION"));
        }
        self.state = RcfState::Ready;
        Ok(())
    }

    /// Validates and records an `UNBIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_invocation(&mut self) -> Result<(), SleError> {
        if self.state != RcfState::Ready {
            return Err(illegal_rcf(self.state, "UNBIND-INVOCATION"));
        }
        self.state = RcfState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = RcfState::Unbound;
    }
}

const fn illegal_rcf(current: RcfState, event: &'static str) -> SleError {
    SleError::InvalidStateTransition {
        service: "RCF",
        current: current.as_str(),
        event,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gvcid_filters_tm_and_aos_headers() {
        // TM frame: ver=0, SCID=42 (0x02A), VCID=3, OCF=0
        // b0 = 0b00_000010 = 0x02, b1 = 0b1010_011_0 = 0xA6
        let tm_frame = [0x02, 0xA6, 0x00, 0x00, 0x00, 0x00];
        let gvcid_vc3 = GlobalVcId::new(42, 0, Some(3));
        let gvcid_vc5 = GlobalVcId::new(42, 0, Some(5));
        let gvcid_mc = GlobalVcId::new(42, 0, None);
        assert!(gvcid_vc3.is_ok_and(|g| g.matches_frame(&tm_frame)));
        assert!(gvcid_vc5.is_ok_and(|g| !g.matches_frame(&tm_frame)));
        assert!(gvcid_mc.is_ok_and(|g| g.matches_frame(&tm_frame)));

        // AOS frame: ver=1, SCID=17 (0x11), VCID=9 (0x09)
        // b0 = 0b01_000100 = 0x44, b1 = 0b01_001001 = 0x49
        let aos_frame = [0x44, 0x49, 0x00, 0x00, 0x00, 0x00];
        let aos_ok = GlobalVcId::new(17, 1, Some(9));
        let aos_bad = GlobalVcId::new(17, 1, Some(10));
        assert!(aos_ok.is_ok_and(|g| g.matches_frame(&aos_frame)));
        assert!(aos_bad.is_ok_and(|g| !g.matches_frame(&aos_frame)));
    }

    #[test]
    fn rcf_pdu_roundtrip() {
        let gvcid = match GlobalVcId::new(42, 0, Some(3)) {
            Ok(g) => g,
            Err(e) => {
                assert!(matches!(e, SleError::Io(_)), "{e}");
                return;
            }
        };
        let pdu = RcfPdu::StartInvocation(RcfStartInvocation {
            invoker_credentials: Credentials::Unused,
            invoke_id: 7,
            start_time: None,
            stop_time: None,
            requested_gvcid: gvcid,
        });
        let encoded = pdu.encode().unwrap_or_default();
        assert_eq!(RcfPdu::decode(&encoded).ok(), Some(pdu));
    }
}
