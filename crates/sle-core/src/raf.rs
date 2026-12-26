//! CCSDS 911.1-B-4 Return All Frames (RAF) service PDUs and state machines.

use crate::auth::CdsTime;
use crate::ber::{BerDecoder, BerEncoder, BerTag};
use crate::common::{
    CommonPdu, Credentials, Diagnostic, FrameQuality, LockStatus, ProductionStatus,
    TAG_BIND_INVOCATION, TAG_BIND_RETURN, TAG_PEER_ABORT, TAG_UNBIND_INVOCATION, TAG_UNBIND_RETURN,
    decode_optional_time, decode_result_unit, encode_optional_time, encode_result_unit,
};
use crate::error::SleError;

const TAG_RAF_START_INV: u32 = 0;
const TAG_RAF_START_RET: u32 = 1;
const TAG_RAF_STOP_INV: u32 = 2;
const TAG_RAF_STOP_RET: u32 = 3;
const TAG_RAF_TRANSFER_DATA: u32 = 8;
const TAG_RAF_SYNC_NOTIFY: u32 = 9;
const TAG_RAF_STATUS_REPORT: u32 = 10;

/// Requested frame quality filter for `RAF-START`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RafRequestedFrameQuality {
    /// Deliver only good frames (`0`).
    GoodFramesOnly,
    /// Deliver only erred frames (`1`).
    ErredFrameOnly,
    /// Deliver all frames (`2`).
    AllFrames,
}

impl RafRequestedFrameQuality {
    /// Encodes this filter to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::GoodFramesOnly => 0,
            Self::ErredFrameOnly => 1,
            Self::AllFrames => 2,
        }
    }

    /// Decodes a CCSDS frame quality filter code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::GoodFramesOnly),
            1 => Ok(Self::ErredFrameOnly),
            2 => Ok(Self::AllFrames),
            other => Err(SleError::invalid_field(
                "requestedFrameQuality",
                format!("unknown requested frame quality {other}"),
            )),
        }
    }

    /// Returns `true` if a frame of the given `quality` matches this filter.
    #[must_use]
    pub const fn matches(self, quality: FrameQuality) -> bool {
        match self {
            Self::GoodFramesOnly => matches!(quality, FrameQuality::Good),
            Self::ErredFrameOnly => matches!(quality, FrameQuality::Erred),
            Self::AllFrames => true,
        }
    }
}

/// `RAF-START` invocation PDU (`[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafStartInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
    /// Optional start time bound (UTC CDS).
    pub start_time: Option<CdsTime>,
    /// Optional stop time bound (UTC CDS).
    pub stop_time: Option<CdsTime>,
    /// Requested frame quality filter.
    pub requested_frame_quality: RafRequestedFrameQuality,
}

/// `RAF-START` return PDU (`[1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafStartReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `RAF-STOP` invocation PDU (`[2]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafStopInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Invocation identifier.
    pub invoke_id: u16,
}

/// `RAF-STOP` return PDU (`[3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafStopReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// Echoed invocation identifier.
    pub invoke_id: u16,
    /// Positive or negative result.
    pub result: Result<(), Diagnostic>,
}

/// `RAF-TRANSFER-DATA` invocation PDU (`[8]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafTransferDataInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Earth receive time (CDS).
    pub earth_receive_time: CdsTime,
    /// Antenna identifier (local or global form).
    pub antenna_id: String,
    /// Data link continuity counter (`-1` if not determined).
    pub data_link_continuity: i32,
    /// Quality of the delivered frame.
    pub delivered_frame_quality: FrameQuality,
    /// Optional private annotation octets.
    pub private_annotation: Option<Vec<u8>>,
    /// Raw CCSDS TM/AOS transfer frame bytes.
    pub data: Vec<u8>,
}

/// Notification carried inside `RAF-SYNC-NOTIFY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RafNotification {
    /// Frame synchronization was lost (`0`).
    LossFrameSync,
    /// Service production status changed (`1`).
    ProductionStatusChange(ProductionStatus),
    /// Provider backlog exceeded threshold (`2`).
    ExcessiveDataBacklog,
    /// End of offline/stored data reached (`3`).
    EndOfData,
}

/// `RAF-SYNC-NOTIFY` invocation PDU (`[9]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafSyncNotifyInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Sync notification kind.
    pub notification: RafNotification,
}

/// `RAF-STATUS-REPORT` invocation PDU (`[10]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RafStatusReportInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Total erred frames delivered.
    pub erred_frame_count: u64,
    /// Total frames delivered (good + erred).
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

/// Top-level Return All Frames (RAF) PDU union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RafPdu {
    /// Association management PDU (`BIND`, `UNBIND`, `PEER-ABORT`).
    Common(CommonPdu),
    /// `RAF-START` invocation.
    StartInvocation(RafStartInvocation),
    /// `RAF-START` return.
    StartReturn(RafStartReturn),
    /// `RAF-STOP` invocation.
    StopInvocation(RafStopInvocation),
    /// `RAF-STOP` return.
    StopReturn(RafStopReturn),
    /// `RAF-TRANSFER-DATA` invocation.
    TransferData(RafTransferDataInvocation),
    /// `RAF-SYNC-NOTIFY` invocation.
    SyncNotify(RafSyncNotifyInvocation),
    /// `RAF-STATUS-REPORT` invocation.
    StatusReport(RafStatusReportInvocation),
}

impl RafPdu {
    /// Encodes this RAF PDU into the reusable `enc` buffer.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::Common(common) => common.encode_into(enc),
            Self::StartInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_START_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    encode_optional_time(s, 0, inv.start_time);
                    encode_optional_time(s, 2, inv.stop_time);
                    s.write_u64(inv.requested_frame_quality.to_wire());
                    Ok(())
                })
            }
            Self::StartReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_START_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::StopInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_STOP_INV), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(u64::from(inv.invoke_id));
                    Ok(())
                })
            }
            Self::StopReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_STOP_RET), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_u64(u64::from(ret.invoke_id));
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::TransferData(td) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_TRANSFER_DATA), |s| {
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
            Self::SyncNotify(sn) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_SYNC_NOTIFY), |s| {
                    sn.invoker_credentials.encode_into(s)?;
                    encode_raf_notification(s, sn.notification);
                    Ok(())
                })
            }
            Self::StatusReport(sr) => {
                enc.write_constructed(BerTag::context_constructed(TAG_RAF_STATUS_REPORT), |s| {
                    sr.invoker_credentials.encode_into(s)?;
                    s.write_u64(sr.erred_frame_count);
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

    /// Encodes this RAF PDU to an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(256);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes a RAF PDU from a BER byte slice.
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
            TAG_RAF_START_INV => Self::StartInvocation(decode_start_inv(&mut dec, tag)?),
            TAG_RAF_START_RET => Self::StartReturn(decode_start_ret(&mut dec, tag)?),
            TAG_RAF_STOP_INV => Self::StopInvocation(decode_stop_inv(&mut dec, tag)?),
            TAG_RAF_STOP_RET => Self::StopReturn(decode_stop_ret(&mut dec, tag)?),
            TAG_RAF_TRANSFER_DATA => Self::TransferData(decode_transfer_data(&mut dec, tag)?),
            TAG_RAF_SYNC_NOTIFY => Self::SyncNotify(decode_sync_notify(&mut dec, tag)?),
            TAG_RAF_STATUS_REPORT => Self::StatusReport(decode_status_report(&mut dec, tag)?),
            _ => {
                return Err(SleError::UnexpectedTag {
                    expected: "RAF PDU tag".to_owned(),
                    actual: format!("{tag:?}"),
                });
            }
        };
        dec.expect_end()?;
        Ok(pdu)
    }
}

fn decode_start_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RafStartInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let start_time = decode_optional_time(&mut s, 0)?;
    let stop_time = decode_optional_time(&mut s, 2)?;
    let requested_frame_quality = RafRequestedFrameQuality::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(RafStartInvocation {
        invoker_credentials,
        invoke_id,
        start_time,
        stop_time,
        requested_frame_quality,
    })
}

fn decode_start_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RafStartReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(RafStartReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_stop_inv(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RafStopInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    s.expect_end()?;
    Ok(RafStopInvocation {
        invoker_credentials,
        invoke_id,
    })
}

fn decode_stop_ret(dec: &mut BerDecoder<'_>, tag: BerTag) -> Result<RafStopReturn, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let performer_credentials = Credentials::decode(&mut s)?;
    let invoke_id = u16::try_from(s.read_u64()?)
        .map_err(|_| SleError::invalid_field("invokeId", "overflows u16"))?;
    let result = decode_result_unit(&mut s)?;
    s.expect_end()?;
    Ok(RafStopReturn {
        performer_credentials,
        invoke_id,
        result,
    })
}

fn decode_transfer_data(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RafTransferDataInvocation, SleError> {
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
    Ok(RafTransferDataInvocation {
        invoker_credentials,
        earth_receive_time,
        antenna_id,
        data_link_continuity,
        delivered_frame_quality,
        private_annotation,
        data,
    })
}

fn encode_raf_notification(enc: &mut BerEncoder, notification: RafNotification) {
    match notification {
        RafNotification::LossFrameSync => enc.write_tlv(BerTag::context(0), &[]),
        RafNotification::ProductionStatusChange(status) => {
            enc.write_u64_with_tag(BerTag::context(1), status.to_wire());
        }
        RafNotification::ExcessiveDataBacklog => enc.write_tlv(BerTag::context(2), &[]),
        RafNotification::EndOfData => enc.write_tlv(BerTag::context(3), &[]),
    }
}

fn decode_sync_notify(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RafSyncNotifyInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let tlv = s.read_tlv()?;
    let notification = match tlv.tag.number {
        0 if tlv.tag == BerTag::context(0) => RafNotification::LossFrameSync,
        1 if tlv.tag == BerTag::context(1) => {
            let code = crate::ber::decode_u64_bytes(tlv.value)?;
            RafNotification::ProductionStatusChange(ProductionStatus::from_wire(code)?)
        }
        2 if tlv.tag == BerTag::context(2) => RafNotification::ExcessiveDataBacklog,
        3 if tlv.tag == BerTag::context(3) => RafNotification::EndOfData,
        _ => {
            return Err(SleError::UnexpectedTag {
                expected: "RAF notification [0..=3]".to_owned(),
                actual: format!("{:?}", tlv.tag),
            });
        }
    };
    s.expect_end()?;
    Ok(RafSyncNotifyInvocation {
        invoker_credentials,
        notification,
    })
}

fn decode_status_report(
    dec: &mut BerDecoder<'_>,
    tag: BerTag,
) -> Result<RafStatusReportInvocation, SleError> {
    let mut s = dec.enter_constructed(tag)?;
    let invoker_credentials = Credentials::decode(&mut s)?;
    let erred_frame_count = s.read_u64()?;
    let delivered_frame_count = s.read_u64()?;
    let frame_sync_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let symbol_sync_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let subcarrier_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let carrier_lock_status = LockStatus::from_wire(s.read_u64()?)?;
    let production_status = ProductionStatus::from_wire(s.read_u64()?)?;
    s.expect_end()?;
    Ok(RafStatusReportInvocation {
        invoker_credentials,
        erred_frame_count,
        delivered_frame_count,
        frame_sync_lock_status,
        symbol_sync_lock_status,
        subcarrier_lock_status,
        carrier_lock_status,
        production_status,
    })
}

/// Core association state shared by RAF service endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RafState {
    /// No active SLE association.
    #[default]
    Unbound,
    /// Bound and ready to accept `RAF-START` or `UNBIND`.
    Ready,
    /// Actively streaming frames.
    Active,
}

impl RafState {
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

/// RAF service-user state machine enforcing legal CCSDS 911.1-B-4 transitions.
#[derive(Debug, Clone, Default)]
pub struct RafUserState {
    state: RafState,
}

impl RafUserState {
    /// Creates a new state machine in [`RafState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RafState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> RafState {
        self.state
    }

    /// Validates and records a `BIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RafState::Unbound {
            return Err(illegal_raf(self.state, "BIND-RETURN"));
        }
        if positive {
            self.state = RafState::Ready;
        }
        Ok(())
    }

    /// Validates and records a `RAF-START` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RafState::Ready {
            return Err(illegal_raf(self.state, "START-RETURN"));
        }
        if positive {
            self.state = RafState::Active;
        }
        Ok(())
    }

    /// Validates receipt of a `RAF-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != RafState::Active {
            return Err(illegal_raf(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records a `RAF-STOP` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_return(&mut self, positive: bool) -> Result<(), SleError> {
        if self.state != RafState::Active {
            return Err(illegal_raf(self.state, "STOP-RETURN"));
        }
        if positive {
            self.state = RafState::Ready;
        }
        Ok(())
    }

    /// Validates and records an `UNBIND` return.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_return(&mut self) -> Result<(), SleError> {
        if self.state != RafState::Ready {
            return Err(illegal_raf(self.state, "UNBIND-RETURN"));
        }
        self.state = RafState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = RafState::Unbound;
    }
}

/// RAF service-provider state machine enforcing legal CCSDS 911.1-B-4 transitions.
#[derive(Debug, Clone, Default)]
pub struct RafProviderState {
    state: RafState,
}

impl RafProviderState {
    /// Creates a new state machine in [`RafState::Unbound`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RafState::Unbound,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> RafState {
        self.state
    }

    /// Validates and records a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Unbound`.
    pub fn on_bind_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != RafState::Unbound {
            return Err(illegal_raf(self.state, "BIND-INVOCATION"));
        }
        if accepted {
            self.state = RafState::Ready;
        }
        Ok(())
    }

    /// Validates and records a `RAF-START` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_start_invocation(&mut self, accepted: bool) -> Result<(), SleError> {
        if self.state != RafState::Ready {
            return Err(illegal_raf(self.state, "START-INVOCATION"));
        }
        if accepted {
            self.state = RafState::Active;
        }
        Ok(())
    }

    /// Validates sending a `RAF-TRANSFER-DATA` PDU.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_transfer_data(&self) -> Result<(), SleError> {
        if self.state != RafState::Active {
            return Err(illegal_raf(self.state, "TRANSFER-DATA"));
        }
        Ok(())
    }

    /// Validates and records a `RAF-STOP` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Active`.
    pub fn on_stop_invocation(&mut self) -> Result<(), SleError> {
        if self.state != RafState::Active {
            return Err(illegal_raf(self.state, "STOP-INVOCATION"));
        }
        self.state = RafState::Ready;
        Ok(())
    }

    /// Validates and records an `UNBIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidStateTransition`] if not `Ready`.
    pub fn on_unbind_invocation(&mut self) -> Result<(), SleError> {
        if self.state != RafState::Ready {
            return Err(illegal_raf(self.state, "UNBIND-INVOCATION"));
        }
        self.state = RafState::Unbound;
        Ok(())
    }

    /// Forces transition back to `Unbound` upon `PEER-ABORT`.
    pub fn on_peer_abort(&mut self) {
        self.state = RafState::Unbound;
    }
}

const fn illegal_raf(current: RafState, event: &'static str) -> SleError {
    SleError::InvalidStateTransition {
        service: "RAF",
        current: current.as_str(),
        event,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{BindInvocation, ServiceInstanceId, ServiceType};

    #[test]
    fn raf_pdu_roundtrips() {
        let siid = match ServiceInstanceId::new("sagr=L10.spack=SP1.raf=onlc1") {
            Ok(id) => id,
            Err(e) => {
                assert!(matches!(e, SleError::Io(_)), "{e}");
                return;
            }
        };
        let pdus = vec![
            RafPdu::Common(CommonPdu::BindInvocation(BindInvocation {
                invoker_credentials: Credentials::Unused,
                initiator_identifier: "USER1".to_owned(),
                responder_port_identifier: "PORT1".to_owned(),
                service_type: ServiceType::Raf,
                version_number: 5,
                service_instance_identifier: siid,
            })),
            RafPdu::StartInvocation(RafStartInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 1,
                start_time: Some(CdsTime::from_unix(1_700_000_000, 0)),
                stop_time: None,
                requested_frame_quality: RafRequestedFrameQuality::GoodFramesOnly,
            }),
            RafPdu::StartReturn(RafStartReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 1,
                result: Ok(()),
            }),
            RafPdu::TransferData(RafTransferDataInvocation {
                invoker_credentials: Credentials::Unused,
                earth_receive_time: CdsTime::from_unix(1_700_000_001, 500_000),
                antenna_id: "DSS-14".to_owned(),
                data_link_continuity: -1,
                delivered_frame_quality: FrameQuality::Good,
                private_annotation: Some(vec![1, 2, 3]),
                data: vec![0x00, 0x2A, 0x00, 0x01, 0x02, 0x00],
            }),
            RafPdu::SyncNotify(RafSyncNotifyInvocation {
                invoker_credentials: Credentials::Unused,
                notification: RafNotification::ProductionStatusChange(ProductionStatus::Running),
            }),
            RafPdu::StatusReport(RafStatusReportInvocation {
                invoker_credentials: Credentials::Unused,
                erred_frame_count: 2,
                delivered_frame_count: 42,
                frame_sync_lock_status: LockStatus::InLock,
                symbol_sync_lock_status: LockStatus::InLock,
                subcarrier_lock_status: LockStatus::NotInUse,
                carrier_lock_status: LockStatus::InLock,
                production_status: ProductionStatus::Running,
            }),
            RafPdu::StopInvocation(RafStopInvocation {
                invoker_credentials: Credentials::Unused,
                invoke_id: 2,
            }),
            RafPdu::StopReturn(RafStopReturn {
                performer_credentials: Credentials::Unused,
                invoke_id: 2,
                result: Ok(()),
            }),
        ];

        for pdu in pdus {
            let encoded = pdu.encode().unwrap_or_default();
            assert_eq!(RafPdu::decode(&encoded).ok(), Some(pdu));
        }
    }

    #[test]
    fn raf_state_machines_reject_illegal_transitions() {
        let mut provider = RafProviderState::new();
        assert!(provider.on_start_invocation(true).is_err());
        assert!(provider.on_transfer_data().is_err());
        assert!(provider.on_bind_invocation(true).is_ok());
        assert_eq!(provider.state(), RafState::Ready);
        assert!(provider.on_bind_invocation(true).is_err());
        assert!(provider.on_transfer_data().is_err());
        assert!(provider.on_start_invocation(true).is_ok());
        assert_eq!(provider.state(), RafState::Active);
        assert!(provider.on_transfer_data().is_ok());
        assert!(provider.on_unbind_invocation().is_err());
        assert!(provider.on_stop_invocation().is_ok());
        assert!(provider.on_unbind_invocation().is_ok());
        assert_eq!(provider.state(), RafState::Unbound);

        let mut user = RafUserState::new();
        assert!(user.on_transfer_data().is_err());
        assert!(user.on_start_return(true).is_err());
        assert!(user.on_bind_return(true).is_ok());
        assert!(user.on_start_return(true).is_ok());
        assert!(user.on_transfer_data().is_ok());
        user.on_peer_abort();
        assert_eq!(user.state(), RafState::Unbound);
    }
}
