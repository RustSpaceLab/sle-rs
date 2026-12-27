//! Common CCSDS Space Link Extension (SLE) service identifiers, credentials,
//! diagnostics, and association lifecycle PDUs (`BIND`, `UNBIND`, `PEER-ABORT`).

use crate::auth::{CdsTime, Isp1Credentials};
use crate::ber::{BerDecoder, BerEncoder, BerTag};
use crate::error::SleError;

/// Context-specific constructed tag for `SleBindInvocation` (`[100]`).
pub const TAG_BIND_INVOCATION: u32 = 100;
/// Context-specific constructed tag for `SleBindReturn` (`[101]`).
pub const TAG_BIND_RETURN: u32 = 101;
/// Context-specific constructed tag for `SleUnbindInvocation` (`[102]`).
pub const TAG_UNBIND_INVOCATION: u32 = 102;
/// Context-specific constructed tag for `SleUnbindReturn` (`[103]`).
pub const TAG_UNBIND_RETURN: u32 = 103;
/// Context-specific primitive tag for `SlePeerAbort` (`[104]`).
pub const TAG_PEER_ABORT: u32 = 104;

/// Default SLE service version number used for RAF, RCF, ROCF, FSP, and F-CLTU.
pub const DEFAULT_SERVICE_VERSION: u16 = 5;

/// CCSDS SLE application identifier (service type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceType {
    /// Return All Frames (CCSDS 911.1-B-4), application identifier `0`.
    Raf,
    /// Return Channel Frames (CCSDS 911.2-B-3), application identifier `1`.
    Rcf,
    /// Return Operational Control Fields (CCSDS 911.5-B-3), application identifier `7`.
    Rocf,
    /// Forward Space Packet (CCSDS 912.3-B-3), application identifier `10`.
    Fsp,
    /// Forward CLTU (CCSDS 912.1-B-4), application identifier `16`.
    Fcltu,
}

impl ServiceType {
    /// Encodes the service type to its CCSDS integer value.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Raf => 0,
            Self::Rcf => 1,
            Self::Rocf => 7,
            Self::Fsp => 10,
            Self::Fcltu => 16,
        }
    }

    /// Decodes a CCSDS application identifier integer.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] if the value is not RAF, RCF, ROCF, FSP, or F-CLTU.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::Raf),
            1 => Ok(Self::Rcf),
            7 => Ok(Self::Rocf),
            10 => Ok(Self::Fsp),
            16 => Ok(Self::Fcltu),
            other => Err(SleError::invalid_field(
                "serviceType",
                format!("unsupported SLE application identifier {other}"),
            )),
        }
    }

    /// Returns a short display label for this service.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raf => "RAF",
            Self::Rcf => "RCF",
            Self::Rocf => "ROCF",
            Self::Fsp => "FSP",
            Self::Fcltu => "F-CLTU",
        }
    }
}

/// Validated CCSDS SLE service instance identifier (e.g. `sagr=L10.spack=SP1.raf=onlc1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstanceId(String);

impl ServiceInstanceId {
    /// Creates a new validated [`ServiceInstanceId`].
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] if empty or containing non-printable ASCII.
    pub fn new(value: impl Into<String>) -> Result<Self, SleError> {
        let s = value.into();
        if s.is_empty() {
            return Err(SleError::invalid_field(
                "serviceInstanceIdentifier",
                "must not be empty",
            ));
        }
        if !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(SleError::invalid_field(
                "serviceInstanceIdentifier",
                "must contain printable ASCII only",
            ));
        }
        Ok(Self(s))
    }

    /// Returns the service instance identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// SLE credentials field carried in invocations and returns.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Credentials {
    /// Credentials omitted (`unused [0] IMPLICIT NULL`).
    #[default]
    Unused,
    /// ISP-1 authentication credentials (`used [1] IMPLICIT OCTET STRING`).
    Used(Isp1Credentials),
}

impl Credentials {
    /// Encodes credentials into the supplied BER encoder.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::Unused => {
                enc.write_tlv(BerTag::context(0), &[]);
                Ok(())
            }
            Self::Used(isp1) => {
                let inner = isp1.encode()?;
                enc.write_octet_string_with_tag(BerTag::context(1), &inner);
                Ok(())
            }
        }
    }

    /// Decodes credentials from the BER decoder.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag is not `[0]` or `[1]`, or if ISP-1 bytes are malformed.
    pub fn decode(dec: &mut BerDecoder<'_>) -> Result<Self, SleError> {
        let tlv = dec.read_tlv()?;
        match tlv.tag {
            t if t == BerTag::context(0) => {
                if !tlv.value.is_empty() {
                    return Err(SleError::invalid_ber(
                        "unused credentials [0] must be empty NULL",
                    ));
                }
                Ok(Self::Unused)
            }
            t if t == BerTag::context(1) => Ok(Self::Used(Isp1Credentials::decode(tlv.value)?)),
            other => Err(SleError::UnexpectedTag {
                expected: "credentials [0] or [1]".to_owned(),
                actual: format!("{other:?}"),
            }),
        }
    }
}

/// Delivered frame quality reported by RAF and RCF transfer data PDUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameQuality {
    /// Frame passed link checks (`0`).
    Good,
    /// Frame contained uncorrectable errors (`1`).
    Erred,
    /// Quality could not be determined (`2`).
    Undetermined,
}

impl FrameQuality {
    /// Encodes the quality code to its CCSDS integer value.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Good => 0,
            Self::Erred => 1,
            Self::Undetermined => 2,
        }
    }

    /// Decodes a CCSDS frame quality code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::Good),
            1 => Ok(Self::Erred),
            2 => Ok(Self::Undetermined),
            other => Err(SleError::invalid_field(
                "deliveredFrameQuality",
                format!("unknown frame quality {other}"),
            )),
        }
    }
}

/// Ground station lock status values reported in SLE status reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStatus {
    /// Locked onto the signal (`0`).
    InLock,
    /// Not locked (`1`).
    OutOfLock,
    /// Stage not in use (`2`).
    NotInUse,
    /// Status unknown (`3`).
    Unknown,
}

impl LockStatus {
    /// Encodes lock status to its CCSDS integer value.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::InLock => 0,
            Self::OutOfLock => 1,
            Self::NotInUse => 2,
            Self::Unknown => 3,
        }
    }

    /// Decodes lock status from its CCSDS integer value.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown values.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::InLock),
            1 => Ok(Self::OutOfLock),
            2 => Ok(Self::NotInUse),
            3 => Ok(Self::Unknown),
            other => Err(SleError::invalid_field(
                "lockStatus",
                format!("unknown lock status {other}"),
            )),
        }
    }
}

/// SLE service production status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductionStatus {
    /// Production is active (`0`).
    Running,
    /// Production is temporarily interrupted (`1`).
    Interrupted,
    /// Production is halted (`2`).
    Halted,
}

impl ProductionStatus {
    /// Encodes production status to its CCSDS integer value.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Running => 0,
            Self::Interrupted => 1,
            Self::Halted => 2,
        }
    }

    /// Decodes production status from its CCSDS integer value.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown values.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::Running),
            1 => Ok(Self::Interrupted),
            2 => Ok(Self::Halted),
            other => Err(SleError::invalid_field(
                "productionStatus",
                format!("unknown production status {other}"),
            )),
        }
    }
}

/// Diagnostic codes returned in `PEER-ABORT` PDUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAbortDiagnostic {
    /// Peer denied access (`0`).
    AccessDenied,
    /// Responder identifier did not match (`1`).
    UnexpectedResponderId,
    /// Operational requirement violated (`2`).
    OperationalRequirement,
    /// SLE protocol state or sequence error (`3`).
    ProtocolError,
    /// Underlying communications failure (`4`).
    CommunicationsFailure,
    /// ASN.1 BER encoding/decoding failure (`5`).
    EncodingError,
    /// Return PDU timed out (`6`).
    ReturnTimeout,
    /// Service provision period ended (`7`).
    EndOfServiceProvisionPeriod,
    /// Unsolicited invoke ID received (`8`).
    UnsolicitedInvokeId,
    /// Other reason (`127`).
    OtherReason,
}

impl PeerAbortDiagnostic {
    /// Encodes this abort diagnostic to its CCSDS integer value.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::AccessDenied => 0,
            Self::UnexpectedResponderId => 1,
            Self::OperationalRequirement => 2,
            Self::ProtocolError => 3,
            Self::CommunicationsFailure => 4,
            Self::EncodingError => 5,
            Self::ReturnTimeout => 6,
            Self::EndOfServiceProvisionPeriod => 7,
            Self::UnsolicitedInvokeId => 8,
            Self::OtherReason => 127,
        }
    }

    /// Decodes a CCSDS peer-abort diagnostic integer.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unrecognized codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::AccessDenied),
            1 => Ok(Self::UnexpectedResponderId),
            2 => Ok(Self::OperationalRequirement),
            3 => Ok(Self::ProtocolError),
            4 => Ok(Self::CommunicationsFailure),
            5 => Ok(Self::EncodingError),
            6 => Ok(Self::ReturnTimeout),
            7 => Ok(Self::EndOfServiceProvisionPeriod),
            8 => Ok(Self::UnsolicitedInvokeId),
            127 => Ok(Self::OtherReason),
            other => Err(SleError::invalid_field(
                "peerAbortDiagnostic",
                format!("unknown peer-abort diagnostic {other}"),
            )),
        }
    }
}

/// Common SLE operation diagnostics (`BIND`, `UNBIND`, `START`, `STOP`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnostic {
    /// Access denied (authentication or authorization failure).
    AccessDenied,
    /// Service type not supported by provider.
    ServiceTypeNotSupported,
    /// Requested version number not supported.
    VersionNotSupported,
    /// Service instance does not exist.
    NoSuchServiceInstance,
    /// Service instance is already bound.
    AlreadyBound,
    /// Service instance is not accessible to the initiator.
    SiNotAccessibleToThisInitiator,
    /// Inconsistent service type for the requested instance.
    InconsistentServiceType,
    /// Invalid time specification.
    InvalidTime,
    /// Duplicate invoke ID.
    DuplicateInvokeId,
    /// Service is out of service.
    OutOfService,
    /// Provider is unable to comply with the request.
    UnableToComply,
    /// Invalid credentials format or digest mismatch.
    InvalidCredentials,
    /// Requested frame quality is unsupported.
    BadQuality,
    /// Requested Global VCID is not supported.
    InvalidGvcid,
    /// Peer abort diagnostic wrapper.
    PeerAbort(PeerAbortDiagnostic),
    /// Unspecified reason.
    OtherReason,
}

impl Diagnostic {
    /// Encodes this diagnostic to a compact CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::AccessDenied => 0,
            Self::ServiceTypeNotSupported => 1,
            Self::VersionNotSupported => 2,
            Self::NoSuchServiceInstance => 3,
            Self::AlreadyBound => 4,
            Self::SiNotAccessibleToThisInitiator => 5,
            Self::InconsistentServiceType => 6,
            Self::InvalidTime => 7,
            Self::DuplicateInvokeId => 100,
            Self::OutOfService => 101,
            Self::UnableToComply => 102,
            Self::InvalidCredentials => 103,
            Self::BadQuality => 104,
            Self::InvalidGvcid => 105,
            Self::PeerAbort(_) => 126,
            Self::OtherReason => 127,
        }
    }

    /// Decodes a diagnostic integer from the wire.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unrecognized codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::AccessDenied),
            1 => Ok(Self::ServiceTypeNotSupported),
            2 => Ok(Self::VersionNotSupported),
            3 => Ok(Self::NoSuchServiceInstance),
            4 => Ok(Self::AlreadyBound),
            5 => Ok(Self::SiNotAccessibleToThisInitiator),
            6 => Ok(Self::InconsistentServiceType),
            7 => Ok(Self::InvalidTime),
            100 => Ok(Self::DuplicateInvokeId),
            101 => Ok(Self::OutOfService),
            102 => Ok(Self::UnableToComply),
            103 => Ok(Self::InvalidCredentials),
            104 => Ok(Self::BadQuality),
            105 => Ok(Self::InvalidGvcid),
            127 => Ok(Self::OtherReason),
            other => Err(SleError::invalid_field(
                "diagnostic",
                format!("unknown diagnostic code {other}"),
            )),
        }
    }
}

/// Reason code carried in `UNBIND` invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnbindReason {
    /// Normal end of association (`0`).
    End,
    /// Temporary suspension (`1`).
    Suspend,
    /// Service version not supported (`2`).
    VersionNotSupported,
    /// Other reason (`127`).
    Other,
}

impl UnbindReason {
    /// Encodes this reason to its CCSDS wire code.
    #[must_use]
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::End => 0,
            Self::Suspend => 1,
            Self::VersionNotSupported => 2,
            Self::Other => 127,
        }
    }

    /// Decodes a CCSDS unbind reason code.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] for unknown codes.
    pub fn from_wire(value: u64) -> Result<Self, SleError> {
        match value {
            0 => Ok(Self::End),
            1 => Ok(Self::Suspend),
            2 => Ok(Self::VersionNotSupported),
            127 => Ok(Self::Other),
            other => Err(SleError::invalid_field(
                "unbindReason",
                format!("unknown unbind reason {other}"),
            )),
        }
    }
}

/// `SleBindInvocation` PDU (`[100]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindInvocation {
    /// Invoker credentials (unused or ISP-1).
    pub invoker_credentials: Credentials,
    /// Initiator authority identifier.
    pub initiator_identifier: String,
    /// Responder port identifier.
    pub responder_port_identifier: String,
    /// Requested SLE service type.
    pub service_type: ServiceType,
    /// Requested SLE service version number.
    pub version_number: u16,
    /// Target service instance identifier.
    pub service_instance_identifier: ServiceInstanceId,
}

/// `SleBindReturn` PDU (`[101]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindReturn {
    /// Performer credentials (unused or ISP-1).
    pub performer_credentials: Credentials,
    /// Responder authority identifier.
    pub responder_identifier: String,
    /// `Ok(negotiated_version)` on success or `Err(diagnostic)` on rejection.
    pub result: Result<u16, Diagnostic>,
}

/// `SleUnbindInvocation` PDU (`[102]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbindInvocation {
    /// Invoker credentials.
    pub invoker_credentials: Credentials,
    /// Reason for unbinding.
    pub unbind_reason: UnbindReason,
}

/// `SleUnbindReturn` PDU (`[103]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbindReturn {
    /// Performer credentials.
    pub performer_credentials: Credentials,
    /// `Ok(())` on positive result or `Err(diagnostic)` on negative result.
    pub result: Result<(), Diagnostic>,
}

/// `SlePeerAbort` PDU (`[104]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAbort {
    /// Reason for aborting the association.
    pub diagnostic: PeerAbortDiagnostic,
}

/// Association-management PDUs shared across RAF, RCF, ROCF, FSP, and F-CLTU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommonPdu {
    /// `BIND` invocation (`[100]`).
    BindInvocation(BindInvocation),
    /// `BIND` return (`[101]`).
    BindReturn(BindReturn),
    /// `UNBIND` invocation (`[102]`).
    UnbindInvocation(UnbindInvocation),
    /// `UNBIND` return (`[103]`).
    UnbindReturn(UnbindReturn),
    /// `PEER-ABORT` notification (`[104]`).
    PeerAbort(PeerAbort),
}

impl CommonPdu {
    /// Encodes this common PDU into `enc`.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        match self {
            Self::BindInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_BIND_INVOCATION), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_visible_string(&inv.initiator_identifier)?;
                    s.write_visible_string(&inv.responder_port_identifier)?;
                    s.write_u64(inv.service_type.to_wire());
                    s.write_u64(u64::from(inv.version_number));
                    s.write_visible_string(inv.service_instance_identifier.as_str())?;
                    Ok(())
                })
            }
            Self::BindReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_BIND_RETURN), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    s.write_visible_string(&ret.responder_identifier)?;
                    encode_result_u16(s, ret.result);
                    Ok(())
                })
            }
            Self::UnbindInvocation(inv) => {
                enc.write_constructed(BerTag::context_constructed(TAG_UNBIND_INVOCATION), |s| {
                    inv.invoker_credentials.encode_into(s)?;
                    s.write_u64(inv.unbind_reason.to_wire());
                    Ok(())
                })
            }
            Self::UnbindReturn(ret) => {
                enc.write_constructed(BerTag::context_constructed(TAG_UNBIND_RETURN), |s| {
                    ret.performer_credentials.encode_into(s)?;
                    encode_result_unit(s, ret.result);
                    Ok(())
                })
            }
            Self::PeerAbort(abort) => {
                enc.write_u64_with_tag(BerTag::context(TAG_PEER_ABORT), abort.diagnostic.to_wire());
                Ok(())
            }
        }
    }

    /// Encodes this common PDU to an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any BER encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(128);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes a common PDU if the leading tag is `[100]..=[104]`.
    ///
    /// # Errors
    ///
    /// Returns an error if decoding fails or the tag is not a common PDU tag.
    pub fn decode(bytes: &[u8]) -> Result<Self, SleError> {
        let mut dec = BerDecoder::new(bytes);
        let pdu = Self::decode_from(&mut dec)?;
        dec.expect_end()?;
        Ok(pdu)
    }

    pub(crate) fn decode_from(dec: &mut BerDecoder<'_>) -> Result<Self, SleError> {
        let tag = dec.peek_tag()?;
        match tag.number {
            TAG_BIND_INVOCATION if tag == BerTag::context_constructed(TAG_BIND_INVOCATION) => {
                let mut s = dec.enter_constructed(tag)?;
                let invoker_credentials = Credentials::decode(&mut s)?;
                let initiator_identifier = s.read_visible_string()?.to_owned();
                let responder_port_identifier = s.read_visible_string()?.to_owned();
                let service_type = ServiceType::from_wire(s.read_u64()?)?;
                let version_number = u16::try_from(s.read_u64()?)
                    .map_err(|_| SleError::invalid_field("versionNumber", "overflows u16"))?;
                let service_instance_identifier = ServiceInstanceId::new(s.read_visible_string()?)?;
                s.expect_end()?;
                Ok(Self::BindInvocation(BindInvocation {
                    invoker_credentials,
                    initiator_identifier,
                    responder_port_identifier,
                    service_type,
                    version_number,
                    service_instance_identifier,
                }))
            }
            TAG_BIND_RETURN if tag == BerTag::context_constructed(TAG_BIND_RETURN) => {
                let mut s = dec.enter_constructed(tag)?;
                let performer_credentials = Credentials::decode(&mut s)?;
                let responder_identifier = s.read_visible_string()?.to_owned();
                let result = decode_result_u16(&mut s)?;
                s.expect_end()?;
                Ok(Self::BindReturn(BindReturn {
                    performer_credentials,
                    responder_identifier,
                    result,
                }))
            }
            TAG_UNBIND_INVOCATION if tag == BerTag::context_constructed(TAG_UNBIND_INVOCATION) => {
                let mut s = dec.enter_constructed(tag)?;
                let invoker_credentials = Credentials::decode(&mut s)?;
                let unbind_reason = UnbindReason::from_wire(s.read_u64()?)?;
                s.expect_end()?;
                Ok(Self::UnbindInvocation(UnbindInvocation {
                    invoker_credentials,
                    unbind_reason,
                }))
            }
            TAG_UNBIND_RETURN if tag == BerTag::context_constructed(TAG_UNBIND_RETURN) => {
                let mut s = dec.enter_constructed(tag)?;
                let performer_credentials = Credentials::decode(&mut s)?;
                let result = decode_result_unit(&mut s)?;
                s.expect_end()?;
                Ok(Self::UnbindReturn(UnbindReturn {
                    performer_credentials,
                    result,
                }))
            }
            TAG_PEER_ABORT if tag == BerTag::context(TAG_PEER_ABORT) => {
                let val = dec.read_u64_with_tag(tag)?;
                Ok(Self::PeerAbort(PeerAbort {
                    diagnostic: PeerAbortDiagnostic::from_wire(val)?,
                }))
            }
            _ => Err(SleError::UnexpectedTag {
                expected: "common SLE PDU [100..=104]".to_owned(),
                actual: format!("{tag:?}"),
            }),
        }
    }
}

pub(crate) fn encode_optional_time(enc: &mut BerEncoder, tag_num: u32, time: Option<CdsTime>) {
    match time {
        None => enc.write_tlv(BerTag::context(tag_num), &[]),
        Some(t) => enc.write_octet_string_with_tag(BerTag::context(tag_num + 1), &t.to_bytes()),
    }
}

pub(crate) fn decode_optional_time(
    dec: &mut BerDecoder<'_>,
    none_tag_num: u32,
) -> Result<Option<CdsTime>, SleError> {
    let tlv = dec.read_tlv()?;
    if tlv.tag == BerTag::context(none_tag_num) {
        if !tlv.value.is_empty() {
            return Err(SleError::invalid_ber("void time tag must be empty"));
        }
        Ok(None)
    } else if tlv.tag == BerTag::context(none_tag_num + 1) {
        Ok(Some(CdsTime::try_from_slice(tlv.value)?))
    } else {
        Err(SleError::UnexpectedTag {
            expected: format!("optional time [{none_tag_num}] or [{}]", none_tag_num + 1),
            actual: format!("{:?}", tlv.tag),
        })
    }
}

pub(crate) fn encode_result_unit(enc: &mut BerEncoder, result: Result<(), Diagnostic>) {
    match result {
        Ok(()) => enc.write_tlv(BerTag::context(0), &[]),
        Err(diag) => enc.write_u64_with_tag(BerTag::context(1), diag.to_wire()),
    }
}

pub(crate) fn decode_result_unit(
    dec: &mut BerDecoder<'_>,
) -> Result<Result<(), Diagnostic>, SleError> {
    let tlv = dec.read_tlv()?;
    if tlv.tag == BerTag::context(0) {
        if !tlv.value.is_empty() {
            return Err(SleError::invalid_ber("positive result [0] must be empty"));
        }
        Ok(Ok(()))
    } else if tlv.tag == BerTag::context(1) {
        let code = crate::ber::decode_u64_bytes(tlv.value)?;
        Ok(Err(Diagnostic::from_wire(code)?))
    } else {
        Err(SleError::UnexpectedTag {
            expected: "result [0] or [1]".to_owned(),
            actual: format!("{:?}", tlv.tag),
        })
    }
}

fn encode_result_u16(enc: &mut BerEncoder, result: Result<u16, Diagnostic>) {
    match result {
        Ok(ver) => enc.write_u64_with_tag(BerTag::context(0), u64::from(ver)),
        Err(diag) => enc.write_u64_with_tag(BerTag::context(1), diag.to_wire()),
    }
}

fn decode_result_u16(dec: &mut BerDecoder<'_>) -> Result<Result<u16, Diagnostic>, SleError> {
    let tlv = dec.read_tlv()?;
    if tlv.tag == BerTag::context(0) {
        let v = crate::ber::decode_u64_bytes(tlv.value)?;
        let ver = u16::try_from(v)
            .map_err(|_| SleError::invalid_field("versionNumber", "overflows u16"))?;
        Ok(Ok(ver))
    } else if tlv.tag == BerTag::context(1) {
        let code = crate::ber::decode_u64_bytes(tlv.value)?;
        Ok(Err(Diagnostic::from_wire(code)?))
    } else {
        Err(SleError::UnexpectedTag {
            expected: "bind result [0] or [1]".to_owned(),
            actual: format!("{:?}", tlv.tag),
        })
    }
}
