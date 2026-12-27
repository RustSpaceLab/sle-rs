//! Pure-Rust, zero-dependency CCSDS Space Link Extension (SLE) protocol stack.
//!
//! Implements:
//! - **TML** (`CCSDS 913.1-B-2`) TCP framing, context messages, and heartbeats
//! - **ASN.1 BER** (`ITU-T X.690`) bounded-depth zero-copy codec
//! - **ISP-1** (`CCSDS 913.1-B-2`) authentication with pure-Rust FIPS 180-4 SHA-1 and SHA-256
//! - **RAF** (`CCSDS 911.1-B-4`) Return All Frames PDUs and state machines
//! - **RCF** (`CCSDS 911.2-B-3`) Return Channel Frames PDUs, `GlobalVcId` filtering, and state machines
//! - **ROCF** (`CCSDS 911.5-B-3`) Return Operational Control Fields PDUs, filtering, and state machines
//! - **F-CLTU** (`CCSDS 912.1-B-4`) Forward CLTU PDUs and state machines
//! - **FSP** (`CCSDS 912.3-B-3`) Forward Space Packet PDUs and state machines
//! - Synchronous `std::net` TCP provider and user session engines

#![forbid(unsafe_code)]
#![deny(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
#![warn(clippy::pedantic)]

pub mod auth;
pub mod ber;
pub mod cltu;
pub mod common;
pub mod error;
pub mod fsp;
pub mod raf;
pub mod rcf;
pub mod rocf;
pub mod tml;
pub mod transport;

pub use auth::{CdsTime, HashAlgo, Isp1Credentials, Sha1, Sha256, constant_time_eq};
pub use ber::{BerDecoder, BerEncoder, BerTag, BerTlv, MAX_BER_DEPTH, TagClass};
pub use cltu::{
    CLTU_START_SEQUENCE, CLTU_TAIL_SEQUENCE, CltuAsyncNotifyInvocation, CltuNotification, CltuPdu,
    CltuProductionStatus, CltuProviderState, CltuStartInvocation, CltuStartReturn, CltuState,
    CltuStatusReportInvocation, CltuStopInvocation, CltuStopReturn, CltuTransferDataInvocation,
    CltuTransferDataReturn, CltuUplinkStatus, CltuUserState, validate_cltu_framing,
};
pub use common::{
    BindInvocation, BindReturn, CommonPdu, Credentials, DEFAULT_SERVICE_VERSION, Diagnostic,
    FrameQuality, LockStatus, PeerAbort, PeerAbortDiagnostic, ProductionStatus, ServiceInstanceId,
    ServiceType, UnbindInvocation, UnbindReason, UnbindReturn,
};
pub use error::SleError;
pub use fsp::{
    FspAsyncNotifyInvocation, FspNotification, FspPdu, FspProductionStatus, FspProviderState,
    FspStartInvocation, FspStartReturn, FspState, FspStatusReportInvocation, FspStopInvocation,
    FspStopReturn, FspTransferDataInvocation, FspTransferDataReturn, FspTransmissionMode,
    FspUserState, SPACE_PACKET_PRIMARY_HEADER_LEN, validate_map_id, validate_space_packet_framing,
};
pub use raf::{
    RafNotification, RafPdu, RafProviderState, RafRequestedFrameQuality, RafStartInvocation,
    RafStartReturn, RafState, RafStatusReportInvocation, RafStopInvocation, RafStopReturn,
    RafSyncNotifyInvocation, RafTransferDataInvocation, RafUserState,
};
pub use rcf::{
    GlobalVcId, RcfPdu, RcfProviderState, RcfStartInvocation, RcfStartReturn, RcfState,
    RcfStatusReportInvocation, RcfStopInvocation, RcfStopReturn, RcfTransferDataInvocation,
    RcfUserState,
};
pub use rocf::{
    OCF_LEN, RocfControlWordType, RocfPdu, RocfProviderState, RocfStartInvocation, RocfStartReturn,
    RocfState, RocfStatusReportInvocation, RocfStopInvocation, RocfStopReturn,
    RocfTransferDataInvocation, RocfUpdateMode, RocfUserState,
};
pub use tml::{
    ISP1_PROTOCOL_ID, ISP1_VERSION, MAX_TML_PAYLOAD_LEN, TML_CONTEXT_PAYLOAD_LEN, TML_HEADER_LEN,
    TmlContext, TmlMessage, TmlMessageKind, decode_header, encode_header, read_message,
    read_message_into, write_message, write_message_raw,
};
pub use transport::{
    AuthConfig, CltuProviderSession, CltuUserSession, FspProviderSession, FspUserSession,
    RafProviderSession, RafUserSession, RcfProviderSession, RcfUserSession, RocfProviderSession,
    RocfUserSession, SessionConfig, SleTransport, TmlConfig, default_session_config,
};
