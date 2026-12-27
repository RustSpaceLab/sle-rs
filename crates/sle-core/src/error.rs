//! Error types for the CCSDS Space Link Extension (SLE) core crate.

use core::fmt;
use std::io;

/// Errors returned by SLE encoding, decoding, authentication, state machine,
/// and transport operations.
#[derive(Debug)]
pub enum SleError {
    /// Underlying TCP or stream I/O failure.
    Io(io::Error),
    /// The input buffer ended unexpectedly while decoding a frame or PDU.
    UnexpectedEof {
        /// Human-readable description of what was being decoded.
        context: &'static str,
    },
    /// Invalid TML framing header or payload.
    InvalidTml {
        /// Reason the TML message was rejected.
        reason: String,
    },
    /// TML payload length exceeded [`crate::tml::MAX_TML_PAYLOAD_LEN`].
    TmlPayloadTooLarge {
        /// Declared payload length in bytes.
        len: usize,
        /// Maximum permitted payload length in bytes.
        max: usize,
    },
    /// Malformed ASN.1 BER encoding.
    InvalidBer {
        /// Reason the BER element was rejected.
        reason: String,
    },
    /// ASN.1 BER nesting depth exceeded [`crate::ber::MAX_BER_DEPTH`].
    BerDepthExceeded {
        /// Maximum permitted nesting depth.
        max: usize,
    },
    /// Unexpected ASN.1 BER tag encountered while decoding a field or PDU.
    UnexpectedTag {
        /// Expected tag description.
        expected: String,
        /// Actual raw tag byte(s) formatted for diagnostics.
        actual: String,
    },
    /// Invalid or malformed ISP-1 credentials or authentication failure.
    AuthFailed {
        /// Reason authentication failed.
        reason: String,
    },
    /// Illegal SLE service state machine transition.
    InvalidStateTransition {
        /// Service name (`RAF`, `RCF`, `ROCF`, `FSP`, or `F-CLTU`).
        service: &'static str,
        /// Current state before the rejected event.
        current: &'static str,
        /// Rejected event description.
        event: &'static str,
    },
    /// Field or identifier value violates CCSDS constraints.
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Validation failure reason.
        reason: String,
    },
    /// The remote peer returned a negative BIND, UNBIND, START, STOP, or transfer result.
    Rejected {
        /// Operation name.
        operation: &'static str,
        /// Diagnostic description from the peer.
        diagnostic: String,
    },
    /// The remote peer aborted the SLE association.
    PeerAbort {
        /// Diagnostic code reported by the aborting peer.
        diagnostic: String,
    },
}

impl SleError {
    /// Creates an [`SleError::InvalidTml`] error.
    #[must_use]
    pub fn invalid_tml(reason: impl Into<String>) -> Self {
        Self::InvalidTml {
            reason: reason.into(),
        }
    }

    /// Creates an [`SleError::InvalidBer`] error.
    #[must_use]
    pub fn invalid_ber(reason: impl Into<String>) -> Self {
        Self::InvalidBer {
            reason: reason.into(),
        }
    }

    /// Creates an [`SleError::AuthFailed`] error.
    #[must_use]
    pub fn auth_failed(reason: impl Into<String>) -> Self {
        Self::AuthFailed {
            reason: reason.into(),
        }
    }

    /// Creates an [`SleError::InvalidField`] error.
    #[must_use]
    pub fn invalid_field(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidField {
            field,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for SleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::UnexpectedEof { context } => write!(f, "unexpected EOF while decoding {context}"),
            Self::InvalidTml { reason } => write!(f, "invalid TML message: {reason}"),
            Self::TmlPayloadTooLarge { len, max } => {
                write!(f, "TML payload length {len} exceeds maximum {max} bytes")
            }
            Self::InvalidBer { reason } => write!(f, "invalid BER encoding: {reason}"),
            Self::BerDepthExceeded { max } => {
                write!(f, "BER nesting depth exceeded maximum {max}")
            }
            Self::UnexpectedTag { expected, actual } => {
                write!(f, "unexpected BER tag: expected {expected}, got {actual}")
            }
            Self::AuthFailed { reason } => write!(f, "ISP-1 authentication failed: {reason}"),
            Self::InvalidStateTransition {
                service,
                current,
                event,
            } => write!(
                f,
                "illegal {service} state transition from {current} on event {event}"
            ),
            Self::InvalidField { field, reason } => {
                write!(f, "invalid field '{field}': {reason}")
            }
            Self::Rejected {
                operation,
                diagnostic,
            } => write!(f, "{operation} rejected: {diagnostic}"),
            Self::PeerAbort { diagnostic } => write!(f, "peer abort: {diagnostic}"),
        }
    }
}

impl std::error::Error for SleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SleError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
