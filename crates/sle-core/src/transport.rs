//! Synchronous standard-library TCP transport and SLE session engines for
//! RAF, RCF, ROCF, F-CLTU, and FSP providers and users.
//!
//! Buffers for BER encoding and TML reading are hoisted inside [`SleTransport`]
//! so streaming loops reuse allocations instead of reallocating per frame.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::auth::{CdsTime, HashAlgo, Isp1Credentials};
use crate::ber::BerEncoder;
use crate::cltu::{
    CltuPdu, CltuProviderState, CltuStartInvocation, CltuStartReturn, CltuStopInvocation,
    CltuStopReturn, CltuTransferDataInvocation, CltuTransferDataReturn, CltuUserState,
};
use crate::common::{
    BindInvocation, BindReturn, CommonPdu, Credentials, DEFAULT_SERVICE_VERSION, Diagnostic,
    FrameQuality, PeerAbort, PeerAbortDiagnostic, ServiceInstanceId, ServiceType, UnbindInvocation,
    UnbindReason, UnbindReturn,
};
use crate::error::SleError;
use crate::fsp::{
    FspAsyncNotifyInvocation, FspNotification, FspPdu, FspProductionStatus, FspProviderState,
    FspStartInvocation, FspStartReturn, FspStopInvocation, FspStopReturn,
    FspTransferDataInvocation, FspTransferDataReturn, FspTransmissionMode, FspUserState,
    TransferDataParts, encode_transfer_data_parts as encode_fsp_transfer_data_parts,
    validate_map_id,
};
use crate::raf::{
    RafPdu, RafProviderState, RafRequestedFrameQuality, RafStartInvocation, RafStartReturn,
    RafStopInvocation, RafStopReturn, RafTransferDataInvocation, RafUserState,
};
use crate::rcf::{
    GlobalVcId, RcfPdu, RcfProviderState, RcfStartInvocation, RcfStartReturn, RcfStopInvocation,
    RcfStopReturn, RcfTransferDataInvocation, RcfUserState,
};
use crate::rocf::{
    OCF_LEN, RocfControlWordType, RocfPdu, RocfProviderState, RocfStartInvocation, RocfStartReturn,
    RocfStopInvocation, RocfStopReturn, RocfUpdateMode, RocfUserState, encode_transfer_data_parts,
};
use crate::tml::{TmlContext, TmlMessageKind, read_message_into, write_message_raw};

/// Optional ISP-1 authentication configuration for an SLE session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    /// Hash algorithm (`SHA-1` or `SHA-256`).
    pub algo: HashAlgo,
    /// Peer username.
    pub username: String,
    /// Shared secret password.
    pub password: String,
}

impl AuthConfig {
    /// Creates an ISP-1 SHA-256 authentication configuration.
    #[must_use]
    pub fn sha256(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            algo: HashAlgo::Sha256,
            username: username.into(),
            password: password.into(),
        }
    }

    /// Creates an ISP-1 SHA-1 authentication configuration.
    #[must_use]
    pub fn sha1(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            algo: HashAlgo::Sha1,
            username: username.into(),
            password: password.into(),
        }
    }

    /// Builds fresh ISP-1 credentials for an outgoing PDU.
    #[must_use]
    pub fn make_credentials(&self) -> Credentials {
        Credentials::Used(Isp1Credentials::create_now(
            self.algo,
            &self.username,
            &self.password,
        ))
    }

    /// Verifies incoming credentials against this authentication configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::AuthFailed`] if credentials are missing or invalid.
    pub fn verify_credentials(&self, creds: &Credentials) -> Result<(), SleError> {
        match creds {
            Credentials::Unused => Err(SleError::auth_failed(
                "ISP-1 credentials required but peer sent unused",
            )),
            Credentials::Used(isp1) => isp1.verify(&self.username, &self.password),
        }
    }
}

/// Configuration for the CCSDS 913.1-B-2 TML framing layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmlConfig {
    /// Heartbeat interval in seconds (`0` disables heartbeats).
    pub heartbeat_interval_secs: u16,
    /// Dead-link timeout multiplier.
    pub dead_factor: u16,
    /// Optional TCP read timeout.
    pub read_timeout: Option<Duration>,
    /// Optional TCP write timeout.
    pub write_timeout: Option<Duration>,
}

impl Default for TmlConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: 30,
            dead_factor: 5,
            read_timeout: Some(Duration::from_secs(30)),
            write_timeout: Some(Duration::from_secs(30)),
        }
    }
}

/// Reusable TCP transport carrying TML-framed ASN.1 BER SLE PDUs.
#[derive(Debug)]
pub struct SleTransport {
    stream: TcpStream,
    read_buf: Vec<u8>,
    enc: BerEncoder,
}

impl SleTransport {
    /// Wraps an established [`TcpStream`] and applies socket timeouts from `cfg`.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::Io`] if configuring timeouts or `TCP_NODELAY` fails.
    pub fn new(stream: TcpStream, cfg: &TmlConfig) -> Result<Self, SleError> {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(cfg.read_timeout)?;
        stream.set_write_timeout(cfg.write_timeout)?;
        Ok(Self {
            stream,
            read_buf: Vec::with_capacity(2048),
            enc: BerEncoder::with_capacity(2048),
        })
    }

    /// Connects to a remote SLE provider address.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::Io`] if connecting fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, cfg: &TmlConfig) -> Result<Self, SleError> {
        let stream = TcpStream::connect(addr)?;
        Self::new(stream, cfg)
    }

    /// Sends a TML `"ISP1"` Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails.
    pub fn send_context(&mut self, cfg: &TmlConfig) -> Result<(), SleError> {
        let payload = TmlContext::isp1(cfg.heartbeat_interval_secs, cfg.dead_factor).to_bytes();
        write_message_raw(&mut self.stream, TmlMessageKind::ContextMessage, &payload)
    }

    /// Reads and validates an incoming TML `"ISP1"` Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is not a valid Context Message.
    pub fn recv_context(&mut self) -> Result<TmlContext, SleError> {
        let kind = read_message_into(&mut self.stream, &mut self.read_buf)?;
        if kind != TmlMessageKind::ContextMessage {
            return Err(SleError::invalid_tml(format!(
                "expected TML ContextMessage, got {kind:?}"
            )));
        }
        TmlContext::from_bytes(&self.read_buf)
    }

    /// Sends a zero-length TML heartbeat message.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails.
    pub fn send_heartbeat(&mut self) -> Result<(), SleError> {
        write_message_raw(&mut self.stream, TmlMessageKind::Heartbeat, &[])
    }

    /// Encodes a PDU using the internal reusable [`BerEncoder`] and sends it over TML.
    ///
    /// # Errors
    ///
    /// Propagates any encoding or I/O error.
    pub fn send_pdu_with<F>(&mut self, encode: F) -> Result<(), SleError>
    where
        F: FnOnce(&mut BerEncoder) -> Result<(), SleError>,
    {
        self.enc.clear();
        encode(&mut self.enc)?;
        write_message_raw(
            &mut self.stream,
            TmlMessageKind::SlePdu,
            self.enc.as_slice(),
        )
    }

    /// Receives the next SLE PDU payload bytes into the internal reusable buffer,
    /// transparently answering any incoming TML heartbeats.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, invalid TML framing, unexpected context message,
    /// or I/O failure.
    pub fn recv_pdu_bytes(&mut self) -> Result<&[u8], SleError> {
        loop {
            let kind = read_message_into(&mut self.stream, &mut self.read_buf)?;
            match kind {
                TmlMessageKind::SlePdu => return Ok(&self.read_buf),
                TmlMessageKind::Heartbeat => {
                    self.send_heartbeat()?;
                }
                TmlMessageKind::ContextMessage => {
                    return Err(SleError::invalid_tml(
                        "unexpected duplicate TML ContextMessage",
                    ));
                }
            }
        }
    }
}

/// Session parameters used by SLE users when initiating `BIND`.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Initiator (user) or responder (provider) authority identifier.
    pub local_id: String,
    /// Responder port identifier (e.g. `"PORT1"`).
    pub responder_port_id: String,
    /// Target service instance identifier.
    pub service_instance_id: ServiceInstanceId,
    /// SLE service version number.
    pub version: u16,
    /// Optional ISP-1 authentication config.
    pub auth: Option<AuthConfig>,
    /// TML framing options.
    pub tml: TmlConfig,
}

fn make_creds(auth: Option<&AuthConfig>) -> Credentials {
    auth.map_or(Credentials::Unused, AuthConfig::make_credentials)
}

fn verify_incoming_creds(auth: Option<&AuthConfig>, creds: &Credentials) -> Result<(), SleError> {
    match auth {
        Some(cfg) => cfg.verify_credentials(creds),
        None => Ok(()),
    }
}

#[cold]
fn peer_abort_err(abort: PeerAbort) -> SleError {
    SleError::PeerAbort {
        diagnostic: format!("{:?}", abort.diagnostic),
    }
}

#[cold]
fn rejected_err(operation: &'static str, diag: Diagnostic) -> SleError {
    SleError::Rejected {
        operation,
        diagnostic: format!("{diag:?}"),
    }
}

#[cold]
fn unexpected_pdu_err<T: core::fmt::Debug>(expected: &'static str, actual: &T) -> SleError {
    SleError::invalid_ber(format!("expected {expected}, got {actual:?}"))
}

fn check_bind_invocation(
    expected_service: ServiceType,
    cfg: &SessionConfig,
    inv: &BindInvocation,
) -> Result<u16, Diagnostic> {
    if inv.service_type != expected_service {
        return Err(Diagnostic::InconsistentServiceType);
    }
    if inv.version_number != cfg.version {
        return Err(Diagnostic::VersionNotSupported);
    }
    if inv.service_instance_identifier != cfg.service_instance_id {
        return Err(Diagnostic::NoSuchServiceInstance);
    }
    if verify_incoming_creds(cfg.auth.as_ref(), &inv.invoker_credentials).is_err() {
        return Err(Diagnostic::AccessDenied);
    }
    Ok(cfg.version)
}

/// Synchronous RAF service-user session.
#[derive(Debug)]
pub struct RafUserSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: RafUserState,
    next_invoke_id: u16,
}

impl RafUserSession {
    /// Connects to a RAF provider and sends the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP connection or TML handshake fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::connect(addr, &cfg.tml)?;
        transport.send_context(&cfg.tml)?;
        Ok(Self {
            transport,
            cfg,
            state: RafUserState::new(),
            next_invoke_id: 1,
        })
    }

    fn alloc_invoke_id(&mut self) -> u16 {
        let id = self.next_invoke_id;
        self.next_invoke_id = self.next_invoke_id.wrapping_add(1).max(1);
        id
    }

    /// Performs the `BIND` handshake with the provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the provider rejects the bind, aborts, or authentication fails.
    pub fn bind(&mut self) -> Result<u16, SleError> {
        let pdu = RafPdu::Common(CommonPdu::BindInvocation(BindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            initiator_identifier: self.cfg.local_id.clone(),
            responder_port_identifier: self.cfg.responder_port_id.clone(),
            service_type: ServiceType::Raf,
            version_number: self.cfg.version,
            service_instance_identifier: self.cfg.service_instance_id.clone(),
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        let reply = RafPdu::decode(self.transport.recv_pdu_bytes()?)?;
        match reply {
            RafPdu::Common(CommonPdu::BindReturn(ret)) => match ret.result {
                Ok(ver) => {
                    self.state.on_bind_return(true)?;
                    Ok(ver)
                }
                Err(diag) => {
                    let _ = self.state.on_bind_return(false);
                    Err(SleError::Rejected {
                        operation: "RAF BIND",
                        diagnostic: format!("{diag:?}"),
                    })
                }
            },
            RafPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(SleError::PeerAbort {
                    diagnostic: format!("{:?}", a.diagnostic),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected BIND-RETURN, got {other:?}"
            ))),
        }
    }

    /// Sends `RAF-START` and waits for `RAF-START-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if start is rejected or the session is not in `Ready`.
    pub fn start(&mut self, quality: RafRequestedFrameQuality) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = RafPdu::StartInvocation(RafStartInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
            start_time: None,
            stop_time: None,
            requested_frame_quality: quality,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        let reply = RafPdu::decode(self.transport.recv_pdu_bytes()?)?;
        match reply {
            RafPdu::StartReturn(ret) => match ret.result {
                Ok(()) => self.state.on_start_return(true),
                Err(diag) => {
                    let _ = self.state.on_start_return(false);
                    Err(SleError::Rejected {
                        operation: "RAF START",
                        diagnostic: format!("{diag:?}"),
                    })
                }
            },
            RafPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(SleError::PeerAbort {
                    diagnostic: format!("{:?}", a.diagnostic),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected RAF-START-RETURN, got {other:?}"
            ))),
        }
    }

    /// Receives the next RAF PDU from the provider and validates state transitions.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, abort, or illegal state transition.
    pub fn recv_pdu(&mut self) -> Result<RafPdu, SleError> {
        let pdu = RafPdu::decode(self.transport.recv_pdu_bytes()?)?;
        match &pdu {
            RafPdu::TransferData(_) => self.state.on_transfer_data()?,
            RafPdu::Common(CommonPdu::PeerAbort(_)) => self.state.on_peer_abort(),
            _ => {}
        }
        Ok(pdu)
    }

    /// Sends `RAF-STOP` and drains any in-flight `TransferData` PDUs until `STOP-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if stop fails or the session is aborted.
    pub fn stop(&mut self) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = RafPdu::StopInvocation(RafStopInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        loop {
            match self.recv_pdu()? {
                RafPdu::StopReturn(ret) => {
                    return match ret.result {
                        Ok(()) => self.state.on_stop_return(true),
                        Err(diag) => Err(rejected_err("RAF STOP", diag)),
                    };
                }
                RafPdu::TransferData(_) | RafPdu::SyncNotify(_) | RafPdu::StatusReport(_) => {}
                RafPdu::Common(CommonPdu::PeerAbort(a)) => return Err(peer_abort_err(a)),
                other => return Err(unexpected_pdu_err("RAF-STOP-RETURN", &other)),
            }
        }
    }

    /// Sends `UNBIND` and waits for `UNBIND-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if unbind fails or the session is not `Ready`.
    pub fn unbind(&mut self) -> Result<(), SleError> {
        let pdu = RafPdu::Common(CommonPdu::UnbindInvocation(UnbindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            unbind_reason: UnbindReason::End,
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RafPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RafPdu::Common(CommonPdu::UnbindReturn(ret)) => {
                self.state.on_unbind_return()?;
                ret.result.map_err(|diag| SleError::Rejected {
                    operation: "RAF UNBIND",
                    diagnostic: format!("{diag:?}"),
                })
            }
            RafPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(SleError::PeerAbort {
                    diagnostic: format!("{:?}", a.diagnostic),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected UNBIND-RETURN, got {other:?}"
            ))),
        }
    }
}

/// Synchronous RAF service-provider session.
#[derive(Debug)]
pub struct RafProviderSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: RafProviderState,
    quality_filter: RafRequestedFrameQuality,
    antenna_id: String,
}

impl RafProviderSession {
    /// Accepts an already-connected TCP stream and completes the TML Context Message check.
    ///
    /// # Errors
    ///
    /// Returns an error if configuring the socket or validating TML context fails.
    pub fn accept(
        stream: TcpStream,
        cfg: SessionConfig,
        antenna_id: impl Into<String>,
    ) -> Result<Self, SleError> {
        let mut transport = SleTransport::new(stream, &cfg.tml)?;
        let _ctx = transport.recv_context()?;
        Ok(Self {
            transport,
            cfg,
            state: RafProviderState::new(),
            quality_filter: RafRequestedFrameQuality::AllFrames,
            antenna_id: antenna_id.into(),
        })
    }

    /// Receives and responds to a `BIND` invocation, verifying ISP-1 credentials if configured.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::AuthFailed`] or [`SleError::Rejected`] after sending a
    /// negative `BIND-RETURN` when validation fails.
    pub fn accept_bind(&mut self) -> Result<BindInvocation, SleError> {
        let pdu = RafPdu::decode(self.transport.recv_pdu_bytes()?)?;
        let RafPdu::Common(CommonPdu::BindInvocation(inv)) = pdu else {
            return Err(SleError::invalid_ber(format!(
                "expected BIND-INVOCATION, got {pdu:?}"
            )));
        };
        let result = check_bind_invocation(ServiceType::Raf, &self.cfg, &inv);
        let accepted = result.is_ok();
        self.state.on_bind_invocation(accepted)?;
        let ret = RafPdu::Common(CommonPdu::BindReturn(BindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            responder_identifier: self.cfg.local_id.clone(),
            result,
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))?;
        match result {
            Ok(_) => Ok(inv),
            Err(Diagnostic::AccessDenied) => {
                Err(SleError::auth_failed("BIND credentials rejected"))
            }
            Err(diag) => Err(SleError::Rejected {
                operation: "RAF BIND",
                diagnostic: format!("{diag:?}"),
            }),
        }
    }

    /// Receives the next invocation from the RAF user (e.g. `START`, `STOP`, `UNBIND`).
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or I/O error.
    pub fn recv_pdu(&mut self) -> Result<RafPdu, SleError> {
        RafPdu::decode(self.transport.recv_pdu_bytes()?)
    }

    /// Accepts a `RAF-START` invocation and sends a positive `RAF-START-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is not in `Ready` or sending fails.
    pub fn accept_start(&mut self, inv: &RafStartInvocation) -> Result<(), SleError> {
        self.state.on_start_invocation(true)?;
        self.quality_filter = inv.requested_frame_quality;
        let ret = RafPdu::StartReturn(RafStartReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a single transfer frame if it satisfies the negotiated quality filter.
    ///
    /// Returns `Ok(true)` if delivered or `Ok(false)` if filtered out.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is not `Active` or sending fails.
    pub fn send_frame(&mut self, frame: &[u8], quality: FrameQuality) -> Result<bool, SleError> {
        self.state.on_transfer_data()?;
        if !self.quality_filter.matches(quality) {
            return Ok(false);
        }
        let creds = make_creds(self.cfg.auth.as_ref());
        let pdu = RafPdu::TransferData(RafTransferDataInvocation {
            invoker_credentials: creds,
            earth_receive_time: CdsTime::now(),
            antenna_id: self.antenna_id.clone(),
            data_link_continuity: -1,
            delivered_frame_quality: quality,
            private_annotation: None,
            data: frame.to_vec(),
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        Ok(true)
    }

    /// Accepts a `RAF-STOP` invocation and sends a positive `RAF-STOP-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn accept_stop(&mut self, inv: &RafStopInvocation) -> Result<(), SleError> {
        self.state.on_stop_invocation()?;
        let ret = RafPdu::StopReturn(RafStopReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Accepts an `UNBIND` invocation and sends a positive `UNBIND-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_unbind(&mut self) -> Result<(), SleError> {
        self.state.on_unbind_invocation()?;
        let ret = RafPdu::Common(CommonPdu::UnbindReturn(UnbindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            result: Ok(()),
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a `PEER-ABORT` PDU and resets state to `Unbound`.
    ///
    /// # Errors
    ///
    /// Returns an error if sending fails.
    pub fn send_peer_abort(&mut self, diagnostic: PeerAbortDiagnostic) -> Result<(), SleError> {
        self.state.on_peer_abort();
        let pdu = RafPdu::Common(CommonPdu::PeerAbort(PeerAbort { diagnostic }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))
    }
}

/// Synchronous RCF service-user session.
#[derive(Debug)]
pub struct RcfUserSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: RcfUserState,
    next_invoke_id: u16,
}

impl RcfUserSession {
    /// Connects to an RCF provider and sends the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP connection or TML handshake fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::connect(addr, &cfg.tml)?;
        transport.send_context(&cfg.tml)?;
        Ok(Self {
            transport,
            cfg,
            state: RcfUserState::new(),
            next_invoke_id: 1,
        })
    }

    fn alloc_invoke_id(&mut self) -> u16 {
        let id = self.next_invoke_id;
        self.next_invoke_id = self.next_invoke_id.wrapping_add(1).max(1);
        id
    }

    /// Performs the `BIND` handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if bind is rejected or aborted.
    pub fn bind(&mut self) -> Result<u16, SleError> {
        let pdu = RcfPdu::Common(CommonPdu::BindInvocation(BindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            initiator_identifier: self.cfg.local_id.clone(),
            responder_port_identifier: self.cfg.responder_port_id.clone(),
            service_type: ServiceType::Rcf,
            version_number: self.cfg.version,
            service_instance_identifier: self.cfg.service_instance_id.clone(),
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RcfPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RcfPdu::Common(CommonPdu::BindReturn(ret)) => match ret.result {
                Ok(ver) => {
                    self.state.on_bind_return(true)?;
                    Ok(ver)
                }
                Err(diag) => Err(SleError::Rejected {
                    operation: "RCF BIND",
                    diagnostic: format!("{diag:?}"),
                }),
            },
            RcfPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(SleError::PeerAbort {
                    diagnostic: format!("{:?}", a.diagnostic),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected BIND-RETURN, got {other:?}"
            ))),
        }
    }

    /// Sends `RCF-START` for the requested [`GlobalVcId`].
    ///
    /// # Errors
    ///
    /// Returns an error if start is rejected or state transition is invalid.
    pub fn start(&mut self, gvcid: GlobalVcId) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = RcfPdu::StartInvocation(RcfStartInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
            start_time: None,
            stop_time: None,
            requested_gvcid: gvcid,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RcfPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RcfPdu::StartReturn(ret) => match ret.result {
                Ok(()) => self.state.on_start_return(true),
                Err(diag) => Err(SleError::Rejected {
                    operation: "RCF START",
                    diagnostic: format!("{diag:?}"),
                }),
            },
            other => Err(SleError::invalid_ber(format!(
                "expected RCF-START-RETURN, got {other:?}"
            ))),
        }
    }

    /// Receives the next RCF PDU.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or illegal state transition.
    pub fn recv_pdu(&mut self) -> Result<RcfPdu, SleError> {
        let pdu = RcfPdu::decode(self.transport.recv_pdu_bytes()?)?;
        if matches!(pdu, RcfPdu::TransferData(_)) {
            self.state.on_transfer_data()?;
        }
        Ok(pdu)
    }

    /// Sends `RCF-STOP` and waits for `RCF-STOP-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if stop fails or is rejected.
    pub fn stop(&mut self) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = RcfPdu::StopInvocation(RcfStopInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        loop {
            match self.recv_pdu()? {
                RcfPdu::StopReturn(ret) => {
                    return match ret.result {
                        Ok(()) => self.state.on_stop_return(true),
                        Err(diag) => Err(rejected_err("RCF STOP", diag)),
                    };
                }
                RcfPdu::TransferData(_) | RcfPdu::StatusReport(_) => {}
                other => return Err(unexpected_pdu_err("RCF-STOP-RETURN", &other)),
            }
        }
    }

    /// Sends `UNBIND` and waits for `UNBIND-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if unbind fails.
    pub fn unbind(&mut self) -> Result<(), SleError> {
        let pdu = RcfPdu::Common(CommonPdu::UnbindInvocation(UnbindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            unbind_reason: UnbindReason::End,
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RcfPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RcfPdu::Common(CommonPdu::UnbindReturn(ret)) => {
                self.state.on_unbind_return()?;
                ret.result.map_err(|diag| SleError::Rejected {
                    operation: "RCF UNBIND",
                    diagnostic: format!("{diag:?}"),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected UNBIND-RETURN, got {other:?}"
            ))),
        }
    }
}

/// Synchronous RCF service-provider session with [`GlobalVcId`] frame filtering.
#[derive(Debug)]
pub struct RcfProviderSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: RcfProviderState,
    active_gvcid: Option<GlobalVcId>,
    antenna_id: String,
}

impl RcfProviderSession {
    /// Accepts a TCP stream and validates the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if socket setup or TML validation fails.
    pub fn accept(
        stream: TcpStream,
        cfg: SessionConfig,
        antenna_id: impl Into<String>,
    ) -> Result<Self, SleError> {
        let mut transport = SleTransport::new(stream, &cfg.tml)?;
        let _ctx = transport.recv_context()?;
        Ok(Self {
            transport,
            cfg,
            state: RcfProviderState::new(),
            active_gvcid: None,
            antenna_id: antenna_id.into(),
        })
    }

    /// Receives and answers a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns an error if bind or authentication fails.
    pub fn accept_bind(&mut self) -> Result<BindInvocation, SleError> {
        let pdu = RcfPdu::decode(self.transport.recv_pdu_bytes()?)?;
        let RcfPdu::Common(CommonPdu::BindInvocation(inv)) = pdu else {
            return Err(SleError::invalid_ber(format!(
                "expected BIND-INVOCATION, got {pdu:?}"
            )));
        };
        let result = check_bind_invocation(ServiceType::Rcf, &self.cfg, &inv);
        self.state.on_bind_invocation(result.is_ok())?;
        let ret = RcfPdu::Common(CommonPdu::BindReturn(BindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            responder_identifier: self.cfg.local_id.clone(),
            result,
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))?;
        match result {
            Ok(_) => Ok(inv),
            Err(Diagnostic::AccessDenied) => {
                Err(SleError::auth_failed("BIND credentials rejected"))
            }
            Err(diag) => Err(SleError::Rejected {
                operation: "RCF BIND",
                diagnostic: format!("{diag:?}"),
            }),
        }
    }

    /// Receives the next RCF PDU from the user.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or I/O error.
    pub fn recv_pdu(&mut self) -> Result<RcfPdu, SleError> {
        RcfPdu::decode(self.transport.recv_pdu_bytes()?)
    }

    /// Accepts an `RCF-START` invocation and activates `requested_gvcid` filtering.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_start(&mut self, inv: &RcfStartInvocation) -> Result<(), SleError> {
        self.state.on_start_invocation(true)?;
        self.active_gvcid = Some(inv.requested_gvcid);
        let ret = RcfPdu::StartReturn(RcfStartReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a transfer frame only if it matches the active [`GlobalVcId`] filter.
    ///
    /// Returns `Ok(true)` if delivered or `Ok(false)` if filtered out.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn send_frame(&mut self, frame: &[u8], quality: FrameQuality) -> Result<bool, SleError> {
        self.state.on_transfer_data()?;
        if let Some(gvcid) = self.active_gvcid {
            if !gvcid.matches_frame(frame) {
                return Ok(false);
            }
        }
        let pdu = RcfPdu::TransferData(RcfTransferDataInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            earth_receive_time: CdsTime::now(),
            antenna_id: self.antenna_id.clone(),
            data_link_continuity: -1,
            delivered_frame_quality: quality,
            private_annotation: None,
            data: frame.to_vec(),
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        Ok(true)
    }

    /// Accepts an `RCF-STOP` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn accept_stop(&mut self, inv: &RcfStopInvocation) -> Result<(), SleError> {
        self.state.on_stop_invocation()?;
        self.active_gvcid = None;
        let ret = RcfPdu::StopReturn(RcfStopReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Accepts an `UNBIND` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_unbind(&mut self) -> Result<(), SleError> {
        self.state.on_unbind_invocation()?;
        let ret = RcfPdu::Common(CommonPdu::UnbindReturn(UnbindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            result: Ok(()),
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }
}

/// Synchronous ROCF service-user session (`CCSDS 911.5-B-3`).
#[derive(Debug)]
pub struct RocfUserSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: RocfUserState,
    next_invoke_id: u16,
}

impl RocfUserSession {
    /// Connects to an ROCF provider and sends the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP connection or TML handshake fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::connect(addr, &cfg.tml)?;
        transport.send_context(&cfg.tml)?;
        Ok(Self {
            transport,
            cfg,
            state: RocfUserState::new(),
            next_invoke_id: 1,
        })
    }

    fn alloc_invoke_id(&mut self) -> u16 {
        let id = self.next_invoke_id;
        self.next_invoke_id = self.next_invoke_id.wrapping_add(1).max(1);
        id
    }

    /// Performs the `BIND` handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if bind is rejected or aborted.
    pub fn bind(&mut self) -> Result<u16, SleError> {
        let pdu = RocfPdu::Common(CommonPdu::BindInvocation(BindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            initiator_identifier: self.cfg.local_id.clone(),
            responder_port_identifier: self.cfg.responder_port_id.clone(),
            service_type: ServiceType::Rocf,
            version_number: self.cfg.version,
            service_instance_identifier: self.cfg.service_instance_id.clone(),
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RocfPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RocfPdu::Common(CommonPdu::BindReturn(ret)) => match ret.result {
                Ok(ver) => {
                    self.state.on_bind_return(true)?;
                    Ok(ver)
                }
                Err(diag) => {
                    let _ = self.state.on_bind_return(false);
                    Err(rejected_err("ROCF BIND", diag))
                }
            },
            RocfPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(peer_abort_err(a))
            }
            other => Err(unexpected_pdu_err("BIND-RETURN", &other)),
        }
    }

    /// Sends `ROCF-START` with the requested channel, control word, TC VCID, and update filters.
    ///
    /// # Errors
    ///
    /// Returns an error if start is rejected or state transition is invalid.
    pub fn start(
        &mut self,
        gvcid: GlobalVcId,
        control_word_type: RocfControlWordType,
        tc_vcid: Option<u8>,
        update_mode: RocfUpdateMode,
    ) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = RocfPdu::StartInvocation(RocfStartInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
            start_time: None,
            stop_time: None,
            requested_gvcid: gvcid,
            control_word_type,
            tc_vcid,
            update_mode,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RocfPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RocfPdu::StartReturn(ret) => match ret.result {
                Ok(()) => self.state.on_start_return(true),
                Err(diag) => {
                    let _ = self.state.on_start_return(false);
                    Err(rejected_err("ROCF START", diag))
                }
            },
            RocfPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(peer_abort_err(a))
            }
            other => Err(unexpected_pdu_err("ROCF-START-RETURN", &other)),
        }
    }

    /// Receives the next ROCF PDU and validates state transitions.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, abort, or illegal state transition.
    pub fn recv_pdu(&mut self) -> Result<RocfPdu, SleError> {
        let pdu = RocfPdu::decode(self.transport.recv_pdu_bytes()?)?;
        match &pdu {
            RocfPdu::TransferData(_) => self.state.on_transfer_data()?,
            RocfPdu::Common(CommonPdu::PeerAbort(_)) => self.state.on_peer_abort(),
            _ => {}
        }
        Ok(pdu)
    }

    /// Sends `ROCF-STOP` and drains in-flight `TransferData` PDUs until `STOP-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if stop fails or is rejected.
    pub fn stop(&mut self) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = RocfPdu::StopInvocation(RocfStopInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        loop {
            match self.recv_pdu()? {
                RocfPdu::StopReturn(ret) => {
                    return match ret.result {
                        Ok(()) => self.state.on_stop_return(true),
                        Err(diag) => Err(rejected_err("ROCF STOP", diag)),
                    };
                }
                RocfPdu::TransferData(_) | RocfPdu::StatusReport(_) => {}
                RocfPdu::Common(CommonPdu::PeerAbort(a)) => return Err(peer_abort_err(a)),
                other => return Err(unexpected_pdu_err("ROCF-STOP-RETURN", &other)),
            }
        }
    }

    /// Sends `UNBIND` and waits for `UNBIND-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if unbind fails.
    pub fn unbind(&mut self) -> Result<(), SleError> {
        let pdu = RocfPdu::Common(CommonPdu::UnbindInvocation(UnbindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            unbind_reason: UnbindReason::End,
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match RocfPdu::decode(self.transport.recv_pdu_bytes()?)? {
            RocfPdu::Common(CommonPdu::UnbindReturn(ret)) => {
                self.state.on_unbind_return()?;
                ret.result.map_err(|diag| rejected_err("ROCF UNBIND", diag))
            }
            RocfPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(peer_abort_err(a))
            }
            other => Err(unexpected_pdu_err("UNBIND-RETURN", &other)),
        }
    }
}

/// Synchronous ROCF service-provider session with `GlobalVcId`,
/// [`RocfControlWordType`], `tc_vcid`, and [`RocfUpdateMode::ChangeBased`] filtering.
#[derive(Debug)]
pub struct RocfProviderSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: RocfProviderState,
    antenna_id: String,
}

impl RocfProviderSession {
    /// Accepts a TCP stream and validates the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if socket setup or TML validation fails.
    pub fn accept(
        stream: TcpStream,
        cfg: SessionConfig,
        antenna_id: impl Into<String>,
    ) -> Result<Self, SleError> {
        let mut transport = SleTransport::new(stream, &cfg.tml)?;
        let _ctx = transport.recv_context()?;
        Ok(Self {
            transport,
            cfg,
            state: RocfProviderState::new(),
            antenna_id: antenna_id.into(),
        })
    }

    /// Receives and answers a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns an error if bind or authentication fails.
    pub fn accept_bind(&mut self) -> Result<BindInvocation, SleError> {
        let pdu = RocfPdu::decode(self.transport.recv_pdu_bytes()?)?;
        let RocfPdu::Common(CommonPdu::BindInvocation(inv)) = pdu else {
            return Err(unexpected_pdu_err("BIND-INVOCATION", &pdu));
        };
        let result = check_bind_invocation(ServiceType::Rocf, &self.cfg, &inv);
        self.state.on_bind_invocation(result.is_ok())?;
        let ret = RocfPdu::Common(CommonPdu::BindReturn(BindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            responder_identifier: self.cfg.local_id.clone(),
            result,
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))?;
        match result {
            Ok(_) => Ok(inv),
            Err(Diagnostic::AccessDenied) => {
                Err(SleError::auth_failed("BIND credentials rejected"))
            }
            Err(diag) => Err(rejected_err("ROCF BIND", diag)),
        }
    }

    /// Receives the next ROCF PDU from the user.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or I/O error.
    pub fn recv_pdu(&mut self) -> Result<RocfPdu, SleError> {
        RocfPdu::decode(self.transport.recv_pdu_bytes()?)
    }

    /// Accepts an `ROCF-START` invocation and activates its filtering parameters.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready`, `tc_vcid` is invalid, or sending fails.
    pub fn accept_start(&mut self, inv: &RocfStartInvocation) -> Result<(), SleError> {
        self.state.start_with_filter(inv)?;
        let ret = RocfPdu::StartReturn(RocfStartReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a 4-byte OCF extracted from `frame` if it passes the active ROCF filter.
    ///
    /// Returns `Ok(true)` if delivered or `Ok(false)` if filtered out or deduplicated
    /// in [`RocfUpdateMode::ChangeBased`] mode.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn send_ocf(&mut self, frame: &[u8], ocf: [u8; OCF_LEN]) -> Result<bool, SleError> {
        if !self.state.should_deliver(frame, ocf)? {
            return Ok(false);
        }
        let creds = make_creds(self.cfg.auth.as_ref());
        let antenna_id = &self.antenna_id;
        let now = CdsTime::now();
        self.transport.send_pdu_with(|enc| {
            encode_transfer_data_parts(enc, &creds, now, antenna_id, -1, None, ocf)
        })?;
        Ok(true)
    }

    /// Accepts an `ROCF-STOP` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn accept_stop(&mut self, inv: &RocfStopInvocation) -> Result<(), SleError> {
        self.state.on_stop_invocation()?;
        let ret = RocfPdu::StopReturn(RocfStopReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Accepts an `UNBIND` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_unbind(&mut self) -> Result<(), SleError> {
        self.state.on_unbind_invocation()?;
        let ret = RocfPdu::Common(CommonPdu::UnbindReturn(UnbindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            result: Ok(()),
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a `PEER-ABORT` PDU and resets state to `Unbound`.
    ///
    /// # Errors
    ///
    /// Returns an error if sending fails.
    pub fn send_peer_abort(&mut self, diagnostic: PeerAbortDiagnostic) -> Result<(), SleError> {
        self.state.on_peer_abort();
        let pdu = RocfPdu::Common(CommonPdu::PeerAbort(PeerAbort { diagnostic }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))
    }
}

/// Synchronous F-CLTU service-user session.
#[derive(Debug)]
pub struct CltuUserSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: CltuUserState,
    next_invoke_id: u16,
    next_cltu_id: u32,
}

impl CltuUserSession {
    /// Connects to an F-CLTU provider and sends the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP connection or TML handshake fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::connect(addr, &cfg.tml)?;
        transport.send_context(&cfg.tml)?;
        Ok(Self {
            transport,
            cfg,
            state: CltuUserState::new(),
            next_invoke_id: 1,
            next_cltu_id: 1,
        })
    }

    fn alloc_invoke_id(&mut self) -> u16 {
        let id = self.next_invoke_id;
        self.next_invoke_id = self.next_invoke_id.wrapping_add(1).max(1);
        id
    }

    /// Performs the `BIND` handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if bind is rejected or aborted.
    pub fn bind(&mut self) -> Result<u16, SleError> {
        let pdu = CltuPdu::Common(CommonPdu::BindInvocation(BindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            initiator_identifier: self.cfg.local_id.clone(),
            responder_port_identifier: self.cfg.responder_port_id.clone(),
            service_type: ServiceType::Fcltu,
            version_number: self.cfg.version,
            service_instance_identifier: self.cfg.service_instance_id.clone(),
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match CltuPdu::decode(self.transport.recv_pdu_bytes()?)? {
            CltuPdu::Common(CommonPdu::BindReturn(ret)) => match ret.result {
                Ok(ver) => {
                    self.state.on_bind_return(true)?;
                    Ok(ver)
                }
                Err(diag) => Err(SleError::Rejected {
                    operation: "F-CLTU BIND",
                    diagnostic: format!("{diag:?}"),
                }),
            },
            CltuPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(SleError::PeerAbort {
                    diagnostic: format!("{:?}", a.diagnostic),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected BIND-RETURN, got {other:?}"
            ))),
        }
    }

    /// Sends `CLTU-START` with `first_cltu_id` and waits for `CLTU-START-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if start is rejected or state transition is invalid.
    pub fn start(&mut self, first_cltu_id: u32) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        self.next_cltu_id = first_cltu_id;
        let pdu = CltuPdu::StartInvocation(CltuStartInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
            first_cltu_identification: first_cltu_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match CltuPdu::decode(self.transport.recv_pdu_bytes()?)? {
            CltuPdu::StartReturn(ret) => match ret.result {
                Ok(_) => self.state.on_start_return(true),
                Err(diag) => Err(SleError::Rejected {
                    operation: "F-CLTU START",
                    diagnostic: format!("{diag:?}"),
                }),
            },
            other => Err(SleError::invalid_ber(format!(
                "expected CLTU-START-RETURN, got {other:?}"
            ))),
        }
    }

    /// Transfers a single CLTU and waits for `CLTU-TRANSFER-DATA-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active`, rejected, or I/O fails.
    pub fn transfer_cltu(&mut self, cltu_data: &[u8]) -> Result<CltuTransferDataReturn, SleError> {
        self.state.on_transfer_data()?;
        let invoke_id = self.alloc_invoke_id();
        let cltu_id = self.next_cltu_id;
        let pdu = CltuPdu::TransferData(CltuTransferDataInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
            cltu_identification: cltu_id,
            earliest_transmission_time: None,
            latest_transmission_time: None,
            delay_time: 0,
            sldu_radiation_notification: true,
            cltu_data: cltu_data.to_vec(),
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        loop {
            match CltuPdu::decode(self.transport.recv_pdu_bytes()?)? {
                CltuPdu::TransferDataReturn(ret) => {
                    if let Err(diag) = ret.result {
                        return Err(rejected_err("F-CLTU TRANSFER-DATA", diag));
                    }
                    self.next_cltu_id = ret.cltu_identification;
                    return Ok(ret);
                }
                CltuPdu::AsyncNotify(_) | CltuPdu::StatusReport(_) => {}
                other => return Err(unexpected_pdu_err("CLTU-TRANSFER-DATA-RETURN", &other)),
            }
        }
    }

    /// Sends `CLTU-STOP` and waits for `CLTU-STOP-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if stop fails.
    pub fn stop(&mut self) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = CltuPdu::StopInvocation(CltuStopInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match CltuPdu::decode(self.transport.recv_pdu_bytes()?)? {
            CltuPdu::StopReturn(ret) => match ret.result {
                Ok(()) => self.state.on_stop_return(true),
                Err(diag) => Err(SleError::Rejected {
                    operation: "F-CLTU STOP",
                    diagnostic: format!("{diag:?}"),
                }),
            },
            other => Err(SleError::invalid_ber(format!(
                "expected CLTU-STOP-RETURN, got {other:?}"
            ))),
        }
    }

    /// Sends `UNBIND` and waits for `UNBIND-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if unbind fails.
    pub fn unbind(&mut self) -> Result<(), SleError> {
        let pdu = CltuPdu::Common(CommonPdu::UnbindInvocation(UnbindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            unbind_reason: UnbindReason::End,
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match CltuPdu::decode(self.transport.recv_pdu_bytes()?)? {
            CltuPdu::Common(CommonPdu::UnbindReturn(ret)) => {
                self.state.on_unbind_return()?;
                ret.result.map_err(|diag| SleError::Rejected {
                    operation: "F-CLTU UNBIND",
                    diagnostic: format!("{diag:?}"),
                })
            }
            other => Err(SleError::invalid_ber(format!(
                "expected UNBIND-RETURN, got {other:?}"
            ))),
        }
    }
}

/// Synchronous F-CLTU service-provider session.
#[derive(Debug)]
pub struct CltuProviderSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: CltuProviderState,
    buffer_available: u64,
}

impl CltuProviderSession {
    /// Accepts an incoming TCP stream and validates the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if socket setup or TML validation fails.
    pub fn accept(stream: TcpStream, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::new(stream, &cfg.tml)?;
        let _ctx = transport.recv_context()?;
        Ok(Self {
            transport,
            cfg,
            state: CltuProviderState::new(),
            buffer_available: 65_536,
        })
    }

    /// Receives and answers a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns an error if bind or ISP-1 authentication fails.
    pub fn accept_bind(&mut self) -> Result<BindInvocation, SleError> {
        let pdu = CltuPdu::decode(self.transport.recv_pdu_bytes()?)?;
        let CltuPdu::Common(CommonPdu::BindInvocation(inv)) = pdu else {
            return Err(SleError::invalid_ber(format!(
                "expected BIND-INVOCATION, got {pdu:?}"
            )));
        };
        let result = check_bind_invocation(ServiceType::Fcltu, &self.cfg, &inv);
        self.state.on_bind_invocation(result.is_ok())?;
        let ret = CltuPdu::Common(CommonPdu::BindReturn(BindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            responder_identifier: self.cfg.local_id.clone(),
            result,
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))?;
        match result {
            Ok(_) => Ok(inv),
            Err(Diagnostic::AccessDenied) => {
                Err(SleError::auth_failed("BIND credentials rejected"))
            }
            Err(diag) => Err(SleError::Rejected {
                operation: "F-CLTU BIND",
                diagnostic: format!("{diag:?}"),
            }),
        }
    }

    /// Receives the next F-CLTU PDU from the user.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or I/O error.
    pub fn recv_pdu(&mut self) -> Result<CltuPdu, SleError> {
        CltuPdu::decode(self.transport.recv_pdu_bytes()?)
    }

    /// Accepts a `CLTU-START` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_start(&mut self, inv: &CltuStartInvocation) -> Result<(), SleError> {
        self.state.on_start_invocation(true)?;
        let ret = CltuPdu::StartReturn(CltuStartReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok((CdsTime::now(), None)),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Acknowledges a `CLTU-TRANSFER-DATA` invocation.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn ack_transfer(&mut self, inv: &CltuTransferDataInvocation) -> Result<(), SleError> {
        self.state.on_transfer_data()?;
        let ret = CltuPdu::TransferDataReturn(CltuTransferDataReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            cltu_identification: inv.cltu_identification.saturating_add(1),
            cltu_buffer_available: self.buffer_available,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Accepts a `CLTU-STOP` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn accept_stop(&mut self, inv: &CltuStopInvocation) -> Result<(), SleError> {
        self.state.on_stop_invocation()?;
        let ret = CltuPdu::StopReturn(CltuStopReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Accepts an `UNBIND` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_unbind(&mut self) -> Result<(), SleError> {
        self.state.on_unbind_invocation()?;
        let ret = CltuPdu::Common(CommonPdu::UnbindReturn(UnbindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            result: Ok(()),
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }
}

/// Synchronous FSP service-user session (`CCSDS 912.3-B-3`).
#[derive(Debug)]
pub struct FspUserSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: FspUserState,
    next_invoke_id: u16,
    next_packet_id: u32,
}

impl FspUserSession {
    /// Connects to an FSP provider and sends the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP connection or TML handshake fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::connect(addr, &cfg.tml)?;
        transport.send_context(&cfg.tml)?;
        Ok(Self {
            transport,
            cfg,
            state: FspUserState::new(),
            next_invoke_id: 1,
            next_packet_id: 1,
        })
    }

    fn alloc_invoke_id(&mut self) -> u16 {
        let id = self.next_invoke_id;
        self.next_invoke_id = self.next_invoke_id.wrapping_add(1).max(1);
        id
    }

    /// Performs the `BIND` handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if bind is rejected or aborted.
    pub fn bind(&mut self) -> Result<u16, SleError> {
        let pdu = FspPdu::Common(CommonPdu::BindInvocation(BindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            initiator_identifier: self.cfg.local_id.clone(),
            responder_port_identifier: self.cfg.responder_port_id.clone(),
            service_type: ServiceType::Fsp,
            version_number: self.cfg.version,
            service_instance_identifier: self.cfg.service_instance_id.clone(),
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match FspPdu::decode(self.transport.recv_pdu_bytes()?)? {
            FspPdu::Common(CommonPdu::BindReturn(ret)) => match ret.result {
                Ok(ver) => {
                    self.state.on_bind_return(true)?;
                    Ok(ver)
                }
                Err(diag) => {
                    let _ = self.state.on_bind_return(false);
                    Err(rejected_err("FSP BIND", diag))
                }
            },
            FspPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(peer_abort_err(a))
            }
            other => Err(unexpected_pdu_err("BIND-RETURN", &other)),
        }
    }

    /// Sends `FSP-START` with `first_packet_id` and waits for `FSP-START-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if start is rejected or state transition is invalid.
    pub fn start(&mut self, first_packet_id: u32) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        self.next_packet_id = first_packet_id;
        let pdu = FspPdu::StartInvocation(FspStartInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
            first_packet_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match FspPdu::decode(self.transport.recv_pdu_bytes()?)? {
            FspPdu::StartReturn(ret) => match ret.result {
                Ok(_) => self.state.on_start_return(true),
                Err(diag) => {
                    let _ = self.state.on_start_return(false);
                    Err(rejected_err("FSP START", diag))
                }
            },
            FspPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(peer_abort_err(a))
            }
            other => Err(unexpected_pdu_err("FSP-START-RETURN", &other)),
        }
    }

    /// Validates and transfers a single CCSDS Space Packet, waiting for
    /// `FSP-TRANSFER-DATA-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active`, `packet_data` fails Space Packet length
    /// validation, `map_id` exceeds `63`, the provider rejects the transfer, or I/O fails.
    pub fn transfer_packet(
        &mut self,
        packet_data: &[u8],
        transmission_mode: FspTransmissionMode,
        map_id: Option<u8>,
        blocking_usage: bool,
    ) -> Result<FspTransferDataReturn, SleError> {
        self.state.on_transfer_data(packet_data)?;
        validate_map_id(map_id)?;
        let invoke_id = self.alloc_invoke_id();
        let packet_id = self.next_packet_id;
        let creds = make_creds(self.cfg.auth.as_ref());
        self.transport.send_pdu_with(|enc| {
            encode_fsp_transfer_data_parts(
                enc,
                &TransferDataParts {
                    invoker_credentials: &creds,
                    invoke_id,
                    packet_id,
                    earliest_transmission_time: None,
                    latest_transmission_time: None,
                    delay_time: 0,
                    transmission_mode,
                    map_id,
                    blocking_usage,
                    packet_data,
                },
            )
        })?;
        loop {
            match FspPdu::decode(self.transport.recv_pdu_bytes()?)? {
                FspPdu::TransferDataReturn(ret) => {
                    self.state.on_transfer_data_return()?;
                    if let Err(diag) = ret.result {
                        return Err(rejected_err("FSP TRANSFER-DATA", diag));
                    }
                    self.next_packet_id = ret.packet_id;
                    return Ok(ret);
                }
                FspPdu::AsyncNotify(_) | FspPdu::StatusReport(_) => {}
                FspPdu::Common(CommonPdu::PeerAbort(a)) => {
                    self.state.on_peer_abort();
                    return Err(peer_abort_err(a));
                }
                other => return Err(unexpected_pdu_err("FSP-TRANSFER-DATA-RETURN", &other)),
            }
        }
    }

    /// Receives the next FSP PDU from the provider.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or I/O error.
    pub fn recv_pdu(&mut self) -> Result<FspPdu, SleError> {
        let pdu = FspPdu::decode(self.transport.recv_pdu_bytes()?)?;
        if matches!(pdu, FspPdu::Common(CommonPdu::PeerAbort(_))) {
            self.state.on_peer_abort();
        }
        Ok(pdu)
    }

    /// Sends `FSP-STOP` and waits for `FSP-STOP-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if stop fails or is rejected.
    pub fn stop(&mut self) -> Result<(), SleError> {
        let invoke_id = self.alloc_invoke_id();
        let pdu = FspPdu::StopInvocation(FspStopInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        loop {
            match FspPdu::decode(self.transport.recv_pdu_bytes()?)? {
                FspPdu::StopReturn(ret) => {
                    return match ret.result {
                        Ok(()) => self.state.on_stop_return(true),
                        Err(diag) => Err(rejected_err("FSP STOP", diag)),
                    };
                }
                FspPdu::AsyncNotify(_) | FspPdu::StatusReport(_) => {}
                FspPdu::Common(CommonPdu::PeerAbort(a)) => {
                    self.state.on_peer_abort();
                    return Err(peer_abort_err(a));
                }
                other => return Err(unexpected_pdu_err("FSP-STOP-RETURN", &other)),
            }
        }
    }

    /// Sends `UNBIND` and waits for `UNBIND-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if unbind fails.
    pub fn unbind(&mut self) -> Result<(), SleError> {
        let pdu = FspPdu::Common(CommonPdu::UnbindInvocation(UnbindInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            unbind_reason: UnbindReason::End,
        }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))?;
        match FspPdu::decode(self.transport.recv_pdu_bytes()?)? {
            FspPdu::Common(CommonPdu::UnbindReturn(ret)) => {
                self.state.on_unbind_return()?;
                ret.result.map_err(|diag| rejected_err("FSP UNBIND", diag))
            }
            FspPdu::Common(CommonPdu::PeerAbort(a)) => {
                self.state.on_peer_abort();
                Err(peer_abort_err(a))
            }
            other => Err(unexpected_pdu_err("UNBIND-RETURN", &other)),
        }
    }
}

/// Synchronous FSP service-provider session (`CCSDS 912.3-B-3`).
#[derive(Debug)]
pub struct FspProviderSession {
    transport: SleTransport,
    cfg: SessionConfig,
    state: FspProviderState,
    buffer_available: u64,
}

impl FspProviderSession {
    /// Accepts an incoming TCP stream and validates the TML Context Message.
    ///
    /// # Errors
    ///
    /// Returns an error if socket setup or TML validation fails.
    pub fn accept(stream: TcpStream, cfg: SessionConfig) -> Result<Self, SleError> {
        let mut transport = SleTransport::new(stream, &cfg.tml)?;
        let _ctx = transport.recv_context()?;
        Ok(Self {
            transport,
            cfg,
            state: FspProviderState::new(),
            buffer_available: 65_536,
        })
    }

    /// Receives and answers a `BIND` invocation.
    ///
    /// # Errors
    ///
    /// Returns an error if bind or ISP-1 authentication fails.
    pub fn accept_bind(&mut self) -> Result<BindInvocation, SleError> {
        let pdu = FspPdu::decode(self.transport.recv_pdu_bytes()?)?;
        let FspPdu::Common(CommonPdu::BindInvocation(inv)) = pdu else {
            return Err(unexpected_pdu_err("BIND-INVOCATION", &pdu));
        };
        let result = check_bind_invocation(ServiceType::Fsp, &self.cfg, &inv);
        self.state.on_bind_invocation(result.is_ok())?;
        let ret = FspPdu::Common(CommonPdu::BindReturn(BindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            responder_identifier: self.cfg.local_id.clone(),
            result,
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))?;
        match result {
            Ok(_) => Ok(inv),
            Err(Diagnostic::AccessDenied) => {
                Err(SleError::auth_failed("BIND credentials rejected"))
            }
            Err(diag) => Err(rejected_err("FSP BIND", diag)),
        }
    }

    /// Receives the next FSP PDU from the user.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, decode failure, or I/O error.
    pub fn recv_pdu(&mut self) -> Result<FspPdu, SleError> {
        FspPdu::decode(self.transport.recv_pdu_bytes()?)
    }

    /// Accepts an `FSP-START` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_start(&mut self, inv: &FspStartInvocation) -> Result<(), SleError> {
        self.state.on_start_invocation(true)?;
        let ret = FspPdu::StartReturn(FspStartReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok((CdsTime::now(), None)),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Validates Space Packet framing and sends a positive `FSP-TRANSFER-DATA-RETURN`.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active`, `inv.packet_data` is malformed, or sending fails.
    pub fn ack_transfer(&mut self, inv: &FspTransferDataInvocation) -> Result<(), SleError> {
        self.state.on_transfer_data(&inv.packet_data)?;
        let ret = FspPdu::TransferDataReturn(FspTransferDataReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            packet_id: inv.packet_id.saturating_add(1),
            packet_buffer_available: self.buffer_available,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a negative `FSP-TRANSFER-DATA-RETURN` with the given diagnostic.
    ///
    /// # Errors
    ///
    /// Returns an error if sending fails.
    pub fn reject_transfer(
        &mut self,
        inv: &FspTransferDataInvocation,
        diagnostic: Diagnostic,
    ) -> Result<(), SleError> {
        let ret = FspPdu::TransferDataReturn(FspTransferDataReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            packet_id: inv.packet_id,
            packet_buffer_available: self.buffer_available,
            result: Err(diagnostic),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends an `FSP-ASYNC-NOTIFY` invocation to the user.
    ///
    /// # Errors
    ///
    /// Returns an error if sending fails.
    pub fn send_async_notify(
        &mut self,
        notification: FspNotification,
        packet_last_processed: Option<u32>,
        packet_last_ok: Option<u32>,
        production_status: FspProductionStatus,
    ) -> Result<(), SleError> {
        let pdu = FspPdu::AsyncNotify(FspAsyncNotifyInvocation {
            invoker_credentials: make_creds(self.cfg.auth.as_ref()),
            notification,
            packet_last_processed,
            packet_last_ok,
            production_status,
        });
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))
    }

    /// Accepts an `FSP-STOP` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Active` or sending fails.
    pub fn accept_stop(&mut self, inv: &FspStopInvocation) -> Result<(), SleError> {
        self.state.on_stop_invocation()?;
        let ret = FspPdu::StopReturn(FspStopReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            invoke_id: inv.invoke_id,
            result: Ok(()),
        });
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Accepts an `UNBIND` invocation and sends a positive return.
    ///
    /// # Errors
    ///
    /// Returns an error if not `Ready` or sending fails.
    pub fn accept_unbind(&mut self) -> Result<(), SleError> {
        self.state.on_unbind_invocation()?;
        let ret = FspPdu::Common(CommonPdu::UnbindReturn(UnbindReturn {
            performer_credentials: make_creds(self.cfg.auth.as_ref()),
            result: Ok(()),
        }));
        self.transport.send_pdu_with(|enc| ret.encode_into(enc))
    }

    /// Sends a `PEER-ABORT` PDU and resets state to `Unbound`.
    ///
    /// # Errors
    ///
    /// Returns an error if sending fails.
    pub fn send_peer_abort(&mut self, diagnostic: PeerAbortDiagnostic) -> Result<(), SleError> {
        self.state.on_peer_abort();
        let pdu = FspPdu::Common(CommonPdu::PeerAbort(PeerAbort { diagnostic }));
        self.transport.send_pdu_with(|enc| pdu.encode_into(enc))
    }
}

/// Builds a default [`SessionConfig`] with standard SLE version 5 and optional auth.
#[must_use]
pub fn default_session_config(
    local_id: impl Into<String>,
    service_instance_id: ServiceInstanceId,
    auth: Option<AuthConfig>,
) -> SessionConfig {
    SessionConfig {
        local_id: local_id.into(),
        responder_port_id: "PORT1".to_owned(),
        service_instance_id,
        version: DEFAULT_SERVICE_VERSION,
        auth,
        tml: TmlConfig::default(),
    }
}
