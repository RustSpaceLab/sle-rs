//! Real loopback TCP integration tests for RAF, RCF, ROCF, F-CLTU, FSP, ISP-1 auth,
//! and malformed BER/TML hardening.

use std::io::{Cursor, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use sle_core::ber::{decode_i64_bytes, decode_u64_bytes};
use sle_core::{
    AuthConfig, BerDecoder, CLTU_TAIL_SEQUENCE, CltuPdu, CltuProviderSession, CltuUserSession,
    CommonPdu, Diagnostic, FrameQuality, FspNotification, FspPdu, FspProductionStatus,
    FspProviderSession, FspTransmissionMode, FspUserSession, GlobalVcId, MAX_BER_DEPTH,
    MAX_TML_PAYLOAD_LEN, RafPdu, RafProviderSession, RafRequestedFrameQuality, RafUserSession,
    RcfPdu, RcfProviderSession, RcfUserSession, RocfControlWordType, RocfPdu, RocfProviderSession,
    RocfUpdateMode, RocfUserSession, ServiceInstanceId, ServiceType, SleError,
    TML_CONTEXT_PAYLOAD_LEN, TML_HEADER_LEN, TmlContext, TmlMessageKind, decode_header,
    default_session_config, read_message, validate_cltu_framing, validate_space_packet_framing,
};

fn tm_frame(scid: u16, vcid: u8, seq: u8) -> Vec<u8> {
    let b0 = ((scid >> 4) & 0x3F) as u8;
    let b1 = (((scid & 0x0F) as u8) << 4) | ((vcid & 0x07) << 1);
    vec![b0, b1, seq, seq, 0x00, 0x00, 0xCA, 0xFE, seq]
}

#[test]
fn raf_loopback_streams_tm_frames_with_isp1_sha256() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.raf=onlc1")?;
    let auth = AuthConfig::sha256("gs-operator", "orbit-secret-2026");

    let provider_siid = siid.clone();
    let provider_auth = auth.clone();
    let frames_to_send = vec![
        (tm_frame(42, 0, 1), FrameQuality::Good),
        (tm_frame(42, 1, 2), FrameQuality::Erred),
        (tm_frame(42, 0, 3), FrameQuality::Good),
    ];
    let provider_frames = frames_to_send.clone();

    let server = thread::spawn(move || -> Result<usize, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("SLE-PROVIDER", provider_siid, Some(provider_auth));
        let mut session = RafProviderSession::accept(stream, cfg, "DSS-14")?;
        let _bind = session.accept_bind()?;
        let RafPdu::StartInvocation(start) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RAF-START"));
        };
        session.accept_start(&start)?;

        let mut sent = 0_usize;
        for (frame, quality) in &provider_frames {
            if session.send_frame(frame, *quality)? {
                sent += 1;
            }
        }
        let RafPdu::StopInvocation(stop) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RAF-STOP"));
        };
        session.accept_stop(&stop)?;
        let RafPdu::Common(CommonPdu::UnbindInvocation(_)) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected UNBIND"));
        };
        session.accept_unbind()?;
        Ok(sent)
    });

    let cfg = default_session_config("SLE-USER", siid, Some(auth));
    let mut user = RafUserSession::connect(addr, cfg)?;
    let version = user.bind()?;
    assert_eq!(version, 5);
    user.start(RafRequestedFrameQuality::GoodFramesOnly)?;

    let mut received = Vec::new();
    for _ in 0..2 {
        let RafPdu::TransferData(td) = user.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RAF-TRANSFER-DATA"));
        };
        assert_eq!(td.delivered_frame_quality, FrameQuality::Good);
        received.push(td.data);
    }

    user.stop()?;
    user.unbind()?;

    let sent_count = server
        .join()
        .map_err(|_| SleError::invalid_tml("provider thread panicked"))??;
    assert_eq!(sent_count, 2);
    assert_eq!(received.len(), 2);
    assert_eq!(received[0], frames_to_send[0].0);
    assert_eq!(received[1], frames_to_send[2].0);
    Ok(())
}

#[test]
fn rcf_loopback_filters_by_gvcid() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.rcf=onlc1")?;
    let auth = AuthConfig::sha256("rcf-user", "rcf-pass");
    let target_gvcid = GlobalVcId::new(42, 0, Some(3))?;

    let all_frames = vec![
        tm_frame(42, 1, 10),
        tm_frame(42, 3, 11),
        tm_frame(99, 3, 12),
        tm_frame(42, 3, 13),
    ];
    let provider_frames = all_frames.clone();
    let provider_siid = siid.clone();
    let provider_auth = auth.clone();

    let server = thread::spawn(move || -> Result<usize, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("RCF-PROVIDER", provider_siid, Some(provider_auth));
        let mut session = RcfProviderSession::accept(stream, cfg, "MAL-01")?;
        let _bind = session.accept_bind()?;
        let RcfPdu::StartInvocation(start) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RCF-START"));
        };
        session.accept_start(&start)?;
        let mut sent = 0_usize;
        for frame in &provider_frames {
            if session.send_frame(frame, FrameQuality::Good)? {
                sent += 1;
            }
        }
        let RcfPdu::StopInvocation(stop) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RCF-STOP"));
        };
        session.accept_stop(&stop)?;
        let RcfPdu::Common(CommonPdu::UnbindInvocation(_)) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected UNBIND"));
        };
        session.accept_unbind()?;
        Ok(sent)
    });

    let cfg = default_session_config("RCF-USER", siid, Some(auth));
    let mut user = RcfUserSession::connect(addr, cfg)?;
    let _ = user.bind()?;
    user.start(target_gvcid)?;

    let mut received = Vec::new();
    for _ in 0..2 {
        let RcfPdu::TransferData(td) = user.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RCF-TRANSFER-DATA"));
        };
        assert!(target_gvcid.matches_frame(&td.data));
        received.push(td.data);
    }

    user.stop()?;
    user.unbind()?;

    let sent = server
        .join()
        .map_err(|_| SleError::invalid_tml("provider thread panicked"))??;
    assert_eq!(sent, 2);
    assert_eq!(received[0], all_frames[1]);
    assert_eq!(received[1], all_frames[3]);
    Ok(())
}

#[test]
fn fcltu_loopback_radiates_ccsds_cltu() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.cltu=cltu1")?;
    let auth = AuthConfig::sha1("tc-op", "uplink-key");

    let mut cltu = vec![0xEB, 0x90, 0x20, 0x2A, 0x00, 0x07, 0x00, 0xDE, 0xAD, 0x00];
    cltu.extend_from_slice(&CLTU_TAIL_SEQUENCE);
    validate_cltu_framing(&cltu)?;

    let provider_siid = siid.clone();
    let provider_auth = auth.clone();
    let server = thread::spawn(move || -> Result<Vec<u8>, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("CLTU-PROVIDER", provider_siid, Some(provider_auth));
        let mut session = CltuProviderSession::accept(stream, cfg)?;
        let _bind = session.accept_bind()?;
        let CltuPdu::StartInvocation(start) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected CLTU-START"));
        };
        session.accept_start(&start)?;
        let CltuPdu::TransferData(td) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected CLTU-TRANSFER-DATA"));
        };
        validate_cltu_framing(&td.cltu_data)?;
        session.ack_transfer(&td)?;
        let CltuPdu::StopInvocation(stop) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected CLTU-STOP"));
        };
        session.accept_stop(&stop)?;
        let CltuPdu::Common(CommonPdu::UnbindInvocation(_)) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected UNBIND"));
        };
        session.accept_unbind()?;
        Ok(td.cltu_data)
    });

    let cfg = default_session_config("CLTU-USER", siid, Some(auth));
    let mut user = CltuUserSession::connect(addr, cfg)?;
    let _ = user.bind()?;
    user.start(1)?;
    let ack = user.transfer_cltu(&cltu)?;
    assert_eq!(ack.cltu_identification, 2);
    user.stop()?;
    user.unbind()?;

    let radiated = server
        .join()
        .map_err(|_| SleError::invalid_tml("provider thread panicked"))??;
    assert_eq!(radiated, cltu);
    Ok(())
}

#[test]
fn isp1_auth_rejects_wrong_password_on_bind() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.raf=onlc1")?;

    let server_siid = siid.clone();
    let server = thread::spawn(move || -> Result<(), SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config(
            "SLE-PROVIDER",
            server_siid,
            Some(AuthConfig::sha256("gs-operator", "real-secret")),
        );
        let mut session = RafProviderSession::accept(stream, cfg, "DSS-14")?;
        let res = session.accept_bind();
        assert!(matches!(res, Err(SleError::AuthFailed { .. })));
        Ok(())
    });

    let user_cfg = default_session_config(
        "SLE-USER",
        siid,
        Some(AuthConfig::sha256("gs-operator", "wrong-secret")),
    );
    let mut user = RafUserSession::connect(addr, user_cfg)?;
    let bind_res = user.bind();
    assert!(matches!(bind_res, Err(SleError::Rejected { .. })));

    server
        .join()
        .map_err(|_| SleError::invalid_tml("provider thread panicked"))??;
    Ok(())
}

#[test]
fn rocf_loopback_filters_gvcid_clcw_and_dedups_change_based() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.rocf=onlc1")?;
    let auth = AuthConfig::sha256("rocf-user", "rocf-secret");
    let target_gvcid = GlobalVcId::new(42, 0, Some(3))?;

    let clcw_tc2_a = [0x00, 0x08, 0x00, 0x10]; // CLCW, TC VCID=2, N(R)=0x10
    let clcw_tc2_b = [0x00, 0x08, 0x00, 0x11]; // CLCW, TC VCID=2, N(R)=0x11
    let clcw_tc5 = [0x00, 0x14, 0x00, 0x10]; // CLCW, TC VCID=5
    let type_2 = [0x80, 0x01, 0x02, 0x03]; // Not-CLCW

    let samples = vec![
        (tm_frame(42, 1, 1), clcw_tc2_a), // wrong TM VCID
        (tm_frame(99, 3, 2), clcw_tc2_a), // wrong SCID
        (tm_frame(42, 3, 3), type_2),     // Not-CLCW filtered out
        (tm_frame(42, 3, 4), clcw_tc5),   // wrong TC VCID
        (tm_frame(42, 3, 5), clcw_tc2_a), // delivered (#1)
        (tm_frame(42, 3, 6), clcw_tc2_a), // duplicate deduped
        (tm_frame(42, 3, 7), clcw_tc2_b), // delivered (#2)
        (tm_frame(42, 3, 8), clcw_tc2_b), // duplicate deduped
        (tm_frame(42, 3, 9), clcw_tc2_a), // changed back -> delivered (#3)
    ];
    let provider_samples = samples.clone();
    let provider_siid = siid.clone();
    let provider_auth = auth.clone();

    let server = thread::spawn(move || -> Result<usize, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("ROCF-PROVIDER", provider_siid, Some(provider_auth));
        let mut session = RocfProviderSession::accept(stream, cfg, "MAL-01")?;
        let _bind = session.accept_bind()?;
        let RocfPdu::StartInvocation(start) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-START"));
        };
        session.accept_start(&start)?;
        let mut sent = 0_usize;
        for (frame, ocf) in &provider_samples {
            if session.send_ocf(frame, *ocf)? {
                sent += 1;
            }
        }
        let RocfPdu::StopInvocation(stop) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-STOP"));
        };
        session.accept_stop(&stop)?;
        let RocfPdu::Common(CommonPdu::UnbindInvocation(_)) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected UNBIND"));
        };
        session.accept_unbind()?;
        Ok(sent)
    });

    let cfg = default_session_config("ROCF-USER", siid, Some(auth));
    let mut user = RocfUserSession::connect(addr, cfg)?;
    let version = user.bind()?;
    assert_eq!(version, 5);
    user.start(
        target_gvcid,
        RocfControlWordType::Clcw,
        Some(2),
        RocfUpdateMode::ChangeBased,
    )?;

    let mut received = Vec::new();
    for _ in 0..3 {
        let RocfPdu::TransferData(td) = user.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-TRANSFER-DATA"));
        };
        received.push(td.ocf);
    }

    user.stop()?;
    user.unbind()?;

    let sent = server
        .join()
        .map_err(|_| SleError::invalid_tml("ROCF provider thread panicked"))??;
    assert_eq!(sent, 3);
    assert_eq!(received, vec![clcw_tc2_a, clcw_tc2_b, clcw_tc2_a]);
    Ok(())
}

#[test]
fn rocf_loopback_continuous_mode_keeps_duplicates() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.rocf=onlc2")?;
    let gvcid = GlobalVcId::new(42, 0, None)?;
    let ocf = [0x00, 0x00, 0x00, 0x42];

    let provider_siid = siid.clone();
    let server = thread::spawn(move || -> Result<usize, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("ROCF-PROVIDER", provider_siid, None);
        let mut session = RocfProviderSession::accept(stream, cfg, "DSS-24")?;
        let _bind = session.accept_bind()?;
        let RocfPdu::StartInvocation(start) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-START"));
        };
        session.accept_start(&start)?;
        let frame = tm_frame(42, 0, 1);
        let mut sent = 0_usize;
        for _ in 0..3 {
            if session.send_ocf(&frame, ocf)? {
                sent += 1;
            }
        }
        let RocfPdu::StopInvocation(stop) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-STOP"));
        };
        session.accept_stop(&stop)?;
        let _ = session.recv_pdu()?;
        session.accept_unbind()?;
        Ok(sent)
    });

    let cfg = default_session_config("ROCF-USER", siid, None);
    let mut user = RocfUserSession::connect(addr, cfg)?;
    let _ = user.bind()?;
    user.start(
        gvcid,
        RocfControlWordType::AllControlWords,
        None,
        RocfUpdateMode::Continuous,
    )?;

    for _ in 0..3 {
        let RocfPdu::TransferData(td) = user.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-TRANSFER-DATA"));
        };
        assert_eq!(td.ocf, ocf);
    }

    user.stop()?;
    user.unbind()?;

    let sent = server
        .join()
        .map_err(|_| SleError::invalid_tml("ROCF provider thread panicked"))??;
    assert_eq!(sent, 3);
    Ok(())
}

#[test]
fn fsp_loopback_forwards_space_packets_with_notify_and_reject() -> Result<(), SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.fsp=fsp1")?;
    let auth = AuthConfig::sha256("fsp-op", "packet-secret");

    let pkt_1 = vec![0x18, 0x2A, 0xC0, 0x01, 0x00, 0x03, 0xDE, 0xAD, 0xBE, 0xEF];
    let pkt_2 = vec![0x18, 0x2A, 0xC0, 0x02, 0x00, 0x01, 0xCA, 0xFE];
    validate_space_packet_framing(&pkt_1)?;
    validate_space_packet_framing(&pkt_2)?;

    let provider_siid = siid.clone();
    let provider_auth = auth.clone();
    let server = thread::spawn(move || -> Result<Vec<Vec<u8>>, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("FSP-PROVIDER", provider_siid, Some(provider_auth));
        let mut session = FspProviderSession::accept(stream, cfg)?;
        let _bind = session.accept_bind()?;
        let FspPdu::StartInvocation(start) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected FSP-START"));
        };
        session.accept_start(&start)?;

        let FspPdu::TransferData(td1) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected first FSP-TRANSFER-DATA"));
        };
        assert_eq!(
            td1.transmission_mode,
            FspTransmissionMode::SequenceControlled
        );
        assert_eq!(td1.map_id, Some(2));
        assert!(td1.blocking_usage);
        session.send_async_notify(
            FspNotification::PacketProcessingStarted,
            Some(td1.packet_id),
            None,
            FspProductionStatus::OperationalAdAndBd,
        )?;
        session.ack_transfer(&td1)?;

        let FspPdu::TransferData(td2) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected second FSP-TRANSFER-DATA"));
        };
        session.reject_transfer(&td2, Diagnostic::OutOfService)?;

        let FspPdu::StopInvocation(stop) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected FSP-STOP"));
        };
        session.accept_stop(&stop)?;
        let FspPdu::Common(CommonPdu::UnbindInvocation(_)) = session.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected UNBIND"));
        };
        session.accept_unbind()?;
        Ok(vec![td1.packet_data, td2.packet_data])
    });

    let cfg = default_session_config("FSP-USER", siid, Some(auth));
    let mut user = FspUserSession::connect(addr, cfg)?;
    let version = user.bind()?;
    assert_eq!(version, 5);
    user.start(1)?;

    // Reject malformed Space Packet client-side before transmitting
    let bad_pkt = [0x18, 0x2A, 0xC0, 0x00, 0x00, 0x05, 0x01];
    assert!(
        user.transfer_packet(&bad_pkt, FspTransmissionMode::Expedited, None, false)
            .is_err()
    );

    let ack1 = user.transfer_packet(
        &pkt_1,
        FspTransmissionMode::SequenceControlled,
        Some(2),
        true,
    )?;
    assert_eq!(ack1.packet_id, 2);
    assert!(ack1.result.is_ok());

    let rej2 = user.transfer_packet(&pkt_2, FspTransmissionMode::Expedited, Some(3), false);
    assert!(matches!(
        rej2,
        Err(SleError::Rejected {
            operation: "FSP TRANSFER-DATA",
            ..
        })
    ));

    user.stop()?;
    user.unbind()?;

    let received = server
        .join()
        .map_err(|_| SleError::invalid_tml("FSP provider thread panicked"))??;
    assert_eq!(received, vec![pkt_1, pkt_2]);
    Ok(())
}

#[test]
fn malformed_ber_hardening_rejects_hostile_inputs() {
    let cases: &[&[u8]] = &[
        &[],
        &[0x1F],                               // truncated high tag
        &[0x1F, 0x81, 0x81, 0x81, 0x81, 0x81], // >32-bit high tag
        &[0x30, 0x80, 0x00, 0x00],             // indefinite length
        &[0x30, 0xFF, 0x00, 0x00],             // reserved length octet 0xFF
        &[0x30, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        &[0x04, 0x05, 0x01, 0x02],       // truncated OCTET STRING
        &[0x04, 0x82, 0xFF, 0xFF, 0x00], // huge declared length
        &[0xA0, 0x00],                   // empty constructed PDU
        &[0xA0, 0x03, 0x02, 0x01, 0x00], // malformed START invocation
        &[0xA8, 0x02, 0x80, 0x00],       // truncated TRANSFER-DATA
        &[0xBF, 0x64, 0x01, 0x00],       // malformed BIND invocation
        &[0xBF, 0x68, 0x01, 0x7F],       // malformed PEER-ABORT tag/len
        &[0x1A, 0x02, 0x00, 0x7F],       // non-printable VisibleString
        &[0x05, 0x01, 0x00],             // non-empty NULL
    ];

    for raw in cases {
        let mut dec = BerDecoder::new(raw);
        let _ = dec.read_tlv();
        assert!(CommonPdu::decode(raw).is_err());
        assert!(RafPdu::decode(raw).is_err());
        assert!(RcfPdu::decode(raw).is_err());
        assert!(RocfPdu::decode(raw).is_err());
        assert!(CltuPdu::decode(raw).is_err());
        assert!(FspPdu::decode(raw).is_err());
    }

    // Integer boundary / sign / empty hardening
    assert!(decode_u64_bytes(&[]).is_err());
    assert!(decode_u64_bytes(&[0x80]).is_err());
    assert!(decode_u64_bytes(&[0x01; 9]).is_err());
    assert!(decode_i64_bytes(&[]).is_err());
    assert!(decode_i64_bytes(&[0x01; 9]).is_err());

    // ServiceType wire decoding hardening
    assert_eq!(ServiceType::from_wire(7).ok(), Some(ServiceType::Rocf));
    assert_eq!(ServiceType::from_wire(10).ok(), Some(ServiceType::Fsp));
    assert!(ServiceType::from_wire(2).is_err());
    assert!(ServiceType::from_wire(99).is_err());

    // Trailing bytes after valid PDU must be rejected
    let valid = CommonPdu::PeerAbort(sle_core::PeerAbort {
        diagnostic: sle_core::PeerAbortDiagnostic::OtherReason,
    });
    if let Ok(mut with_trailing) = valid.encode() {
        with_trailing.push(0x00);
        assert!(CommonPdu::decode(&with_trailing).is_err());
        assert!(RocfPdu::decode(&with_trailing).is_err());
        assert!(FspPdu::decode(&with_trailing).is_err());
    }

    // Excessive BER nesting depth must return BerDepthExceeded
    let mut nested = vec![0x05_u8, 0x00];
    for _ in 0..=(MAX_BER_DEPTH + 4) {
        let mut outer = Vec::with_capacity(nested.len() + 2);
        outer.push(0x30);
        #[expect(clippy::cast_possible_truncation, reason = "small test payload")]
        outer.push(nested.len() as u8);
        outer.extend_from_slice(&nested);
        nested = outer;
    }
    let mut dec = BerDecoder::new(&nested);
    let mut saw_depth_error = false;
    for _ in 0..=(MAX_BER_DEPTH + 4) {
        match dec.enter_sequence() {
            Ok(inner) => dec = inner,
            Err(SleError::BerDepthExceeded { .. }) => {
                saw_depth_error = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(saw_depth_error);
}

#[test]
fn malformed_tml_hardening_rejects_hostile_headers_and_streams() -> Result<(), SleError> {
    // Unknown message type
    let mut hdr = [0_u8; TML_HEADER_LEN];
    hdr[0] = 0x7F;
    assert!(decode_header(hdr).is_err());

    // Non-zero reserved bytes
    for idx in 1..4 {
        let mut h = [0_u8; TML_HEADER_LEN];
        h[0] = 0x01;
        h[idx] = 0x01;
        assert!(decode_header(h).is_err());
    }

    // Oversized payload (> MAX_TML_PAYLOAD_LEN)
    let mut oversize_hdr = [0_u8; TML_HEADER_LEN];
    oversize_hdr[0] = 0x01;
    let over = u32::try_from(MAX_TML_PAYLOAD_LEN + 1).unwrap_or(u32::MAX);
    oversize_hdr[4..8].copy_from_slice(&over.to_be_bytes());
    assert!(matches!(
        decode_header(oversize_hdr),
        Err(SleError::TmlPayloadTooLarge { .. })
    ));

    // Heartbeat with non-zero length
    let mut bad_hb = [0_u8; TML_HEADER_LEN];
    bad_hb[0] = 0x03;
    bad_hb[7] = 0x01;
    assert!(decode_header(bad_hb).is_err());

    // Context message with wrong payload length
    let mut bad_ctx_len = [0_u8; TML_HEADER_LEN];
    bad_ctx_len[0] = 0x02;
    bad_ctx_len[7] = 0x08;
    assert!(decode_header(bad_ctx_len).is_err());

    // Truncated stream (header claims 12 bytes, only 4 arrive)
    let mut truncated = vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C];
    truncated.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(read_message(&mut Cursor::new(truncated)).is_err());

    // Context message with wrong protocol ID over real stream
    let mut bad_proto = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C];
    bad_proto.extend_from_slice(b"NOPE\x00\x00\x00\x01\x00\x1E\x00\x05");
    assert_eq!(bad_proto.len(), TML_HEADER_LEN + TML_CONTEXT_PAYLOAD_LEN);
    assert!(read_message(&mut Cursor::new(bad_proto)).is_err());

    // Live loopback TCP hardening: oversized TML header rejected cleanly
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new("sagr=L10.spack=SP1.rocf=onlc1")?;
    let server = thread::spawn(move || -> Result<(), SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("ROCF-PROVIDER", siid, None);
        let mut session = RocfProviderSession::accept(stream, cfg, "DSS-14")?;
        let res = session.accept_bind();
        assert!(matches!(res, Err(SleError::TmlPayloadTooLarge { .. })));
        Ok(())
    });

    let mut client = TcpStream::connect(addr)?;
    let ctx = TmlContext::isp1(30, 5).to_bytes();
    let mut ctx_pkt = Vec::with_capacity(TML_HEADER_LEN + TML_CONTEXT_PAYLOAD_LEN);
    ctx_pkt.extend_from_slice(&sle_core::encode_header(
        TmlMessageKind::ContextMessage,
        ctx.len(),
    )?);
    ctx_pkt.extend_from_slice(&ctx);
    client.write_all(&ctx_pkt)?;
    client.write_all(&oversize_hdr)?;
    client.flush()?;

    server
        .join()
        .map_err(|_| SleError::invalid_tml("hardening server thread panicked"))??;
    Ok(())
}
