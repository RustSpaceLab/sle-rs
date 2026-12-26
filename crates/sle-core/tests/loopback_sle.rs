//! Real loopback TCP integration tests for RAF, RCF, F-CLTU, and ISP-1 auth.

use std::net::TcpListener;
use std::thread;

use sle_core::{
    AuthConfig, CLTU_TAIL_SEQUENCE, CltuPdu, CltuProviderSession, CltuUserSession, CommonPdu,
    FrameQuality, GlobalVcId, RafPdu, RafProviderSession, RafRequestedFrameQuality, RafUserSession,
    RcfPdu, RcfProviderSession, RcfUserSession, ServiceInstanceId, SleError,
    default_session_config, validate_cltu_framing,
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
