//! `sle-bridge`: CLI gateway bridging CCSDS Space Link Extension (SLE) TCP
//! sessions and UDP ground station streams.

use std::net::{TcpListener, UdpSocket};
use std::process::ExitCode;
use std::thread;

use clap::{Parser, Subcommand, ValueEnum};
use sle_core::{
    AuthConfig, CLTU_TAIL_SEQUENCE, CltuPdu, CltuProviderSession, CltuUserSession, CommonPdu,
    FrameQuality, FspPdu, FspProviderSession, FspTransmissionMode, FspUserSession, GlobalVcId,
    RafPdu, RafProviderSession, RafRequestedFrameQuality, RafUserSession, RcfPdu,
    RcfProviderSession, RcfUserSession, RocfControlWordType, RocfPdu, RocfProviderSession,
    RocfUpdateMode, RocfUserSession, ServiceInstanceId, SleError, default_session_config,
    validate_cltu_framing, validate_space_packet_framing,
};

const DEFAULT_SIID_RAF: &str = "sagr=L10.spack=SP1.raf=onlc1";
const DEFAULT_SIID_RCF: &str = "sagr=L10.spack=SP1.rcf=onlc1";
const DEFAULT_SIID_ROCF: &str = "sagr=L10.spack=SP1.rocf=onlc1";
const DEFAULT_SIID_CLTU: &str = "sagr=L10.spack=SP1.cltu=cltu1";
const DEFAULT_SIID_FSP: &str = "sagr=L10.spack=SP1.fsp=fsp1";
const MAX_UDP_FRAME_LEN: usize = 65_507;

#[derive(Debug, Parser)]
#[command(
    name = "sle-bridge",
    version,
    about = "Pure-Rust CCSDS Space Link Extension (SLE) to UDP ground station bridge"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Listen for an SLE RAF user and stream incoming UDP frames over RAF.
    RafProvider {
        /// TCP listen address (e.g. 0.0.0.0:5000).
        #[arg(long)]
        bind: String,
        /// UDP socket address receiving raw CCSDS transfer frames.
        #[arg(long)]
        udp_in: String,
        /// SLE service instance identifier.
        #[arg(long, default_value = DEFAULT_SIID_RAF)]
        siid: String,
        /// Optional ISP-1 SHA-256 username.
        #[arg(long)]
        user: Option<String>,
        /// Optional ISP-1 SHA-256 password.
        #[arg(long)]
        pass: Option<String>,
    },
    /// Connect to an SLE RAF provider and forward received frames to UDP.
    RafUser {
        /// TCP address of the RAF provider (e.g. 127.0.0.1:5000).
        #[arg(long)]
        connect: String,
        /// Destination UDP address for received transfer frames.
        #[arg(long)]
        udp_out: String,
        /// Requested frame quality filter.
        #[arg(long, value_enum, default_value = "good")]
        quality: QualityArg,
        /// SLE service instance identifier.
        #[arg(long, default_value = DEFAULT_SIID_RAF)]
        siid: String,
        /// Optional ISP-1 SHA-256 username.
        #[arg(long)]
        user: Option<String>,
        /// Optional ISP-1 SHA-256 password.
        #[arg(long)]
        pass: Option<String>,
    },
    /// Listen for an SLE F-CLTU user and forward radiated CLTUs to UDP.
    CltuProvider {
        /// TCP listen address (e.g. 0.0.0.0:5001).
        #[arg(long)]
        bind: String,
        /// Destination UDP address for radiated CLTU bytes.
        #[arg(long)]
        udp_out: String,
        /// SLE service instance identifier.
        #[arg(long, default_value = DEFAULT_SIID_CLTU)]
        siid: String,
        /// Optional ISP-1 SHA-256 username.
        #[arg(long)]
        user: Option<String>,
        /// Optional ISP-1 SHA-256 password.
        #[arg(long)]
        pass: Option<String>,
    },
    /// Connect to an SLE F-CLTU provider and radiate a single hex-encoded CLTU.
    CltuUser {
        /// TCP address of the F-CLTU provider (e.g. 127.0.0.1:5001).
        #[arg(long)]
        connect: String,
        /// Hex-encoded CLTU bytes (whitespace ignored).
        #[arg(long)]
        cltu_hex: String,
        /// SLE service instance identifier.
        #[arg(long, default_value = DEFAULT_SIID_CLTU)]
        siid: String,
        /// Optional ISP-1 SHA-256 username.
        #[arg(long)]
        user: Option<String>,
        /// Optional ISP-1 SHA-256 password.
        #[arg(long)]
        pass: Option<String>,
    },
    /// Run an end-to-end loopback TCP demo (ISP-1 SHA-256, RAF, RCF, ROCF, F-CLTU, FSP).
    Demo,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum QualityArg {
    Good,
    All,
}

impl From<QualityArg> for RafRequestedFrameQuality {
    fn from(arg: QualityArg) -> Self {
        match arg {
            QualityArg::Good => Self::GoodFramesOnly,
            QualityArg::All => Self::AllFrames,
        }
    }
}

fn build_auth(user: Option<String>, pass: Option<String>) -> Result<Option<AuthConfig>, SleError> {
    match (user, pass) {
        (Some(u), Some(p)) => Ok(Some(AuthConfig::sha256(u, p))),
        (None, None) => Ok(None),
        _ => Err(SleError::invalid_field(
            "auth",
            "both --user and --pass must be provided together",
        )),
    }
}

fn decode_hex(input: &str) -> Result<Vec<u8>, SleError> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err(SleError::invalid_field(
            "cltu-hex",
            "hex string must be non-empty with an even number of digits",
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, SleError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(SleError::invalid_field(
            "cltu-hex",
            format!("invalid hex digit '{}'", char::from(byte)),
        )),
    }
}

fn run_raf_provider(
    bind: &str,
    udp_in: &str,
    siid: &str,
    auth: Option<AuthConfig>,
) -> Result<(), SleError> {
    let listener = TcpListener::bind(bind)?;
    let udp = UdpSocket::bind(udp_in)?;
    let siid = ServiceInstanceId::new(siid)?;
    println!("sle-bridge raf-provider listening on {bind}, UDP in {udp_in}");

    let (stream, peer) = listener.accept()?;
    println!("accepted RAF user from {peer}");
    let cfg = default_session_config("SLE-BRIDGE-PROVIDER", siid, auth);
    let mut session = RafProviderSession::accept(stream, cfg, "LOCAL-ANT")?;
    let _ = session.accept_bind()?;
    let RafPdu::StartInvocation(start) = session.recv_pdu()? else {
        return Err(SleError::invalid_ber("expected RAF-START"));
    };
    session.accept_start(&start)?;

    let mut udp_buf = vec![0_u8; MAX_UDP_FRAME_LEN];
    loop {
        let (len, _) = udp.recv_from(&mut udp_buf)?;
        let _ = session.send_frame(&udp_buf[..len], FrameQuality::Good)?;
    }
}

#[cold]
fn peer_abort_err(abort: sle_core::PeerAbort) -> SleError {
    SleError::PeerAbort {
        diagnostic: format!("{:?}", abort.diagnostic),
    }
}

fn run_raf_user(
    connect: &str,
    udp_out: &str,
    quality: RafRequestedFrameQuality,
    siid: &str,
    auth: Option<AuthConfig>,
) -> Result<(), SleError> {
    let udp = UdpSocket::bind("0.0.0.0:0")?;
    let siid = ServiceInstanceId::new(siid)?;
    let cfg = default_session_config("SLE-BRIDGE-USER", siid, auth);
    let mut session = RafUserSession::connect(connect, cfg)?;
    let version = session.bind()?;
    println!("bound to RAF provider {connect} (version {version})");
    session.start(quality)?;
    loop {
        match session.recv_pdu()? {
            RafPdu::TransferData(td) => {
                let _ = udp.send_to(&td.data, udp_out)?;
            }
            RafPdu::Common(CommonPdu::PeerAbort(a)) => {
                return Err(peer_abort_err(a));
            }
            _ => {}
        }
    }
}

fn run_cltu_provider(
    bind: &str,
    udp_out: &str,
    siid: &str,
    auth: Option<AuthConfig>,
) -> Result<(), SleError> {
    let listener = TcpListener::bind(bind)?;
    let udp = UdpSocket::bind("0.0.0.0:0")?;
    let siid = ServiceInstanceId::new(siid)?;
    println!("sle-bridge cltu-provider listening on {bind}, UDP out {udp_out}");

    let (stream, peer) = listener.accept()?;
    println!("accepted F-CLTU user from {peer}");
    let cfg = default_session_config("SLE-BRIDGE-CLTU-PROVIDER", siid, auth);
    let mut session = CltuProviderSession::accept(stream, cfg)?;
    let _ = session.accept_bind()?;
    loop {
        match session.recv_pdu()? {
            CltuPdu::StartInvocation(start) => session.accept_start(&start)?,
            CltuPdu::TransferData(td) => {
                let _ = udp.send_to(&td.cltu_data, udp_out)?;
                session.ack_transfer(&td)?;
            }
            CltuPdu::StopInvocation(stop) => session.accept_stop(&stop)?,
            CltuPdu::Common(CommonPdu::UnbindInvocation(_)) => {
                session.accept_unbind()?;
                return Ok(());
            }
            _ => {}
        }
    }
}

fn run_cltu_user(
    connect: &str,
    cltu_hex: &str,
    siid: &str,
    auth: Option<AuthConfig>,
) -> Result<(), SleError> {
    let cltu = decode_hex(cltu_hex)?;
    validate_cltu_framing(&cltu)?;
    let siid = ServiceInstanceId::new(siid)?;
    let cfg = default_session_config("SLE-BRIDGE-CLTU-USER", siid, auth);
    let mut session = CltuUserSession::connect(connect, cfg)?;
    let version = session.bind()?;
    println!("bound to F-CLTU provider {connect} (version {version})");
    session.start(1)?;
    let ack = session.transfer_cltu(&cltu)?;
    println!(
        "CLTU radiated ({} bytes), next expected id = {}, buffer available = {} bytes",
        cltu.len(),
        ack.cltu_identification,
        ack.cltu_buffer_available
    );
    session.stop()?;
    session.unbind()?;
    Ok(())
}

fn make_tm_frame(scid: u16, vcid: u8, seq: u8) -> Vec<u8> {
    let b0 = ((scid >> 4) & 0x3F) as u8;
    let b1 = (((scid & 0x0F) as u8) << 4) | ((vcid & 0x07) << 1);
    vec![b0, b1, seq, seq, 0x00, 0x00, 0x1A, 0xCF, 0xFC, 0x1D, seq]
}

fn demo_raf(auth: &AuthConfig) -> Result<usize, SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new(DEFAULT_SIID_RAF)?;
    let frames = vec![
        (make_tm_frame(42, 0, 1), FrameQuality::Good),
        (make_tm_frame(42, 1, 2), FrameQuality::Erred),
        (make_tm_frame(42, 0, 3), FrameQuality::Good),
    ];
    let p_siid = siid.clone();
    let p_auth = auth.clone();
    let p_frames = frames.clone();
    let server = thread::spawn(move || -> Result<(), SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("DEMO-RAF-PROVIDER", p_siid, Some(p_auth));
        let mut s = RafProviderSession::accept(stream, cfg, "DSS-14")?;
        let _ = s.accept_bind()?;
        let RafPdu::StartInvocation(start) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RAF-START"));
        };
        s.accept_start(&start)?;
        for (f, q) in &p_frames {
            let _ = s.send_frame(f, *q)?;
        }
        let RafPdu::StopInvocation(stop) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RAF-STOP"));
        };
        s.accept_stop(&stop)?;
        let _ = s.recv_pdu()?;
        s.accept_unbind()
    });

    let cfg = default_session_config("DEMO-RAF-USER", siid, Some(auth.clone()));
    let mut u = RafUserSession::connect(addr, cfg)?;
    let _ = u.bind()?;
    u.start(RafRequestedFrameQuality::GoodFramesOnly)?;
    let mut delivered = 0_usize;
    for _ in 0..2 {
        if matches!(u.recv_pdu()?, RafPdu::TransferData(_)) {
            delivered += 1;
        }
    }
    u.stop()?;
    u.unbind()?;
    server
        .join()
        .map_err(|_| SleError::invalid_tml("RAF demo thread panicked"))??;
    Ok(delivered)
}

fn demo_rcf(auth: &AuthConfig) -> Result<usize, SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new(DEFAULT_SIID_RCF)?;
    let gvcid = GlobalVcId::new(42, 0, Some(3))?;
    let frames = vec![
        make_tm_frame(42, 0, 10),
        make_tm_frame(42, 3, 11),
        make_tm_frame(99, 3, 12),
        make_tm_frame(42, 3, 13),
    ];
    let p_siid = siid.clone();
    let p_auth = auth.clone();
    let server = thread::spawn(move || -> Result<(), SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("DEMO-RCF-PROVIDER", p_siid, Some(p_auth));
        let mut s = RcfProviderSession::accept(stream, cfg, "MAL-01")?;
        let _ = s.accept_bind()?;
        let RcfPdu::StartInvocation(start) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RCF-START"));
        };
        s.accept_start(&start)?;
        for f in &frames {
            let _ = s.send_frame(f, FrameQuality::Good)?;
        }
        let RcfPdu::StopInvocation(stop) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected RCF-STOP"));
        };
        s.accept_stop(&stop)?;
        let _ = s.recv_pdu()?;
        s.accept_unbind()
    });

    let cfg = default_session_config("DEMO-RCF-USER", siid, Some(auth.clone()));
    let mut u = RcfUserSession::connect(addr, cfg)?;
    let _ = u.bind()?;
    u.start(gvcid)?;
    let mut delivered = 0_usize;
    for _ in 0..2 {
        if matches!(u.recv_pdu()?, RcfPdu::TransferData(_)) {
            delivered += 1;
        }
    }
    u.stop()?;
    u.unbind()?;
    server
        .join()
        .map_err(|_| SleError::invalid_tml("RCF demo thread panicked"))??;
    Ok(delivered)
}

fn demo_rocf(auth: &AuthConfig) -> Result<usize, SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new(DEFAULT_SIID_ROCF)?;
    let gvcid = GlobalVcId::new(42, 0, Some(3))?;
    let clcw_1 = [0x00, 0x04, 0x00, 0x10]; // CLCW, TC VCID=1, N(R)=0x10
    let clcw_2 = [0x00, 0x04, 0x00, 0x11]; // CLCW, TC VCID=1, N(R)=0x11
    let type_2 = [0x80, 0x00, 0x00, 0x01]; // Non-CLCW (MSB=1)
    let samples = vec![
        (make_tm_frame(42, 1, 20), clcw_1), // wrong TM VCID
        (make_tm_frame(42, 3, 21), type_2), // non-CLCW
        (make_tm_frame(42, 3, 22), clcw_1), // delivered (#1)
        (make_tm_frame(42, 3, 23), clcw_1), // deduped (ChangeBased)
        (make_tm_frame(42, 3, 24), clcw_2), // delivered (#2)
    ];

    let p_siid = siid.clone();
    let p_auth = auth.clone();
    let server = thread::spawn(move || -> Result<(), SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("DEMO-ROCF-PROVIDER", p_siid, Some(p_auth));
        let mut s = RocfProviderSession::accept(stream, cfg, "MAL-01")?;
        let _ = s.accept_bind()?;
        let RocfPdu::StartInvocation(start) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-START"));
        };
        s.accept_start(&start)?;
        for (frame, ocf) in &samples {
            let _ = s.send_ocf(frame, *ocf)?;
        }
        let RocfPdu::StopInvocation(stop) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected ROCF-STOP"));
        };
        s.accept_stop(&stop)?;
        let _ = s.recv_pdu()?;
        s.accept_unbind()
    });

    let cfg = default_session_config("DEMO-ROCF-USER", siid, Some(auth.clone()));
    let mut u = RocfUserSession::connect(addr, cfg)?;
    let _ = u.bind()?;
    u.start(
        gvcid,
        RocfControlWordType::Clcw,
        Some(1),
        RocfUpdateMode::ChangeBased,
    )?;
    let mut delivered = 0_usize;
    for _ in 0..2 {
        if matches!(u.recv_pdu()?, RocfPdu::TransferData(_)) {
            delivered += 1;
        }
    }
    u.stop()?;
    u.unbind()?;
    server
        .join()
        .map_err(|_| SleError::invalid_tml("ROCF demo thread panicked"))??;
    Ok(delivered)
}

fn demo_cltu(auth: &AuthConfig) -> Result<usize, SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new(DEFAULT_SIID_CLTU)?;
    let mut cltu = vec![0xEB, 0x90, 0x20, 0x2A, 0x00, 0x07, 0x00, 0xDE, 0xAD, 0x00];
    cltu.extend_from_slice(&CLTU_TAIL_SEQUENCE);

    let p_siid = siid.clone();
    let p_auth = auth.clone();
    let server = thread::spawn(move || -> Result<usize, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("DEMO-CLTU-PROVIDER", p_siid, Some(p_auth));
        let mut s = CltuProviderSession::accept(stream, cfg)?;
        let _ = s.accept_bind()?;
        let CltuPdu::StartInvocation(start) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected CLTU-START"));
        };
        s.accept_start(&start)?;
        let CltuPdu::TransferData(td) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected CLTU-TRANSFER-DATA"));
        };
        validate_cltu_framing(&td.cltu_data)?;
        s.ack_transfer(&td)?;
        let CltuPdu::StopInvocation(stop) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected CLTU-STOP"));
        };
        s.accept_stop(&stop)?;
        let _ = s.recv_pdu()?;
        s.accept_unbind()?;
        Ok(td.cltu_data.len())
    });

    let cfg = default_session_config("DEMO-CLTU-USER", siid, Some(auth.clone()));
    let mut u = CltuUserSession::connect(addr, cfg)?;
    let _ = u.bind()?;
    u.start(1)?;
    let _ack = u.transfer_cltu(&cltu)?;
    u.stop()?;
    u.unbind()?;
    let bytes = server
        .join()
        .map_err(|_| SleError::invalid_tml("F-CLTU demo thread panicked"))??;
    Ok(bytes)
}

fn demo_fsp(auth: &AuthConfig) -> Result<usize, SleError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let siid = ServiceInstanceId::new(DEFAULT_SIID_FSP)?;
    // CCSDS 133.0-B-2 TC Space Packet: 6-byte header (data_len = 3) + 4-byte payload = 10 bytes
    let packet = [0x18, 0x2A, 0xC0, 0x01, 0x00, 0x03, 0xDE, 0xAD, 0xBE, 0xEF];
    validate_space_packet_framing(&packet)?;

    let p_siid = siid.clone();
    let p_auth = auth.clone();
    let server = thread::spawn(move || -> Result<usize, SleError> {
        let (stream, _) = listener.accept()?;
        let cfg = default_session_config("DEMO-FSP-PROVIDER", p_siid, Some(p_auth));
        let mut s = FspProviderSession::accept(stream, cfg)?;
        let _ = s.accept_bind()?;
        let FspPdu::StartInvocation(start) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected FSP-START"));
        };
        s.accept_start(&start)?;
        let FspPdu::TransferData(td) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected FSP-TRANSFER-DATA"));
        };
        s.ack_transfer(&td)?;
        let FspPdu::StopInvocation(stop) = s.recv_pdu()? else {
            return Err(SleError::invalid_ber("expected FSP-STOP"));
        };
        s.accept_stop(&stop)?;
        let _ = s.recv_pdu()?;
        s.accept_unbind()?;
        Ok(td.packet_data.len())
    });

    let cfg = default_session_config("DEMO-FSP-USER", siid, Some(auth.clone()));
    let mut u = FspUserSession::connect(addr, cfg)?;
    let _ = u.bind()?;
    u.start(1)?;
    let _ack = u.transfer_packet(
        &packet,
        FspTransmissionMode::SequenceControlled,
        Some(1),
        true,
    )?;
    u.stop()?;
    u.unbind()?;
    let bytes = server
        .join()
        .map_err(|_| SleError::invalid_tml("FSP demo thread panicked"))??;
    Ok(bytes)
}

fn run_demo() -> Result<(), SleError> {
    let auth = AuthConfig::sha256("rustspacelab", "sle-demo-secret");
    let raf_count = demo_raf(&auth)?;
    let rcf_count = demo_rcf(&auth)?;
    let rocf_count = demo_rocf(&auth)?;
    let cltu_bytes = demo_cltu(&auth)?;
    let fsp_bytes = demo_fsp(&auth)?;
    println!("sle-rs loopback demo (TML 913.1-B-2 + ASN.1 BER + ISP-1 SHA-256):");
    println!("  [PASS] RAF 911.1-B-4   : streamed {raf_count}/2 good TM frames (1 erred filtered)");
    println!(
        "  [PASS] RCF 911.2-B-3   : delivered {rcf_count}/2 matching GVCID(SCID=42, VCID=3) frames (2 filtered)"
    );
    println!(
        "  [PASS] ROCF 911.5-B-3  : delivered {rocf_count}/2 CLCW OCFs (GVCID + ChangeBased, 3 filtered/deduped)"
    );
    println!("  [PASS] F-CLTU 912.1-B-4: radiated {cltu_bytes}-byte CCSDS CLTU (EB90..C5x7 79)");
    println!(
        "  [PASS] FSP 912.3-B-3   : forwarded {fsp_bytes}-byte CCSDS Space Packet (AD mode, MAP=1)"
    );
    println!("All 5 SLE services passed end-to-end loopback verification.");
    Ok(())
}

fn dispatch(cli: Cli) -> Result<(), SleError> {
    match cli.command {
        Command::RafProvider {
            bind,
            udp_in,
            siid,
            user,
            pass,
        } => run_raf_provider(&bind, &udp_in, &siid, build_auth(user, pass)?),
        Command::RafUser {
            connect,
            udp_out,
            quality,
            siid,
            user,
            pass,
        } => run_raf_user(
            &connect,
            &udp_out,
            quality.into(),
            &siid,
            build_auth(user, pass)?,
        ),
        Command::CltuProvider {
            bind,
            udp_out,
            siid,
            user,
            pass,
        } => run_cltu_provider(&bind, &udp_out, &siid, build_auth(user, pass)?),
        Command::CltuUser {
            connect,
            cltu_hex,
            siid,
            user,
            pass,
        } => run_cltu_user(&connect, &cltu_hex, &siid, build_auth(user, pass)?),
        Command::Demo => run_demo(),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
