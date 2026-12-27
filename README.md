# sle-rs

[![RustSpaceLab](https://altanix.dev/mission-demo/og-preview.png)](https://altanix.dev/mission-demo/)

Pure-Rust, zero-JVM, zero-C++ **CCSDS Space Link Extension (SLE)** stack and SLE-to-UDP ground station gateway.

- **`sle-core`**: **zero external runtime dependencies** (pure `std` Rust), `#![forbid(unsafe_code)]`, `#![deny(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]`.
- **`sle-bridge`**: lightweight CLI gateway bridging SLE TCP sessions and raw UDP transfer frame / CLTU streams, plus an end-to-end loopback `demo`.
- **MSRV**: Rust `1.85` (edition `2024`).

## Architecture

```mermaid
flowchart LR
    FLIGHT["xtce-flight<br/>(#![no_std] OBC)"] <-->|"TM / AOS / TC / CLTU"| ANT["Ground Station<br/>Antenna / Modem"]
    ANT <-->|"UDP Frames / CLTU"| BRIDGE["sle-bridge<br/>(Provider / User)"]
    BRIDGE <-->|"TML 913.1-B-2 + ASN.1 BER + ISP-1<br/>(RAF / RCF / ROCF / F-CLTU / FSP over TCP)"| SLE["sle-core<br/>(Session Engines)"]
    SLE <-->|"CCSDS Frames / CLTUs"| GS["xtce-gs / xtce-rs<br/>(Mission Control & Decode)"]
```

## Implemented Standards

| Layer / Service | Standard | Implementation |
|---|---|---|
| **TML** | CCSDS 913.1-B-2 | 8-byte framing header, `"ISP1"` Context Message, heartbeats, streaming `read_message_into` with 4 MiB cap |
| **ASN.1 BER** | ITU-T X.690 | Universal & context-specific tags (short & high-tag-number), definite lengths, zero-copy decoding, bounded depth (`MAX_BER_DEPTH = 16`) |
| **ISP-1 Auth** | CCSDS 913.1-B-2 | Pure-Rust FIPS 180-4 SHA-1 & SHA-256 (no external crypto crates), CDS 8-byte timestamps, constant-time digest verification |
| **RAF** | CCSDS 911.1-B-4 | `BIND`/`UNBIND`/`PEER-ABORT`, `START`, `STOP`, `TRANSFER-DATA`, `SYNC-NOTIFY`, `STATUS-REPORT`, quality filtering, state machines |
| **RCF** | CCSDS 911.2-B-3 | `GlobalVcId` (TM/AOS SCID + VCID / master channel) header filtering, PDUs, and user/provider state machines |
| **ROCF** | CCSDS 911.5-B-3 | 4-byte OCF delivery, `GlobalVcId` + `RocfControlWordType` (`AllControlWords`/`Clcw`/`NotClcw`) + `tc_vcid` + `ChangeBased` dedup filtering, PDUs, and state machines |
| **F-CLTU** | CCSDS 912.1-B-4 | `START`, `STOP`, `TRANSFER-DATA` + return, `ASYNC-NOTIFY`, `STATUS-REPORT`, `EB90..C5x7 79` framing check, state machines |
| **FSP** | CCSDS 912.3-B-3 | `START`, `STOP`, `TRANSFER-DATA` + return, `ASYNC-NOTIFY`, `STATUS-REPORT`, AD/BD transmission modes, MAP ID validation, CCSDS Space Packet primary header length check (`6 + data_len + 1`), state machines |
| **TCP Sessions** | `std::net` | Synchronous `RafUserSession`/`RafProviderSession`, `RcfUserSession`/`RcfProviderSession`, `RocfUserSession`/`RocfProviderSession`, `CltuUserSession`/`CltuProviderSession`, `FspUserSession`/`FspProviderSession` |

## Quickstart

Run the end-to-end loopback demo (TML + ASN.1 BER + ISP-1 SHA-256 + RAF + RCF + ROCF + F-CLTU + FSP):

```bash
cargo run -p sle-bridge -- demo
```

Stream UDP transfer frames over an authenticated SLE RAF link:

```bash
# Provider (antenna side): receive raw CCSDS frames on UDP :6000, serve RAF on TCP :5000
cargo run -p sle-bridge -- raf-provider \
  --bind 127.0.0.1:5000 \
  --udp-in 127.0.0.1:6000 \
  --user gs-op --pass orbit-secret

# User (mission control side): connect to RAF provider, forward good frames to UDP :7000
cargo run -p sle-bridge -- raf-user \
  --connect 127.0.0.1:5000 \
  --udp-out 127.0.0.1:7000 \
  --quality good \
  --user gs-op --pass orbit-secret
```

Radiate a CCSDS CLTU over F-CLTU:

```bash
# Provider: listen for F-CLTU on TCP :5001, emit CLTUs to UDP :7001
cargo run -p sle-bridge -- cltu-provider --bind 127.0.0.1:5001 --udp-out 127.0.0.1:7001

# User: radiate a framed CLTU (start EB90, tail C5 C5 C5 C5 C5 C5 C5 79)
cargo run -p sle-bridge -- cltu-user \
  --connect 127.0.0.1:5001 \
  --cltu-hex EB90202A000700DEAD00C5C5C5C5C5C5C579
```

## Verification

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
