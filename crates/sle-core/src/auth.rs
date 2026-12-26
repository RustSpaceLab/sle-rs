//! CCSDS 913.1-B-2 ISP-1 authentication credentials with pure-Rust FIPS 180-4
//! SHA-1 and SHA-256 hashing.
//!
//! No external cryptographic dependencies and zero `unsafe` code are used.
//! Digest verification uses a constant-time XOR comparison.

use core::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ber::{BerDecoder, BerEncoder};
use crate::error::SleError;

/// Difference in seconds between the CCSDS epoch (`1958-01-01T00:00:00Z`) and
/// the Unix epoch (`1970-01-01T00:00:00Z`): 12 years including 3 leap days (1960, 1964, 1968).
const CCSDS_TO_UNIX_EPOCH_SECS: u64 = 378_691_200;
const SECS_PER_DAY: u64 = 86_400;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Hash algorithm used for ISP-1 credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    /// FIPS 180-4 SHA-1 (20-byte digest).
    Sha1,
    /// FIPS 180-4 SHA-256 (32-byte digest).
    Sha256,
}

impl HashAlgo {
    /// Output digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    fn from_digest_len(len: usize) -> Result<Self, SleError> {
        match len {
            20 => Ok(Self::Sha1),
            32 => Ok(Self::Sha256),
            other => Err(SleError::auth_failed(format!(
                "unsupported ISP-1 digest length {other} (expected 20 for SHA-1 or 32 for SHA-256)"
            ))),
        }
    }
}

/// CCSDS Day Segmented Time Code (CDS) — 8-byte format (`P-field` implicit).
///
/// Layout: 16-bit day count since 1958-01-01, 32-bit milliseconds of day,
/// and 16-bit sub-millisecond microseconds (`0..1000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CdsTime {
    /// Days since `1958-01-01T00:00:00Z`.
    pub days: u16,
    /// Milliseconds within the day (`0..86_400_000`).
    pub ms_of_day: u32,
    /// Microseconds within the millisecond (`0..1_000`).
    pub micros: u16,
}

impl CdsTime {
    /// Constructs a CDS timestamp from a Unix timestamp in seconds and sub-second nanoseconds.
    #[must_use]
    pub fn from_unix(secs: u64, nanos: u32) -> Self {
        let ccsds_secs = secs.saturating_add(CCSDS_TO_UNIX_EPOCH_SECS);
        let days_u64 = ccsds_secs / SECS_PER_DAY;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "u16 days covers until year 2137"
        )]
        let days = days_u64.min(u64::from(u16::MAX)) as u16;
        let rem_secs = ccsds_secs % SECS_PER_DAY;
        let sub_ms = nanos / 1_000_000;
        let micros_u32 = (nanos % 1_000_000) / 1_000;
        let ms_of_day = (rem_secs as u32)
            .saturating_mul(1_000)
            .saturating_add(sub_ms);
        let micros = micros_u32 as u16;
        Self {
            days,
            ms_of_day,
            micros,
        }
    }

    /// Returns the current system wall-clock time as a CDS timestamp.
    #[must_use]
    pub fn now() -> Self {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self::from_unix(dur.as_secs(), dur.subsec_nanos())
    }

    /// Encodes the timestamp as 8 big-endian bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 8] {
        let mut out = [0_u8; 8];
        out[0..2].copy_from_slice(&self.days.to_be_bytes());
        out[2..6].copy_from_slice(&self.ms_of_day.to_be_bytes());
        out[6..8].copy_from_slice(&self.micros.to_be_bytes());
        out
    }

    /// Decodes an 8-byte CDS timestamp.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 8]) -> Self {
        Self {
            days: u16::from_be_bytes([bytes[0], bytes[1]]),
            ms_of_day: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
            micros: u16::from_be_bytes([bytes[6], bytes[7]]),
        }
    }

    /// Parses an 8-byte slice into a [`CdsTime`].
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidField`] if `bytes.len() != 8`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, SleError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| SleError::invalid_field("time", "CDS time must be exactly 8 bytes"))?;
        Ok(Self::from_bytes(arr))
    }
}

/// CCSDS 913.1-B-2 ISP-1 authentication credential block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isp1Credentials {
    algo: HashAlgo,
    time: [u8; 8],
    random_number: u32,
    digest: [u8; 32],
}

impl Isp1Credentials {
    /// Creates ISP-1 credentials deterministically from the given timestamp and nonce.
    ///
    /// The protected hash is computed as
    /// `H(time || random_number.to_be_bytes() || username || password)`.
    #[must_use]
    pub fn create(
        algo: HashAlgo,
        username: &str,
        password: &str,
        time: CdsTime,
        random_number: u32,
    ) -> Self {
        let time_bytes = time.to_bytes();
        let digest = compute_isp1_digest(algo, time_bytes, random_number, username, password);
        Self {
            algo,
            time: time_bytes,
            random_number,
            digest,
        }
    }

    /// Creates ISP-1 credentials using the current system time and a fresh nonce.
    #[must_use]
    pub fn create_now(algo: HashAlgo, username: &str, password: &str) -> Self {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let count = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mixed = dur
            .as_nanos()
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u128::from(count).wrapping_mul(0xBF58_476D_1CE4_E5B9));
        #[expect(
            clippy::cast_possible_truncation,
            reason = "extract lower 32 nonce bits"
        )]
        let nonce = ((mixed >> 32) ^ mixed) as u32;
        Self::create(algo, username, password, CdsTime::now(), nonce)
    }

    /// Returns the hash algorithm used by these credentials.
    #[must_use]
    pub const fn algo(&self) -> HashAlgo {
        self.algo
    }

    /// Returns the 8-byte CDS timestamp carried in these credentials.
    #[must_use]
    pub const fn time(&self) -> [u8; 8] {
        self.time
    }

    /// Returns the 32-bit random nonce carried in these credentials.
    #[must_use]
    pub const fn random_number(&self) -> u32 {
        self.random_number
    }

    /// Returns the raw authentication digest slice (`20` bytes for SHA-1, `32` for SHA-256).
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest[..self.algo.digest_len()]
    }

    /// Verifies these credentials against the expected username and password using
    /// constant-time digest comparison.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::AuthFailed`] if the recomputed digest does not match.
    pub fn verify(&self, username: &str, password: &str) -> Result<(), SleError> {
        let expected =
            compute_isp1_digest(self.algo, self.time, self.random_number, username, password);
        let len = self.algo.digest_len();
        if constant_time_eq(&self.digest[..len], &expected[..len]) {
            Ok(())
        } else {
            Err(SleError::auth_failed("digest mismatch"))
        }
    }

    /// Encodes the credentials as a DER/BER `SEQUENCE { time, randomNumber, theProtected }`.
    ///
    /// # Errors
    ///
    /// Propagates any encoding error.
    pub fn encode_into(&self, enc: &mut BerEncoder) -> Result<(), SleError> {
        enc.write_sequence(|s| {
            s.write_octet_string(&self.time);
            s.write_u64(u64::from(self.random_number));
            s.write_octet_string(self.digest());
            Ok(())
        })
    }

    /// Encodes the credentials into an owned byte vector.
    ///
    /// # Errors
    ///
    /// Propagates any encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, SleError> {
        let mut enc = BerEncoder::with_capacity(64);
        self.encode_into(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Decodes ISP-1 credentials from a BER byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidBer`] or [`SleError::AuthFailed`] if malformed.
    pub fn decode(bytes: &[u8]) -> Result<Self, SleError> {
        let mut dec = BerDecoder::new(bytes);
        let mut seq = dec.enter_sequence()?;
        let time_slice = seq.read_octet_string()?;
        let time: [u8; 8] = time_slice
            .try_into()
            .map_err(|_| SleError::auth_failed("ISP-1 time must be 8 bytes"))?;
        let random_u64 = seq.read_u64()?;
        let random_number = u32::try_from(random_u64)
            .map_err(|_| SleError::auth_failed("ISP-1 randomNumber overflows u32"))?;
        let digest_slice = seq.read_octet_string()?;
        let algo = HashAlgo::from_digest_len(digest_slice.len())?;
        let mut digest = [0_u8; 32];
        digest[..digest_slice.len()].copy_from_slice(digest_slice);
        seq.expect_end()?;
        dec.expect_end()?;
        Ok(Self {
            algo,
            time,
            random_number,
            digest,
        })
    }
}

fn compute_isp1_digest(
    algo: HashAlgo,
    time: [u8; 8],
    random_number: u32,
    username: &str,
    password: &str,
) -> [u8; 32] {
    let nonce_bytes = random_number.to_be_bytes();
    let mut out = [0_u8; 32];
    match algo {
        HashAlgo::Sha1 => {
            let mut hasher = Sha1::new();
            hasher.update(&time);
            hasher.update(&nonce_bytes);
            hasher.update(username.as_bytes());
            hasher.update(password.as_bytes());
            let sum = hasher.finalize();
            out[..20].copy_from_slice(&sum);
        }
        HashAlgo::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(&time);
            hasher.update(&nonce_bytes);
            hasher.update(username.as_bytes());
            hasher.update(password.as_bytes());
            out = hasher.finalize();
        }
    }
    out
}

/// Compares two byte slices in constant time with respect to their contents.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-1 streaming hasher.
#[derive(Debug, Clone)]
pub struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    /// Creates a new SHA-1 hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buf: [0_u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Computes the SHA-1 digest of `data` in a single call.
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 20] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    /// Feeds bytes into the hasher.
    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        while !input.is_empty() {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..(self.buf_len + take)].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha1_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
    }

    /// Finalizes the hash and returns the 20-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha1_compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        sha1_compress(&mut self.state, &block);

        let mut out = [0_u8; 20];
        for (idx, word) in self.state.iter().enumerate() {
            out[(idx * 4)..(idx * 4 + 4)].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut schedule = [0_u32; 80];
    for (idx, word) in schedule.iter_mut().enumerate().take(16) {
        let off = idx * 4;
        *word = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for idx in 16..80 {
        schedule[idx] =
            (schedule[idx - 3] ^ schedule[idx - 8] ^ schedule[idx - 14] ^ schedule[idx - 16])
                .rotate_left(1);
    }

    let mut r0 = state[0];
    let mut r1 = state[1];
    let mut r2 = state[2];
    let mut r3 = state[3];
    let mut r4 = state[4];

    for (idx, &word) in schedule.iter().enumerate() {
        let (mix, round_k) = match idx {
            0..=19 => ((r1 & r2) | ((!r1) & r3), 0x5A82_7999_u32),
            20..=39 => (r1 ^ r2 ^ r3, 0x6ED9_EBA1_u32),
            40..=59 => ((r1 & r2) | (r1 & r3) | (r2 & r3), 0x8F1B_BCDC_u32),
            _ => (r1 ^ r2 ^ r3, 0xCA62_C1D6_u32),
        };
        let temp = r0
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(r4)
            .wrapping_add(round_k)
            .wrapping_add(word);
        r4 = r3;
        r3 = r2;
        r2 = r1.rotate_left(30);
        r1 = r0;
        r0 = temp;
    }

    state[0] = state[0].wrapping_add(r0);
    state[1] = state[1].wrapping_add(r1);
    state[2] = state[2].wrapping_add(r2);
    state[3] = state[3].wrapping_add(r3);
    state[4] = state[4].wrapping_add(r4);
}

const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

/// Pure-Rust FIPS 180-4 SHA-256 streaming hasher.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [
                0x6A09_E667,
                0xBB67_AE85,
                0x3C6E_F372,
                0xA54F_F53A,
                0x510E_527F,
                0x9B05_688C,
                0x1F83_D9AB,
                0x5BE0_CD19,
            ],
            buf: [0_u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Computes the SHA-256 digest of `data` in a single call.
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    /// Feeds bytes into the hasher.
    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        while !input.is_empty() {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..(self.buf_len + take)].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
    }

    /// Finalizes the hash and returns the 32-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha256_compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        sha256_compress(&mut self.state, &block);

        let mut out = [0_u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[(idx * 4)..(idx * 4 + 4)].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0_u32; 64];
    for (idx, word) in schedule.iter_mut().enumerate().take(16) {
        let off = idx * 4;
        *word = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for idx in 16..64 {
        let s0 = schedule[idx - 15].rotate_right(7)
            ^ schedule[idx - 15].rotate_right(18)
            ^ (schedule[idx - 15] >> 3);
        let s1 = schedule[idx - 2].rotate_right(17)
            ^ schedule[idx - 2].rotate_right(19)
            ^ (schedule[idx - 2] >> 10);
        schedule[idx] = schedule[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[idx - 7])
            .wrapping_add(s1);
    }

    let mut r0 = state[0];
    let mut r1 = state[1];
    let mut r2 = state[2];
    let mut r3 = state[3];
    let mut r4 = state[4];
    let mut r5 = state[5];
    let mut r6 = state[6];
    let mut r7 = state[7];

    for idx in 0..64 {
        let big_s1 = r4.rotate_right(6) ^ r4.rotate_right(11) ^ r4.rotate_right(25);
        let ch = (r4 & r5) ^ ((!r4) & r6);
        let temp1 = r7
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[idx])
            .wrapping_add(schedule[idx]);
        let big_s0 = r0.rotate_right(2) ^ r0.rotate_right(13) ^ r0.rotate_right(22);
        let maj = (r0 & r1) ^ (r0 & r2) ^ (r1 & r2);
        let temp2 = big_s0.wrapping_add(maj);

        r7 = r6;
        r6 = r5;
        r5 = r4;
        r4 = r3.wrapping_add(temp1);
        r3 = r2;
        r2 = r1;
        r1 = r0;
        r0 = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(r0);
    state[1] = state[1].wrapping_add(r1);
    state[2] = state[2].wrapping_add(r2);
    state[3] = state[3].wrapping_add(r3);
    state[4] = state[4].wrapping_add(r4);
    state[5] = state[5].wrapping_add(r5);
    state[6] = state[6].wrapping_add(r6);
    state[7] = state[7].wrapping_add(r7);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn fips_180_4_sha1_vectors() {
        assert_eq!(
            to_hex(&Sha1::digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            to_hex(&Sha1::digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            to_hex(&Sha1::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        let multi = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            to_hex(&Sha1::digest(multi)),
            "a49b2446a02c645bf419f995b67091253a04a259"
        );
    }

    #[test]
    fn fips_180_4_sha256_vectors() {
        assert_eq!(
            to_hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let multi = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            to_hex(&Sha256::digest(multi)),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn isp1_roundtrip_and_tamper_rejection() {
        let time = CdsTime::from_unix(1_735_689_600, 123_456_789);
        for algo in [HashAlgo::Sha1, HashAlgo::Sha256] {
            let creds = Isp1Credentials::create(algo, "ground-op", "s3cr3t!", time, 0xCAFE_BABE);
            assert!(creds.verify("ground-op", "s3cr3t!").is_ok());
            assert!(creds.verify("ground-op", "wrong").is_err());
            assert!(creds.verify("other-op", "s3cr3t!").is_err());

            let encoded = creds.encode().unwrap_or_default();
            let decoded = Isp1Credentials::decode(&encoded);
            assert_eq!(decoded.ok(), Some(creds));
        }
    }

    #[test]
    fn constant_time_eq_behaves_correctly() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"hellx"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }
}
