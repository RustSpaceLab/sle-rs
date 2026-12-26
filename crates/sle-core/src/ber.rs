//! ITU-T X.690 ASN.1 Basic Encoding Rules (BER) codec.
//!
//! Supports universal and context-specific tags (short and high-tag-number form),
//! short and long definite lengths, `BOOLEAN`, `INTEGER`, `OCTET STRING`,
//! `VisibleString`, `NULL`, `OBJECT IDENTIFIER`, and `SEQUENCE` / constructed
//! context-specific elements with bounded nesting depth ([`MAX_BER_DEPTH`]).

use crate::error::SleError;

/// Maximum permitted ASN.1 BER nesting depth.
pub const MAX_BER_DEPTH: usize = 16;

/// Universal tag number for `BOOLEAN`.
pub const TAG_BOOLEAN: u32 = 1;
/// Universal tag number for `INTEGER`.
pub const TAG_INTEGER: u32 = 2;
/// Universal tag number for `OCTET STRING`.
pub const TAG_OCTET_STRING: u32 = 4;
/// Universal tag number for `NULL`.
pub const TAG_NULL: u32 = 5;
/// Universal tag number for `OBJECT IDENTIFIER`.
pub const TAG_OBJECT_IDENTIFIER: u32 = 6;
/// Universal tag number for `SEQUENCE`.
pub const TAG_SEQUENCE: u32 = 16;
/// Universal tag number for `VisibleString`.
pub const TAG_VISIBLE_STRING: u32 = 26;

/// ASN.1 BER tag class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagClass {
    /// Universal class (`0b00`).
    Universal,
    /// Application class (`0b01`).
    Application,
    /// Context-specific class (`0b10`).
    ContextSpecific,
    /// Private class (`0b11`).
    Private,
}

impl TagClass {
    const fn to_bits(self) -> u8 {
        match self {
            Self::Universal => 0b0000_0000,
            Self::Application => 0b0100_0000,
            Self::ContextSpecific => 0b1000_0000,
            Self::Private => 0b1100_0000,
        }
    }

    const fn from_bits(byte: u8) -> Self {
        match byte & 0b1100_0000 {
            0b0000_0000 => Self::Universal,
            0b0100_0000 => Self::Application,
            0b1000_0000 => Self::ContextSpecific,
            _ => Self::Private,
        }
    }
}

/// Decoded ASN.1 BER tag identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerTag {
    /// Tag class.
    pub class: TagClass,
    /// Whether the element is constructed (`true`) or primitive (`false`).
    pub constructed: bool,
    /// Tag number (supports short form `0..=30` and high-tag-number form `>= 31`).
    pub number: u32,
}

impl BerTag {
    /// Creates a primitive universal tag.
    #[must_use]
    pub const fn universal(number: u32) -> Self {
        Self {
            class: TagClass::Universal,
            constructed: false,
            number,
        }
    }

    /// Creates a constructed universal tag (e.g. `SEQUENCE`).
    #[must_use]
    pub const fn universal_constructed(number: u32) -> Self {
        Self {
            class: TagClass::Universal,
            constructed: true,
            number,
        }
    }

    /// Creates a primitive context-specific tag (`[n]`).
    #[must_use]
    pub const fn context(number: u32) -> Self {
        Self {
            class: TagClass::ContextSpecific,
            constructed: false,
            number,
        }
    }

    /// Creates a constructed context-specific tag (`[n]` constructed).
    #[must_use]
    pub const fn context_constructed(number: u32) -> Self {
        Self {
            class: TagClass::ContextSpecific,
            constructed: true,
            number,
        }
    }

    /// Standard `BOOLEAN` tag.
    pub const BOOLEAN: Self = Self::universal(TAG_BOOLEAN);
    /// Standard `INTEGER` tag.
    pub const INTEGER: Self = Self::universal(TAG_INTEGER);
    /// Standard `OCTET STRING` tag.
    pub const OCTET_STRING: Self = Self::universal(TAG_OCTET_STRING);
    /// Standard `NULL` tag.
    pub const NULL: Self = Self::universal(TAG_NULL);
    /// Standard `OBJECT IDENTIFIER` tag.
    pub const OID: Self = Self::universal(TAG_OBJECT_IDENTIFIER);
    /// Standard `SEQUENCE` tag.
    pub const SEQUENCE: Self = Self::universal_constructed(TAG_SEQUENCE);
    /// Standard `VisibleString` tag.
    pub const VISIBLE_STRING: Self = Self::universal(TAG_VISIBLE_STRING);
}

/// Borrowed zero-copy ASN.1 BER Tag-Length-Value element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerTlv<'a> {
    /// Decoded element tag.
    pub tag: BerTag,
    /// Borrowed slice containing the element value octets.
    pub value: &'a [u8],
}

/// Reusable ASN.1 BER encoder backed by a single byte buffer.
#[derive(Debug, Clone, Default)]
pub struct BerEncoder {
    buf: Vec<u8>,
}

impl BerEncoder {
    /// Creates an empty BER encoder.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates a BER encoder with pre-allocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Clears the buffer while preserving its allocated capacity for reuse.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Returns the encoded bytes so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Consumes the encoder and returns the encoded byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Appends a pre-encoded TLV element.
    pub fn write_tlv(&mut self, tag: BerTag, value: &[u8]) {
        self.write_tag(tag);
        self.write_length(value.len());
        self.buf.extend_from_slice(value);
    }

    /// Encodes a BER tag identifier (short or high-tag-number form).
    pub fn write_tag(&mut self, tag: BerTag) {
        let mut first = tag.class.to_bits();
        if tag.constructed {
            first |= 0b0010_0000;
        }
        if tag.number < 31 {
            #[expect(clippy::cast_possible_truncation, reason = "tag.number < 31")]
            self.buf.push(first | (tag.number as u8));
            return;
        }
        self.buf.push(first | 0x1F);
        let mut num = tag.number;
        let mut stack = [0_u8; 5];
        let mut count = 0_usize;
        while num > 0 {
            let part = (num & 0x7F) as u8;
            stack[count] = part;
            count += 1;
            num >>= 7;
        }
        while count > 0 {
            count -= 1;
            let mut byte = stack[count];
            if count > 0 {
                byte |= 0x80;
            }
            self.buf.push(byte);
        }
    }

    /// Encodes a definite BER length (short form `0..=127` or minimal long form).
    pub fn write_length(&mut self, len: usize) {
        if len < 128 {
            #[expect(clippy::cast_possible_truncation, reason = "len < 128")]
            self.buf.push(len as u8);
            return;
        }
        let be = len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let num_bytes = be.len() - first_nz;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "usize byte count <= 8 fits in u8"
        )]
        self.buf.push(0x80 | (num_bytes as u8));
        self.buf.extend_from_slice(&be[first_nz..]);
    }

    /// Encodes a `BOOLEAN` element with the given tag.
    pub fn write_bool_with_tag(&mut self, tag: BerTag, value: bool) {
        self.write_tlv(tag, &[if value { 0xFF } else { 0x00 }]);
    }

    /// Encodes a universal `BOOLEAN` element.
    pub fn write_bool(&mut self, value: bool) {
        self.write_bool_with_tag(BerTag::BOOLEAN, value);
    }

    /// Encodes a universal `NULL` element.
    pub fn write_null(&mut self) {
        self.write_tlv(BerTag::NULL, &[]);
    }

    /// Encodes an unsigned integer as a minimal two's-complement BER `INTEGER`.
    pub fn write_u64_with_tag(&mut self, tag: BerTag, value: u64) {
        let be = value.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
        let slice = &be[first_nz..];
        let needs_pad = (slice[0] & 0x80) != 0;
        self.write_tag(tag);
        self.write_length(slice.len() + usize::from(needs_pad));
        if needs_pad {
            self.buf.push(0x00);
        }
        self.buf.extend_from_slice(slice);
    }

    /// Encodes a universal unsigned `INTEGER`.
    pub fn write_u64(&mut self, value: u64) {
        self.write_u64_with_tag(BerTag::INTEGER, value);
    }

    /// Encodes a signed integer as a minimal two's-complement BER `INTEGER`.
    pub fn write_i64_with_tag(&mut self, tag: BerTag, value: i64) {
        let be = value.to_be_bytes();
        let mut start = 0_usize;
        while start + 1 < be.len() {
            let b0 = be[start];
            let b1 = be[start + 1];
            if (b0 == 0x00 && (b1 & 0x80) == 0) || (b0 == 0xFF && (b1 & 0x80) != 0) {
                start += 1;
            } else {
                break;
            }
        }
        self.write_tlv(tag, &be[start..]);
    }

    /// Encodes a universal signed `INTEGER`.
    pub fn write_i64(&mut self, value: i64) {
        self.write_i64_with_tag(BerTag::INTEGER, value);
    }

    /// Encodes an `OCTET STRING` element with the given tag.
    pub fn write_octet_string_with_tag(&mut self, tag: BerTag, bytes: &[u8]) {
        self.write_tlv(tag, bytes);
    }

    /// Encodes a universal `OCTET STRING`.
    pub fn write_octet_string(&mut self, bytes: &[u8]) {
        self.write_octet_string_with_tag(BerTag::OCTET_STRING, bytes);
    }

    /// Encodes a `VisibleString` element with the given tag.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidBer`] if `value` contains non-ASCII bytes.
    pub fn write_visible_string_with_tag(
        &mut self,
        tag: BerTag,
        value: &str,
    ) -> Result<(), SleError> {
        if !value.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(SleError::invalid_ber(format!(
                "VisibleString must contain printable ASCII (0x20..=0x7E): {value:?}"
            )));
        }
        self.write_tlv(tag, value.as_bytes());
        Ok(())
    }

    /// Encodes a universal `VisibleString`.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidBer`] if `value` contains non-printable ASCII.
    pub fn write_visible_string(&mut self, value: &str) -> Result<(), SleError> {
        self.write_visible_string_with_tag(BerTag::VISIBLE_STRING, value)
    }

    /// Encodes a universal `OBJECT IDENTIFIER` from its integer arc components.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidBer`] if fewer than two arcs are supplied or
    /// the first two arcs violate X.690 range rules.
    pub fn write_oid(&mut self, arcs: &[u32]) -> Result<(), SleError> {
        if arcs.len() < 2 {
            return Err(SleError::invalid_ber("OID must have at least two arcs"));
        }
        if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
            return Err(SleError::invalid_ber(format!(
                "invalid leading OID arcs [{}, {}]",
                arcs[0], arcs[1]
            )));
        }
        let mut content = Vec::with_capacity(arcs.len() * 2);
        encode_base128(arcs[0] * 40 + arcs[1], &mut content);
        for &arc in &arcs[2..] {
            encode_base128(arc, &mut content);
        }
        self.write_tlv(BerTag::OID, &content);
        Ok(())
    }

    /// Encodes a constructed element in-place using a single backing buffer.
    ///
    /// Writes the tag, reserves 1 byte for short length, executes `f`, and
    /// shifts the encoded body only when the content length requires long form.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn write_constructed<F>(&mut self, tag: BerTag, f: F) -> Result<(), SleError>
    where
        F: FnOnce(&mut Self) -> Result<(), SleError>,
    {
        self.write_tag(tag);
        let len_pos = self.buf.len();
        self.buf.push(0); // optimistic 1-byte length placeholder
        let body_start = self.buf.len();
        if let Err(err) = f(self) {
            self.buf.truncate(len_pos);
            return Err(err);
        }
        let body_len = self.buf.len() - body_start;
        if body_len < 128 {
            #[expect(clippy::cast_possible_truncation, reason = "body_len < 128")]
            let short = body_len as u8;
            self.buf[len_pos] = short;
            return Ok(());
        }
        let be = body_len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nz..];
        let extra = len_bytes.len();
        self.buf.resize(self.buf.len() + extra, 0);
        self.buf
            .copy_within(body_start..(body_start + body_len), body_start + extra);
        #[expect(clippy::cast_possible_truncation, reason = "extra <= 8 fits in u8")]
        let lead = 0x80 | (extra as u8);
        self.buf[len_pos] = lead;
        self.buf[(len_pos + 1)..(len_pos + 1 + extra)].copy_from_slice(len_bytes);
        Ok(())
    }

    /// Encodes a universal `SEQUENCE` element in-place.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn write_sequence<F>(&mut self, f: F) -> Result<(), SleError>
    where
        F: FnOnce(&mut Self) -> Result<(), SleError>,
    {
        self.write_constructed(BerTag::SEQUENCE, f)
    }
}

fn encode_base128(mut value: u32, out: &mut Vec<u8>) {
    if value == 0 {
        out.push(0);
        return;
    }
    let mut stack = [0_u8; 5];
    let mut count = 0_usize;
    while value > 0 {
        let part = (value & 0x7F) as u8;
        stack[count] = part;
        count += 1;
        value >>= 7;
    }
    while count > 0 {
        count -= 1;
        let mut byte = stack[count];
        if count > 0 {
            byte |= 0x80;
        }
        out.push(byte);
    }
}

/// Zero-copy ASN.1 BER decoder with bounded nesting depth.
#[derive(Debug, Clone, Copy)]
pub struct BerDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> BerDecoder<'a> {
    /// Creates a new decoder starting at depth `0`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            depth: 0,
        }
    }

    /// Returns the unread trailing slice.
    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// Returns `true` when all bytes in this decoder window have been consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Returns the current nesting depth.
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Peeks at the next tag without advancing the cursor.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::UnexpectedEof`] or [`SleError::InvalidBer`] if the
    /// next tag cannot be parsed.
    pub fn peek_tag(&self) -> Result<BerTag, SleError> {
        let mut copy = *self;
        copy.read_tag()
    }

    fn read_byte(&mut self) -> Result<u8, SleError> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or(SleError::UnexpectedEof { context: "BER" })?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_tag(&mut self) -> Result<BerTag, SleError> {
        let first = self.read_byte()?;
        let class = TagClass::from_bits(first);
        let constructed = (first & 0b0010_0000) != 0;
        let low = first & 0x1F;
        if low < 0x1F {
            return Ok(BerTag {
                class,
                constructed,
                number: u32::from(low),
            });
        }
        let mut number = 0_u32;
        for _ in 0..5 {
            let byte = self.read_byte()?;
            number = number
                .checked_shl(7)
                .ok_or_else(|| SleError::invalid_ber("high tag number overflow"))?;
            number |= u32::from(byte & 0x7F);
            if (byte & 0x80) == 0 {
                return Ok(BerTag {
                    class,
                    constructed,
                    number,
                });
            }
        }
        Err(SleError::invalid_ber("high tag number exceeds 32 bits"))
    }

    fn read_length(&mut self) -> Result<usize, SleError> {
        let first = self.read_byte()?;
        if first < 0x80 {
            return Ok(usize::from(first));
        }
        if first == 0x80 {
            return Err(SleError::invalid_ber(
                "indefinite BER length is unsupported",
            ));
        }
        if first == 0xFF {
            return Err(SleError::invalid_ber("reserved BER length octet 0xFF"));
        }
        let num_bytes = usize::from(first & 0x7F);
        if num_bytes > core::mem::size_of::<usize>() {
            return Err(SleError::invalid_ber(format!(
                "BER length field too large ({num_bytes} bytes)"
            )));
        }
        let mut len = 0_usize;
        for _ in 0..num_bytes {
            let b = self.read_byte()?;
            len = len
                .checked_shl(8)
                .ok_or_else(|| SleError::invalid_ber("BER length overflow"))?;
            len |= usize::from(b);
        }
        Ok(len)
    }

    /// Reads the next Tag-Length-Value element.
    ///
    /// # Errors
    ///
    /// Returns an error on EOF, invalid tag, invalid/indefinite length, or length
    /// extending past the end of the slice.
    pub fn read_tlv(&mut self) -> Result<BerTlv<'a>, SleError> {
        let tag = self.read_tag()?;
        let len = self.read_length()?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| SleError::invalid_ber("BER value bounds overflow"))?;
        let value = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| SleError::invalid_ber("BER element length exceeds buffer"))?;
        self.pos = end;
        Ok(BerTlv { tag, value })
    }

    /// Reads a TLV element and asserts its tag matches `expected`.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::UnexpectedTag`] if the tag differs.
    pub fn expect_tlv(&mut self, expected: BerTag) -> Result<BerTlv<'a>, SleError> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected {
            return Err(SleError::UnexpectedTag {
                expected: format!("{expected:?}"),
                actual: format!("{:?}", tlv.tag),
            });
        }
        Ok(tlv)
    }

    /// Enters a constructed element with `expected` tag, enforcing [`MAX_BER_DEPTH`].
    ///
    /// # Errors
    ///
    /// Returns [`SleError::BerDepthExceeded`] if nesting exceeds [`MAX_BER_DEPTH`],
    /// or [`SleError::UnexpectedTag`] if the tag does not match.
    pub fn enter_constructed(&mut self, expected: BerTag) -> Result<Self, SleError> {
        if self.depth >= MAX_BER_DEPTH {
            return Err(SleError::BerDepthExceeded { max: MAX_BER_DEPTH });
        }
        let tlv = self.expect_tlv(expected)?;
        Ok(Self {
            data: tlv.value,
            pos: 0,
            depth: self.depth + 1,
        })
    }

    /// Enters a universal `SEQUENCE` element.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::enter_constructed`].
    pub fn enter_sequence(&mut self) -> Result<Self, SleError> {
        self.enter_constructed(BerTag::SEQUENCE)
    }

    /// Decodes a `BOOLEAN` with the specified tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag differs or the value length is not 1.
    pub fn read_bool_with_tag(&mut self, tag: BerTag) -> Result<bool, SleError> {
        let tlv = self.expect_tlv(tag)?;
        if tlv.value.len() != 1 {
            return Err(SleError::invalid_ber(format!(
                "BOOLEAN must be 1 byte, got {}",
                tlv.value.len()
            )));
        }
        Ok(tlv.value[0] != 0)
    }

    /// Decodes a universal `BOOLEAN`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::read_bool_with_tag`].
    pub fn read_bool(&mut self) -> Result<bool, SleError> {
        self.read_bool_with_tag(BerTag::BOOLEAN)
    }

    /// Decodes a universal `NULL`.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag differs or length is non-zero.
    pub fn read_null(&mut self) -> Result<(), SleError> {
        let tlv = self.expect_tlv(BerTag::NULL)?;
        if !tlv.value.is_empty() {
            return Err(SleError::invalid_ber("NULL element must have length 0"));
        }
        Ok(())
    }

    /// Decodes an unsigned `INTEGER` with the specified tag into `u64`.
    ///
    /// # Errors
    ///
    /// Returns an error if the integer is empty, negative, or overflows `u64`.
    pub fn read_u64_with_tag(&mut self, tag: BerTag) -> Result<u64, SleError> {
        let tlv = self.expect_tlv(tag)?;
        decode_u64_bytes(tlv.value)
    }

    /// Decodes a universal unsigned `INTEGER`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::read_u64_with_tag`].
    pub fn read_u64(&mut self) -> Result<u64, SleError> {
        self.read_u64_with_tag(BerTag::INTEGER)
    }

    /// Decodes a signed `INTEGER` with the specified tag into `i64`.
    ///
    /// # Errors
    ///
    /// Returns an error if the integer is empty or overflows `i64`.
    pub fn read_i64_with_tag(&mut self, tag: BerTag) -> Result<i64, SleError> {
        let tlv = self.expect_tlv(tag)?;
        decode_i64_bytes(tlv.value)
    }

    /// Decodes a universal signed `INTEGER`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::read_i64_with_tag`].
    pub fn read_i64(&mut self) -> Result<i64, SleError> {
        self.read_i64_with_tag(BerTag::INTEGER)
    }

    /// Decodes an `OCTET STRING` with the specified tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag differs.
    pub fn read_octet_string_with_tag(&mut self, tag: BerTag) -> Result<&'a [u8], SleError> {
        Ok(self.expect_tlv(tag)?.value)
    }

    /// Decodes a universal `OCTET STRING`.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag differs.
    pub fn read_octet_string(&mut self) -> Result<&'a [u8], SleError> {
        self.read_octet_string_with_tag(BerTag::OCTET_STRING)
    }

    /// Decodes a `VisibleString` with the specified tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag differs or bytes are not printable ASCII.
    pub fn read_visible_string_with_tag(&mut self, tag: BerTag) -> Result<&'a str, SleError> {
        let bytes = self.expect_tlv(tag)?.value;
        if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
            return Err(SleError::invalid_ber(
                "VisibleString contains non-printable ASCII bytes",
            ));
        }
        core::str::from_utf8(bytes)
            .map_err(|_| SleError::invalid_ber("VisibleString is not valid UTF-8"))
    }

    /// Decodes a universal `VisibleString`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::read_visible_string_with_tag`].
    pub fn read_visible_string(&mut self) -> Result<&'a str, SleError> {
        self.read_visible_string_with_tag(BerTag::VISIBLE_STRING)
    }

    /// Decodes a universal `OBJECT IDENTIFIER` into its integer arcs.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed base-128 subidentifiers or empty content.
    pub fn read_oid(&mut self) -> Result<Vec<u32>, SleError> {
        let bytes = self.expect_tlv(BerTag::OID)?.value;
        if bytes.is_empty() {
            return Err(SleError::invalid_ber("OID must not be empty"));
        }
        let mut idx = 0_usize;
        let first = decode_base128(bytes, &mut idx)?;
        let (a0, a1) = if first < 40 {
            (0, first)
        } else if first < 80 {
            (1, first - 40)
        } else {
            (2, first - 80)
        };
        let mut arcs = vec![a0, a1];
        while idx < bytes.len() {
            arcs.push(decode_base128(bytes, &mut idx)?);
        }
        Ok(arcs)
    }

    /// Verifies that no trailing bytes remain in this decoder window.
    ///
    /// # Errors
    ///
    /// Returns [`SleError::InvalidBer`] if trailing bytes are present.
    pub fn expect_end(&self) -> Result<(), SleError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(SleError::invalid_ber(format!(
                "unexpected {} trailing BER byte(s)",
                self.data.len() - self.pos
            )))
        }
    }
}

/// Decodes a BER `INTEGER` value slice as an unsigned `u64`.
///
/// # Errors
///
/// Returns [`SleError::InvalidBer`] if empty, negative, or overflowing `u64`.
pub fn decode_u64_bytes(bytes: &[u8]) -> Result<u64, SleError> {
    if bytes.is_empty() {
        return Err(SleError::invalid_ber("INTEGER must not be empty"));
    }
    if (bytes[0] & 0x80) != 0 {
        return Err(SleError::invalid_ber("expected non-negative INTEGER"));
    }
    let slice = if bytes[0] == 0 && bytes.len() > 1 {
        &bytes[1..]
    } else {
        bytes
    };
    if slice.len() > 8 {
        return Err(SleError::invalid_ber("INTEGER overflows u64"));
    }
    let mut val = 0_u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

/// Decodes a BER `INTEGER` value slice as a signed `i64`.
///
/// # Errors
///
/// Returns [`SleError::InvalidBer`] if empty or overflowing `i64`.
pub fn decode_i64_bytes(bytes: &[u8]) -> Result<i64, SleError> {
    if bytes.is_empty() {
        return Err(SleError::invalid_ber("INTEGER must not be empty"));
    }
    if bytes.len() > 8 {
        return Err(SleError::invalid_ber("INTEGER overflows i64"));
    }
    let sign_extend = if (bytes[0] & 0x80) != 0 { 0xFF } else { 0x00 };
    let mut buf = [sign_extend; 8];
    let offset = 8 - bytes.len();
    buf[offset..].copy_from_slice(bytes);
    Ok(i64::from_be_bytes(buf))
}

fn decode_base128(bytes: &[u8], idx: &mut usize) -> Result<u32, SleError> {
    let mut value = 0_u32;
    for _ in 0..5 {
        let byte = *bytes
            .get(*idx)
            .ok_or_else(|| SleError::invalid_ber("truncated OID subidentifier"))?;
        *idx += 1;
        value = value
            .checked_shl(7)
            .ok_or_else(|| SleError::invalid_ber("OID subidentifier overflow"))?;
        value |= u32::from(byte & 0x7F);
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err(SleError::invalid_ber("OID subidentifier exceeds 32 bits"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_and_sequence_roundtrip() {
        let mut enc = BerEncoder::new();
        let res = enc.write_sequence(|s| {
            s.write_bool(true);
            s.write_u64(0);
            s.write_u64(128);
            s.write_i64(-1);
            s.write_i64(-32_768);
            s.write_octet_string(&[0xDE, 0xAD, 0xBE, 0xEF]);
            s.write_visible_string("CCSDS-SLE")?;
            s.write_null();
            s.write_oid(&[1, 3, 112, 4, 3, 1, 2])?;
            s.write_u64_with_tag(BerTag::context(100), 42);
            Ok(())
        });
        assert!(res.is_ok());

        let mut dec = BerDecoder::new(enc.as_slice());
        let mut seq = match dec.enter_sequence() {
            Ok(d) => d,
            Err(e) => {
                assert!(matches!(e, SleError::Io(_)), "unexpected error: {e}");
                return;
            }
        };
        assert_eq!(seq.read_bool().ok(), Some(true));
        assert_eq!(seq.read_u64().ok(), Some(0));
        assert_eq!(seq.read_u64().ok(), Some(128));
        assert_eq!(seq.read_i64().ok(), Some(-1));
        assert_eq!(seq.read_i64().ok(), Some(-32_768));
        assert_eq!(
            seq.read_octet_string().ok(),
            Some([0xDE, 0xAD, 0xBE, 0xEF].as_slice())
        );
        assert_eq!(seq.read_visible_string().ok(), Some("CCSDS-SLE"));
        assert!(seq.read_null().is_ok());
        assert_eq!(seq.read_oid().ok(), Some(vec![1, 3, 112, 4, 3, 1, 2]));
        assert_eq!(seq.read_u64_with_tag(BerTag::context(100)).ok(), Some(42));
        assert!(seq.expect_end().is_ok());
        assert!(dec.expect_end().is_ok());
    }

    #[test]
    fn long_definite_length_roundtrip() {
        let payload = vec![0xAB_u8; 300];
        let mut enc = BerEncoder::new();
        assert!(
            enc.write_sequence(|s| {
                s.write_octet_string(&payload);
                Ok(())
            })
            .is_ok()
        );

        let mut dec = BerDecoder::new(enc.as_slice());
        let mut seq = match dec.enter_sequence() {
            Ok(d) => d,
            Err(e) => {
                assert!(matches!(e, SleError::Io(_)), "unexpected error: {e}");
                return;
            }
        };
        assert_eq!(seq.read_octet_string().ok(), Some(payload.as_slice()));
        assert!(seq.expect_end().is_ok());
    }

    #[test]
    fn rejects_malformed_lengths_and_excess_depth() {
        // Indefinite length 0x80 must be rejected.
        let mut dec = BerDecoder::new(&[0x30, 0x80, 0x00, 0x00]);
        assert!(dec.read_tlv().is_err());

        // Truncated element length must be rejected.
        let mut dec = BerDecoder::new(&[0x04, 0x10, 0x01, 0x02]);
        assert!(dec.read_tlv().is_err());

        // Exceeding MAX_BER_DEPTH must return BerDepthExceeded.
        let mut nested = vec![0x05_u8, 0x00];
        for _ in 0..=MAX_BER_DEPTH + 2 {
            let mut outer = Vec::with_capacity(nested.len() + 2);
            outer.push(0x30);
            #[expect(clippy::cast_possible_truncation, reason = "small test vector")]
            outer.push(nested.len() as u8);
            outer.extend_from_slice(&nested);
            nested = outer;
        }
        let mut dec = BerDecoder::new(&nested);
        let mut hit_limit = false;
        for _ in 0..=(MAX_BER_DEPTH + 2) {
            match dec.enter_sequence() {
                Ok(inner) => dec = inner,
                Err(SleError::BerDepthExceeded { .. }) => {
                    hit_limit = true;
                    break;
                }
                Err(_) => break,
            }
        }
        assert!(hit_limit);
    }
}
