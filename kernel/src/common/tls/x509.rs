// LENAOS-LINK: 1c26f5b6-2ef8-58d3-9131-fc3291e8e664 component=x509 area=x509
//! Minimal X.509 certificate parsing and chain verification.
//!
//! Only what TLS client authentication of a server needs: DER TLV
//! walking, TBS/subject/issuer/validity/SPKI extraction, SAN (+CN
//! only when no SAN) hostname matching, and RSA (PKCS#1 v1.5 /
//! RSASSA-PSS) + ECDSA signature verification, SHA-256/384/512.
//! Extension parsing is strict: malformed or duplicated
//! extensions, TBS/outer algorithm mismatch, and non-calendar
//! validity dates all fail closed; intermediate EKU, keyUsage
//! and pathLenConstraint are enforced during path building.
//!
//! Every parse is bounds-checked; a malformed certificate fails
//! closed with `X509Error`, never a panic. Trust anchors are the
//! Mozilla root store, plus the TEST-ONLY CA (`test_ca.rs`) only
//! when the off-by-default `test-ca` feature is compiled in.

use alloc::string::String;
use alloc::vec::Vec;
use crate::crypto::rsa::{self, RsaHash, RsaPublicKey};

/// Errors from certificate parsing / verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Error {
    Malformed,
    UnexpectedTag,
    UnexpectedEof,
    UnsupportedAlgorithm,
    UnsupportedSignatureScheme,
    BadSignature,
    ChainDoesNotTerminateAtAnchor,
    IssuerMismatch,
    NotCa,
    Expired,
    NotYetValid,
    HostnameMismatch,
    /// Extended key usage present but does not permit this use
    /// (Stage 76: leaf without serverAuth, OCSP responder
    /// without OCSP-signing).
    WrongKeyUsage,
}

/// OID value bytes (without tag/length) for the algorithms we know.
mod oid {
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    pub const SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    pub const SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    pub const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    pub const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    pub const ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const CURVE_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const CURVE_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    pub const CURVE_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    pub const SAN: &[u8] = &[0x55, 0x1d, 0x11];
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    /// authorityInfoAccess 1.3.6.1.5.5.7.1.1
    pub const AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
    /// cRLDistributionPoints 2.5.29.31
    pub const CDP: &[u8] = &[0x55, 0x1d, 0x1f];
    /// id-ad-ocsp 1.3.6.1.5.5.7.48.1 (AIA access method)
    pub const AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
}

/// EKU purpose OIDs (value bytes) checked by this kernel.
pub mod eku {
    /// anyExtendedKeyUsage 2.5.29.37.0
    pub const ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
    /// serverAuth 1.3.6.1.5.5.7.3.1
    pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    /// clientAuth 1.3.6.1.5.5.7.3.2
    pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    /// OCSP signing 1.3.6.1.5.5.7.3.9
    pub const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
}

/// keyUsage bit positions (RFC 5280 §4.2.1.3).
pub mod ku {
    pub const DIGITAL_SIGNATURE: u8 = 0;
    pub const KEY_CERT_SIGN: u8 = 5;
    pub const CRL_SIGN: u8 = 6;
}

/// Signature scheme of a certificate or CertificateVerify message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigScheme {
    RsaPkcs1(RsaHash),
    RsaPss(RsaHash, usize), // hash, salt length
    Ecdsa(RsaHash),
}

/// Parsed public key (RSA only; anything else is Unsupported).
#[derive(Debug, Clone)]
pub enum PublicKey {
    Rsa(RsaPublicKey),
    /// EC point, uncompressed 0x04||X||Y.
    Ec(crate::crypto::ecdsa::Curve, Vec<u8>),
    Unsupported,
}

/// A parsed X.509 certificate (owned copies of the fields TLS needs).
#[derive(Debug, Clone)]
pub struct Certificate {
    /// Full DER encoding (kept for fingerprinting / anchor compare).
    pub der: Vec<u8>,
    /// Raw TBS bytes — what the signature covers.
    pub tbs: Vec<u8>,
    pub signature_scheme: SigScheme,
    pub signature: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    /// Certificate serial number (DER INTEGER contents, Stage 75
    /// revocation checks compare against CRL/OCSP serials).
    pub serial: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
    pub public_key: PublicKey,
    pub san_dns: Vec<String>,
    pub san_ip: Vec<[u8; 4]>,
    pub common_name: String,
    /// basicConstraints cA value; None if the extension is absent.
    pub is_ca: Option<bool>,
    /// basicConstraints pathLenConstraint; None if absent.
    pub path_len: Option<u32>,
    /// keyUsage bits (bit i = usage i, see `ku`); None if absent
    /// (absent = unrestricted, per RFC 5280).
    pub key_usage: Option<u16>,
    /// True when a subjectAltName extension was present at all:
    /// hostname checking then uses SAN only, never the CN.
    pub has_san: bool,
    /// extKeyUsage purposes (OID value bytes); None if absent
    /// (absent = unrestricted, per RFC 5280).
    pub ext_key_usage: Option<Vec<Vec<u8>>>,
    /// OCSP responder URIs from authorityInfoAccess (Stage 76
    /// revocation fetching).
    pub ocsp_urls: Vec<String>,
    /// CRL distribution point URIs (Stage 76 revocation fetching).
    pub crl_urls: Vec<String>,
    /// subjectPublicKey BIT STRING contents (the raw key bytes;
    /// OCSP CertID issuerKeyHash is the hash of exactly this).
    pub spki_bits: Vec<u8>,
}

impl Certificate {
    /// True when EKU is absent (unrestricted) or lists `purpose`
    /// (or anyEKU).
    pub fn eku_allows(&self, purpose: &[u8]) -> bool {
        match &self.ext_key_usage {
            None => true,
            Some(list) => list.iter().any(|o| o == purpose || o == eku::ANY),
        }
    }
    /// True only when EKU is present AND lists `purpose`
    /// explicitly (delegated OCSP responders must carry the
    /// OCSP-signing EKU — absence is not permission there).
    pub fn eku_has(&self, purpose: &[u8]) -> bool {
        match &self.ext_key_usage {
            None => false,
            Some(list) => list.iter().any(|o| o == purpose),
        }
    }
    /// True when keyUsage is absent (unrestricted) or sets `bit`.
    pub fn ku_allows(&self, bit: u8) -> bool {
        match self.key_usage {
            None => true,
            Some(mask) => mask & (1u16 << bit) != 0,
        }
    }
}

/// Minimal DER reader: bounds-checked TLV walking.
struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Read one TLV: returns (tag, value slice). Tag must be a single
    /// byte (no multi-byte tags in X.509). Length must be DER-minimal:
    /// long form only for lengths >= 128, no leading zero length byte.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), X509Error> {
        if self.remaining() < 2 {
            return Err(X509Error::UnexpectedEof);
        }
        let tag = self.buf[self.pos];
        if tag & 0x1f == 0x1f {
            return Err(X509Error::Malformed); // multi-byte tag
        }
        self.pos += 1;
        let len_byte = self.buf[self.pos];
        self.pos += 1;
        let len: usize = if len_byte & 0x80 == 0 {
            len_byte as usize
        } else {
            let nbytes = (len_byte & 0x7f) as usize;
            if nbytes == 0 || nbytes > 2 || self.remaining() < nbytes {
                return Err(X509Error::Malformed);
            }
            if self.buf[self.pos] == 0 {
                return Err(X509Error::Malformed); // non-minimal length
            }
            let mut len = 0usize;
            for _ in 0..nbytes {
                len = (len << 8) | self.buf[self.pos] as usize;
                self.pos += 1;
            }
            if len < 128 {
                return Err(X509Error::Malformed); // long form for short length
            }
            len
        };
        if self.remaining() < len {
            return Err(X509Error::UnexpectedEof);
        }
        let value = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, value))
    }

    /// Read a TLV and require a specific tag; returns the value.
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], X509Error> {
        let (t, v) = self.read_tlv()?;
        if t != tag {
            return Err(X509Error::UnexpectedTag);
        }
        Ok(v)
    }

    /// Read a SEQUENCE's contents as a sub-reader.
    fn seq(&mut self) -> Result<Der<'a>, X509Error> {
        let v = self.expect(0x30)?;
        Ok(Der::new(v))
    }
}

fn oid_to_hash(oid_bytes: &[u8]) -> Result<RsaHash, X509Error> {
    if oid_bytes == oid::SHA256 {
        Ok(RsaHash::Sha256)
    } else if oid_bytes == oid::SHA384 {
        Ok(RsaHash::Sha384)
    } else if oid_bytes == oid::SHA512 {
        Ok(RsaHash::Sha512)
    } else {
        Err(X509Error::UnsupportedAlgorithm)
    }
}

/// Validate OID content bytes: non-empty, base-128 subidentifiers
/// minimal (no leading 0x80) and terminated.
fn valid_oid(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes[bytes.len() - 1] & 0x80 != 0 {
        return false;
    }
    let mut at_start = true;
    for &b in bytes {
        if at_start && b == 0x80 {
            return false;
        }
        at_start = b & 0x80 == 0;
    }
    true
}

/// Parse an AlgorithmIdentifier value: (OID bytes, optional params
/// value). Exactly OID + at most one params TLV, nothing trailing.
fn parse_alg_id(value: &[u8]) -> Result<(&[u8], Option<&[u8]>), X509Error> {
    let mut r = Der::new(value);
    let alg_oid = r.expect(0x06)?;
    if !valid_oid(alg_oid) {
        return Err(X509Error::Malformed);
    }
    let params = if r.is_empty() {
        None
    } else {
        let (tag, p) = r.read_tlv()?;
        if tag == 0x05 && !p.is_empty() {
            return Err(X509Error::Malformed); // NULL must be empty
        }
        Some((tag, p))
    };
    if !r.is_empty() {
        return Err(X509Error::Malformed);
    }
    Ok((alg_oid, params.map(|(_, p)| p)))
}

/// True when AlgorithmIdentifier params are absent or NULL — the
/// only forms allowed for RSA PKCS#1 / hash identifiers.
fn params_absent_or_null(value: &[u8]) -> Result<bool, X509Error> {
    // Re-walk to see the params tag (parse_alg_id drops it).
    let mut r = Der::new(value);
    let _ = r.expect(0x06)?;
    if r.is_empty() {
        return Ok(true);
    }
    let (tag, p) = r.read_tlv()?;
    Ok(tag == 0x05 && p.is_empty())
}

/// Hash AlgorithmIdentifier (SEQUENCE contents) -> hash, params
/// absent/NULL only.
fn parse_hash_alg_id(value: &[u8]) -> Result<RsaHash, X509Error> {
    let (alg_oid, _) = parse_alg_id(value)?;
    if !params_absent_or_null(value)? {
        return Err(X509Error::Malformed);
    }
    oid_to_hash(alg_oid)
}

/// Non-negative DER INTEGER contents -> u32, minimal encoding.
fn parse_uint32(bytes: &[u8]) -> Result<u32, X509Error> {
    if bytes.is_empty() || bytes.len() > 5 || bytes[0] & 0x80 != 0 {
        return Err(X509Error::Malformed); // empty / negative / huge
    }
    if bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        return Err(X509Error::Malformed); // non-minimal
    }
    let mut n: u64 = 0;
    for &b in bytes {
        n = (n << 8) | b as u64;
    }
    u32::try_from(n).map_err(|_| X509Error::Malformed)
}

/// Parse an RSASSA-PSS parameters SEQUENCE (RFC 8017 §A.2.3).
/// Returns (hash, salt_len). Strict and order-independent: each
/// field at most once, unknown fields rejected, hashAlgorithm and
/// maskGenAlgorithm (MGF1 with the SAME hash) both required —
/// their defaults are SHA-1, which we do not accept — saltLength
/// non-negative, trailerField must be 1 when present. The previous
/// parser let a later hashAlgorithm silently override the MGF
/// hash check, so [mgf=SHA-384, hash=SHA-256] was accepted.
fn parse_pss_params(params: Option<&[u8]>) -> Result<(RsaHash, usize), X509Error> {
    let Some(p) = params else {
        return Err(X509Error::UnsupportedAlgorithm); // no params: SHA-1 defaults
    };
    let mut r = Der::new(p);
    let mut hash: Option<RsaHash> = None;
    let mut mgf_hash: Option<RsaHash> = None;
    let mut salt_len: Option<usize> = None;
    let mut trailer_seen = false;
    while !r.is_empty() {
        let (tag, v) = r.read_tlv()?;
        let mut inner = Der::new(v);
        match tag {
            0xa0 => {
                // hashAlgorithm [0] EXPLICIT AlgorithmIdentifier
                if hash.is_some() {
                    return Err(X509Error::Malformed);
                }
                let alg_value = inner.expect(0x30)?;
                hash = Some(parse_hash_alg_id(alg_value)?);
            }
            0xa1 => {
                // maskGenAlgorithm [1] EXPLICIT — must be MGF1(hash)
                if mgf_hash.is_some() {
                    return Err(X509Error::Malformed);
                }
                let alg_value = inner.expect(0x30)?;
                let (mgf_oid, mgf_params) = parse_alg_id(alg_value)?;
                if mgf_oid != oid::MGF1 {
                    return Err(X509Error::UnsupportedAlgorithm);
                }
                // MGF1 params are the hash AlgorithmIdentifier;
                // absent means SHA-1 default — reject.
                let Some(mp) = mgf_params else {
                    return Err(X509Error::UnsupportedAlgorithm);
                };
                mgf_hash = Some(parse_hash_alg_id(mp)?);
            }
            0xa2 => {
                // saltLength [2] EXPLICIT INTEGER
                if salt_len.is_some() {
                    return Err(X509Error::Malformed);
                }
                let int_bytes = inner.expect(0x02)?;
                salt_len = Some(parse_uint32(int_bytes)? as usize);
            }
            0xa3 => {
                // trailerField [3] EXPLICIT INTEGER, must be 1
                if trailer_seen {
                    return Err(X509Error::Malformed);
                }
                trailer_seen = true;
                let int_bytes = inner.expect(0x02)?;
                if parse_uint32(int_bytes)? != 1 {
                    return Err(X509Error::UnsupportedAlgorithm);
                }
            }
            _ => return Err(X509Error::Malformed),
        }
        if !inner.is_empty() {
            return Err(X509Error::Malformed);
        }
    }
    let hash = hash.ok_or(X509Error::UnsupportedAlgorithm)?;
    let mgf_hash = mgf_hash.ok_or(X509Error::UnsupportedAlgorithm)?;
    if hash != mgf_hash {
        return Err(X509Error::UnsupportedAlgorithm);
    }
    // saltLength default is 20 when the field is absent.
    Ok((hash, salt_len.unwrap_or(20)))
}

pub fn parse_sig_scheme(alg_value: &[u8]) -> Result<SigScheme, X509Error> {
    let (alg_oid, params) = parse_alg_id(alg_value)?;
    let rsa_pkcs1 = |hash| -> Result<SigScheme, X509Error> {
        if params_absent_or_null(alg_value)? {
            Ok(SigScheme::RsaPkcs1(hash))
        } else {
            Err(X509Error::Malformed)
        }
    };
    let ecdsa = |hash| -> Result<SigScheme, X509Error> {
        // RFC 5754: ECDSA parameters MUST be absent; NULL is
        // tolerated as some encoders emit it.
        if params_absent_or_null(alg_value)? {
            Ok(SigScheme::Ecdsa(hash))
        } else {
            Err(X509Error::Malformed)
        }
    };
    if alg_oid == oid::SHA256_WITH_RSA {
        rsa_pkcs1(RsaHash::Sha256)
    } else if alg_oid == oid::SHA384_WITH_RSA {
        rsa_pkcs1(RsaHash::Sha384)
    } else if alg_oid == oid::SHA512_WITH_RSA {
        rsa_pkcs1(RsaHash::Sha512)
    } else if alg_oid == oid::RSASSA_PSS {
        let (hash, salt_len) = parse_pss_params(params)?;
        Ok(SigScheme::RsaPss(hash, salt_len))
    } else if alg_oid == oid::ECDSA_SHA256 {
        ecdsa(RsaHash::Sha256)
    } else if alg_oid == oid::ECDSA_SHA384 {
        ecdsa(RsaHash::Sha384)
    } else if alg_oid == oid::ECDSA_SHA512 {
        ecdsa(RsaHash::Sha512)
    } else {
        Err(X509Error::UnsupportedAlgorithm)
    }
}

/// Parse a BIT STRING value: first byte is the unused-bits count.
fn bit_string_contents(value: &[u8]) -> Result<&[u8], X509Error> {
    if value.is_empty() || value[0] != 0 {
        return Err(X509Error::Malformed);
    }
    Ok(&value[1..])
}

/// Days from civil date (Howard Hinnant's algorithm), for time math.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse UTCTime / GeneralizedTime into Unix seconds. Strict
/// RFC 5280 profile: exact length, 'Z' only (no offsets/fractions),
/// UTCTime for years through 2049 and GeneralizedTime from 2050,
/// real calendar dates (no 31 Feb, leap years honoured), no leap
/// second (sec=60), nothing before 1970 — the previous parser
/// rolled 31 Feb into March and cast pre-1970 dates to huge u64
/// "far future" timestamps.
fn parse_time(tag: u8, value: &[u8]) -> Result<u64, X509Error> {
    let s = core::str::from_utf8(value).map_err(|_| X509Error::Malformed)?;
    let digits = |a: usize, b: usize| -> Result<u32, X509Error> {
        let part = s.get(a..b).ok_or(X509Error::Malformed)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return Err(X509Error::Malformed);
        }
        part.parse::<u32>().map_err(|_| X509Error::Malformed)
    };
    let (year, mo, d, h, mi, sec) = match tag {
        0x17 => {
            // UTCTime YYMMDDHHMMSSZ, exactly 13 chars.
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(X509Error::Malformed);
            }
            let yy = digits(0, 2)?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (year, digits(2, 4)?, digits(4, 6)?, digits(6, 8)?,
             digits(8, 10)?, digits(10, 12)?)
        }
        0x18 => {
            // GeneralizedTime YYYYMMDDHHMMSSZ, exactly 15 chars.
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(X509Error::Malformed);
            }
            (digits(0, 4)?, digits(4, 6)?, digits(6, 8)?, digits(8, 10)?,
             digits(10, 12)?, digits(12, 14)?)
        }
        _ => return Err(X509Error::UnexpectedTag),
    };
    // RFC 5280 §4.1.2.5: through 2049 UTCTime, 2050+ GeneralizedTime.
    if (tag == 0x18 && year < 2050) || year < 1970 {
        return Err(X509Error::Malformed);
    }
    if !(1..=12).contains(&mo) || h > 23 || mi > 59 || sec > 59 {
        return Err(X509Error::Malformed);
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => if leap { 29 } else { 28 },
    };
    if d == 0 || d > days_in_month {
        return Err(X509Error::Malformed);
    }
    let days = days_from_civil(year as i64, mo, d);
    if days < 0 {
        return Err(X509Error::Malformed);
    }
    Ok(days as u64 * 86400 + h as u64 * 3600 + mi as u64 * 60 + sec as u64)
}

/// Extract the commonName (OID 2.5.4.3) from a Name value.
fn extract_cn(name_value: &[u8]) -> String {
    let mut r = Der::new(name_value);
    while !r.is_empty() {
        let Ok((tag, set_value)) = r.read_tlv() else {
            break;
        };
        if tag != 0x31 {
            continue;
        }
        let mut s = Der::new(set_value);
        while !s.is_empty() {
            let Ok(mut atv) = s.seq() else { break };
            let Ok(oid_bytes) = atv.expect(0x06) else {
                break;
            };
            if oid_bytes != oid::COMMON_NAME {
                continue;
            }
            // Value: any string tag — take the raw bytes as UTF-8.
            let Ok((_vtag, vbytes)) = atv.read_tlv() else {
                break;
            };
            if let Ok(text) = core::str::from_utf8(vbytes) {
                return String::from(text);
            }
        }
    }
    String::new()
}

/// Parse the SAN extension value (OCTET STRING wrapping a SEQUENCE
/// of GeneralNames) into (dns names, ipv4 addresses). Malformed
/// SAN is a hard error: the previous parser returned empty lists,
/// which silently re-enabled CN hostname fallback for a cert
/// whose SAN was present but unreadable.
fn parse_san(ext_value: &[u8]) -> Result<(Vec<String>, Vec<[u8; 4]>), X509Error> {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    let mut r = Der::new(ext_value).seq()?;
    if r.is_empty() {
        return Err(X509Error::Malformed); // empty GeneralNames
    }
    while !r.is_empty() {
        let (tag, v) = r.read_tlv()?;
        match tag {
            0x82 => {
                // dNSName [2] IA5String: ASCII, non-empty, LDH + dots
                // (+ leading "*." wildcard). Anything else is not a
                // name we will match a hostname against.
                if v.is_empty()
                    || !v.iter().all(|&c| c.is_ascii_alphanumeric()
                        || matches!(c, b'-' | b'.' | b'*' | b'_'))
                {
                    return Err(X509Error::Malformed);
                }
                let text = core::str::from_utf8(v).map_err(|_| X509Error::Malformed)?;
                dns.push(String::from(text));
            }
            0x87 => {
                // iPAddress [7]: 4 bytes IPv4 or 16 bytes IPv6.
                if v.len() == 4 {
                    ips.push([v[0], v[1], v[2], v[3]]);
                } else if v.len() != 16 {
                    return Err(X509Error::Malformed);
                }
            }
            // Other GeneralName forms ([0]..[8]) are legal in a SAN
            // we do not use; unknown tags are not.
            0xa0 | 0x81 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x88 => {}
            _ => return Err(X509Error::Malformed),
        }
    }
    Ok((dns, ips))
}

/// Parse extKeyUsage value: SEQUENCE OF OID, at least one, all
/// OIDs. Malformed EKU is a hard error — previously it parsed as
/// "extension absent", i.e. unrestricted.
fn parse_eku(ext_value: &[u8]) -> Result<Vec<Vec<u8>>, X509Error> {
    let mut r = Der::new(ext_value).seq()?;
    if r.is_empty() {
        return Err(X509Error::Malformed);
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    while !r.is_empty() {
        let (tag, v) = r.read_tlv()?;
        if tag != 0x06 || !valid_oid(v) {
            return Err(X509Error::Malformed);
        }
        if out.iter().any(|o| o == v) {
            return Err(X509Error::Malformed);
        }
        out.push(v.to_vec());
    }
    Ok(out)
}

/// Parse keyUsage value: BIT STRING, DER-minimal (unused bits
/// zero, final byte non-zero). Returns the usage bitmask.
fn parse_key_usage(ext_value: &[u8]) -> Result<u16, X509Error> {
    let mut r = Der::new(ext_value);
    let v = r.expect(0x03)?;
    if !r.is_empty() || v.len() < 2 || v.len() > 3 {
        return Err(X509Error::Malformed);
    }
    let unused = v[0];
    if unused > 7 {
        return Err(X509Error::Malformed);
    }
    let bytes = &v[1..];
    if bytes[bytes.len() - 1] == 0 {
        return Err(X509Error::Malformed); // non-minimal
    }
    if unused > 0 && bytes[bytes.len() - 1] & ((1u8 << unused) - 1) != 0 {
        return Err(X509Error::Malformed); // unused bits must be zero
    }
    let mut mask = 0u16;
    for (i, &byte) in bytes.iter().enumerate() {
        for bit in 0..8 {
            if byte & (0x80 >> bit) != 0 {
                mask |= 1u16 << (i * 8 + bit);
            }
        }
    }
    if mask == 0 {
        return Err(X509Error::Malformed);
    }
    Ok(mask)
}

/// Parse basicConstraints value: SEQUENCE { BOOLEAN cA DEFAULT
/// FALSE, INTEGER pathLenConstraint OPTIONAL }. Proper DER walk —
/// the previous byte-pattern match misread long-form lengths and
/// never extracted pathLen at all. pathLen is only meaningful
/// (and only legal) when cA is TRUE.
fn parse_basic_constraints(ext_value: &[u8]) -> Result<(bool, Option<u32>), X509Error> {
    let mut r = Der::new(ext_value).seq()?;
    let mut is_ca = false;
    let mut path_len = None;
    if !r.is_empty() && r.buf[r.pos] == 0x01 {
        let v = r.expect(0x01)?;
        // BOOLEAN TRUE is 0xFF in DER. Explicit FALSE (0x00)
        // should be omitted as the default, but some CAs encode
        // it anyway — accept it as FALSE; any other value is
        // malformed.
        match v {
            [0xff] => is_ca = true,
            [0x00] => is_ca = false,
            _ => return Err(X509Error::Malformed),
        }
    }
    if !r.is_empty() {
        let v = r.expect(0x02)?;
        if !is_ca {
            return Err(X509Error::Malformed);
        }
        path_len = Some(parse_uint32(v)?);
    }
    if !r.is_empty() {
        return Err(X509Error::Malformed);
    }
    Ok((is_ca, path_len))
}

/// Parse authorityInfoAccess: SEQUENCE OF AccessDescription
/// { accessMethod OID, accessLocation GeneralName }. Collect the
/// URI ([6] IA5String) of every OCSP description.
fn parse_aia_ocsp(ext_value: &[u8]) -> Vec<String> {
    let mut urls = Vec::new();
    let Ok(mut r) = Der::new(ext_value).seq() else {
        return urls;
    };
    while !r.is_empty() {
        let Ok(mut desc) = r.seq() else { break };
        let Ok(method) = desc.expect(0x06) else { break };
        let Ok((tag, loc)) = desc.read_tlv() else { break };
        if method == oid::AD_OCSP && tag == 0x86 {
            if let Ok(uri) = core::str::from_utf8(loc) {
                if uri.len() <= 512 {
                    urls.push(String::from(uri));
                }
            }
        }
    }
    urls
}

/// Collect every [6] URI inside a cRLDistributionPoints value.
/// The nesting (DistributionPoint [0] -> name [0] -> GeneralNames
/// -> [6] URI) is walked generically with a depth bound rather
/// than hard-coding each layer; only IA5 URI leaves are taken.
fn parse_cdp_uris(ext_value: &[u8]) -> Vec<String> {
    fn walk(buf: &[u8], depth: usize, out: &mut Vec<String>) {
        if depth > 6 || out.len() >= 8 {
            return;
        }
        let mut r = Der::new(buf);
        while !r.is_empty() {
            let Ok((tag, v)) = r.read_tlv() else { return };
            if tag == 0x86 {
                if let Ok(uri) = core::str::from_utf8(v) {
                    if uri.len() <= 512 && uri.contains("://") {
                        out.push(String::from(uri));
                    }
                }
            } else if tag & 0x20 != 0 {
                // Constructed: recurse into the contents.
                walk(v, depth + 1, out);
            }
        }
    }
    let mut urls = Vec::new();
    walk(ext_value, 0, &mut urls);
    urls
}

/// Parse one DER certificate.
pub fn parse_certificate(der: &[u8]) -> Result<Certificate, X509Error> {
    let mut top = Der::new(der);
    let cert_value = top.expect(0x30)?;
    if !top.is_empty() {
        return Err(X509Error::Malformed); // trailing data
    }
    let mut cert = Der::new(cert_value);
    // The signature covers the DER encoding of TBSCertificate
    // INCLUDING its tag and length — capture the full TLV span,
    // not just the contents (the pre-fix code hashed the contents
    // only, so every real signature failed verification).
    let tbs_start = cert.pos;
    let tbs_value = cert.expect(0x30)?;
    let tbs = cert.buf[tbs_start..cert.pos].to_vec();
    let sig_alg_value = cert.expect(0x30)?;
    let signature_scheme = parse_sig_scheme(sig_alg_value)?;
    let sig_bitstring = cert.expect(0x03)?;
    let signature = bit_string_contents(sig_bitstring)?.to_vec();
    if !cert.is_empty() {
        return Err(X509Error::Malformed);
    }

    // TBSCertificate fields, in order.
    let mut tbs_r = Der::new(tbs_value);
    // Optional [0] EXPLICIT version (0=v1, 1=v2, 2=v3).
    let mut version = 0u32;
    if !tbs_r.is_empty() && tbs_r.buf[tbs_r.pos] == 0xa0 {
        let (_, v) = tbs_r.read_tlv()?;
        let mut inner = Der::new(v);
        version = parse_uint32(inner.expect(0x02)?)?;
        if version > 2 || !inner.is_empty() {
            return Err(X509Error::Malformed);
        }
    }
    let serial = tbs_r.expect(0x02)?.to_vec();
    if serial.is_empty() || serial.len() > 20 || serial[0] & 0x80 != 0
        || serial.iter().all(|&b| b == 0)
    {
        return Err(X509Error::Malformed);
    }
    // The TBS signature AlgorithmIdentifier MUST be identical to
    // the outer one (RFC 5280 §4.1.1.2) — compare the exact DER
    // contents. The previous parser discarded the TBS copy, so a
    // cert could claim one algorithm inside the signed bytes and
    // another outside.
    let tbs_sig_alg = tbs_r.expect(0x30)?;
    if tbs_sig_alg != sig_alg_value {
        return Err(X509Error::Malformed);
    }
    let issuer = tbs_r.expect(0x30)?.to_vec();
    if issuer.is_empty() {
        return Err(X509Error::Malformed);
    }
    // validity SEQUENCE { notBefore, notAfter }
    let mut validity = tbs_r.seq()?;
    let (nb_tag, nb_val) = validity.read_tlv()?;
    let not_before = parse_time(nb_tag, nb_val)?;
    let (na_tag, na_val) = validity.read_tlv()?;
    let not_after = parse_time(na_tag, na_val)?;
    if !validity.is_empty() || not_after < not_before {
        return Err(X509Error::Malformed);
    }
    let subject = tbs_r.expect(0x30)?.to_vec();
    // subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey }
    let spki_value = tbs_r.expect(0x30)?;
    let mut spki = Der::new(spki_value);
    let spki_alg_value = spki.expect(0x30)?;
    let (spki_oid, spki_params) = parse_alg_id(spki_alg_value)?;
    let spki_bitstring = spki.expect(0x03)?;
    if !spki.is_empty() {
        return Err(X509Error::Malformed);
    }
    let spki_bits = bit_string_contents(spki_bitstring)?;
    let spki_bits_owned = spki_bits.to_vec();
    let public_key = if spki_oid == oid::RSA_ENCRYPTION {
        if !params_absent_or_null(spki_alg_value)? {
            return Err(X509Error::Malformed);
        }
        let mut rsa_r = Der::new(spki_bits);
        let rsa_value = rsa_r.expect(0x30)?;
        if !rsa_r.is_empty() {
            return Err(X509Error::Malformed);
        }
        let mut rsa = Der::new(rsa_value);
        let n_bytes = rsa.expect(0x02)?.to_vec();
        let e_bytes = rsa.expect(0x02)?.to_vec();
        if !rsa.is_empty() {
            return Err(X509Error::Malformed);
        }
        PublicKey::Rsa(RsaPublicKey::from_be_bytes(&n_bytes, &e_bytes))
    } else if spki_oid == oid::EC_PUBLIC_KEY {
        let curve = match spki_params {
            Some(c) if c == oid::CURVE_P256 => Some(crate::crypto::ecdsa::Curve::P256),
            Some(c) if c == oid::CURVE_P384 => Some(crate::crypto::ecdsa::Curve::P384),
            Some(c) if c == oid::CURVE_P521 => Some(crate::crypto::ecdsa::Curve::P521),
            _ => None,
        };
        match curve {
            Some(curve) if spki_bits.len() == 1 + 2 * curve.coord_len()
                && spki_bits[0] == 0x04 =>
            {
                PublicKey::Ec(curve, spki_bits.to_vec())
            }
            _ => PublicKey::Unsupported,
        }
    } else {
        PublicKey::Unsupported
    };

    // Optional TBS tail, in order: issuerUniqueID [1],
    // subjectUniqueID [2], extensions [3] (v3 only). Anything
    // else, out of order, or repeated is malformed.
    let mut san_dns = Vec::new();
    let mut san_ip = Vec::new();
    let mut has_san = false;
    let mut is_ca: Option<bool> = None;
    let mut path_len: Option<u32> = None;
    let mut key_usage: Option<u16> = None;
    let mut ext_key_usage: Option<Vec<Vec<u8>>> = None;
    let mut ocsp_urls: Vec<String> = Vec::new();
    let mut crl_urls: Vec<String> = Vec::new();
    let mut last_tail_tag = 0xa0u8;
    while !tbs_r.is_empty() {
        let (tag, v) = tbs_r.read_tlv()?;
        if !(0xa1..=0xa3).contains(&tag) || tag <= last_tail_tag {
            return Err(X509Error::Malformed);
        }
        last_tail_tag = tag;
        if tag != 0xa3 {
            if version == 0 {
                return Err(X509Error::Malformed); // unique IDs are v2+
            }
            continue;
        }
        if version != 2 {
            return Err(X509Error::Malformed); // extensions are v3 only
        }
        let mut exts_outer = Der::new(v);
        let exts_value = exts_outer.expect(0x30)?;
        if !exts_outer.is_empty() {
            return Err(X509Error::Malformed);
        }
        let mut exts = Der::new(exts_value);
        if exts.is_empty() {
            return Err(X509Error::Malformed);
        }
        // RFC 5280: a certificate MUST NOT contain more than one
        // instance of any extension. The previous parser let a
        // later duplicate silently override an earlier one.
        let mut seen_oids: Vec<Vec<u8>> = Vec::new();
        while !exts.is_empty() {
            let mut ext = exts.seq()?;
            let ext_oid = ext.expect(0x06)?;
            if !valid_oid(ext_oid) {
                return Err(X509Error::Malformed);
            }
            if seen_oids.iter().any(|o| o == ext_oid) {
                return Err(X509Error::Malformed);
            }
            seen_oids.push(ext_oid.to_vec());
            // Optional BOOLEAN critical (explicit FALSE accepted
            // as non-critical, as some encoders emit it).
            if !ext.is_empty() && ext.buf[ext.pos] == 0x01 {
                let critical = ext.expect(0x01)?;
                if critical != [0xff] && critical != [0x00] {
                    return Err(X509Error::Malformed);
                }
            }
            let ext_value = ext.expect(0x04)?;
            if !ext.is_empty() {
                return Err(X509Error::Malformed);
            }
            if ext_oid == oid::SAN {
                has_san = true;
                let (d, i) = parse_san(ext_value)?;
                san_dns = d;
                san_ip = i;
            } else if ext_oid == oid::EXT_KEY_USAGE {
                ext_key_usage = Some(parse_eku(ext_value)?);
            } else if ext_oid == oid::KEY_USAGE {
                key_usage = Some(parse_key_usage(ext_value)?);
            } else if ext_oid == oid::AIA {
                ocsp_urls = parse_aia_ocsp(ext_value);
            } else if ext_oid == oid::CDP {
                crl_urls = parse_cdp_uris(ext_value);
            } else if ext_oid == oid::BASIC_CONSTRAINTS {
                let (ca, pl) = parse_basic_constraints(ext_value)?;
                is_ca = Some(ca);
                path_len = pl;
            }
        }
    }

    let common_name = extract_cn(&subject);
    Ok(Certificate {
        der: der.to_vec(),
        tbs,
        signature_scheme,
        signature,
        issuer,
        subject,
        serial,
        not_before,
        not_after,
        public_key,
        san_dns,
        san_ip,
        has_san,
        common_name,
        is_ca,
        path_len,
        key_usage,
        ext_key_usage,
        ocsp_urls,
        crl_urls,
        spki_bits: spki_bits_owned,
    })
}

/// Verify one RSA signature over `tbs` with `key`.
fn verify_rsa_signature(
    scheme: SigScheme,
    key: &RsaPublicKey,
    tbs: &[u8],
    signature: &[u8],
) -> Result<(), X509Error> {
    let ok = match scheme {
        SigScheme::Ecdsa(_) => return Err(X509Error::UnsupportedSignatureScheme),
        SigScheme::RsaPkcs1(hash) => {
            let digest = hash.hash(tbs);
            rsa::pkcs1_v15_verify(key, hash, &digest, signature)
        }
        SigScheme::RsaPss(hash, salt_len) => {
            let digest = hash.hash(tbs);
            rsa::pss_verify(key, hash, &digest, signature, Some(salt_len))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(X509Error::BadSignature)
    }
}

/// Case-insensitive ASCII compare.
fn ascii_eq_ignore_case(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}

/// Does `pattern` (a SAN dNSName, possibly `*.example.com`) match
/// `host`? A wildcard matches exactly one left-most label, the
/// suffix must itself contain a dot, and a literal "*" host or a
/// pattern with "*" anywhere else never matches.
pub fn hostname_matches(pattern: &str, host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.')
        || host.contains("..") || host.contains('*')
    {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if !suffix.contains('.') || suffix.contains('*') {
            return false;
        }
        let Some((first, rest)) = host.split_once('.') else {
            return false;
        };
        !first.is_empty() && ascii_eq_ignore_case(rest, suffix)
    } else {
        !pattern.contains('*') && ascii_eq_ignore_case(pattern, host)
    }
}

/// Check the leaf certificate against `host` (DNS name or IPv4
/// literal "a.b.c.d"). When a SAN extension is present it is the
/// only source of names — CN fallback applies solely to certs
/// with no SAN at all (RFC 5280 / CABF deprecate CN; the previous
/// code fell back whenever SAN yielded no DNS names, including
/// malformed or IP-only SANs).
fn check_hostname(cert: &Certificate, host: &str) -> Result<(), X509Error> {
    let ip = parse_ipv4(host);
    match ip {
        Some(addr) => {
            if cert.san_ip.iter().any(|&a| a == addr) {
                Ok(())
            } else {
                Err(X509Error::HostnameMismatch)
            }
        }
        None => {
            for name in &cert.san_dns {
                if hostname_matches(name, host) {
                    return Ok(());
                }
            }
            if cert.has_san {
                return Err(X509Error::HostnameMismatch);
            }
            if !cert.common_name.is_empty() && hostname_matches(&cert.common_name, host) {
                Ok(())
            } else {
                Err(X509Error::HostnameMismatch)
            }
        }
    }
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse().ok()?;
    }
    Some(out)
}

fn check_validity(cert: &Certificate, now: Option<u64>) -> Result<(), X509Error> {
    let Some(now) = now else {
        // No trustworthy clock: skip the expiry check, loudly.
        crate::println!("[x509] WARNING: no trustworthy time; skipping certificate expiry check");
        return Ok(());
    };
    if now < cert.not_before {
        return Err(X509Error::NotYetValid);
    }
    if now > cert.not_after {
        return Err(X509Error::Expired);
    }
    Ok(())
}

/// Verify a presented chain (leaf first) against the full Mozilla
/// root store (roots.rs, Stage 69). Only a `test-ca` feature build
/// additionally falls back to the TEST-ONLY anchor for local test
/// servers (logged loudly); default and release builds reject any
/// chain that does not terminate at a Mozilla root.
/// Path building: DFS over presented certs (extras/cross-signs
/// tolerated, unparseable certs skipped) terminating at a store
/// root whose key verifies the last signature, respecting root
/// validity, distrust-after (path certs must predate it) and
/// pathLen. Revocation/CT/name-constraints are out of scope —
/// same anchors as Firefox, not full Firefox PKI validation.
pub fn verify_chain(
    chain_der: &[Vec<u8>],
    host: &str,
    now_unix: Option<u64>,
) -> Result<Certificate, X509Error> {
    if chain_der.is_empty() || chain_der.len() > 8 {
        return Err(X509Error::Malformed);
    }
    if chain_der.iter().any(|d| d.len() > 16 * 1024) {
        return Err(X509Error::Malformed);
    }
    // Leaf must parse; extras that fail parse are unusable, not fatal.
    let leaf = parse_certificate(&chain_der[0])?;
    check_hostname(&leaf, host)?;
    check_validity(&leaf, now_unix)?;
    // Leaf EKU/keyUsage: a leaf whose extKeyUsage excludes
    // serverAuth (e.g. a clientAuth-only cert presented by a
    // server), or whose keyUsage excludes digitalSignature (it
    // must sign CertificateVerify), is rejected. Absent
    // extensions are unrestricted (RFC 5280). Intermediate
    // constraints are enforced in build_path.
    if !leaf.eku_allows(eku::SERVER_AUTH) || !leaf.ku_allows(ku::DIGITAL_SIGNATURE) {
        crate::println!("[x509] leaf EKU/keyUsage does not permit serverAuth — rejecting");
        return Err(X509Error::WrongKeyUsage);
    }
    let mut certs: Vec<Certificate> = alloc::vec![leaf];
    for der in &chain_der[1..] {
        if let Ok(c) = parse_certificate(der) {
            certs.push(c);
        }
    }
    let mut visited: Vec<usize> = alloc::vec![0];
    if build_path(&certs, 0, &mut visited, now_unix, 0) {
        return Ok(certs[0].clone());
    }
    // Local-test fallback: test-ca feature builds only. In every
    // other build (including all release builds) the TEST-ONLY
    // anchor is neither trusted nor compiled in.
    #[cfg(feature = "test-ca")]
    {
        crate::println!("[x509] WARNING: chain does not terminate at a Mozilla root; trying TEST-ONLY anchor");
        let anchor = parse_certificate(crate::tls::test_ca::TEST_CA_DER)?;
        let mut visited: Vec<usize> = alloc::vec![0];
        if build_path_test(&certs, 0, &mut visited, now_unix, &anchor, 0) {
            crate::println!("[x509] WARNING: accepted via TEST-ONLY anchor");
            return Ok(certs[0].clone());
        }
    }
    Err(X509Error::ChainDoesNotTerminateAtAnchor)
}

/// Constraints on a presented intermediate CA certifying the
/// cert below it: basicConstraints cA, EKU permitting serverAuth,
/// keyUsage permitting keyCertSign, and pathLenConstraint (at
/// most that many CA certs may sit below it). Absent EKU/keyUsage
/// are unrestricted; absent basicConstraints is not a CA.
fn intermediate_allows(cand: &Certificate, ca_below: usize) -> bool {
    cand.is_ca == Some(true)
        && cand.eku_allows(eku::SERVER_AUTH)
        && cand.ku_allows(ku::KEY_CERT_SIGN)
        && cand.path_len.map(|pl| ca_below <= pl as usize).unwrap_or(true)
}

fn build_path(
    certs: &[Certificate],
    idx: usize,
    visited: &mut Vec<usize>,
    now: Option<u64>,
    ca_below: usize,
) -> bool {
    if visited.len() > 6 {
        return false;
    }
    let cert = &certs[idx];
    // Terminate at a Mozilla root?
    for root in find_roots(&cert.issuer) {
        if let Some(now) = now {
            if now < root.not_before || now > root.not_after {
                continue;
            }
            if root.distrust_after != 0
                && visited.iter().any(|&i| certs[i].not_before > root.distrust_after)
            {
                continue;
            }
        }
        if let Some(pl) = root.path_len {
            if ca_below > pl as usize {
                continue;
            }
        }
        if verify_signature(cert.signature_scheme, &root.key, &cert.tbs, &cert.signature).is_ok() {
            crate::println!("[x509] chain terminates at Mozilla root ({} roots in store)",
                crate::tls::roots::ROOT_COUNT);
            return true;
        }
    }
    // Or via a presented intermediate.
    for (j, cand) in certs.iter().enumerate() {
        if visited.contains(&j) || cand.subject != cert.issuer {
            continue;
        }
        if !intermediate_allows(cand, ca_below) {
            continue;
        }
        if check_validity(cand, now).is_err() {
            continue;
        }
        if verify_signature(cert.signature_scheme, &cand.public_key, &cert.tbs, &cert.signature).is_err() {
            continue;
        }
        visited.push(j);
        if build_path(certs, j, visited, now, ca_below + 1) {
            return true;
        }
        visited.pop();
    }
    false
}

#[cfg(feature = "test-ca")]
fn build_path_test(
    certs: &[Certificate],
    idx: usize,
    visited: &mut Vec<usize>,
    now: Option<u64>,
    anchor: &Certificate,
    ca_below: usize,
) -> bool {
    if visited.len() > 6 {
        return false;
    }
    let cert = &certs[idx];
    if cert.der == anchor.der {
        return verify_signature(cert.signature_scheme, &cert.public_key, &cert.tbs, &cert.signature).is_ok();
    }
    if cert.issuer == anchor.subject
        && verify_signature(cert.signature_scheme, &anchor.public_key, &cert.tbs, &cert.signature).is_ok()
    {
        return true;
    }
    for (j, cand) in certs.iter().enumerate() {
        if visited.contains(&j) || cand.subject != cert.issuer
            || !intermediate_allows(cand, ca_below)
        {
            continue;
        }
        if check_validity(cand, now).is_err() {
            continue;
        }
        if verify_signature(cert.signature_scheme, &cand.public_key, &cert.tbs, &cert.signature).is_err() {
            continue;
        }
        visited.push(j);
        if build_path_test(certs, j, visited, now, anchor, ca_below + 1) {
            return true;
        }
        visited.pop();
    }
    false
}

/// Verify a TLS 1.3 CertificateVerify signature over the transcript
/// hash. `signed_data` is the 64 spaces + context + 0x00 +
/// transcript-hash blob the server signed.
pub fn verify_certificate_verify(
    scheme: SigScheme,
    key: &RsaPublicKey,
    signed_data: &[u8],
    signature: &[u8],
) -> Result<(), X509Error> {
    verify_rsa_signature(scheme, key, signed_data, signature)
}

/// Verify a signature with any supported key type. ECDSA signature
/// is DER SEQUENCE { INTEGER r, INTEGER s } in certificates, and
/// the same encoding in TLS CertificateVerify.
pub fn verify_signature(
    scheme: SigScheme,
    key: &PublicKey,
    data: &[u8],
    signature: &[u8],
) -> Result<(), X509Error> {
    match (scheme, key) {
        (SigScheme::Ecdsa(hash), PublicKey::Ec(curve, point)) => {
            let mut r = Der::new(signature);
            let seq = r.seq()?;
            let mut seq = seq;
            let r_bytes = seq.expect(0x02)?;
            let s_bytes = seq.expect(0x02)?;
            let cl = curve.coord_len();
            if point.len() != 1 + 2 * cl {
                return Err(X509Error::Malformed);
            }
            let digest = hash.hash(data);
            if crate::crypto::ecdsa::verify(
                *curve,
                &point[1..1 + cl],
                &point[1 + cl..],
                &digest,
                r_bytes,
                s_bytes,
            ) {
                Ok(())
            } else {
                Err(X509Error::BadSignature)
            }
        }
        (_, PublicKey::Rsa(k)) => verify_rsa_signature(scheme, k, data, signature),
        _ => Err(X509Error::UnsupportedAlgorithm),
    }
}

/// One Mozilla root-store anchor (LRS1 record, roots.rs).
pub struct RootAnchor {
    pub not_before: u64,
    pub not_after: u64,
    pub distrust_after: u64,
    pub path_len: Option<u8>,
    pub key: PublicKey,
}

/// Find store roots whose subject hash matches `issuer` (Name
/// contents, as stored by the parser). Hash is a lookup index
/// only; signature verification decides trust.
pub fn find_roots(issuer: &[u8]) -> Vec<RootAnchor> {
    let blob: &[u8] = &crate::tls::roots::ROOTS_LRS1;
    let mut out = Vec::new();
    if blob.len() < 16 || &blob[0..4] != b"LRS1" {
        return out;
    }
    let want = crate::crypto::sha256::hash(issuer);
    let mut pos = 16usize;
    // Every record is bounds-checked before slicing: a truncated
    // or corrupt store yields fewer anchors, never a panic (the
    // previous code sliced pos+32+klen unchecked and split kind-5
    // keys at klen-4 without checking klen >= 4).
    while blob.len() - pos >= 32 {
        let hash = &blob[pos..pos + 16];
        let nb = u32::from_le_bytes(blob[pos+16..pos+20].try_into().unwrap()) as u64;
        let na = u32::from_le_bytes(blob[pos+20..pos+24].try_into().unwrap()) as u64;
        let da = u32::from_le_bytes(blob[pos+24..pos+28].try_into().unwrap()) as u64;
        let kind = blob[pos + 28];
        let path_len_raw = blob[pos + 29];
        let klen = u16::from_le_bytes(blob[pos+30..pos+32].try_into().unwrap()) as usize;
        if blob.len() - pos - 32 < klen {
            break; // truncated final record
        }
        let key_bytes = &blob[pos + 32..pos + 32 + klen];
        if hash == &want[..16] {
            let key = match kind {
                1 if klen >= 128 => Some(PublicKey::Rsa(
                    RsaPublicKey::from_be_bytes(key_bytes, &[0x01, 0x00, 0x01]))),
                5 if klen > 4 => {
                    let (m, e) = key_bytes.split_at(klen - 4);
                    let exp = u32::from_le_bytes(e.try_into().unwrap());
                    if exp >= 3 && exp % 2 == 1 {
                        Some(PublicKey::Rsa(
                            RsaPublicKey::from_be_bytes(m, &exp.to_be_bytes())))
                    } else {
                        None
                    }
                }
                2 if klen == 65 => Some(PublicKey::Ec(
                    crate::crypto::ecdsa::Curve::P256, key_bytes.to_vec())),
                3 if klen == 97 => Some(PublicKey::Ec(
                    crate::crypto::ecdsa::Curve::P384, key_bytes.to_vec())),
                4 if klen == 133 => Some(PublicKey::Ec(
                    crate::crypto::ecdsa::Curve::P521, key_bytes.to_vec())),
                _ => None,
            };
            if let Some(key) = key {
                out.push(RootAnchor {
                    not_before: nb,
                    not_after: na,
                    distrust_after: da,
                    path_len: if path_len_raw == 0xFF { None } else { Some(path_len_raw) },
                    key,
                });
            }
        }
        pos += 32 + klen;
    }
    out
}
