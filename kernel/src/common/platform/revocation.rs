// LENAOS-LINK: 6061fb9a-092e-506e-9c2c-ddd1faea3da0 component=revocation area=revocation
//! TLS revocation checking (Stage 75, fetching/EKU/PSS Stage 76):
//! CRL parsing/verification and OCSP response verification
//! (RFC 5280 / RFC 6960), OCSP stapling in the TLS client, and
//! CRL/OCSP fetching over plain HTTP from the leaf's CDP/AIA
//! URIs when no staple is present (revocation endpoints are
//! HTTP by design — the response is signed, TLS would be
//! circular). Fetches send/store no cookies and are size-capped.
//!
//! Policy: hard-fail on a revoked verdict or an invalid STAPLED
//! response; soft-fail (log + continue) when fetching fails or
//! a fetched response does not verify — an attacker who can
//! block the fetch can already force that outcome, so treating
//! it as fatal would only add a denial-of-service. Signature
//! checks go through the X.509 verifier (RSA PKCS#1 and
//! RSASSA-PSS with parsed parameters, ECDSA). Delegated OCSP
//! responders must carry the OCSP-signing EKU and be in their
//! validity window; CertID issuer name/key hashes are checked
//! (SHA-1 or SHA-256), as is the responderID when present.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::{sha1, sha256};
use crate::println;
use crate::tls::x509::{self, eku, Certificate, SigScheme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationStatus {
    Good,
    Revoked,
    Unknown,
}

// ---- minimal DER reader (bounds-checked, fail-closed) ----

struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        // Saturating: identical while pos <= len, which
        // every caller maintains; no underflow.
        self.buf.len().saturating_sub(self.pos)
    }
    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
    fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }
    /// (tag, value, full TLV span)
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), &'static str> {
        let start = self.pos;
        if self.remaining() < 2 {
            return Err("der: truncated");
        }
        let tag = self.buf[self.pos];
        self.pos += 1;
        let len_byte = self.buf[self.pos];
        self.pos += 1;
        let len: usize = if len_byte & 0x80 == 0 {
            len_byte as usize
        } else {
            // Long form, 1-3 length bytes, DER-minimal
            // (no leading zero byte, no long form for a
            // length that fits the short form). Unrolled.
            let n = (len_byte & 0x7f) as usize;
            if n == 0 || n > 3 || self.remaining() < n {
                return Err("der: bad length");
            }
            if self.buf[self.pos] == 0 {
                return Err("der: non-minimal length");
            }
            let len = if n == 1 {
                let b = self.buf[self.pos];
                self.pos += 1;
                b as usize
            } else if n == 2 {
                let hi = self.buf[self.pos];
                self.pos += 1;
                let lo = self.buf[self.pos];
                self.pos += 1;
                ((hi as usize) << 8) | lo as usize
            } else {
                let b0 = self.buf[self.pos];
                self.pos += 1;
                let b1 = self.buf[self.pos];
                self.pos += 1;
                let b2 = self.buf[self.pos];
                self.pos += 1;
                ((b0 as usize) << 16) | ((b1 as usize) << 8) | b2 as usize
            };
            if len < 128 {
                return Err("der: non-minimal length");
            }
            len
        };
        if self.remaining() < len {
            return Err("der: value past end");
        }
        let value = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, value, &self.buf[start..self.pos]))
    }
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], &'static str> {
        let (t, v, _) = self.read_tlv()?;
        if t != tag {
            return Err("der: unexpected tag");
        }
        Ok(v)
    }
}

fn bit_string(value: &[u8]) -> Result<&[u8], &'static str> {
    if value.is_empty() || value[0] != 0 {
        return Err("der: bad bit string");
    }
    Ok(&value[1..])
}

/// Signature scheme from an AlgorithmIdentifier value. Delegates
/// to the X.509 parser so RSASSA-PSS parameters (hash, MGF,
/// salt length) are parsed exactly as for certificates
/// (Stage 76: PSS CRL/OCSP signatures verify, not rejected).
fn sig_scheme(alg_value: &[u8]) -> Result<SigScheme, &'static str> {
    x509::parse_sig_scheme(alg_value)
        .map_err(|_| "revocation: unsupported signature algorithm")
}

/// Rebuild the full Name TLV from its stored contents (CertID
/// issuerNameHash covers the DER encoding, tag+length included).
fn name_tlv(contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contents.len().saturating_add(6));
    out.push(0x30);
    let n = contents.len();
    if n < 128 {
        out.push((n & 0xff) as u8);
    } else if n < 256 {
        out.push(0x81);
        out.push((n & 0xff) as u8);
    } else if n < 65536 {
        out.push(0x82);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    } else if n < 16777216 {
        out.push(0x83);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    } else {
        out.push(0x84);
        out.push(((n >> 24) & 0xff) as u8);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    out.extend_from_slice(contents);
    out
}

/// UTCTime (0x17) / GeneralizedTime (0x18) -> unix seconds.
fn parse_time(tag: u8, v: &[u8]) -> Result<u64, &'static str> {
    // Same strict profile as x509::parse_time: exact length,
    // 'Z' only, real calendar dates, no leap second, no
    // pre-1970. CRL/OCSP freshness decisions rest on these.
    let s = core::str::from_utf8(v).map_err(|_| "time: not ascii")?;
    // Manual digit accumulation: every field is bounded
    // by its width (2 digits <= 99, 4 digits <= 9999),
    // which the freshness arithmetic below relies on.
    let digits = |a: usize, b: usize| -> Result<u64, &'static str> {
        let part = s.get(a..b).ok_or("time: short")?;
        let mut value = 0u64;
        for c in part.bytes() {
            if !c.is_ascii_digit() {
                return Err("time: not digits");
            }
            value = value * 10 + (c - b'0') as u64;
        }
        Ok(value)
    };
    let (year, rest) = if tag == 0x17 {
        if s.len() != 13 || !s.ends_with('Z') {
            return Err("time: bad UTCTime");
        }
        let yy = digits(0, 2)?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2usize)
    } else if tag == 0x18 {
        if s.len() != 15 || !s.ends_with('Z') {
            return Err("time: bad GeneralizedTime");
        }
        (digits(0, 4)?, 4usize)
    } else {
        return Err("time: unexpected tag");
    };
    if year < 1970 {
        return Err("time: before epoch");
    }
    let month = digits(rest, rest + 2)?;
    let day = digits(rest + 2, rest + 4)?;
    let hour = digits(rest + 4, rest + 6)?;
    let min = digits(rest + 6, rest + 8)?;
    let sec = digits(rest + 8, rest + 10)?;
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return Err("time: out of range");
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => if leap { 29 } else { 28 },
    };
    if day == 0 || day > days_in_month {
        return Err("time: out of range");
    }
    // Days since epoch (Howard Hinnant's civil algorithm).
    let y = if month <= 2 { year - 1 } else { year } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe as i64 - 719468;
    if days < 0 {
        return Err("time: before epoch");
    }
    Ok(days as u64 * 86400 + hour * 3600 + min * 60 + sec)
}

fn serial_eq(a: &[u8], b: &[u8]) -> bool {
    fn strip<'x>(mut s: &'x [u8]) -> &'x [u8] {
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    }
    strip(a) == strip(b)
}

/// Validate an X.509 Extensions SEQUENCE contents.
/// `reject` OIDs are refused outright (semantics this
/// verifier does not implement: a delta CRL or a scoped
/// CRL must not be read as a full CRL, an indirect-CRL
/// entry must not be read as this issuer's); `known`
/// OIDs are understood/ignorable; any other extension
/// is refused if critical, ignored if not (RFC 5280).
fn check_extensions(
    seq_contents: &[u8],
    reject: &[&[u8]],
    known: &[&[u8]],
) -> Result<(), &'static str> {
    let mut exts = Der::new(seq_contents);
    while !exts.is_empty() {
        let ext = exts.expect(0x30)?;
        let mut e = Der::new(ext);
        let oid = e.expect(0x06)?;
        if reject.iter().any(|o| *o == oid) {
            return Err("revocation: unsupported extension semantics");
        }
        let mut critical = false;
        if e.peek_tag() == Some(0x01) {
            let v = e.expect(0x01)?;
            if v.len() != 1 {
                return Err("revocation: bad critical flag");
            }
            critical = v[0] != 0;
        }
        let _ = e.expect(0x04)?; // extnValue
        if !e.is_empty() {
            return Err("revocation: trailing data in extension");
        }
        if critical && !known.iter().any(|o| *o == oid) {
            return Err("revocation: unknown critical extension");
        }
    }
    Ok(())
}

// Extension OIDs (2.5.29.x) relevant here.
const OID_DELTA_CRL: &[u8] = &[0x55, 0x1d, 0x1b]; // .27
const OID_ISSUING_DP: &[u8] = &[0x55, 0x1d, 0x1c]; // .28
const OID_CERT_ISSUER: &[u8] = &[0x55, 0x1d, 0x1d]; // .29
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14]; // .20
const OID_REASON: &[u8] = &[0x55, 0x1d, 0x15]; // .21
const OID_INVALIDITY_DATE: &[u8] = &[0x55, 0x1d, 0x18]; // .24
const OID_ISSUER_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x12]; // .18
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23]; // .35
const OID_FRESHEST_CRL: &[u8] = &[0x55, 0x1d, 0x2e]; // .46
const OID_OCSP_NONCE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];

// ---- CRL ----

#[derive(Debug)]
pub struct Crl {
    pub issuer: Vec<u8>,
    pub this_update: u64,
    pub next_update: Option<u64>,
    pub revoked_serials: Vec<Vec<u8>>,
}

/// Parse + verify a DER CRL against the issuer certificate.
/// Signature and issuer-name match are both required.
pub fn verify_crl(der: &[u8], issuer: &Certificate) -> Result<Crl, &'static str> {
    let mut top = Der::new(der);
    let cert_list = top.expect(0x30)?;
    if !top.is_empty() {
        return Err("crl: trailing data");
    }
    let mut r = Der::new(cert_list);
    let (tag, tbs_value, tbs_full) = r.read_tlv()?;
    if tag != 0x30 {
        return Err("crl: tbs not a sequence");
    }
    let alg_value = r.expect(0x30)?;
    let scheme = sig_scheme(alg_value)?;
    let signature = bit_string(r.expect(0x03)?)?.to_vec();
    x509::verify_signature(scheme, &issuer.public_key, tbs_full, &signature)
        .map_err(|_| "crl: signature verification failed")?;

    // Nothing may follow the signature BIT STRING.
    if !r.is_empty() {
        return Err("crl: trailing data");
    }
    let mut tbs = Der::new(tbs_value);
    // Version (optional): v1 = 0 / absent, v2 = 1. Any
    // other value is a CRL version we do not implement.
    let mut version = 0u8;
    if tbs.peek_tag() == Some(0x02) {
        let v = tbs.expect(0x02)?;
        if v.len() != 1 || v[0] > 1 {
            return Err("crl: unsupported version");
        }
        version = v[0];
    }
    // TBS signature alg must match the outer one (as for certs).
    if tbs.expect(0x30)? != alg_value {
        return Err("crl: tbs/outer signature algorithm mismatch");
    }
    let issuer_name = tbs.expect(0x30)?.to_vec();
    if issuer_name != issuer.subject {
        return Err("crl: issuer does not match CA subject");
    }
    let (tt, tv, _) = tbs.read_tlv()?;
    let this_update = parse_time(tt, tv)?;
    let mut next_update = None;
    let mut revoked_serials = Vec::new();
    // Optional nextUpdate (time), optional revokedCertificates
    // (SEQUENCE OF), optional extensions [0] EXPLICIT.
    // Each at most once, in order; anything else is refused
    // rather than silently skipped (a delta or scoped CRL
    // must never be read as a full CRL).
    let mut seen_entries = false;
    let mut seen_extensions = false;
    while !tbs.is_empty() {
        let (tag, value, _) = tbs.read_tlv()?;
        match tag {
            0x17 | 0x18 => {
                if next_update.is_some() || seen_entries || seen_extensions {
                    return Err("crl: misplaced nextUpdate");
                }
                let next = parse_time(tag, value)?;
                if next < this_update {
                    return Err("crl: nextUpdate before thisUpdate");
                }
                next_update = Some(next);
            }
            0x30 => {
                if seen_entries || seen_extensions {
                    return Err("crl: duplicate revokedCertificates");
                }
                seen_entries = true;
                let mut entries = Der::new(value);
                while !entries.is_empty() {
                    let entry = entries.expect(0x30)?;
                    let mut e = Der::new(entry);
                    let serial = e.expect(0x02)?;
                    if serial.is_empty() {
                        return Err("crl: empty entry serial");
                    }
                    let serial = serial.to_vec();
                    // revocationDate is required and must be
                    // a real date; entry extensions are
                    // checked (certIssuer = indirect CRL).
                    let (dt, dv, _) = e.read_tlv()?;
                    let _ = parse_time(dt, dv)?;
                    if !e.is_empty() {
                        let ext_seq = e.expect(0x30)?;
                        check_extensions(
                            ext_seq,
                            &[OID_CERT_ISSUER],
                            &[OID_REASON, OID_INVALIDITY_DATE],
                        )?;
                    }
                    if !e.is_empty() {
                        return Err("crl: trailing data in entry");
                    }
                    revoked_serials.push(serial);
                    if revoked_serials.len() > 100_000 {
                        return Err("crl: too many entries");
                    }
                }
            }
            0xA0 => {
                if seen_extensions {
                    return Err("crl: duplicate extensions");
                }
                seen_extensions = true;
                if version != 1 {
                    return Err("crl: extensions require v2");
                }
                let mut outer = Der::new(value);
                let ext_seq = outer.expect(0x30)?;
                if !outer.is_empty() {
                    return Err("crl: trailing data in extensions");
                }
                check_extensions(
                    ext_seq,
                    &[OID_DELTA_CRL, OID_ISSUING_DP, OID_FRESHEST_CRL],
                    &[
                        OID_CRL_NUMBER,
                        OID_ISSUER_ALT_NAME,
                        OID_AUTHORITY_KEY_ID,
                    ],
                )?;
            }
            _ => return Err("crl: unexpected field in tbs"),
        }
    }
    Ok(Crl {
        issuer: issuer_name,
        this_update,
        next_update,
        revoked_serials,
    })
}

pub fn crl_status(crl: &Crl, serial: &[u8], now: Option<u64>) -> Result<RevocationStatus, &'static str> {
    if let Some(now) = now {
        // Same 1h clock-skew allowance as OCSP: a CRL
        // dated in the future is not yet in force and
        // must not be read as current revocation state.
        if crl.this_update > now.saturating_add(3600) {
            return Err("crl: thisUpdate in the future");
        }
        if let Some(next) = crl.next_update {
            if now > next {
                return Err("crl: stale (past nextUpdate)");
            }
        }
    }
    if crl.revoked_serials.iter().any(|s| serial_eq(s, serial)) {
        Ok(RevocationStatus::Revoked)
    } else {
        Ok(RevocationStatus::Good)
    }
}

// ---- OCSP ----

#[derive(Debug)]
pub struct OcspVerdict {
    pub status: RevocationStatus,
    pub this_update: u64,
    pub next_update: Option<u64>,
}

/// Verify a DER OCSP response (as stapled: the full
/// OCSPResponse) for `leaf` issued by `issuer`.
/// The response signature must verify under the issuer key or
/// under an embedded delegated responder certificate: signed by
/// the issuer, carrying the OCSP-signing EKU explicitly, and in
/// its validity window (Stage 76). CertID issuer hashes and the
/// responderID are checked against the issuer/signer.
pub fn verify_ocsp_response(
    der: &[u8],
    leaf: &Certificate,
    issuer: &Certificate,
    now: Option<u64>,
) -> Result<OcspVerdict, &'static str> {
    let mut top = Der::new(der);
    let resp_value = top.expect(0x30)?;
    if !top.is_empty() {
        return Err("ocsp: trailing data");
    }
    let mut resp = Der::new(resp_value);
    let status_enum = resp.expect(0x0A)?;
    if status_enum != [0] {
        return Err("ocsp: responder returned an error status");
    }
    let explicit = resp.expect(0xA0)?;
    if !resp.is_empty() {
        return Err("ocsp: trailing data in response");
    }
    let mut rb_outer = Der::new(explicit);
    let rb = rb_outer.expect(0x30)?;
    if !rb_outer.is_empty() {
        return Err("ocsp: trailing data in responseBytes");
    }
    let mut rb_r = Der::new(rb);
    let oid = rb_r.expect(0x06)?;
    // id-pkix-ocsp-basic 1.3.6.1.5.5.7.48.1.1
    if oid != [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01] {
        return Err("ocsp: not a basic response");
    }
    let basic_bytes = rb_r.expect(0x04)?;
    if !rb_r.is_empty() {
        return Err("ocsp: trailing data in responseBytes");
    }
    let mut basic_top = Der::new(basic_bytes);
    let basic = basic_top.expect(0x30)?;
    if !basic_top.is_empty() {
        return Err("ocsp: trailing data in basic response");
    }
    let mut b = Der::new(basic);
    let (tag, tbs_value, tbs_full) = b.read_tlv()?;
    if tag != 0x30 {
        return Err("ocsp: tbs not a sequence");
    }
    let alg_value = b.expect(0x30)?;
    let scheme = sig_scheme(alg_value)?;
    let signature = bit_string(b.expect(0x03)?)?.to_vec();

    // Optional embedded responder certs [0] EXPLICIT SEQUENCE OF
    // Certificate: the [0] wraps a SEQUENCE, which wraps the
    // certs (openssl encodes it that way; some responders put
    // certs directly under [0] — accept both, bounded).
    let mut responder_certs: Vec<Certificate> = Vec::new();
    if b.peek_tag() == Some(0xA0) {
        let (_, certs_value, _) = b.read_tlv()?;
        let mut certs = Der::new(certs_value);
        while !certs.is_empty() && responder_certs.len() < 8 {
            let (tag, value, full) = certs.read_tlv()?;
            if let Ok(cert) = x509::parse_certificate(full) {
                responder_certs.push(cert);
            } else if tag == 0x30 {
                let mut inner = Der::new(value);
                while !inner.is_empty() && responder_certs.len() < 8 {
                    let (_, _, inner_full) = inner.read_tlv()?;
                    if let Ok(cert) = x509::parse_certificate(inner_full) {
                        responder_certs.push(cert);
                    }
                }
            }
        }
    }

    if !b.is_empty() {
        return Err("ocsp: trailing data in basic response");
    }

    // Signature: issuer key, or a delegated responder cert.
    // Delegation rules (RFC 6960 §4.2.2.2): issued by the CA,
    // OCSP-signing EKU present explicitly (absence or a different
    // purpose such as serverAuth is NOT delegation), not itself
    // a CA, and within its validity window when we have a clock.
    let mut signer_subject: Option<Vec<u8>> = None;
    let mut signer_spki: Option<Vec<u8>> = None;
    if x509::verify_signature(scheme, &issuer.public_key, tbs_full, &signature).is_ok() {
        signer_subject = Some(issuer.subject.clone());
        signer_spki = Some(issuer.spki_bits.clone());
    } else {
        for cert in &responder_certs {
            let in_window = match now {
                Some(now) => now >= cert.not_before && now <= cert.not_after,
                None => true,
            };
            if cert.issuer == issuer.subject
                && cert.is_ca != Some(true)
                && cert.eku_has(eku::OCSP_SIGNING)
                && in_window
                && x509::verify_signature(
                    cert.signature_scheme,
                    &issuer.public_key,
                    &cert.tbs,
                    &cert.signature,
                )
                .is_ok()
                && x509::verify_signature(scheme, &cert.public_key, tbs_full, &signature).is_ok()
            {
                signer_subject = Some(cert.subject.clone());
                signer_spki = Some(cert.spki_bits.clone());
                break;
            }
        }
    }
    let (Some(signer_subject), Some(signer_spki)) = (signer_subject, signer_spki) else {
        return Err("ocsp: signature verification failed (or responder lacks OCSP-signing EKU)");
    };

    // ResponseData: version [0]?, responderID, producedAt,
    // responses SEQUENCE OF SingleResponse, extensions [1]?
    let mut tbs = Der::new(tbs_value);
    if tbs.peek_tag() == Some(0xA0) {
        let _ = tbs.read_tlv()?;
    }
    // responderID: [1] byName (Name contents) or [2] byKey
    // (SHA-1 of the signer's public key). Must name the signer
    // whose key verified above.
    let (rid_tag, rid_value, _) = tbs.read_tlv()?;
    match rid_tag {
        0xA1 => {
            // EXPLICIT: contents are the Name SEQUENCE TLV.
            let mut inner = Der::new(rid_value);
            let name_contents = inner.expect(0x30)?;
            if !inner.is_empty() {
                return Err("ocsp: trailing data in responderID");
            }
            if name_contents != signer_subject.as_slice() {
                return Err("ocsp: responderID byName does not match signer");
            }
        }
        0x82 => {
            if rid_value != sha1::hash(&signer_spki).as_slice() {
                return Err("ocsp: responderID byKey does not match signer");
            }
        }
        _ => return Err("ocsp: unknown responderID tag"),
    }
    // producedAt must be a real GeneralizedTime and not
    // dated in the future (same 1h skew as thisUpdate).
    let produced_at = parse_time(0x18, tbs.expect(0x18)?)?;
    if let Some(now) = now {
        if produced_at > now.saturating_add(3600) {
            return Err("ocsp: producedAt in the future");
        }
    }
    let responses = tbs.expect(0x30)?;
    // Optional responseExtensions [1] EXPLICIT, then end.
    // A nonce extension is not honoured (we send none);
    // unknown critical extensions are refused.
    if tbs.peek_tag() == Some(0xA1) {
        let (_, v, _) = tbs.read_tlv()?;
        let mut outer = Der::new(v);
        let ext_seq = outer.expect(0x30)?;
        if !outer.is_empty() {
            return Err("ocsp: trailing data in extensions");
        }
        check_extensions(ext_seq, &[], &[OID_OCSP_NONCE])?;
    }
    if !tbs.is_empty() {
        return Err("ocsp: trailing data in responseData");
    }
    let mut singles = Der::new(responses);
    while !singles.is_empty() {
        let single = singles.expect(0x30)?;
        let mut s = Der::new(single);
        let cert_id = s.expect(0x30)?;
        let mut cid = Der::new(cert_id);
        let hash_alg = cid.expect(0x30)?;
        let issuer_name_hash = cid.expect(0x04)?;
        let issuer_key_hash = cid.expect(0x04)?;
        let serial = cid.expect(0x02)?;
        if serial.is_empty() || !cid.is_empty() {
            return Err("ocsp: bad CertID");
        }
        // CertID must be about THIS issuer (Stage 76): hash
        // algorithm SHA-1 (RFC 6960 default) or SHA-256; name
        // hash over the issuer Name TLV, key hash over the
        // issuer subjectPublicKey contents.
        let mut alg_r = Der::new(hash_alg);
        let hash_oid = alg_r.expect(0x06)?;
        // Optional parameters (NULL for SHA-1/SHA-256),
        // then nothing.
        if !alg_r.is_empty() {
            let _ = alg_r.read_tlv()?;
        }
        if !alg_r.is_empty() {
            return Err("ocsp: trailing data in hash algorithm");
        }
        const SHA1_OID: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
        const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        let (want_name, want_key): (Vec<u8>, Vec<u8>) = if hash_oid == SHA1_OID {
            (
                sha1::hash(&name_tlv(&issuer.subject)).to_vec(),
                sha1::hash(&issuer.spki_bits).to_vec(),
            )
        } else if hash_oid == SHA256_OID {
            (
                sha256::hash(&name_tlv(&issuer.subject)).to_vec(),
                sha256::hash(&issuer.spki_bits).to_vec(),
            )
        } else {
            return Err("ocsp: unsupported CertID hash algorithm");
        };
        if issuer_name_hash != want_name.as_slice()
            || issuer_key_hash != want_key.as_slice()
        {
            return Err("ocsp: CertID issuer hash mismatch");
        }
        if !serial_eq(serial, &leaf.serial) {
            continue; // response for a different certificate
        }
        let (status_tag, status_value, _) = s.read_tlv()?;
        let status = match status_tag {
            // [0] IMPLICIT NULL / [2] IMPLICIT UnknownInfo
            // (NULL): payload must be empty.
            0x80 if status_value.is_empty() => RevocationStatus::Good,
            0x82 if status_value.is_empty() => RevocationStatus::Unknown,
            // [1] IMPLICIT RevokedInfo: revocationTime
            // GeneralizedTime required, optional reason [0].
            0xA1 => {
                let mut ri = Der::new(status_value);
                let (rt, rv, _) = ri.read_tlv()?;
                let _ = parse_time(rt, rv)?;
                if ri.peek_tag() == Some(0xA0) {
                    let _ = ri.read_tlv()?;
                }
                if !ri.is_empty() {
                    return Err("ocsp: trailing data in revokedInfo");
                }
                RevocationStatus::Revoked
            }
            _ => return Err("ocsp: unknown certStatus tag"),
        };
        let (tt, tv, _) = s.read_tlv()?;
        let this_update = parse_time(tt, tv)?;
        let mut next_update = None;
        if s.peek_tag() == Some(0xA0) {
            let (_, v, _) = s.read_tlv()?;
            let mut inner = Der::new(v);
            let (nt, nv, _) = inner.read_tlv()?;
            if !inner.is_empty() {
                return Err("ocsp: trailing data in nextUpdate");
            }
            let next = parse_time(nt, nv)?;
            if next < this_update {
                return Err("ocsp: nextUpdate before thisUpdate");
            }
            next_update = Some(next);
        }
        // Optional singleExtensions [1] EXPLICIT, then end.
        if s.peek_tag() == Some(0xA1) {
            let (_, v, _) = s.read_tlv()?;
            let mut outer = Der::new(v);
            let ext_seq = outer.expect(0x30)?;
            if !outer.is_empty() {
                return Err("ocsp: trailing data in extensions");
            }
            check_extensions(ext_seq, &[], &[OID_OCSP_NONCE])?;
        }
        if !s.is_empty() {
            return Err("ocsp: trailing data in singleResponse");
        }
        if let Some(now) = now {
            // Freshness: not from the future (1h skew), not past
            // nextUpdate; without nextUpdate, cap age at 7 days.
            if this_update > now.saturating_add(3600) {
                return Err("ocsp: thisUpdate in the future");
            }
            match next_update {
                Some(next) if now > next => return Err("ocsp: stale (past nextUpdate)"),
                None if now > this_update.saturating_add(7 * 86400) => {
                    return Err("ocsp: stale (no nextUpdate, older than 7 days)")
                }
                _ => {}
            }
        }
        return Ok(OcspVerdict {
            status,
            this_update,
            next_update,
        });
    }
    Err("ocsp: no response for this certificate serial")
}


// ---- fetching (Stage 76) ----

const CRL_MAX_BYTES: usize = 4 * 1024 * 1024;
const OCSP_MAX_BYTES: usize = 256 * 1024;

fn der_len(out: &mut Vec<u8>, n: usize) {
    if n < 128 {
        out.push((n & 0xff) as u8);
    } else if n < 256 {
        out.push(0x81);
        out.push((n & 0xff) as u8);
    } else if n < 65536 {
        out.push(0x82);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    } else if n < 16777216 {
        out.push(0x83);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    } else {
        out.push(0x84);
        out.push(((n >> 24) & 0xff) as u8);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![tag];
    der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Build a DER OCSPRequest for `leaf`/`issuer` (single request,
/// SHA-1 CertID, no nonce/extensions — responders that require
/// a nonce are rare and a nonce we cannot check freshness of
/// beyond thisUpdate would add nothing here).
pub fn build_ocsp_request(leaf: &Certificate, issuer: &Certificate) -> Vec<u8> {
    // CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash,
    // issuerKeyHash, serialNumber }
    let mut cert_id = Vec::new();
    let mut alg = Vec::new();
    alg.extend_from_slice(&der_tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a])); // SHA-1
    alg.extend_from_slice(&[0x05, 0x00]); // NULL params
    cert_id.extend_from_slice(&der_tlv(0x30, &alg));
    cert_id.extend_from_slice(&der_tlv(
        0x04,
        &sha1::hash(&name_tlv(&issuer.subject)),
    ));
    cert_id.extend_from_slice(&der_tlv(0x04, &sha1::hash(&issuer.spki_bits)));
    // Serial as DER INTEGER (leaf.serial is the INTEGER contents
    // from the certificate, already minimal two's-complement).
    cert_id.extend_from_slice(&der_tlv(0x02, &leaf.serial));
    let request = der_tlv(0x30, &der_tlv(0x30, &cert_id));
    let request_list = der_tlv(0x30, &request);
    let tbs = der_tlv(0x30, &request_list);
    der_tlv(0x30, &tbs)
}

/// HTTP fetch with revocation rules: http:// only (an https://
/// revocation URI would need the very TLS stack being checked —
/// refused loudly, not silently upgraded), no cookies, bounded
/// body, 200 only.
fn http_fetch(
    url: &str,
    post_body: Option<(&str, Vec<u8>)>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if !url.starts_with("http://") {
        return Err(format!("revocation fetch: refusing non-http URI {}", url));
    }
    // Bring the network up if nothing has yet (the TLS path has
    // usually done this; the `revoke` shell command has not).
    // Same policy as fetch_url: DHCP, else QEMU user-net static.
    if !crate::net::get_config().is_configured() {
        println!("[revocation] no IP configured, trying DHCP...");
        if !crate::net::dhcp::start_dhcp() {
            println!("[revocation] DHCP failed, static 10.0.2.15 config");
            crate::net::set_config(crate::net::NetworkConfig {
                ip: crate::net::Ipv4Address::from_octets(10, 0, 2, 15),
                netmask: crate::net::Ipv4Address::from_octets(255, 255, 255, 0),
                gateway: crate::net::Ipv4Address::from_octets(10, 0, 2, 2),
                dns: crate::net::Ipv4Address::from_octets(8, 8, 8, 8),
                dns2: crate::net::Ipv4Address::unspecified(),
            });
        }
    }
    let mut req = match post_body {
        Some((content_type, body)) => {
            let mut r = crate::net::http::Request::post(url, body)
                .map_err(|e| format!("bad URI {}: {:?}", url, e))?;
            r.header("Content-Type", content_type);
            r
        }
        None => crate::net::http::Request::get(url)
            .map_err(|e| format!("bad URI {}: {:?}", url, e))?,
    };
    req.no_cookies = true;
    req.top_level = false;
    req.header("Accept", "application/ocsp-response, application/pkix-crl, */*");
    let client = crate::net::http::Client::new();
    let resp = client
        .request(&req)
        .map_err(|e| format!("fetch {} failed: {:?}", url, e))?;
    if resp.status != 200 {
        return Err(format!("fetch {} -> HTTP {}", url, resp.status));
    }
    if resp.body.len() > max_bytes {
        return Err(format!(
            "fetch {} -> {} bytes over the {}-byte cap",
            url,
            resp.body.len(),
            max_bytes
        ));
    }
    Ok(resp.body)
}

/// Fetch a CRL from a CDP URI (DER expected; PEM is rejected by
/// the verifier's DER parser, loudly).
pub fn fetch_crl(url: &str) -> Result<Vec<u8>, String> {
    http_fetch(url, None, CRL_MAX_BYTES)
}

/// Fetch an OCSP response from an AIA URI (POST request; some
/// responders also accept GET with the request base64'd in the
/// path — POST is the interoperable form).
pub fn fetch_ocsp(url: &str, leaf: &Certificate, issuer: &Certificate) -> Result<Vec<u8>, String> {
    let body = build_ocsp_request(leaf, issuer);
    http_fetch(url, Some(("application/ocsp-request", body)), OCSP_MAX_BYTES)
}

/// Fetched-revocation check for a leaf with no OCSP staple:
/// try the first AIA OCSP URI, then the first CDP CRL URI.
/// Returns Good/Revoked on a verified response, Unknown when
/// nothing could be fetched/verified (soft-fail; caller logs).
/// Bounded to one OCSP + one CRL attempt so a hanging responder
/// cannot stall the handshake through a long URI list.
pub fn check_fetched(
    leaf: &Certificate,
    issuer: &Certificate,
    now: Option<u64>,
) -> RevocationStatus {
    if let Some(url) = leaf.ocsp_urls.first() {
        match fetch_ocsp(url, leaf, issuer) {
            Ok(der) => match verify_ocsp_response(&der, leaf, issuer, now) {
                Ok(verdict) => {
                    println!("[revocation] fetched OCSP {} -> {:?}", url, verdict.status);
                    return verdict.status;
                }
                Err(e) => println!("[revocation] fetched OCSP {} invalid: {} (soft-fail)", url, e),
            },
            Err(e) => println!("[revocation] OCSP fetch soft-fail: {}", e),
        }
    }
    if let Some(url) = leaf.crl_urls.first() {
        match fetch_crl(url) {
            Ok(der) => match verify_crl(&der, issuer) {
                Ok(crl) => match crl_status(&crl, &leaf.serial, now) {
                    Ok(status) => {
                        println!("[revocation] fetched CRL {} -> {:?}", url, status);
                        return status;
                    }
                    Err(e) => println!("[revocation] fetched CRL {} unusable: {} (soft-fail)", url, e),
                },
                Err(e) => println!("[revocation] fetched CRL {} invalid: {} (soft-fail)", url, e),
            },
            Err(e) => println!("[revocation] CRL fetch soft-fail: {}", e),
        }
    }
    RevocationStatus::Unknown
}

fn hex_decode(s: &str) -> Vec<u8> {
    // Fail-closed: an invalid or odd-length fixture
    // decodes to nothing, so the fixture parse check
    // fails loudly instead of testing zero-filled bytes.
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while bytes.len().saturating_sub(i) >= 2 {
        let pair = match core::str::from_utf8(&bytes[i..i + 2]) {
            Ok(pair) => pair,
            Err(_) => return Vec::new(),
        };
        match u8::from_str_radix(pair, 16) {
            Ok(v) => out.push(v),
            Err(_) => return Vec::new(),
        }
        i = i.saturating_add(2);
    }
    out
}

pub fn selftest() -> (u32, u32) {
    use super::fixtures;
    let mut pass: u32 = 0;
    let mut fail: u32 = 0;
    let mut check = |name: &str, ok: bool| {
        if ok {
            pass += 1;
            println!("[platformtest] PASS {}", name);
        } else {
            fail += 1;
            println!("[platformtest] FAIL {}", name);
        }
    };
    let ca = x509::parse_certificate(&hex_decode(fixtures::CA_DER_HEX));
    let good = x509::parse_certificate(&hex_decode(fixtures::GOOD_DER_HEX));
    let revoked = x509::parse_certificate(&hex_decode(fixtures::REVOKED_DER_HEX));
    let (Ok(ca), Ok(good), Ok(revoked)) = (ca, good, revoked) else {
        check("revocation fixtures parse", false);
        return (pass, fail);
    };
    check("revocation fixtures parse", true);
    let now = Some(fixtures::FIXTURE_NOW);

    match verify_crl(&hex_decode(fixtures::CRL_DER_HEX), &ca) {
        Ok(crl) => {
            check(
                "crl revoked serial",
                crl_status(&crl, &revoked.serial, now) == Ok(RevocationStatus::Revoked),
            );
            check(
                "crl good serial",
                crl_status(&crl, &good.serial, now) == Ok(RevocationStatus::Good),
            );
        }
        Err(e) => {
            println!("[platformtest] crl error: {}", e);
            check("crl revoked serial", false);
            check("crl good serial", false);
        }
    }
    // Tampered CRL must fail signature verification.
    let mut bad_crl = hex_decode(fixtures::CRL_DER_HEX);
    let n = bad_crl.len();
    if n >= 10 {
        bad_crl[n - 10] ^= 0xFF;
    }
    check("crl tamper rejected", verify_crl(&bad_crl, &ca).is_err());

    check(
        "ocsp revoked",
        verify_ocsp_response(&hex_decode(fixtures::OCSP_REVOKED_HEX), &revoked, &ca, now)
            .map(|v| v.status)
            == Ok(RevocationStatus::Revoked),
    );
    check(
        "ocsp good",
        verify_ocsp_response(&hex_decode(fixtures::OCSP_GOOD_HEX), &good, &ca, now)
            .map(|v| v.status)
            == Ok(RevocationStatus::Good),
    );
    let mut bad_ocsp = hex_decode(fixtures::OCSP_GOOD_HEX);
    // Flip a signature byte (the tail is the embedded responder
    // cert, which the issuer-key path correctly ignores).
    if bad_ocsp.len() > 300 {
        bad_ocsp[300] ^= 0xFF;
    }
    check(
        "ocsp tamper rejected",
        verify_ocsp_response(&bad_ocsp, &good, &ca, now).is_err(),
    );
    // Stale check: fixture response at +30 days is rejected.
    check(
        "ocsp stale rejected",
        verify_ocsp_response(
            &hex_decode(fixtures::OCSP_GOOD_HEX),
            &good,
            &ca,
            Some(fixtures::FIXTURE_NOW + 30 * 86400),
        )
        .is_err(),
    );

    // ---- Stage 76 fixtures: PSS, EKU, AIA/CDP parsing ----
    let ca76 = x509::parse_certificate(&hex_decode(super::fixtures76::CA76_DER_HEX));
    let good76 = x509::parse_certificate(&hex_decode(super::fixtures76::GOOD76_DER_HEX));
    let revoked76 =
        x509::parse_certificate(&hex_decode(super::fixtures76::REVOKED76_DER_HEX));
    let client76 = x509::parse_certificate(&hex_decode(super::fixtures76::CLIENT76_DER_HEX));
    match (ca76, good76, revoked76, client76) {
        (Ok(ca76), Ok(good76), Ok(revoked76), Ok(client76)) => {
            let now76 = Some(super::fixtures76::FIXTURE76_NOW);
            check(
                "aia/cdp uri parse",
                good76.ocsp_urls == alloc::vec![alloc::string::String::from(
                    "http://10.0.2.2:18080/ocsp"
                )] && good76.crl_urls
                    == alloc::vec![alloc::string::String::from(
                        "http://10.0.2.2:18080/ca.crl"
                    )],
            );
            check(
                "eku serverAuth allowed, clientAuth-only rejected",
                good76.eku_allows(eku::SERVER_AUTH)
                    && !client76.eku_allows(eku::SERVER_AUTH)
                    && client76.eku_allows(eku::CLIENT_AUTH),
            );
            // PSS-signed CRL verifies and revokes 0x1001 only.
            match verify_crl(&hex_decode(super::fixtures76::CRL_PSS76_DER_HEX), &ca76) {
                Ok(crl) => {
                    check(
                        "crl pss signature + revoked serial",
                        crl_status(&crl, &revoked76.serial, now76)
                            == Ok(RevocationStatus::Revoked)
                            && crl_status(&crl, &good76.serial, now76)
                                == Ok(RevocationStatus::Good),
                    );
                }
                Err(e) => {
                    println!("[platformtest] crl-pss error: {}", e);
                    check("crl pss signature + revoked serial", false);
                }
            }
            match verify_ocsp_response(
                &hex_decode(super::fixtures76::OCSP_DELEGATED76_DER_HEX),
                &good76,
                &ca76,
                now76,
            ) {
                Ok(v) => check(
                    "ocsp delegated responder (EKU ok)",
                    v.status == RevocationStatus::Good,
                ),
                Err(e) => {
                    println!("[platformtest] ocsp-delegated error: {}", e);
                    check("ocsp delegated responder (EKU ok)", false);
                }
            }
            check(
                "ocsp responder without OCSP-signing EKU rejected",
                verify_ocsp_response(
                    &hex_decode(super::fixtures76::OCSP_BADEKU76_DER_HEX),
                    &good76,
                    &ca76,
                    now76,
                )
                .is_err(),
            );
            check(
                "ocsp pss signature",
                verify_ocsp_response(
                    &hex_decode(super::fixtures76::OCSP_PSS76_DER_HEX),
                    &good76,
                    &ca76,
                    now76,
                )
                .map(|v| v.status)
                    == Ok(RevocationStatus::Good),
            );
            // OCSP request builder: DER shape + CertID hashes
            // round-trip through our own parser expectations
            // (openssl validates it live in the fetch test).
            let req = build_ocsp_request(&good76, &ca76);
            check(
                "ocsp request build",
                req.len() > 40
                    && req[0] == 0x30
                    && req.windows(20).any(|w| {
                        w == sha1::hash(&name_tlv(&ca76.subject)).as_slice()
                    }),
            );
            check("sha1 vectors", sha1::selftest());
        }
        _ => {
            check("stage76 fixtures parse", false);
        }
    }
    (pass, fail)
}
