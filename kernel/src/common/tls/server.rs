// LENAOS-LINK: 6d92df1f-c288-59e0-a0ee-65ffe5854df8 component=tls-server area=tls-server
//! TLS 1.3 server (RFC 8446), the mirror of the client in
//! `super`: single cipher suite TLS_CHACHA20_POLY1305_SHA256
//! (0x1303), X25519 key exchange, ECDSA P-256 server certificate
//! (self-signed, generated in-tree — see `identity_from_private_key`).
//!
//! Built for the VNC VeNCrypt server (bundle2::vnc), so it is
//! poll-driven and non-blocking: the caller feeds raw TCP bytes
//! and gets back wire bytes to send plus decrypted application
//! plaintext. No TLS 1.2, no client certificates, no PSK /
//! resumption / early data, no HelloRetryRequest (a ClientHello
//! without an X25519 key share is refused with an alert; every
//! current viewer — TigerVNC/GnuTLS, OpenSSL — offers one), no
//! AES-GCM suites (the in-tree AES has no GCM mode).
//!
//! The certificate is self-signed: trust comes from the user
//! verifying the SHA-256 fingerprint the OS prints against the
//! one the viewer shows, exactly like an SSH host key. The cert
//! is regenerated deterministically from the stored private key
//! (RFC 6979 signing, fixed name/validity, serial derived from
//! the public key), so the fingerprint is stable across reboots
//! until the user explicitly regenerates the key.

use alloc::string::String;
use alloc::vec::Vec;

use super::{
    alert_description, record_header, u24_len, ContentType, TlsError,
    MAX_CIPHERTEXT_RECORD_LEN, MAX_HANDSHAKE_MSG_LEN, MAX_PLAINTEXT_RECORD_LEN,
};
use crate::crypto::chacha20::{ChaCha20Poly1305, KEY_SIZE as CHACHA_KEY_SIZE, NONCE_SIZE};
use crate::crypto::{ecdsa, hkdf, rng, sha256, x25519};
use crate::println;

// ============================ certificate ============================

/// A server identity: DER certificate + P-256 private scalar.
pub struct ServerIdentity {
    pub cert_der: Vec<u8>,
    pub private_key: [u8; 32],
    /// Base64 SHA-256 of the SubjectPublicKeyInfo — the
    /// `pin-sha256="..."` value TigerVNC's certificate prompt
    /// actually shows (verified against Viewer 1.13.1; it does
    /// not show the certificate fingerprint). The OS prints
    /// this so the user can compare like with like.
    pub spki_pin: String,
}

fn base64_char(idx: usize) -> &'static str
{
    match idx {
        0 => "A",
        1 => "B",
        2 => "C",
        3 => "D",
        4 => "E",
        5 => "F",
        6 => "G",
        7 => "H",
        8 => "I",
        9 => "J",
        10 => "K",
        11 => "L",
        12 => "M",
        13 => "N",
        14 => "O",
        15 => "P",
        16 => "Q",
        17 => "R",
        18 => "S",
        19 => "T",
        20 => "U",
        21 => "V",
        22 => "W",
        23 => "X",
        24 => "Y",
        25 => "Z",
        26 => "a",
        27 => "b",
        28 => "c",
        29 => "d",
        30 => "e",
        31 => "f",
        32 => "g",
        33 => "h",
        34 => "i",
        35 => "j",
        36 => "k",
        37 => "l",
        38 => "m",
        39 => "n",
        40 => "o",
        41 => "p",
        42 => "q",
        43 => "r",
        44 => "s",
        45 => "t",
        46 => "u",
        47 => "v",
        48 => "w",
        49 => "x",
        50 => "y",
        51 => "z",
        52 => "0",
        53 => "1",
        54 => "2",
        55 => "3",
        56 => "4",
        57 => "5",
        58 => "6",
        59 => "7",
        60 => "8",
        61 => "9",
        62 => "+",
        63 => "/",
        _ => "=",
    }
}

fn hex_char(idx: usize) -> &'static str
{
    match idx {
        0 => "0",
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        5 => "5",
        6 => "6",
        7 => "7",
        8 => "8",
        9 => "9",
        10 => "A",
        11 => "B",
        12 => "C",
        13 => "D",
        14 => "E",
        15 => "F",
        _ => "0",
    }
}

fn base64(data: &[u8]) -> String
{
    let mut out = String::new();
    // Counted loop (round 31): same output as chunks(3), but the
    // invariant length out = i * 4 is stateable. LenaOS mirrors.
    let n = (data.len() + 2) / 3;
    for i in 0..n {
        let start = i * 3;
        let b = [
            data[start] as u32,
            *data.get(start + 1).unwrap_or(&0) as u32,
            *data.get(start + 2).unwrap_or(&0) as u32,
        ];
        let chunk_len = (data.len() - start).min(3);
        let v = (b[0] << 16) | (b[1] << 8) | b[2];
        // push_str of 1-char slices (round 31): length-exact
        // for the prover, same bytes as push(char).
        out.push_str(base64_char((v >> 18) as usize & 63));
        out.push_str(base64_char((v >> 12) as usize & 63));
        if chunk_len > 1 {
            out.push_str(base64_char((v >> 6) as usize & 63));
        } else {
            out.push_str("=");
        }
        if chunk_len > 2 {
            out.push_str(base64_char(v as usize & 63));
        } else {
            out.push_str("=");
        }
    }
    out
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push((len & 0xff) as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    der_tlv(0x30, &content)
}

/// DER INTEGER from big-endian magnitude bytes (adds the sign pad).
fn der_int(magnitude: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    let first_nonzero = magnitude.iter().position(|&b| b != 0).unwrap_or(magnitude.len() - 1);
    let trimmed = &magnitude[first_nonzero..];
    if trimmed[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    der_tlv(0x02, &content)
}

/// OID from its pre-encoded content bytes.
fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

// OID content bytes:
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1

fn der_name(cn: &str) -> Vec<u8> {
    // Name ::= RDNSequence ::= SEQUENCE OF SET OF SEQUENCE { OID, UTF8String }
    let atv = der_seq(&[der_oid(OID_CN), der_tlv(0x0C, cn.as_bytes())]);
    let rdn = der_tlv(0x31, &atv);
    der_tlv(0x30, &rdn)
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = alloc::vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xFF])); // BOOLEAN TRUE
    }
    parts.push(der_tlv(0x04, value_der)); // OCTET STRING wrapping the value
    der_seq(&parts)
}

/// Build the self-signed certificate for a private key.
/// Deterministic: same key in, same DER out.
pub fn identity_from_private_key(private_key: &[u8; 32]) -> Option<ServerIdentity> {
    let (qx, qy) = ecdsa::public_from_private_p256(private_key)?;

    // Serial: first 16 bytes of SHA-256(public point), top bit
    // cleared so it is a positive INTEGER without a pad byte.
    let mut point = alloc::vec![0x04u8];
    point.extend_from_slice(&qx);
    point.extend_from_slice(&qy);
    let mut serial = sha256::hash(&point)[..16].to_vec();
    serial[0] &= 0x7F;
    if serial.iter().all(|&b| b == 0) {
        serial[15] = 1;
    }

    let alg_id = der_seq(&[der_oid(OID_ECDSA_SHA256)]);
    let name = der_name("lenaos");
    // Wide validity: trust is the fingerprint, not the dates, and
    // a wrong RTC should not brick remote access. UTCTime range.
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"491231235959Z"),
    ]);
    let spki = der_seq(&[
        der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]),
        der_tlv(0x03, &[&[0x00u8][..], &point[..]].concat()),
    ]);
    let extensions = der_seq(&[
        // basicConstraints CA:FALSE (empty SEQUENCE), critical.
        der_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
        // keyUsage digitalSignature only, critical.
        der_extension(OID_KEY_USAGE, true, &der_tlv(0x03, &[0x07, 0x80])),
        // extKeyUsage serverAuth.
        der_extension(
            OID_EXT_KEY_USAGE,
            false,
            &der_seq(&[der_oid(OID_SERVER_AUTH)]),
        ),
        // subjectAltName dNSName:lenaos.
        der_extension(
            OID_SUBJECT_ALT_NAME,
            false,
            &der_seq(&[der_tlv(0x82, b"lenaos")]),
        ),
    ]);

    if spki.len() >= 2305843009213693952 {
        return None; // SHA-256 length-field limit; unreachable in memory
    }
    let spki_pin = base64(&sha256::hash(&spki));

    let tbs = der_seq(&[
        der_tlv(0xA0, &der_int(&[2])), // [0] version v3
        der_int(&serial),
        alg_id.clone(),
        name.clone(), // issuer
        validity,
        name, // subject
        spki,
        der_tlv(0xA3, &extensions), // [3] extensions
    ]);

    if tbs.len() >= 2305843009213693952 {
        return None;
    }
    let digest = sha256::hash(&tbs);
    let (r, s) = ecdsa::sign_p256(private_key, &digest)?;
    let signature = der_seq(&[der_int(&r), der_int(&s)]);
    let cert_der = der_seq(&[
        tbs,
        alg_id,
        der_tlv(0x03, &[&[0x00u8][..], &signature[..]].concat()),
    ]);

    Some(ServerIdentity {
        cert_der,
        private_key: *private_key,
        spki_pin,
    })
}

/// Generate a fresh identity (new keypair + certificate).
pub fn generate_identity() -> ServerIdentity {
    let (private_key, _qx, _qy) = ecdsa::generate_keypair_p256();
    identity_from_private_key(&private_key).expect("fresh keypair is valid")
}

/// SHA-256 fingerprint of a certificate, colon-separated hex —
/// the form viewers display for verification.
pub fn fingerprint(cert_der: &[u8]) -> String
{
    let hash = sha256::hash(cert_der);
    let mut out = String::with_capacity(32 * 3);
    // Counted loop + manual hex (round 31): same output as the
    // enumerate/format! form, invariant length out = i * 3 - 1
    // (i > 0) is stateable. LenaOS mirrors.
    out.push_str(hex_char((hash[0] >> 4) as usize));
    out.push_str(hex_char(hash[0] as usize & 15));
    for i in 1..32 {
        out.push_str(":");
        out.push_str(hex_char((hash[i] >> 4) as usize));
        out.push_str(hex_char(hash[i] as usize & 15));
    }
    out
}

// ============================ server session ============================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for the ClientHello handshake message.
    ClientHello,
    /// Server flight sent, waiting for the client Finished.
    ClientFinished,
    /// Handshake complete; application data flows.
    Established,
    Closed,
}

/// One TLS 1.3 server connection. Feed raw TCP bytes with
/// `feed`, send back whatever wire bytes it returns, and take
/// decrypted application plaintext from the same call.
pub struct TlsServerSession {
    identity_cert: Vec<u8>,
    identity_key: [u8; 32],
    phase: Phase,
    /// Raw record bytes not yet consumed.
    rx_buf: Vec<u8>,
    /// Plaintext handshake bytes not yet parsed (ClientHello /
    /// client Finished may span records).
    hs_buf: Vec<u8>,
    transcript: Vec<u8>,
    handshake_secret: [u8; 32],
    client_hs_secret: [u8; 32],
    server_hs_secret: [u8; 32],
    client_app_secret: [u8; 32],
    server_app_secret: [u8; 32],
    client_hs_key: [u8; CHACHA_KEY_SIZE],
    client_hs_iv: [u8; NONCE_SIZE],
    server_hs_key: [u8; CHACHA_KEY_SIZE],
    server_hs_iv: [u8; NONCE_SIZE],
    client_app_key: [u8; CHACHA_KEY_SIZE],
    client_app_iv: [u8; NONCE_SIZE],
    server_app_key: [u8; CHACHA_KEY_SIZE],
    server_app_iv: [u8; NONCE_SIZE],
    client_hs_seq: u64,
    server_hs_seq: u64,
    client_app_seq: u64,
    server_app_seq: u64,
    pending_alert: Vec<u8>,
}

fn expand_key(secret: &[u8; 32]) -> [u8; CHACHA_KEY_SIZE] {
    let v = hkdf::expand_label(secret, hkdf::labels::KEY, &[], CHACHA_KEY_SIZE as u16);
    let mut out = [0u8; CHACHA_KEY_SIZE];
    out.copy_from_slice(&v);
    out
}

fn expand_iv(secret: &[u8; 32]) -> [u8; NONCE_SIZE] {
    let v = hkdf::expand_label(secret, hkdf::labels::IV, &[], NONCE_SIZE as u16);
    let mut out = [0u8; NONCE_SIZE];
    out.copy_from_slice(&v);
    out
}

fn nonce(iv: &[u8; NONCE_SIZE], seq: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[NONCE_SIZE - 8 + i] ^= seq_bytes[i];
    }
    nonce
}

fn handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(msg_type);
    msg.extend_from_slice(&u24_len(body.len()));
    msg.extend_from_slice(body);
    msg
}

impl TlsServerSession {
    pub fn new(identity: &ServerIdentity) -> Self {
        Self {
            identity_cert: identity.cert_der.clone(),
            identity_key: identity.private_key,
            phase: Phase::ClientHello,
            rx_buf: Vec::new(),
            hs_buf: Vec::new(),
            transcript: Vec::new(),
            handshake_secret: [0; 32],
            client_hs_secret: [0; 32],
            server_hs_secret: [0; 32],
            client_app_secret: [0; 32],
            server_app_secret: [0; 32],
            client_hs_key: [0; CHACHA_KEY_SIZE],
            client_hs_iv: [0; NONCE_SIZE],
            server_hs_key: [0; CHACHA_KEY_SIZE],
            server_hs_iv: [0; NONCE_SIZE],
            client_app_key: [0; CHACHA_KEY_SIZE],
            client_app_iv: [0; NONCE_SIZE],
            server_app_key: [0; CHACHA_KEY_SIZE],
            server_app_iv: [0; NONCE_SIZE],
            client_hs_seq: 0,
            server_hs_seq: 0,
            client_app_seq: 0,
            server_app_seq: 0,
            pending_alert: Vec::new(),
        }
    }

    pub fn is_established(&self) -> bool {
        self.phase == Phase::Established
    }

    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    /// Feed raw TCP bytes. Returns (wire bytes to send, decrypted
    /// application plaintext). On error the session is dead and
    /// `take_pending_alert` holds the fatal alert record (plus
    /// any wire bytes queued before the error) to flush before
    /// closing. Previously only ClientHello failures generated
    /// an alert; every later fatal error silently dropped.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
        if self.phase == Phase::Closed {
            return Err(TlsError::IoError);
        }
        self.rx_buf.extend_from_slice(bytes);
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        match self.feed_inner(&mut wire, &mut plain) {
            Ok(()) => Ok((wire, plain)),
            Err(e) => {
                if e != TlsError::AlertReceived && self.pending_alert.is_empty() {
                    let mut pending = wire;
                    pending.extend_from_slice(&self.fatal_alert_record(e));
                    self.pending_alert = pending;
                }
                self.phase = Phase::Closed;
                Err(e)
            }
        }
    }

    /// Fatal alert record with the keys current for the phase:
    /// plaintext before the server flight, handshake keys while
    /// awaiting client Finished, application keys once established.
    fn fatal_alert_record(&mut self, error: TlsError) -> Vec<u8> {
        let description = alert_description(error);
        match self.phase {
            Phase::ClientFinished => self.encrypt_record(true, 21, &[2, description]),
            Phase::Established => self.encrypt_record(false, 21, &[2, description]),
            _ => self.alert_record(2, description),
        }
    }

    fn feed_inner(
        &mut self,
        wire: &mut Vec<u8>,
        plain: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        loop {
            if self.rx_buf.len() < 5 {
                break;
            }
            let ct = self.rx_buf[0];
            // Legacy record version: 0x0303, except an initial
            // ClientHello record may carry 0x0301 (RFC 8446 §5.1).
            let version_ok = (self.rx_buf[1] == 0x03 && self.rx_buf[2] == 0x03)
                || (ct == 22
                    && self.phase == Phase::ClientHello
                    && self.rx_buf[1] == 0x03
                    && self.rx_buf[2] == 0x01);
            if !version_ok {
                return Err(TlsError::InvalidMessage);
            }
            let len = u16::from_be_bytes([self.rx_buf[3], self.rx_buf[4]]) as usize;
            let limit = match ct {
                23 => MAX_CIPHERTEXT_RECORD_LEN,
                20 | 21 | 22 => MAX_PLAINTEXT_RECORD_LEN,
                _ => return Err(TlsError::InvalidMessage),
            };
            if len > limit {
                return Err(TlsError::RecordOverflow);
            }
            if self.rx_buf.len() < 5 + len {
                break;
            }
            let header: [u8; 5] = self.rx_buf[..5].try_into().unwrap();
            let mut fragment: Vec<u8> = self.rx_buf[5..5 + len].to_vec();
            self.rx_buf.drain(..5 + len);

            match ct {
                20 => {
                    // ChangeCipherSpec: exactly [1], handshake only.
                    if fragment != [1] || self.phase == Phase::Established {
                        return Err(TlsError::InvalidMessage);
                    }
                    continue;
                }
                21 => {
                    if fragment.len() != 2 {
                        return Err(TlsError::InvalidMessage);
                    }
                    return Err(TlsError::AlertReceived);
                }
                22 => {
                    // Plaintext handshake: only the ClientHello.
                    if self.phase != Phase::ClientHello {
                        return Err(TlsError::InvalidMessage);
                    }
                    self.hs_buf.extend_from_slice(&fragment);
                    if self.hs_buf.len() > MAX_HANDSHAKE_MSG_LEN {
                        return Err(TlsError::RecordOverflow);
                    }
                    if let Some((msg_type, body, raw)) = self.take_handshake_message()? {
                        if msg_type != 1 {
                            return Err(TlsError::InvalidMessage);
                        }
                        if !self.hs_buf.is_empty() {
                            // Bundled extra plaintext handshake bytes.
                            return Err(TlsError::InvalidMessage);
                        }
                        self.transcript.extend_from_slice(&raw);
                        let flight = self.process_client_hello(&body)?;
                        wire.extend_from_slice(&flight);
                    }
                }
                23 => {
                    let (inner_type, content) = self.decrypt_record(&header, &mut fragment)?;
                    match inner_type {
                        22 => {
                            self.hs_buf.extend_from_slice(&content);
                            if self.hs_buf.len() > MAX_HANDSHAKE_MSG_LEN {
                                return Err(TlsError::RecordOverflow);
                            }
                            while let Some((msg_type, body, raw)) =
                                self.take_handshake_message()?
                            {
                                self.handle_encrypted_handshake(
                                    msg_type, &body, &raw, wire,
                                )?;
                            }
                        }
                        23 => {
                            if self.phase != Phase::Established {
                                return Err(TlsError::InvalidMessage);
                            }
                            plain.extend_from_slice(&content);
                        }
                        21 => {
                            if content.len() != 2 {
                                return Err(TlsError::InvalidMessage);
                            }
                            // close_notify or fatal alert: peer is
                            // done; deliver plaintext collected so
                            // far, caller checks is_closed.
                            self.phase = Phase::Closed;
                            return Ok(());
                        }
                        _ => return Err(TlsError::InvalidMessage),
                    }
                }
                _ => return Err(TlsError::InvalidMessage),
            }
        }
        Ok(())
    }

    /// Alert record generated by the last failed `feed`, to flush
    /// before closing the TCP connection.
    pub fn take_pending_alert(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.pending_alert)
    }

    fn take_handshake_message(&mut self) -> Result<Option<(u8, Vec<u8>, Vec<u8>)>, TlsError> {
        if self.hs_buf.len() < 4 {
            return Ok(None);
        }
        let len = ((self.hs_buf[1] as usize) << 16)
            | ((self.hs_buf[2] as usize) << 8)
            | self.hs_buf[3] as usize;
        if len > MAX_HANDSHAKE_MSG_LEN {
            return Err(TlsError::RecordOverflow);
        }
        if self.hs_buf.len() < 4 + len {
            return Ok(None);
        }
        let raw: Vec<u8> = self.hs_buf[..4 + len].to_vec();
        let body: Vec<u8> = self.hs_buf[4..4 + len].to_vec();
        let msg_type = self.hs_buf[0];
        self.hs_buf.drain(..4 + len);
        Ok(Some((msg_type, body, raw)))
    }

    fn alert_record(&self, level: u8, description: u8) -> Vec<u8> {
        // Plaintext alert (pre-key-schedule failures only).
        let mut out = Vec::with_capacity(7);
        out.extend_from_slice(&record_header(ContentType::Alert, 2));
        out.push(level);
        out.push(description);
        out
    }

    fn decrypt_record(
        &mut self,
        header: &[u8; 5],
        fragment: &mut [u8],
    ) -> Result<(u8, Vec<u8>), TlsError> {
        if fragment.len() < 17 {
            return Err(TlsError::DecryptError);
        }
        let (key, iv, seq) = match self.phase {
            Phase::ClientFinished => (
                self.client_hs_key,
                self.client_hs_iv,
                self.client_hs_seq,
            ),
            Phase::Established => (
                self.client_app_key,
                self.client_app_iv,
                self.client_app_seq,
            ),
            _ => return Err(TlsError::InvalidMessage),
        };
        if seq == u64::MAX {
            return Err(TlsError::RecordOverflow);
        }
        let (ct, tag) = fragment.split_at_mut(fragment.len() - 16);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        let ok = ChaCha20Poly1305::decrypt_in_place(
            &key,
            &nonce(&iv, seq),
            header,
            ct,
            &tag_arr,
        );
        if !ok {
            return Err(TlsError::BadRecordMac);
        }
        match self.phase {
            Phase::ClientFinished => self.client_hs_seq += 1,
            _ => self.client_app_seq += 1,
        }
        if ct.len() > MAX_PLAINTEXT_RECORD_LEN + 1 {
            return Err(TlsError::RecordOverflow);
        }
        // Inner plaintext is content || type || zero padding.
        match ct.iter().rposition(|&b| b != 0) {
            Some(i) => Ok((ct[i], ct[..i].to_vec())),
            None => Err(TlsError::InvalidMessage),
        }
    }

    /// Encrypt into one or more records (plaintext chunked at
    /// the 2^14 record limit; handshake messages may span
    /// records, application data is simply split).
    fn encrypt_record(
        &mut self,
        handshake_keys: bool,
        inner_type: u8,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + 64);
        // Counted chunk loop (Rattle round 31): same records as
        // chunks(MAX_PLAINTEXT_RECORD_LEN) with one empty record
        // for empty plaintext, loop invariant stateable there.
        let nchunks = if plaintext.is_empty() {
            1
        } else {
            (plaintext.len() + MAX_PLAINTEXT_RECORD_LEN - 1)
                / MAX_PLAINTEXT_RECORD_LEN
        };
        for ci in 0..nchunks {
            let start = ci * MAX_PLAINTEXT_RECORD_LEN;
            let end = (start + MAX_PLAINTEXT_RECORD_LEN).min(plaintext.len());
            let chunk = &plaintext[start..end];
            let mut inner = chunk.to_vec();
            inner.push(inner_type);
            let (key, iv, seq) = if handshake_keys {
                let seq = self.server_hs_seq;
                self.server_hs_seq = seq.saturating_add(1);
                (self.server_hs_key, self.server_hs_iv, seq)
            } else {
                let seq = self.server_app_seq;
                self.server_app_seq = seq.saturating_add(1);
                (self.server_app_key, self.server_app_iv, seq)
            };
            let aad = record_header(
                ContentType::ApplicationData,
                ((inner.len() + 16) & 0xffff) as u16,
            );
            let tag = ChaCha20Poly1305::encrypt_in_place(
                &key,
                &nonce(&iv, seq),
                &aad,
                &mut inner,
            );
            out.extend_from_slice(&aad);
            out.extend_from_slice(&inner);
            out.extend_from_slice(&tag);
        }
        out
    }

    /// Encrypt application data into TLS records (≤16 KiB each).
    /// Phase-guarded: outside Established this emits nothing
    /// instead of sealing with zero/uninitialised application
    /// keys (the previous behaviour before the handshake or
    /// after close).
    pub fn encrypt_app(&mut self, plaintext: &[u8]) -> Vec<u8> {
        if self.phase != Phase::Established {
            println!("[tls-server] encrypt_app outside Established phase — dropping");
            return Vec::new();
        }
        self.encrypt_record(false, 23, plaintext)
    }

    /// Send a KeyUpdate and roll our sending keys.
    pub fn key_update(&mut self, request_peer_update: bool) -> Vec<u8> {
        if self.phase != Phase::Established {
            return Vec::new();
        }
        let msg = handshake_message(24, &[request_peer_update as u8]);
        let wire = self.encrypt_record(false, 22, &msg);
        self.roll_server_app_secret();
        wire
    }

    fn roll_client_app_secret(&mut self) {
        let next = hkdf::expand_label(&self.client_app_secret, b"traffic upd", &[], 32);
        self.client_app_secret.copy_from_slice(&next);
        self.client_app_key = expand_key(&self.client_app_secret);
        self.client_app_iv = expand_iv(&self.client_app_secret);
        self.client_app_seq = 0;
    }

    fn roll_server_app_secret(&mut self) {
        let next = hkdf::expand_label(&self.server_app_secret, b"traffic upd", &[], 32);
        self.server_app_secret.copy_from_slice(&next);
        self.server_app_key = expand_key(&self.server_app_secret);
        self.server_app_iv = expand_iv(&self.server_app_secret);
        self.server_app_seq = 0;
    }

    /// Encrypted close_notify record, for a clean shutdown.
    pub fn close_notify(&mut self) -> Vec<u8> {
        if self.phase == Phase::Established {
            self.phase = Phase::Closed;
            self.encrypt_record(false, 21, &[1, 0])
        } else {
            self.phase = Phase::Closed;
            Vec::new()
        }
    }

    fn handle_encrypted_handshake(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        match (self.phase, msg_type) {
            (Phase::ClientFinished, 20) => {
                if body.len() != 32 {
                    return Err(TlsError::InvalidMessage);
                }
                // Verify client Finished over CH..server Finished
                // (the transcript as it stands, before this msg).
                if self.transcript.len() >= 2305843009213693952 {
                    return Err(TlsError::InvalidMessage);
                }
                let key = finished_key(&self.client_hs_secret);
                let expected = sha256::hmac(&key, &sha256::hash(&self.transcript));
                if !crate::crypto::constant_time_eq(&expected, body) {
                    println!("[tls-server] client Finished MAC mismatch");
                    return Err(TlsError::BadFinished);
                }
                self.transcript.extend_from_slice(raw);
                self.phase = Phase::Established;
                println!("[tls-server] handshake complete (TLS 1.3, ChaCha20-Poly1305, X25519)");
                Ok(())
            }
            (Phase::Established, 24) => {
                // KeyUpdate: body is exactly update_requested.
                // Roll the client secret; if update was requested
                // we MUST answer with our own KeyUpdate (and roll
                // our sending keys) before further application
                // data — the previous code ignored the request.
                if body.len() != 1 || body[0] > 1 {
                    return Err(TlsError::IllegalParameter);
                }
                self.roll_client_app_secret();
                if body[0] == 1 {
                    let response = self.key_update(false);
                    wire.extend_from_slice(&response);
                }
                Ok(())
            }
            _ => {
                println!(
                    "[tls-server] unexpected encrypted handshake message {} in phase {:?}",
                    msg_type, self.phase
                );
                Err(TlsError::InvalidMessage)
            }
        }
    }

    /// Parse the ClientHello, derive secrets, and build the whole
    /// server flight (ServerHello, CCS, EncryptedExtensions,
    /// Certificate, CertificateVerify, Finished).
    fn process_client_hello(&mut self, body: &[u8]) -> Result<Vec<u8>, TlsError> {
        let hello = parse_client_hello(body)?;
        // Bounds the transcript/certificate arithmetic below;
        // generated identities are ~363 bytes, ClientHello is
        // capped at MAX_HANDSHAKE_MSG_LEN by feed.
        if body.len() > 1000000
            || hello.session_id.len() > 32
            || self.identity_cert.len() > 1000000
            || self.transcript.len() > 1000000
        {
            return Err(TlsError::IllegalParameter);
        }
        if !hello.offers_chacha {
            println!("[tls-server] client does not offer TLS_CHACHA20_POLY1305_SHA256");
            return Err(TlsError::UnsupportedCipherSuite);
        }
        if !hello.offers_tls13 {
            println!("[tls-server] client does not offer TLS 1.3");
            return Err(TlsError::UnsupportedVersion);
        }
        let Some(client_share) = hello.x25519_share else {
            println!("[tls-server] ClientHello has no X25519 key share (no HelloRetryRequest support)");
            return Err(TlsError::HandshakeFailure);
        };
        if !hello.offers_ecdsa_p256 {
            println!("[tls-server] client does not accept ecdsa_secp256r1_sha256 signatures");
            return Err(TlsError::UnsupportedSignatureScheme);
        }

        // ServerHello.
        let (server_private, server_public) = x25519::generate_keypair();
        let mut server_random = [0u8; 32];
        rng::fill_bytes(&mut server_random);
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&server_random);
        sh_body.push((hello.session_id.len() & 0xff) as u8);
        sh_body.extend_from_slice(&hello.session_id);
        sh_body.extend_from_slice(&0x1303u16.to_be_bytes()); // ChaCha20-Poly1305
        sh_body.push(0); // null compression
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x002Bu16.to_be_bytes()); // supported_versions
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        exts.extend_from_slice(&0x0033u16.to_be_bytes()); // key_share
        exts.extend_from_slice(&36u16.to_be_bytes());
        exts.extend_from_slice(&0x001Du16.to_be_bytes()); // x25519
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&server_public);
        sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&exts);
        let server_hello = handshake_message(2, &sh_body);
        self.transcript.extend_from_slice(&server_hello);

        // Handshake secrets from the transcript CH..SH.
        let Some(shared) = x25519::shared_secret_checked(&server_private, &client_share)
        else {
            println!("[tls-server] X25519 shared secret is all zero (small-order point)");
            return Err(TlsError::IllegalParameter);
        };
        let early_secret = hkdf::extract(&[0u8; 32], &[0u8; 32]);
        let derived = hkdf::derive_secret(&early_secret, hkdf::labels::DERIVED, &[]);
        self.handshake_secret = hkdf::extract(&derived, &shared);
        self.client_hs_secret = hkdf::derive_secret(
            &self.handshake_secret,
            hkdf::labels::CLIENT_HANDSHAKE_TRAFFIC,
            &self.transcript,
        );
        self.server_hs_secret = hkdf::derive_secret(
            &self.handshake_secret,
            hkdf::labels::SERVER_HANDSHAKE_TRAFFIC,
            &self.transcript,
        );
        self.client_hs_key = expand_key(&self.client_hs_secret);
        self.client_hs_iv = expand_iv(&self.client_hs_secret);
        self.server_hs_key = expand_key(&self.server_hs_secret);
        self.server_hs_iv = expand_iv(&self.server_hs_secret);

        // EncryptedExtensions (no extensions selected).
        let ee = handshake_message(8, &0u16.to_be_bytes());
        self.transcript.extend_from_slice(&ee);

        // Certificate: empty context, one entry, empty extensions.
        let mut cert_body = Vec::new();
        cert_body.push(0); // certificate_request_context
        let mut entry = Vec::new();
        entry.extend_from_slice(&u24_len(self.identity_cert.len()));
        entry.extend_from_slice(&self.identity_cert);
        entry.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&u24_len(entry.len()));
        cert_body.extend_from_slice(&entry);
        let certificate = handshake_message(11, &cert_body);
        self.transcript.extend_from_slice(&certificate);

        // CertificateVerify: ECDSA P-256 over the RFC 8446
        // §4.4.3 signed content.
        let mut signed = alloc::vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend_from_slice(&sha256::hash(&self.transcript));
        let digest = sha256::hash(&signed);
        let (r, s) = ecdsa::sign_p256(&self.identity_key, &digest)
            .ok_or(TlsError::HandshakeFailure)?;
        let signature = der_seq(&[der_int(&r), der_int(&s)]);
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&0x0403u16.to_be_bytes()); // ecdsa_secp256r1_sha256
        cv_body.extend_from_slice(&((signature.len() & 0xffff) as u16).to_be_bytes());
        cv_body.extend_from_slice(&signature);
        let cert_verify = handshake_message(15, &cv_body);
        self.transcript.extend_from_slice(&cert_verify);

        // Finished.
        if self.transcript.len() > 10000000 {
            return Err(TlsError::HandshakeFailure);
        }
        let verify_data = sha256::hmac(
            &finished_key(&self.server_hs_secret),
            &sha256::hash(&self.transcript),
        );
        let finished = handshake_message(20, &verify_data);
        self.transcript.extend_from_slice(&finished);

        if self.transcript.len() > 10000000 {
            return Err(TlsError::HandshakeFailure);
        }
        // Application secrets from CH..server Finished.
        let derived = hkdf::derive_secret(
            &self.handshake_secret,
            hkdf::labels::DERIVED,
            &[],
        );
        let master_secret = hkdf::extract(&derived, &[0u8; 32]);
        self.client_app_secret = hkdf::derive_secret(
            &master_secret,
            hkdf::labels::CLIENT_APPLICATION_TRAFFIC,
            &self.transcript,
        );
        self.server_app_secret = hkdf::derive_secret(
            &master_secret,
            hkdf::labels::SERVER_APPLICATION_TRAFFIC,
            &self.transcript,
        );
        self.client_app_key = expand_key(&self.client_app_secret);
        self.client_app_iv = expand_iv(&self.client_app_secret);
        self.server_app_key = expand_key(&self.server_app_secret);
        self.server_app_iv = expand_iv(&self.server_app_secret);

        // Assemble the flight: ServerHello record, CCS record
        // (middlebox compat), one encrypted record carrying
        // EE+Certificate+CertificateVerify+Finished.
        let mut flight = Vec::new();
        flight.extend_from_slice(&record_header(
            ContentType::Handshake,
            (server_hello.len() & 0xffff) as u16,
        ));
        flight.extend_from_slice(&server_hello);
        flight.extend_from_slice(&record_header(ContentType::ChangeCipherSpec, 1));
        flight.push(1);
        let mut encrypted_plain = Vec::new();
        encrypted_plain.extend_from_slice(&ee);
        encrypted_plain.extend_from_slice(&certificate);
        encrypted_plain.extend_from_slice(&cert_verify);
        encrypted_plain.extend_from_slice(&finished);
        flight.extend_from_slice(&self.encrypt_record(true, 22, &encrypted_plain));

        self.phase = Phase::ClientFinished;
        Ok(flight)
    }
}

fn finished_key(secret: &[u8; 32]) -> [u8; 32] {
    let v = hkdf::expand_label(secret, hkdf::labels::FINISHED, &[], 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}


struct ClientHelloInfo {
    session_id: Vec<u8>,
    offers_chacha: bool,
    offers_tls13: bool,
    x25519_share: Option<[u8; 32]>,
    offers_ecdsa_p256: bool,
}

/// Strict ClientHello parse. The previous parser ignored
/// legacy_version, accepted oversized session IDs, odd/empty
/// cipher-suite lists, any compression methods, trailing bytes,
/// duplicate extensions, and inner length fields that disagreed
/// with the enclosing extension — all of which a TLS 1.3 server
/// must reject (RFC 8446 §4.1.2, §4.2).
fn parse_client_hello(body: &[u8]) -> Result<ClientHelloInfo, TlsError> {
    let mut pos = 0usize;
    // Bounds checks inlined (Rattle round 31): the previous
    // `need` closure was opaque to the prover at indexing sites.
    if body.len() < pos + 2 + 32 {
        return Err(TlsError::InvalidMessage);
    }
    if u16::from_be_bytes([body[pos], body[pos + 1]]) != 0x0303 {
        return Err(TlsError::InvalidMessage); // legacy_version
    }
    pos += 2 + 32; // legacy_version + random
    if body.len() < pos + 1 {
        return Err(TlsError::InvalidMessage);
    }
    let session_id_len = body[pos] as usize;
    if session_id_len > 32 {
        return Err(TlsError::IllegalParameter);
    }
    pos += 1;
    if body.len() < pos + session_id_len {
        return Err(TlsError::InvalidMessage);
    }
    let session_id = body[pos..pos + session_id_len].to_vec();
    pos += session_id_len;
    if body.len() < pos + 2 {
        return Err(TlsError::InvalidMessage);
    }
    let suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if suites_len < 2 || suites_len % 2 != 0 {
        return Err(TlsError::InvalidMessage);
    }
    if body.len() < pos + suites_len {
        return Err(TlsError::InvalidMessage);
    }
    let mut offers_chacha = false;
    for k in 0..suites_len / 2 {
        let i = k * 2;
        if u16::from_be_bytes([body[pos + i], body[pos + i + 1]]) == 0x1303 {
            offers_chacha = true;
        }
    }
    pos += suites_len;
    if body.len() < pos + 1 {
        return Err(TlsError::InvalidMessage);
    }
    let compression_len = body[pos] as usize;
    pos += 1;
    if body.len() < pos + compression_len {
        return Err(TlsError::InvalidMessage);
    }
    // legacy_compression_methods must be exactly [null].
    if compression_len != 1 || body[pos] != 0 {
        return Err(TlsError::IllegalParameter);
    }
    pos += compression_len;
    if body.len() < pos + 2 {
        return Err(TlsError::InvalidMessage);
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return Err(TlsError::InvalidMessage);
    }
    let exts_end = pos + exts_len;

    let mut info = ClientHelloInfo {
        session_id,
        offers_chacha,
        offers_tls13: false,
        x25519_share: None,
        offers_ecdsa_p256: false,
    };
    let mut supported_groups: Vec<u16> = Vec::new();
    let mut seen: Vec<u16> = Vec::new();
    while pos < exts_end {
        if pos + 4 > exts_end {
            return Err(TlsError::InvalidMessage);
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end || seen.contains(&ext_type) {
            return Err(TlsError::InvalidMessage);
        }
        seen.push(ext_type);
        let data = &body[pos..pos + ext_len];
        match ext_type {
            0x002B => {
                // supported_versions: list length byte + versions,
                // exactly consuming the extension.
                if data.is_empty()
                    || data[0] as usize != data.len() - 1
                    || data[0] < 2
                    || data[0] % 2 != 0
                {
                    return Err(TlsError::InvalidMessage);
                }
                for k in 0..data[0] as usize / 2 {
                    let i = k * 2;
                    if u16::from_be_bytes([data[1 + i], data[2 + i]]) == 0x0304 {
                        info.offers_tls13 = true;
                    }
                }
            }
            0x0033 => {
                // key_share: shares length u16 exactly consuming
                // the rest, entries exactly consuming that, no
                // duplicate groups, X25519 share exactly 32 bytes.
                if data.len() < 2 {
                    return Err(TlsError::InvalidMessage);
                }
                let shares_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                if 2 + shares_len != data.len() || shares_len == 0 {
                    return Err(TlsError::InvalidMessage);
                }
                let mut spos = 2usize;
                let mut groups: Vec<u16> = Vec::new();
                while spos < data.len() {
                    if spos + 4 > data.len() {
                        return Err(TlsError::InvalidMessage);
                    }
                    let group = u16::from_be_bytes([data[spos], data[spos + 1]]);
                    let key_len =
                        u16::from_be_bytes([data[spos + 2], data[spos + 3]]) as usize;
                    spos += 4;
                    if key_len == 0 || spos + key_len > data.len()
                        || groups.contains(&group)
                    {
                        return Err(TlsError::InvalidMessage);
                    }
                    groups.push(group);
                    if group == 0x001D {
                        if key_len != 32 {
                            return Err(TlsError::IllegalParameter);
                        }
                        let mut share = [0u8; 32];
                        share.copy_from_slice(&data[spos..spos + 32]);
                        info.x25519_share = Some(share);
                    }
                    spos += key_len;
                }
            }
            0x000A => {
                // supported_groups: list length + even group list.
                if data.len() < 4
                    || u16::from_be_bytes([data[0], data[1]]) as usize != data.len() - 2
                    || (data.len() - 2) % 2 != 0
                {
                    return Err(TlsError::InvalidMessage);
                }
                for k in 0..(data.len() - 2) / 2 {
                    let i = k * 2;
                    supported_groups
                        .push(u16::from_be_bytes([data[2 + i], data[3 + i]]));
                }
            }
            0x000D => {
                // signature_algorithms: list length + even schemes.
                if data.len() < 4
                    || u16::from_be_bytes([data[0], data[1]]) as usize != data.len() - 2
                    || (data.len() - 2) % 2 != 0
                {
                    return Err(TlsError::InvalidMessage);
                }
                for k in 0..(data.len() - 2) / 2 {
                    let i = k * 2;
                    if u16::from_be_bytes([data[2 + i], data[3 + i]]) == 0x0403 {
                        info.offers_ecdsa_p256 = true;
                    }
                }
            }
            _ => {}
        }
        pos += ext_len;
    }
    // A key share for a group not in supported_groups (or with
    // supported_groups absent) is illegal (RFC 8446 §4.2.8).
    if info.x25519_share.is_some() && !supported_groups.contains(&0x001D) {
        return Err(TlsError::IllegalParameter);
    }
    Ok(info)
}
