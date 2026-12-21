// LENAOS-LINK: 2033fb2d-644c-5f27-8939-b39482fc7cb1 component=tls-client area=tls-client
//! TLS 1.3 client (RFC 8446) for WebbOS.
//!
//! Single cipher suite: TLS_CHACHA20_POLY1305_SHA256 (0x1303) with
//! X25519 key exchange. No TLS 1.2, no session resumption, no client
//! certificates, no HelloRetryRequest.
//!
//! Certificate validation is REAL, not a trust-all stub: the
//! server's chain must terminate at a Mozilla root (or, only in a
//! build with the off-by-default `test-ca` feature, the TEST-ONLY
//! local test CA in `test_ca.rs`), signatures are verified
//! with RSA PKCS#1 v1.5 / PSS (see `crypto::rsa`, `tls::x509`),
//! expiry is checked against the CMOS RTC, and the hostname is
//! checked against SAN (or CN). RSA (PSS/PKCS#1 chain
//! signatures) and ECDSA P-256/384/521 are supported;
//! CertificateVerify itself is PSS/ECDSA only (RFC 8446
//! forbids PKCS#1 v1.5 there).
//!
//! NO silent HTTP fallback anywhere: if the handshake or validation
//! fails, the caller gets `TlsError` and the connection is dead.
//! `net::http` turns that into `HttpError::TlsError`, never a
//! plaintext retry.
//!
//! History: the pre-Stage-62 code generated a ClientHello and
//! returned without touching the network, with a fixed 0x42 random,
//! a deterministic X25519 "private key", a wrong HKDF label (missing
//! the "tls13 " prefix — fixed in `crypto::hkdf`), and an HTTP
//! fallback in `request_https` (removed in Stage 62).

pub mod roots;
pub mod server;
/// TEST-ONLY local test CA. Compiled in only with the
/// off-by-default `test-ca` feature; `kernel/build.rs` plus the
/// guard below make that feature a compile error in release
/// builds, so this anchor can never ship in one.
#[cfg(feature = "test-ca")]
pub mod test_ca;
#[cfg(all(feature = "test-ca", lenaos_release))]
compile_error!("feature `test-ca` (TEST-ONLY TLS trust anchor) must not be enabled in a release build");
pub mod x509;

use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::sha256;
use crate::crypto::chacha20::{ChaCha20Poly1305, KEY_SIZE as CHACHA_KEY_SIZE, NONCE_SIZE};
use crate::crypto::hkdf;
use crate::crypto::x25519::{self, PrivateKey, SharedSecret};
use crate::crypto::rng;
use crate::net::socket::{self, SocketDomain, SocketProtocol, SocketType};
use crate::net::{Ipv4Address, Port};
use crate::println;

/// TLS record types
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

/// TLS handshake message types
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeType {
    ClientHello = 1,
    ServerHello = 2,
    NewSessionTicket = 4,
    EndOfEarlyData = 5,
    EncryptedExtensions = 8,
    Certificate = 11,
    CertificateRequest = 13,
    CertificateVerify = 15,
    Finished = 20,
    KeyUpdate = 24,
    MessageHash = 254,
}

/// TLS 1.3 cipher suites (only ChaCha20-Poly1305 is implemented).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128GcmSha256 = 0x1301,
    Aes256GcmSha384 = 0x1302,
    Chacha20Poly1305Sha256 = 0x1303,
    Aes128CcmSha256 = 0x1304,
    Aes128Ccm8Sha256 = 0x1305,
}

/// TLS 1.3 supported groups (only X25519 is implemented).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedGroup {
    Secp256r1 = 0x0017,
    Secp384r1 = 0x0018,
    Secp521r1 = 0x0019,
    X25519 = 0x001d,
    X448 = 0x001e,
}

/// TLS 1.3 signature schemes
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    EcdsaSecp256r1Sha256 = 0x0403,
    EcdsaSecp384r1Sha384 = 0x0503,
    EcdsaSecp521r1Sha512 = 0x0603,
    Ed25519 = 0x0807,
    RsaPssRsaeSha256 = 0x0804,
    RsaPssRsaeSha384 = 0x0805,
    RsaPssRsaeSha512 = 0x0806,
    RsaPkcs1Sha256 = 0x0401,
    RsaPkcs1Sha384 = 0x0501,
    RsaPkcs1Sha512 = 0x0601,
}

/// TLS connection state
pub struct TlsConnection {
    state: TlsState,
    cipher_suite: Option<CipherSuite>,
    server_name: String,
    client_random: [u8; 32],
    private_key: Option<PrivateKey>,
    /// Handshake transcript: concatenated handshake messages
    /// (4-byte header + body), plaintext, in order.
    transcript: Vec<u8>,
    // Handshake secrets
    handshake_secret: [u8; 32],
    client_handshake_secret: [u8; 32],
    server_handshake_secret: [u8; 32],
    // Application secrets
    master_secret: [u8; 32],
    client_application_secret: [u8; 32],
    server_application_secret: [u8; 32],
    // Handshake write keys/IVs
    client_hs_key: [u8; CHACHA_KEY_SIZE],
    server_hs_key: [u8; CHACHA_KEY_SIZE],
    client_hs_iv: [u8; NONCE_SIZE],
    server_hs_iv: [u8; NONCE_SIZE],
    // Application write keys/IVs
    client_app_key: [u8; CHACHA_KEY_SIZE],
    server_app_key: [u8; CHACHA_KEY_SIZE],
    client_app_iv: [u8; NONCE_SIZE],
    server_app_iv: [u8; NONCE_SIZE],
    // Sequence numbers (per key set, per direction)
    client_hs_seq: u64,
    server_hs_seq: u64,
    client_app_seq: u64,
    server_app_seq: u64,
    /// Parsed + validated leaf certificate (after handshake).
    pub leaf_cert: Option<x509::Certificate>,
}

/// TLS state machine states
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsState {
    Initial,
    ClientHelloSent,
    ServerHelloReceived,
    EncryptedExtensionsReceived,
    CertificateReceived,
    CertificateVerifyReceived,
    FinishedReceived,
    Connected,
    Closed,
}

/// TLS error types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    Success = 0,
    InvalidMessage = 1,
    UnsupportedCipherSuite = 2,
    DecryptError = 3,
    BadRecordMac = 4,
    HandshakeFailure = 5,
    CertificateError = 6,
    AlertReceived = 7,
    IoError = 8,
    Timeout = 9,
    UnsupportedVersion = 10,
    BadFinished = 11,
    UnsupportedSignatureScheme = 12,
    HelloRetryRequest = 13,
    RecordOverflow = 14,
    IllegalParameter = 15,
    Unknown = 255,
}

impl From<x509::X509Error> for TlsError {
    fn from(_: x509::X509Error) -> Self {
        TlsError::CertificateError
    }
}

/// HelloRetryRequest sentinel random (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9C, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
    0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
    0xC8, 0xA8, 0x33, 0x9C,
];

/// RFC 8446 §5.1 record limits: TLSPlaintext fragment <= 2^14,
/// TLSCiphertext fragment <= 2^14 + 256. The previous single
/// 17408 cap accepted records larger than either limit.
pub(crate) const MAX_PLAINTEXT_RECORD_LEN: usize = 16384;
pub(crate) const MAX_CIPHERTEXT_RECORD_LEN: usize = 16384 + 256;
/// Cap on one handshake message (certificate chains included).
pub(crate) const MAX_HANDSHAKE_MSG_LEN: usize = 128 * 1024;
/// Cap on the whole handshake transcript (ClientHello plus
/// the five server-flight messages, each capped above, is
/// under 700 KiB). Guards every transcript hash so the
/// SHA-256 length field can never be approached.
const MAX_TRANSCRIPT_LEN: usize = 1024 * 1024;

/// Alert description for a fatal error (RFC 8446 §6.2).
pub(crate) fn alert_description(error: TlsError) -> u8 {
    match error {
        TlsError::BadRecordMac | TlsError::DecryptError => 20, // bad_record_mac
        TlsError::RecordOverflow => 22,                        // record_overflow
        TlsError::HandshakeFailure => 40,                      // handshake_failure
        TlsError::CertificateError => 42,                      // bad_certificate
        TlsError::IllegalParameter | TlsError::UnsupportedCipherSuite
        | TlsError::UnsupportedSignatureScheme => 47,          // illegal_parameter
        TlsError::InvalidMessage => 50,                        // decode_error
        TlsError::BadFinished => 51,                           // decrypt_error
        TlsError::UnsupportedVersion => 70,                    // protocol_version
        _ => 80,                                               // internal_error
    }
}

/// Overall handshake deadline (ms from TCP connect).
const HANDSHAKE_DEADLINE_MS: u64 = 30_000;

fn u24_len(len: usize) -> [u8; 3] {
    [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]
}

fn read_u24(data: &[u8], pos: &mut usize) -> Result<usize, TlsError> {
    if data.len() < pos.saturating_add(3) {
        return Err(TlsError::InvalidMessage);
    }
    let v = ((data[*pos] as usize) << 16)
        | ((data[*pos + 1] as usize) << 8)
        | (data[*pos + 2] as usize);
    *pos += 3;
    Ok(v)
}

/// Current Unix time from the CMOS RTC (x86_64 only), or None when
/// there is no trustworthy clock (then expiry checks are skipped
/// loudly — see `x509::check_validity` via `verify_chain`).
pub fn now_unix() -> Option<u64> {
    crate::drivers::timer::wall_clock_unix()
}

/// The SNI host_name bytes for `server_name`, or None when
/// SNI must be omitted: empty, over the 253-byte DNS limit,
/// an IPv4 literal (RFC 6066 §3), or carrying bytes outside
/// printable ASCII hostname characters (controls/space would
/// also be log injection via the handshake log line; IDNA
/// encoding is the caller's job).
fn sni_host_name(server_name: &str) -> Option<&[u8]> {
    let bytes = server_name.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return None;
    }
    if parse_ipv4(server_name).is_some() {
        return None;
    }
    for &b in bytes {
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_') {
            return None;
        }
    }
    Some(bytes)
}

impl TlsConnection {
    /// Create new TLS connection
    pub fn new() -> Self {
        Self {
            state: TlsState::Initial,
            cipher_suite: None,
            server_name: String::new(),
            client_random: [0; 32],
            private_key: None,
            transcript: Vec::new(),
            handshake_secret: [0; 32],
            client_handshake_secret: [0; 32],
            server_handshake_secret: [0; 32],
            master_secret: [0; 32],
            client_application_secret: [0; 32],
            server_application_secret: [0; 32],
            client_hs_key: [0; CHACHA_KEY_SIZE],
            server_hs_key: [0; CHACHA_KEY_SIZE],
            client_hs_iv: [0; NONCE_SIZE],
            server_hs_iv: [0; NONCE_SIZE],
            client_app_key: [0; CHACHA_KEY_SIZE],
            server_app_key: [0; CHACHA_KEY_SIZE],
            client_app_iv: [0; NONCE_SIZE],
            server_app_iv: [0; NONCE_SIZE],
            client_hs_seq: 0,
            server_hs_seq: 0,
            client_app_seq: 0,
            server_app_seq: 0,
            leaf_cert: None,
        }
    }

    pub fn state(&self) -> TlsState {
        self.state
    }

    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.cipher_suite
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    fn transcript_hash(&self) -> [u8; 32] {
        sha256::hash(&self.transcript)
    }

    /// Build a handshake message (type + 3-byte length + body).
    fn handshake_message(msg_type: HandshakeType, body: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(4 + body.len());
        msg.push(msg_type as u8);
        msg.extend_from_slice(&u24_len(body.len()));
        msg.extend_from_slice(body);
        msg
    }

    /// Generate the ClientHello handshake message (NOT record-wrapped).
    /// SNI carries `server_name`; key share is a fresh X25519 keypair.
    pub fn generate_client_hello(&mut self, server_name: &str) -> Vec<u8> {
        if self.state != TlsState::Initial {
            // One ClientHello per connection: a second call
            // would append to the transcript and replace the
            // private key under a live handshake.
            println!("[tls] generate_client_hello outside Initial state — refused");
            return Vec::new();
        }
        self.server_name = String::from(server_name);
        rng::fill_bytes(&mut self.client_random);
        let (private_key, public_key) = x25519::generate_keypair();
        self.private_key = Some(private_key);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
        body.extend_from_slice(&self.client_random);
        body.push(0); // legacy_session_id length
        // Cipher suites: only TLS_CHACHA20_POLY1305_SHA256.
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x03]);
        body.push(1); // compression methods length
        body.push(0); // null compression

        // Extensions.
        let mut exts = Vec::new();
        // server_name (SNI): host_name = server_name, only
        // when it is a plausible DNS name. RFC 6066 forbids IP
        // literals in SNI; an overlong name previously
        // truncated its u16 length fields (and panicked on
        // `len as u16 + 3` at 65535 with overflow checks).
        // Hostname validation still runs against the full
        // server_name, so omitting SNI here fails closed.
        if let Some(name_bytes) = sni_host_name(server_name) {
            let mut sni = Vec::new();
            sni.extend_from_slice(&((name_bytes.len() + 3) as u16).to_be_bytes()); // list len
            sni.push(0); // host_name
            sni.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            sni.extend_from_slice(name_bytes);
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni);
        }
        // status_request (OCSP stapling, Stage 75): type ocsp(1),
        // empty responder_id_list, empty request_extensions.
        exts.extend_from_slice(&0x0005u16.to_be_bytes());
        exts.extend_from_slice(&0x0005u16.to_be_bytes());
        exts.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00]);
        // supported_groups: x25519 only.
        exts.extend_from_slice(&0x000au16.to_be_bytes());
        exts.extend_from_slice(&0x0004u16.to_be_bytes());
        exts.extend_from_slice(&0x0002u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        // signature_algorithms.
        // RSA-PSS + ECDSA P-256/384/521. PKCS#1 v1.5 schemes
        // (0x0401/0501/0601) are NOT offered: RFC 8446 §4.2.3
        // forbids them in CertificateVerify (they remain
        // valid for certificate chain signatures, x509-side).
        let sig_algs: [u16; 6] = [0x0804, 0x0403, 0x0805, 0x0503, 0x0806, 0x0603];
        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&((sig_algs.len() * 2 + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
        for a in sig_algs {
            exts.extend_from_slice(&a.to_be_bytes());
        }
        // supported_versions: TLS 1.3 only.
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&0x0003u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        // key_share: x25519 public key.
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&0x0026u16.to_be_bytes()); // ext len 38
        exts.extend_from_slice(&0x0024u16.to_be_bytes()); // shares len 36
        exts.extend_from_slice(&0x001du16.to_be_bytes()); // x25519
        exts.extend_from_slice(&0x0020u16.to_be_bytes()); // key len 32
        exts.extend_from_slice(&public_key);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let msg = Self::handshake_message(HandshakeType::ClientHello, &body);
        self.transcript.extend_from_slice(&msg);
        self.state = TlsState::ClientHelloSent;
        msg
    }

    /// Parse a ServerHello handshake message body. Returns the
    /// server's X25519 share. Strict: legacy_version 0x0303,
    /// session_id echoing ours (empty), null compression,
    /// extensions exactly consuming the body with no duplicates
    /// and only supported_versions + key_share present.
    pub fn process_server_hello(&mut self, body: &[u8]) -> Result<[u8; 32], TlsError> {
        if self.state != TlsState::ClientHelloSent {
            // Exactly one ServerHello, answering our ClientHello.
            return Err(TlsError::HandshakeFailure);
        }
        let mut pos = 0usize;
        // Bounds checks inlined (the `need` closure was opaque
        // to the Rattle prover at the indexing sites).
        if body.len() < pos + 2 {
            return Err(TlsError::InvalidMessage);
        }
        if u16::from_be_bytes([body[pos], body[pos + 1]]) != 0x0303 {
            return Err(TlsError::InvalidMessage);
        }
        pos += 2;
        if body.len() < pos + 32 {
            return Err(TlsError::InvalidMessage);
        }
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&body[pos..pos + 32]);
        pos += 32;
        if server_random == HRR_RANDOM {
            println!("[tls] server sent HelloRetryRequest — not supported");
            return Err(TlsError::HelloRetryRequest);
        }
        if body.len() < pos + 1 {
            return Err(TlsError::InvalidMessage);
        }
        let session_id_len = body[pos] as usize;
        pos += 1;
        if body.len() < pos.saturating_add(session_id_len) {
            return Err(TlsError::InvalidMessage);
        }
        if session_id_len != 0 {
            // We sent an empty legacy_session_id; the server must
            // echo it exactly (RFC 8446 §4.1.3).
            return Err(TlsError::IllegalParameter);
        }
        pos += session_id_len;
        if body.len() < pos + 2 {
            return Err(TlsError::InvalidMessage);
        }
        let suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
        pos += 2;
        if suite != 0x1303 {
            println!("[tls] server chose unsupported cipher suite 0x{:04x}", suite);
            return Err(TlsError::UnsupportedCipherSuite);
        }
        if body.len() < pos + 1 {
            return Err(TlsError::InvalidMessage);
        }
        if body[pos] != 0 {
            return Err(TlsError::IllegalParameter); // legacy_compression_method
        }
        pos += 1;
        if body.len() < pos + 2 {
            return Err(TlsError::InvalidMessage);
        }
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos.saturating_add(exts_len) != body.len() {
            return Err(TlsError::InvalidMessage);
        }
        let exts_end = pos + exts_len;
        let mut key_share: Option<[u8; 32]> = None;
        let mut version_ok = false;
        let mut seen: Vec<u16> = Vec::new();
        while pos < exts_end {
            if pos + 4 > exts_end {
                return Err(TlsError::InvalidMessage);
            }
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos.saturating_add(ext_len) > exts_end || seen.contains(&ext_type) {
                return Err(TlsError::InvalidMessage);
            }
            seen.push(ext_type);
            let data = &body[pos..pos + ext_len];
            match ext_type {
                0x002b => {
                    if data.len() != 2
                        || u16::from_be_bytes([data[0], data[1]]) != 0x0304
                    {
                        println!("[tls] server did not negotiate TLS 1.3");
                        return Err(TlsError::UnsupportedVersion);
                    }
                    version_ok = true;
                }
                0x0033 => {
                    if data.len() != 36
                        || u16::from_be_bytes([data[0], data[1]]) != 0x001d
                        || u16::from_be_bytes([data[2], data[3]]) != 32
                    {
                        return Err(TlsError::IllegalParameter);
                    }
                    let mut share = [0u8; 32];
                    share.copy_from_slice(&data[4..36]);
                    key_share = Some(share);
                }
                _ => return Err(TlsError::IllegalParameter),
            }
            pos += ext_len;
        }
        if !version_ok {
            println!("[tls] server did not negotiate TLS 1.3");
            return Err(TlsError::UnsupportedVersion);
        }
        let Some(share) = key_share else {
            println!("[tls] ServerHello has no X25519 key share");
            return Err(TlsError::InvalidMessage);
        };
        // Only now, with the whole message validated.
        self.cipher_suite = Some(CipherSuite::Chacha20Poly1305Sha256);
        self.state = TlsState::ServerHelloReceived;
        Ok(share)
    }

    /// Derive handshake secrets from the shared secret and the
    /// transcript so far (ClientHello..ServerHello).
    pub fn derive_handshake_secrets(&mut self, shared_secret: &SharedSecret) {
        if self.state != TlsState::ServerHelloReceived
            || self.transcript.len() > MAX_TRANSCRIPT_LEN
        {
            println!("[tls] derive_handshake_secrets out of state — refused");
            return;
        }
        let early_secret = hkdf::extract(&[0u8; 32], &[0u8; 32]);
        let derived = hkdf::derive_secret(&early_secret, hkdf::labels::DERIVED, &[]);
        let handshake_secret = hkdf::extract(&derived, shared_secret);
        self.handshake_secret = handshake_secret;

        let chts = hkdf::derive_secret(
            &handshake_secret,
            hkdf::labels::CLIENT_HANDSHAKE_TRAFFIC,
            &self.transcript,
        );
        self.client_handshake_secret = chts;
        let shts = hkdf::derive_secret(
            &handshake_secret,
            hkdf::labels::SERVER_HANDSHAKE_TRAFFIC,
            &self.transcript,
        );
        self.server_handshake_secret = shts;

        self.client_hs_key = expand_key(&self.client_handshake_secret);
        self.client_hs_iv = expand_iv(&self.client_handshake_secret);
        self.server_hs_key = expand_key(&self.server_handshake_secret);
        self.server_hs_iv = expand_iv(&self.server_handshake_secret);
    }

    /// Derive application secrets from the transcript through the
    /// server Finished message.
    fn derive_application_secrets(&mut self) {
        if self.state != TlsState::FinishedReceived
            || self.transcript.len() > MAX_TRANSCRIPT_LEN
        {
            println!("[tls] derive_application_secrets out of state — refused");
            return;
        }
        let derived = hkdf::derive_secret(
            &self.handshake_secret,
            hkdf::labels::DERIVED,
            &[],
        );
        let master_secret = hkdf::extract(&derived, &[0u8; 32]);
        self.master_secret = master_secret;
        let caps = hkdf::derive_secret(
            &master_secret,
            hkdf::labels::CLIENT_APPLICATION_TRAFFIC,
            &self.transcript,
        );
        self.client_application_secret = caps;
        let saps = hkdf::derive_secret(
            &master_secret,
            hkdf::labels::SERVER_APPLICATION_TRAFFIC,
            &self.transcript,
        );
        self.server_application_secret = saps;
        self.client_app_key = expand_key(&self.client_application_secret);
        self.client_app_iv = expand_iv(&self.client_application_secret);
        self.server_app_key = expand_key(&self.server_application_secret);
        self.server_app_iv = expand_iv(&self.server_application_secret);
    }

    fn finished_key(secret: &[u8; 32]) -> [u8; 32] {
        let v = hkdf::expand_label(secret, hkdf::labels::FINISHED, &[], 32);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    /// Verify the server Finished message (HMAC over the transcript
    /// hash up to — but not including — the Finished message).
    fn verify_server_finished(&self, verify_data: &[u8]) -> Result<(), TlsError> {
        if self.transcript.len() > MAX_TRANSCRIPT_LEN {
            return Err(TlsError::RecordOverflow);
        }
        let key = Self::finished_key(&self.server_handshake_secret);
        let expected = sha256::hmac(&key, &self.transcript_hash());
        if crate::crypto::constant_time_eq(&expected, verify_data) {
            Ok(())
        } else {
            println!("[tls] server Finished MAC mismatch");
            Err(TlsError::BadFinished)
        }
    }

    /// Build our Finished message (handshake message, plaintext).
    fn build_client_finished(&self) -> Vec<u8> {
        if self.transcript.len() > MAX_TRANSCRIPT_LEN {
            return Vec::new();
        }
        let key = Self::finished_key(&self.client_handshake_secret);
        let verify_data = sha256::hmac(&key, &self.transcript_hash());
        Self::handshake_message(HandshakeType::Finished, &verify_data)
    }

    /// AEAD nonce: IV XOR sequence number (big-endian, low 64 bits).
    fn nonce(iv: &[u8; NONCE_SIZE], seq: u64) -> [u8; NONCE_SIZE] {
        let mut nonce = *iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[NONCE_SIZE - 8 + i] ^= seq_bytes[i];
        }
        nonce
    }

    /// Encrypt one handshake record's fragment with the handshake
    /// keys (client direction): the full handshake message
    /// (header + body) plus the inner content type 22, AEAD-sealed.
    /// Used for the client Finished message; phase-guarded so it
    /// cannot be used with uninitialised keys.
    fn encrypt_hs_record(&mut self, msg: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.state != TlsState::FinishedReceived {
            return Err(TlsError::HandshakeFailure);
        }
        if msg.len() > MAX_PLAINTEXT_RECORD_LEN - 1 || self.client_hs_seq == u64::MAX {
            return Err(TlsError::RecordOverflow);
        }
        let mut inner = msg.to_vec();
        inner.push(ContentType::Handshake as u8);
        let nonce = Self::nonce(&self.client_hs_iv, self.client_hs_seq);
        self.client_hs_seq += 1;
        let aad = record_header(ContentType::ApplicationData, ((inner.len() + 16) & 0xffff) as u16);
        let tag = ChaCha20Poly1305::encrypt_in_place(&self.client_hs_key, &nonce, &aad, &mut inner);
        inner.extend_from_slice(&tag);
        Ok(inner)
    }

    /// Decrypt one handshake record fragment (server direction).
    fn decrypt_hs_record(&mut self, header: &[u8; 5], fragment: &mut [u8]) -> Result<Vec<u8>, TlsError> {
        if fragment.len() < 16 || self.server_hs_seq == u64::MAX {
            return Err(TlsError::DecryptError);
        }
        let (ct, tag) = fragment.split_at_mut(fragment.len() - 16);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        let nonce = Self::nonce(&self.server_hs_iv, self.server_hs_seq);
        self.server_hs_seq += 1;
        let ok = ChaCha20Poly1305::decrypt_in_place(&self.server_hs_key, &nonce, header, ct, &tag_arr);
        if !ok {
            return Err(TlsError::BadRecordMac);
        }
        if ct.len() > MAX_PLAINTEXT_RECORD_LEN + 1 {
            return Err(TlsError::RecordOverflow);
        }
        // Inner plaintext is content || type || zero padding.
        match ct.iter().rposition(|&b| b != 0) {
            Some(i) if ct[i] == ContentType::Handshake as u8 => {
                Ok(ct[..i].to_vec())
            }
            _ => Err(TlsError::InvalidMessage),
        }
    }

    /// Encrypt application data (client direction). Phase-guarded:
    /// before Connected (or after Closed) this fails instead of
    /// sealing with zero/uninitialised application keys.
    fn encrypt_app_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.state != TlsState::Connected {
            return Err(TlsError::HandshakeFailure);
        }
        if plaintext.len() > MAX_PLAINTEXT_RECORD_LEN || self.client_app_seq == u64::MAX {
            return Err(TlsError::RecordOverflow);
        }
        let mut inner = plaintext.to_vec();
        inner.push(inner_type);
        let nonce = Self::nonce(&self.client_app_iv, self.client_app_seq);
        self.client_app_seq += 1;
        let aad = record_header(ContentType::ApplicationData, ((inner.len() + 16) & 0xffff) as u16);
        let tag = ChaCha20Poly1305::encrypt_in_place(&self.client_app_key, &nonce, &aad, &mut inner);
        inner.extend_from_slice(&tag);
        Ok(inner)
    }

    /// Decrypt an application-data record (server direction).
    /// Returns (inner_type, plaintext).
    fn decrypt_app_record(
        &mut self,
        header: &[u8; 5],
        fragment: &mut [u8],
    ) -> Result<(u8, Vec<u8>), TlsError> {
        if self.state != TlsState::Connected {
            return Err(TlsError::HandshakeFailure);
        }
        if fragment.len() < 16 || self.server_app_seq == u64::MAX {
            return Err(TlsError::DecryptError);
        }
        let (ct, tag) = fragment.split_at_mut(fragment.len() - 16);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        let nonce = Self::nonce(&self.server_app_iv, self.server_app_seq);
        self.server_app_seq += 1;
        let ok = ChaCha20Poly1305::decrypt_in_place(&self.server_app_key, &nonce, header, ct, &tag_arr);
        if !ok {
            return Err(TlsError::BadRecordMac);
        }
        if ct.len() > MAX_PLAINTEXT_RECORD_LEN + 1 {
            return Err(TlsError::RecordOverflow);
        }
        match ct.iter().rposition(|&b| b != 0) {
            Some(i) => Ok((ct[i], ct[..i].to_vec())),
            None => Err(TlsError::InvalidMessage),
        }
    }

    /// Roll the server application secret (peer KeyUpdate,
    /// RFC 8446 §4.6.3 / §7.2 "traffic upd").
    fn roll_server_app_secret(&mut self) {
        let next = hkdf::expand_label(&self.server_application_secret, b"traffic upd", &[], 32);
        self.server_application_secret.copy_from_slice(&next);
        self.server_app_key = expand_key(&self.server_application_secret);
        self.server_app_iv = expand_iv(&self.server_application_secret);
        self.server_app_seq = 0;
    }

    /// Roll our application secret after sending a KeyUpdate.
    fn roll_client_app_secret(&mut self) {
        let next = hkdf::expand_label(&self.client_application_secret, b"traffic upd", &[], 32);
        self.client_application_secret.copy_from_slice(&next);
        self.client_app_key = expand_key(&self.client_application_secret);
        self.client_app_iv = expand_iv(&self.client_application_secret);
        self.client_app_seq = 0;
    }

    /// Zero every secret this connection holds. Called when
    /// the stream closes for any reason; the source previously
    /// retained the private key and all traffic secrets in
    /// the struct for the life of the allocation.
    fn wipe_secrets(&mut self) {
        self.client_random = [0; 32];
        self.private_key = None;
        self.transcript.clear();
        self.handshake_secret = [0; 32];
        self.client_handshake_secret = [0; 32];
        self.server_handshake_secret = [0; 32];
        self.master_secret = [0; 32];
        self.client_application_secret = [0; 32];
        self.server_application_secret = [0; 32];
        self.client_hs_key = [0; CHACHA_KEY_SIZE];
        self.server_hs_key = [0; CHACHA_KEY_SIZE];
        self.client_hs_iv = [0; NONCE_SIZE];
        self.server_hs_iv = [0; NONCE_SIZE];
        self.client_app_key = [0; CHACHA_KEY_SIZE];
        self.server_app_key = [0; CHACHA_KEY_SIZE];
        self.client_app_iv = [0; NONCE_SIZE];
        self.server_app_iv = [0; NONCE_SIZE];
    }

    /// Build a full alert record with whatever keys are current:
    /// plaintext before handshake keys exist, handshake keys
    /// mid-handshake, application keys once Connected. Fatal
    /// errors previously just dropped the connection with no
    /// alert at all.
    fn alert_record(&mut self, level: u8, description: u8) -> Vec<u8> {
        let alert = [level, description];
        let encrypted = |key: &[u8; CHACHA_KEY_SIZE], iv: &[u8; NONCE_SIZE], seq: u64| {
            let mut inner = alert.to_vec();
            inner.push(ContentType::Alert as u8);
            let nonce = Self::nonce(iv, seq);
            let aad = record_header(ContentType::ApplicationData, ((inner.len() + 16) & 0xffff) as u16);
            let tag = ChaCha20Poly1305::encrypt_in_place(key, &nonce, &aad, &mut inner);
            inner.extend_from_slice(&tag);
            let mut out = aad.to_vec();
            out.extend_from_slice(&inner);
            out
        };
        match self.state {
            TlsState::Connected => {
                let seq = self.client_app_seq;
                self.client_app_seq = seq.saturating_add(1);
                encrypted(&self.client_app_key, &self.client_app_iv, seq)
            }
            TlsState::EncryptedExtensionsReceived
            | TlsState::CertificateReceived
            | TlsState::CertificateVerifyReceived
            | TlsState::FinishedReceived => {
                let seq = self.client_hs_seq;
                self.client_hs_seq = seq.saturating_add(1);
                encrypted(&self.client_hs_key, &self.client_hs_iv, seq)
            }
            _ => {
                let mut out = record_header(ContentType::Alert, 2).to_vec();
                out.extend_from_slice(&alert);
                out
            }
        }
    }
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

/// 5-byte TLS record header (type, legacy version 0x0303, length).
fn record_header(ct: ContentType, len: u16) -> [u8; 5] {
    [ct as u8, 0x03, 0x03, (len >> 8) as u8, (len & 0xff) as u8]
}

/// A TLS 1.3 stream over a TCP socket: handshake + encrypted
/// application data. Owns the socket fd; `close()` sends
/// close_notify (best effort) and closes the socket.
pub struct TlsStream {
    fd: usize,
    conn: TlsConnection,
    /// Leftover decrypted handshake bytes not yet parsed.
    hs_buf: Vec<u8>,
    /// Leftover decrypted application bytes not yet read.
    app_buf: Vec<u8>,
    /// Leftover decrypted post-handshake handshake bytes
    /// (NewSessionTicket / KeyUpdate may span records).
    app_hs_buf: Vec<u8>,
    /// Partial record bytes (header/fragment) not yet consumed.
    rx_buf: Vec<u8>,
    /// TLS layer closed (close_notify sent/received, or fatal).
    closed: bool,
    /// Socket fd closed. Tracked separately from `closed`:
    /// conflating them double-closed the fd on some handshake
    /// failures and leaked it on the fatal-alert path.
    fd_closed: bool,
}

impl TlsStream {
    /// TCP-connect to `ip:port`, run the TLS 1.3 handshake as a
    /// client for `server_name` (SNI + hostname validation), and
    /// return the established stream. Any failure is a hard error —
    /// the socket is closed and there is no plaintext retry.
    pub fn connect(server_name: &str, ip: Ipv4Address, port: u16) -> Result<Self, TlsError> {
        let fd = socket::socket(SocketDomain::Inet, SocketType::Stream, SocketProtocol::Tcp)
            .map_err(|_| TlsError::IoError)?;
        // The stream owns the fd from here: its Drop closes it
        // exactly once on every failure path. (This function
        // previously closed it again on error — a double-close
        // that could kill a reused fd.)
        Self::connect_on(fd, server_name, ip, port)
    }

    fn connect_on(fd: usize, server_name: &str, ip: Ipv4Address, port: u16) -> Result<Self, TlsError> {
        if socket::connect(fd, ip, Port::new(port)).is_err() {
            let _ = socket::close(fd);
            return Err(TlsError::IoError);
        }
        let deadline = crate::drivers::timer::elapsed_ms()
            .saturating_add(HANDSHAKE_DEADLINE_MS);
        let mut stream = TlsStream {
            fd,
            conn: TlsConnection::new(),
            hs_buf: Vec::new(),
            app_buf: Vec::new(),
            app_hs_buf: Vec::new(),
            rx_buf: Vec::new(),
            closed: false,
            fd_closed: false,
        };
        // On error the stream drops here and closes the fd.
        stream.handshake(server_name, deadline)?;
        Ok(stream)
    }

    fn read_exact(&mut self, buf: &mut [u8], deadline: u64) -> Result<(), TlsError> {
        let mut filled = 0;
        while filled < buf.len() {
            if !self.rx_buf.is_empty() {
                let n = core::cmp::min(self.rx_buf.len(), buf.len() - filled);
                buf[filled..filled + n].copy_from_slice(&self.rx_buf[..n]);
                self.rx_buf.drain(..n);
                filled += n;
                continue;
            }
            if crate::drivers::timer::elapsed_ms() > deadline {
                return Err(TlsError::Timeout);
            }
            let mut tmp = [0u8; 4096];
            match socket::recv(self.fd, &mut tmp, 0) {
                Ok(n) if n > 0 => self.rx_buf.extend_from_slice(&tmp[..n]),
                Ok(_) => return Err(TlsError::IoError), // peer closed mid-record
                Err(_) => {
                    if crate::drivers::timer::elapsed_ms() > deadline {
                        return Err(TlsError::Timeout);
                    }
                    return Err(TlsError::IoError);
                }
            }
        }
        Ok(())
    }

    /// Read one raw record, enforcing RFC 8446 §5.1 limits:
    /// legacy version 0x0303, plaintext fragment <= 16384,
    /// ciphertext fragment <= 16640, ChangeCipherSpec exactly
    /// [1] and only before Connected, alerts exactly 2 bytes
    /// with a warning/fatal level. Alerts are returned as
    /// type 21 for the caller to classify: close_notify is
    /// clean EOF in the application phase, every other alert
    /// is `AlertReceived` — a plaintext fatal alert must
    /// never surface as EOF (truncation ambiguity).
    fn read_record(&mut self, deadline: u64) -> Result<(u8, [u8; 5], Vec<u8>), TlsError> {
        loop {
            let mut header = [0u8; 5];
            self.read_exact(&mut header, deadline)?;
            let ct = header[0];
            if header[1] != 0x03 || header[2] != 0x03 {
                return Err(TlsError::InvalidMessage);
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let limit = match ct {
                23 => MAX_CIPHERTEXT_RECORD_LEN,
                20 | 21 | 22 => MAX_PLAINTEXT_RECORD_LEN,
                _ => return Err(TlsError::InvalidMessage),
            };
            if len > limit {
                return Err(TlsError::RecordOverflow);
            }
            let mut fragment = alloc::vec![0u8; len];
            self.read_exact(&mut fragment, deadline)?;
            match ct {
                20 => {
                    if fragment != [1] || self.conn.state == TlsState::Connected {
                        return Err(TlsError::InvalidMessage);
                    }
                    continue; // ChangeCipherSpec: skip (middlebox compat)
                }
                21 => {
                    if fragment.len() != 2 || (fragment[0] != 1 && fragment[0] != 2) {
                        return Err(TlsError::InvalidMessage);
                    }
                    println!(
                        "[tls] alert from server: level {} description {}",
                        fragment[0], fragment[1]
                    );
                    return Ok((ct, header, fragment));
                }
                22 | 23 => return Ok((ct, header, fragment)),
                _ => return Err(TlsError::InvalidMessage),
            }
        }
    }

    /// Best-effort fatal alert for `error`, then mark closed.
    /// Never sent in reply to an alert, a transport failure, or a
    /// timeout (the peer is gone or not at fault).
    fn send_fatal_alert(&mut self, error: TlsError) {
        if matches!(error, TlsError::AlertReceived | TlsError::IoError | TlsError::Timeout) {
            return;
        }
        if self.closed {
            return;
        }
        let record = self.conn.alert_record(2, alert_description(error));
        let _ = socket::send(self.fd, &record, 0);
        self.closed = true;
        self.conn.state = TlsState::Closed;
    }

    /// Send one record (plaintext handshake or already-encrypted).
    fn send_record(&mut self, ct: ContentType, data: &[u8]) -> Result<(), TlsError> {
        let mut out = Vec::with_capacity(5 + data.len());
        out.extend_from_slice(&record_header(ct, data.len() as u16));
        out.extend_from_slice(data);
        socket::send(self.fd, &out, 0).map_err(|_| TlsError::IoError)?;
        Ok(())
    }

    /// Parse the next handshake message from `hs_buf`, reading and
    /// decrypting more records as needed. `encrypted` selects the
    /// handshake keys (false = plaintext, only for ServerHello).
    fn next_handshake_message(
        &mut self,
        encrypted: bool,
        deadline: u64,
    ) -> Result<(HandshakeType, Vec<u8>), TlsError> {
        loop {
            if self.hs_buf.len() >= 4 {
                let msg_type = self.hs_buf[0];
                let len = ((self.hs_buf[1] as usize) << 16)
                    | ((self.hs_buf[2] as usize) << 8)
                    | (self.hs_buf[3] as usize);
                if len > MAX_HANDSHAKE_MSG_LEN {
                    return Err(TlsError::RecordOverflow);
                }
                if self.hs_buf.len() >= len.saturating_add(4) {
                    let body = self.hs_buf[4..4 + len].to_vec();
                    self.hs_buf.drain(..4 + len); // preflight: allow drain-arith (guarded: hs_buf.len() >= 4 + len, len capped)
                    let ht = match msg_type {
                        1 => HandshakeType::ClientHello,
                        2 => HandshakeType::ServerHello,
                        4 => HandshakeType::NewSessionTicket,
                        8 => HandshakeType::EncryptedExtensions,
                        11 => HandshakeType::Certificate,
                        13 => HandshakeType::CertificateRequest,
                        15 => HandshakeType::CertificateVerify,
                        20 => HandshakeType::Finished,
                        24 => HandshakeType::KeyUpdate,
                        _ => return Err(TlsError::InvalidMessage),
                    };
                    return Ok((ht, body));
                }
            }
            let (ct, header, mut fragment) = self.read_record(deadline)?;
            if ct == 21 {
                // Any alert mid-handshake (close_notify too)
                // is a handshake failure, never EOF.
                return Err(TlsError::AlertReceived);
            }
            if ct != 23 && ct != 22 {
                return Err(TlsError::InvalidMessage);
            }
            if encrypted {
                if ct != 23 {
                    return Err(TlsError::InvalidMessage);
                }
                let plain = self.conn.decrypt_hs_record(&header, &mut fragment)?;
                self.hs_buf.extend_from_slice(&plain);
            } else {
                if ct != 22 {
                    return Err(TlsError::InvalidMessage);
                }
                self.hs_buf.extend_from_slice(&fragment);
            }
        }
    }

    fn handshake(&mut self, server_name: &str, deadline: u64) -> Result<(), TlsError> {
        let result = self.handshake_inner(server_name, deadline);
        if let Err(e) = result {
            self.send_fatal_alert(e);
        }
        result
    }

    fn handshake_inner(&mut self, server_name: &str, deadline: u64) -> Result<(), TlsError> {
        println!("[tls] handshake with {} (TLS 1.3, ChaCha20-Poly1305, X25519)", server_name);
        // 1. ClientHello (plaintext record).
        let hello = self.conn.generate_client_hello(server_name);
        // Checked after the fill: last_source() describes the
        // most recent fill_bytes, so reading it before the
        // ClientHello reported the previous call's source and
        // could miss the fallback entirely.
        if rng::last_source() == rng::RngSource::Fallback {
            println!("[tls] WARNING: RNG is the non-CSPRNG fallback mixer (no RDRAND)");
        }
        println!("[tls] ClientHello ({} bytes, SNI {})", hello.len(), server_name);
        self.send_record(ContentType::Handshake, &hello)?;

        // 2. ServerHello (plaintext record).
        let (ht, body) = self.next_handshake_message(false, deadline)?;
        if ht != HandshakeType::ServerHello {
            println!("[tls] expected ServerHello, got {:?}", ht as u8);
            return Err(TlsError::InvalidMessage);
        }
        let server_share = self.conn.process_server_hello(&body)?;
        self.conn.transcript.extend_from_slice(&{
            let mut m = Vec::with_capacity(4 + body.len());
            m.push(HandshakeType::ServerHello as u8);
            m.extend_from_slice(&u24_len(body.len()));
            m.extend_from_slice(&body);
            m
        });
        let Some(priv_key) = self.conn.private_key else {
            return Err(TlsError::HandshakeFailure);
        };
        // Contributory check (RFC 8446 §7.4.2): a low-order
        // server share forces an all-zero secret — abort.
        let Some(shared) = x25519::shared_secret_checked(&priv_key, &server_share) else {
            println!("[tls] X25519 shared secret is all zero (low-order share)");
            return Err(TlsError::IllegalParameter);
        };
        self.conn.derive_handshake_secrets(&shared);
        println!("[tls] ServerHello OK (cipher 0x1303, X25519 share received)");

        // 3. EncryptedExtensions / Certificate / CertificateVerify /
        //    Finished — all encrypted with the server handshake keys.
        let mut cert_der: Vec<Vec<u8>> = Vec::new();
        let mut stapled_ocsp: Option<Vec<u8>> = None;
        let mut cert_verify: Option<(x509::SigScheme, Vec<u8>)> = None;
        // Strict flight order (RFC 8446 §4): EncryptedExtensions,
        // Certificate, CertificateVerify, Finished — no repeats,
        // no reordering, nothing else.
        let mut flight_stage = 0u8;
        loop {
            let (ht, body) = self.next_handshake_message(true, deadline)?;
            let expected = match flight_stage {
                0 => HandshakeType::EncryptedExtensions,
                1 => HandshakeType::Certificate,
                2 => HandshakeType::CertificateVerify,
                _ => HandshakeType::Finished,
            };
            if ht == HandshakeType::CertificateRequest {
                println!("[tls] server requested a client certificate — not supported");
                return Err(TlsError::HandshakeFailure);
            }
            if ht != expected {
                println!("[tls] unexpected handshake message {:?}, expected {:?}",
                    ht as u8, expected as u8);
                return Err(TlsError::InvalidMessage);
            }
            flight_stage += 1;
            match ht {
                HandshakeType::EncryptedExtensions => {
                    validate_encrypted_extensions(&body)?;
                    self.conn.transcript.extend_from_slice(&{
                        let mut m = Vec::with_capacity(4 + body.len());
                        m.push(ht as u8);
                        m.extend_from_slice(&u24_len(body.len()));
                        m.extend_from_slice(&body);
                        m
                    });
                    self.conn.state = TlsState::EncryptedExtensionsReceived;
                }
                HandshakeType::Certificate => {
                    let (certs, ocsp) = parse_certificate_message(&body)?;
                    cert_der = certs;
                    stapled_ocsp = ocsp;
                    self.conn.transcript.extend_from_slice(&{
                        let mut m = Vec::with_capacity(4 + body.len());
                        m.push(ht as u8);
                        m.extend_from_slice(&u24_len(body.len()));
                        m.extend_from_slice(&body);
                        m
                    });
                    self.conn.state = TlsState::CertificateReceived;
                }
                HandshakeType::CertificateVerify => {
                    // Verify over the transcript BEFORE this message.
                    let (scheme, signature) = parse_certificate_verify_message(&body)?;
                    let leaf = verify_certificate_message(
                        &cert_der,
                        &self.conn.server_name,
                        &self.conn.transcript,
                        scheme,
                        &signature,
                    )?;
                    // Revocation (Stage 75 staple, Stage 76
                    // fetching): a stapled OCSP response is
                    // verified hard-fail (revoked/invalid kills
                    // the handshake). With no staple, fetch from
                    // the leaf's AIA OCSP / CDP CRL URIs over
                    // HTTP: a verified Revoked verdict kills the
                    // handshake; fetch/verify failure is soft-fail
                    // (logged) — see platform::revocation policy.
                    {
                        use crate::platform::revocation::{
                            self, RevocationStatus,
                        };
                        // Direct issuer among the presented certs
                        // (not blindly cert_der[1]).
                        let issuer = cert_der[1..].iter().find_map(|der| {
                            x509::parse_certificate(der)
                                .ok()
                                .filter(|c| c.subject == leaf.issuer)
                        });
                        let now = crate::drivers::timer::wall_clock_unix();
                        match (&stapled_ocsp, &issuer) {
                            (Some(ocsp_der), Some(issuer)) => {
                                match revocation::verify_ocsp_response(
                                    ocsp_der, &leaf, issuer, now,
                                ) {
                                    Ok(verdict) => {
                                        println!("[tls] stapled OCSP: {:?}", verdict.status);
                                        if verdict.status != RevocationStatus::Good {
                                            // Revoked or Unknown: a
                                            // staple the server
                                            // chose to send must
                                            // verify Good.
                                            println!("[tls] stapled OCSP not Good — aborting");
                                            return Err(TlsError::HandshakeFailure);
                                        }
                                    }
                                    Err(e) => {
                                        println!("[tls] stapled OCSP invalid: {} — aborting", e);
                                        return Err(TlsError::HandshakeFailure);
                                    }
                                }
                            }
                            (Some(_), None) => {
                                // A staple we cannot verify is
                                // a failed staple, not a soft
                                // pass (downgrade by omission).
                                println!("[tls] stapled OCSP present but no issuer cert to verify against — aborting");
                                return Err(TlsError::HandshakeFailure);
                            }
                            (None, Some(issuer)) => {
                                if leaf.ocsp_urls.is_empty() && leaf.crl_urls.is_empty() {
                                    println!("[tls] no OCSP staple, no AIA/CDP URI (soft-fail)");
                                } else {
                                    match revocation::check_fetched(&leaf, issuer, now) {
                                        RevocationStatus::Revoked => {
                                            println!("[tls] certificate REVOKED (fetched) — aborting");
                                            return Err(TlsError::HandshakeFailure);
                                        }
                                        RevocationStatus::Good => {
                                            println!("[tls] revocation fetched: Good");
                                        }
                                        RevocationStatus::Unknown => {
                                            println!("[tls] revocation fetch inconclusive (soft-fail)");
                                        }
                                    }
                                }
                            }
                            (None, None) => {
                                println!("[tls] no OCSP staple, no issuer cert (soft-fail)");
                            }
                        }
                    }
                    self.conn.leaf_cert = Some(leaf);
                    cert_verify = Some((scheme, signature));
                    self.conn.transcript.extend_from_slice(&{
                        let mut m = Vec::with_capacity(4 + body.len());
                        m.push(ht as u8);
                        m.extend_from_slice(&u24_len(body.len()));
                        m.extend_from_slice(&body);
                        m
                    });
                    self.conn.state = TlsState::CertificateVerifyReceived;
                }
                HandshakeType::Finished => {
                    if body.len() != 32 {
                        return Err(TlsError::InvalidMessage);
                    }
                    self.conn.verify_server_finished(&body)?;
                    self.conn.transcript.extend_from_slice(&{
                        let mut m = Vec::with_capacity(4 + body.len());
                        m.push(ht as u8);
                        m.extend_from_slice(&u24_len(body.len()));
                        m.extend_from_slice(&body);
                        m
                    });
                    self.conn.state = TlsState::FinishedReceived;
                    break;
                }
                _ => {
                    println!("[tls] unexpected handshake message {:?} during handshake", ht as u8);
                    return Err(TlsError::InvalidMessage);
                }
            }
        }
        if cert_der.is_empty() || cert_verify.is_none() {
            println!("[tls] handshake completed without Certificate/CertificateVerify");
            return Err(TlsError::HandshakeFailure);
        }
        if !self.hs_buf.is_empty() {
            // Extra handshake bytes bundled into the server flight.
            return Err(TlsError::InvalidMessage);
        }

        // 4. Application secrets + our Finished (encrypted with the
        //    client handshake keys).
        self.conn.derive_application_secrets();
        let finished = self.conn.build_client_finished();
        if finished.is_empty() {
            return Err(TlsError::HandshakeFailure);
        }
        self.conn.transcript.extend_from_slice(&finished);
        let frag = self.conn.encrypt_hs_record(&finished)?;
        self.send_record(ContentType::ApplicationData, &frag)?;
        self.conn.state = TlsState::Connected;
        println!("[tls] handshake complete: TLS 1.3 / TLS_CHACHA20_POLY1305_SHA256");
        if let Some(leaf) = &self.conn.leaf_cert {
            println!(
                "[tls] peer cert: CN={} not_after={} (unix)",
                leaf.common_name, leaf.not_after
            );
        }
        Ok(())
    }

    /// Write application data (split into ≤16 KiB records).
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        if self.closed || self.conn.state != TlsState::Connected {
            return Err(TlsError::IoError);
        }
        // Counted chunk loop (Rattle proof shape; same records
        // as chunks(MAX_PLAINTEXT_RECORD_LEN)). A failure part
        // way leaves earlier records sent: the stream is dead,
        // never silently retryable into duplicated plaintext.
        let nchunks = data.len().div_ceil(MAX_PLAINTEXT_RECORD_LEN);
        for ci in 0..nchunks {
            let start = ci * MAX_PLAINTEXT_RECORD_LEN;
            let end = (start + MAX_PLAINTEXT_RECORD_LEN).min(data.len());
            let result = self
                .conn
                .encrypt_app_record(ContentType::ApplicationData as u8, &data[start..end])
                .and_then(|frag| self.send_record(ContentType::ApplicationData, &frag));
            if let Err(e) = result {
                self.closed = true;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Send a KeyUpdate and roll our sending keys
    /// (RFC 8446 §4.6.3). `request_peer_update` asks the server
    /// to roll its sending keys too.
    pub fn key_update(&mut self, request_peer_update: bool) -> Result<(), TlsError> {
        if self.closed || self.conn.state != TlsState::Connected {
            return Err(TlsError::IoError);
        }
        let msg = TlsConnection::handshake_message(
            HandshakeType::KeyUpdate,
            &[request_peer_update as u8],
        );
        let result = self
            .conn
            .encrypt_app_record(ContentType::Handshake as u8, &msg)
            .and_then(|frag| self.send_record(ContentType::ApplicationData, &frag));
        if let Err(e) = result {
            // The peer may or may not have the KeyUpdate; the
            // key schedule can no longer be trusted either way.
            self.closed = true;
            return Err(e);
        }
        self.conn.roll_client_app_secret();
        Ok(())
    }

    /// Process decrypted post-handshake handshake bytes: buffer
    /// until whole messages arrive, skip NewSessionTicket, and
    /// actually apply KeyUpdate (roll the server secret; answer
    /// update_requested with our own KeyUpdate before any further
    /// application data). Previously every post-handshake message
    /// was skipped unread, so a server KeyUpdate desynchronised
    /// the record keys and the next record failed its MAC.
    fn process_post_handshake(&mut self, plain: &[u8]) -> Result<(), TlsError> {
        self.app_hs_buf.extend_from_slice(plain);
        // Cap includes the 4-byte message header: a maximal
        // 128 KiB-body ticket is 131076 bytes on the wire and
        // was previously rejected by this check.
        if self.app_hs_buf.len() > MAX_HANDSHAKE_MSG_LEN + 4 {
            return Err(TlsError::RecordOverflow);
        }
        while self.app_hs_buf.len() >= 4 {
            let msg_type = self.app_hs_buf[0];
            let len = ((self.app_hs_buf[1] as usize) << 16)
                | ((self.app_hs_buf[2] as usize) << 8)
                | self.app_hs_buf[3] as usize;
            if len > MAX_HANDSHAKE_MSG_LEN {
                return Err(TlsError::RecordOverflow);
            }
            if self.app_hs_buf.len() < len.saturating_add(4) {
                break;
            }
            let body: Vec<u8> = self.app_hs_buf[4..4 + len].to_vec();
            self.app_hs_buf.drain(..4 + len); // preflight: allow drain-arith (guarded: app_hs_buf.len() >= 4 + len, len capped)
            match msg_type {
                4 => validate_new_session_ticket(&body)?,
                24 => {
                    // KeyUpdate: body is exactly update_requested.
                    if body.len() != 1 || body[0] > 1 {
                        return Err(TlsError::IllegalParameter);
                    }
                    self.conn.roll_server_app_secret();
                    if body[0] == 1 {
                        self.key_update(false)?;
                    }
                }
                _ => return Err(TlsError::InvalidMessage),
            }
        }
        Ok(())
    }

    /// Handle one decrypted application-phase record. Returns
    /// Some(bytes copied) for application data, None to keep
    /// reading (post-handshake message consumed), Err on fatal
    /// alert / protocol error. close_notify is Ok(Some(0))-EOF
    /// signalled via `closed`.
    fn handle_app_record(
        &mut self,
        header: &[u8; 5],
        fragment: &mut [u8],
        buf: &mut [u8],
    ) -> Result<Option<usize>, TlsError> {
        let (inner_type, plain) = self.conn.decrypt_app_record(header, fragment)?;
        match inner_type {
            23 => {
                let n = core::cmp::min(plain.len(), buf.len());
                buf[..n].copy_from_slice(&plain[..n]);
                if plain.len() > n {
                    self.app_buf.extend_from_slice(&plain[n..]);
                }
                Ok(Some(n))
            }
            22 => {
                self.process_post_handshake(&plain)?;
                Ok(None)
            }
            21 => {
                // Alert: exactly [level, description];
                // close_notify (0) is clean EOF.
                if plain.len() != 2 || (plain[0] != 1 && plain[0] != 2) {
                    return Err(TlsError::InvalidMessage);
                }
                self.closed = true;
                if plain[1] == 0 {
                    Ok(Some(0))
                } else {
                    println!("[tls] alert from server: level {} description {}",
                        plain[0], plain[1]);
                    Err(TlsError::AlertReceived)
                }
            }
            _ => Err(TlsError::InvalidMessage),
        }
    }

    /// Read decrypted application data. Returns 0 only on
    /// clean EOF (close_notify); a bare TCP close is
    /// `IoError` (truncation must not look like EOF).
    /// NewSessionTicket is skipped, KeyUpdate is applied.
    /// Fatal errors send a fatal alert.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.app_buf.is_empty() {
            let n = core::cmp::min(self.app_buf.len(), buf.len());
            buf[..n].copy_from_slice(&self.app_buf[..n]);
            self.app_buf.drain(..n);
            return Ok(n);
        }
        if self.closed {
            return Ok(0);
        }
        let deadline = crate::drivers::timer::elapsed_ms().saturating_add(30_000);
        loop {
            let (ct, header, mut fragment) = match self.read_record(deadline) {
                Ok(r) => r,
                Err(e) => {
                    self.send_fatal_alert(e);
                    return Err(e);
                }
            };
            if ct == 21 {
                // Plaintext alert in the application phase:
                // close_notify is clean EOF, anything else is
                // a fatal alert — previously both were EOF.
                self.closed = true;
                if fragment[1] == 0 {
                    return Ok(0);
                }
                return Err(TlsError::AlertReceived);
            }
            if ct != 23 {
                let e = TlsError::InvalidMessage;
                self.send_fatal_alert(e);
                return Err(e);
            }
            match self.handle_app_record(&header, &mut fragment, buf) {
                // An empty application record is not EOF:
                // keep reading (Ok(0) means close_notify).
                Ok(Some(0)) if !self.closed => continue,
                Ok(Some(n)) => return Ok(n),
                Ok(None) => continue,
                Err(e) => {
                    self.send_fatal_alert(e);
                    return Err(e);
                }
            }
        }
    }

    /// Non-blocking read for poll-driven consumers (WebSocket):
    /// returns Ok(0) when no complete record is available yet,
    /// Ok(n) with decrypted bytes, Err on alert/transport death.
    /// Never waits on the socket; raw bytes are buffered in
    /// `rx_buf` until a whole record has arrived. Post-handshake
    /// messages are processed exactly as in `read`.
    pub fn try_read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.app_buf.is_empty() {
            let n = core::cmp::min(self.app_buf.len(), buf.len());
            buf[..n].copy_from_slice(&self.app_buf[..n]);
            self.app_buf.drain(..n);
            return Ok(n);
        }
        if self.closed {
            return Err(TlsError::IoError);
        }
        crate::net::poll();
        if let Some(conn) = socket::tcp_id(self.fd) {
            let mut tmp = [0u8; 4096];
            loop {
                match crate::net::tcp::receive(conn, &mut tmp) {
                    Ok(n) if n > 0 => self.rx_buf.extend_from_slice(&tmp[..n]),
                    Ok(_) => break,
                    Err(_) => return Err(TlsError::IoError),
                }
            }
            if self.rx_buf.is_empty()
                && matches!(
                    crate::net::tcp::state(conn),
                    Some(crate::net::tcp::TcpState::CloseWait)
                        | Some(crate::net::tcp::TcpState::LastAck)
                        | Some(crate::net::tcp::TcpState::TimeWait)
                        | Some(crate::net::tcp::TcpState::Closed)
                        | None
                )
            {
                self.closed = true;
                return Err(TlsError::IoError);
            }
        }
        loop {
            if self.rx_buf.len() < 5 {
                return Ok(0);
            }
            let ct = self.rx_buf[0];
            if self.rx_buf[1] != 0x03 || self.rx_buf[2] != 0x03 {
                let e = TlsError::InvalidMessage;
                self.send_fatal_alert(e);
                return Err(e);
            }
            let len = u16::from_be_bytes([self.rx_buf[3], self.rx_buf[4]]) as usize;
            let limit = match ct {
                23 => MAX_CIPHERTEXT_RECORD_LEN,
                20 | 21 | 22 => MAX_PLAINTEXT_RECORD_LEN,
                _ => {
                    let e = TlsError::InvalidMessage;
                    self.send_fatal_alert(e);
                    return Err(e);
                }
            };
            if len > limit {
                let e = TlsError::RecordOverflow;
                self.send_fatal_alert(e);
                return Err(e);
            }
            if self.rx_buf.len() < len.saturating_add(5) {
                return Ok(0);
            }
            let header: [u8; 5] = self.rx_buf[..5].try_into().unwrap();
            let mut fragment: Vec<u8> = self.rx_buf[5..5 + len].to_vec();
            self.rx_buf.drain(..5 + len); // preflight: allow drain-arith (guarded: rx_buf.len() >= 5 + len, len capped)
            match ct {
                20 => {
                    // CCS is not valid once Connected.
                    let e = TlsError::InvalidMessage;
                    self.send_fatal_alert(e);
                    return Err(e);
                }
                21 => {
                    // Same classification as read(): length and
                    // level validated, close_notify is EOF
                    // (IoError here, matching the encrypted
                    // close_notify path below), other alerts
                    // are AlertReceived.
                    if fragment.len() != 2 || (fragment[0] != 1 && fragment[0] != 2) {
                        let e = TlsError::InvalidMessage;
                        self.send_fatal_alert(e);
                        return Err(e);
                    }
                    self.closed = true;
                    if fragment[1] == 0 {
                        return Err(TlsError::IoError);
                    }
                    return Err(TlsError::AlertReceived);
                }
                23 => match self.handle_app_record(&header, &mut fragment, buf) {
                    Ok(Some(n)) => {
                        if n == 0 && self.closed {
                            return Err(TlsError::IoError); // close_notify
                        }
                        if n == 0 {
                            continue; // empty app record, not EOF/no-data
                        }
                        return Ok(n);
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        self.send_fatal_alert(e);
                        return Err(e);
                    }
                },
                _ => {
                    let e = TlsError::InvalidMessage;
                    self.send_fatal_alert(e);
                    return Err(e);
                }
            }
        }
    }

    /// Send close_notify (when Connected), close the socket
    /// exactly once, and wipe all secrets. Idempotent; also
    /// runs on Drop, including after a fatal alert (which
    /// previously left the fd open forever).
    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            if self.conn.state == TlsState::Connected {
                if let Ok(frag) = self.conn
                    .encrypt_app_record(ContentType::Alert as u8, &[1, 0])
                {
                    let _ = self.send_record(ContentType::ApplicationData, &frag);
                }
            }
            self.conn.state = TlsState::Closed;
        }
        if !self.fd_closed {
            self.fd_closed = true;
            let _ = socket::close(self.fd);
        }
        self.conn.wipe_secrets();
    }

    pub fn connection(&self) -> &TlsConnection {
        &self.conn
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        self.close();
    }
}

/// Validate EncryptedExtensions: extension list exactly
/// consuming the body, no duplicates, only extensions we can
/// make sense of (SNI acknowledgement must be empty;
/// supported_groups list well-formed). Anything else — ALPN we
/// never offered, early-data acceptance, etc. — is fatal rather
/// than silently ignored.
fn validate_encrypted_extensions(body: &[u8]) -> Result<(), TlsError> {
    if body.len() < 2 {
        return Err(TlsError::InvalidMessage);
    }
    let exts_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if exts_len.saturating_add(2) != body.len() {
        return Err(TlsError::InvalidMessage);
    }
    let mut pos = 2usize;
    let end = body.len();
    let mut seen: Vec<u16> = Vec::new();
    while pos < end {
        if pos + 4 > end {
            return Err(TlsError::InvalidMessage);
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos.saturating_add(ext_len) > end || seen.contains(&ext_type) {
            return Err(TlsError::InvalidMessage);
        }
        seen.push(ext_type);
        let data = &body[pos..pos + ext_len];
        match ext_type {
            0x0000 => {
                if !data.is_empty() {
                    return Err(TlsError::IllegalParameter);
                }
            }
            0x000a => {
                // supported_groups: list length + even group list
                if data.len() < 4
                    || u16::from_be_bytes([data[0], data[1]]) as usize != data.len() - 2
                    || (data.len() - 2) % 2 != 0
                {
                    return Err(TlsError::InvalidMessage);
                }
            }
            _ => return Err(TlsError::IllegalParameter),
        }
        pos += ext_len;
    }
    Ok(())
}

/// Validate a NewSessionTicket body structure (we do not use
/// resumption, but a malformed ticket is still a protocol error,
/// not something to skip blindly):
/// lifetime(4) age_add(4) nonce<1..255> ticket<1..2^16-1>
/// extensions<0..2^16-2>, exactly consuming the body.
fn validate_new_session_ticket(body: &[u8]) -> Result<(), TlsError> {
    if body.len() < 4 + 4 + 1 + 2 + 2 {
        return Err(TlsError::InvalidMessage);
    }
    let mut pos = 8usize;
    let nonce_len = body[pos] as usize;
    pos += 1;
    if nonce_len == 0 || pos.saturating_add(nonce_len).saturating_add(2) > body.len() {
        return Err(TlsError::InvalidMessage);
    }
    pos += nonce_len;
    let ticket_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if ticket_len == 0 || pos.saturating_add(ticket_len).saturating_add(2) > body.len() {
        return Err(TlsError::InvalidMessage);
    }
    pos += ticket_len;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos.saturating_add(exts_len) != body.len() {
        return Err(TlsError::InvalidMessage);
    }
    Ok(())
}

/// Parse a Certificate handshake message body into DER blobs.
/// Returns (certificates, stapled OCSP response if the leaf
/// entry carried a status_request extension — Stage 75).
fn parse_certificate_message(body: &[u8]) -> Result<(Vec<Vec<u8>>, Option<Vec<u8>>), TlsError> {
    let mut pos = 0usize;
    if body.is_empty() {
        return Err(TlsError::InvalidMessage);
    }
    let ctx_len = body[pos] as usize;
    if ctx_len != 0 {
        // certificate_request_context must be empty when we did
        // not send a CertificateRequest (we never do).
        return Err(TlsError::IllegalParameter);
    }
    pos += 1 + ctx_len;
    let list_len = read_u24(body, &mut pos)?;
    if pos.saturating_add(list_len) != body.len() {
        return Err(TlsError::InvalidMessage);
    }
    let list_end = pos + list_len;
    let mut certs = Vec::new();
    let mut stapled_ocsp: Option<Vec<u8>> = None;
    while pos < list_end {
        let cert_len = read_u24(body, &mut pos)?;
        if pos.saturating_add(cert_len) > list_end {
            return Err(TlsError::InvalidMessage);
        }
        if cert_len == 0 || cert_len > 16 * 1024 || certs.len() >= 8 {
            return Err(TlsError::InvalidMessage);
        }
        certs.push(body[pos..pos + cert_len].to_vec());
        pos += cert_len;
        let ext_len = if pos + 2 <= list_end {
            u16::from_be_bytes([body[pos], body[pos + 1]]) as usize
        } else {
            return Err(TlsError::InvalidMessage);
        };
        let ext_start = pos + 2;
        if ext_start.saturating_add(ext_len) > list_end {
            return Err(TlsError::InvalidMessage);
        }
        // Entry extensions are parsed strictly on every
        // entry: exactly consuming the extension block, no
        // duplicates, no trailing bytes. The leaf's
        // status_request (5) carries CertificateStatus
        // { status_type(1)=ocsp, OCSPResponse as a
        // u24-length-prefixed opaque }; a malformed staple is
        // a protocol error, never silently dropped (that was
        // a revocation downgrade: present-but-unparseable
        // staple proceeded as no staple). Unknown extensions
        // (e.g. SCT) are skipped structurally.
        {
            let mut epos = ext_start;
            let eend = ext_start + ext_len;
            let mut eseen: Vec<u16> = Vec::new();
            while epos < eend {
                if epos + 4 > eend {
                    return Err(TlsError::InvalidMessage);
                }
                let etype = u16::from_be_bytes([body[epos], body[epos + 1]]);
                let elen = u16::from_be_bytes([body[epos + 2], body[epos + 3]]) as usize;
                epos += 4;
                if epos.saturating_add(elen) > eend || eseen.contains(&etype) {
                    return Err(TlsError::InvalidMessage);
                }
                eseen.push(etype);
                if etype == 5 {
                    if certs.len() != 1 || elen < 4 || body[epos] != 1 {
                        return Err(TlsError::InvalidMessage);
                    }
                    let olen = ((body[epos + 1] as usize) << 16)
                        | ((body[epos + 2] as usize) << 8)
                        | body[epos + 3] as usize;
                    if olen == 0 || olen.saturating_add(4) != elen {
                        return Err(TlsError::InvalidMessage);
                    }
                    stapled_ocsp = Some(body[epos + 4..epos + 4 + olen].to_vec());
                }
                epos += elen;
            }
        }
        pos = ext_start + ext_len;
    }
    if pos != list_end {
        return Err(TlsError::InvalidMessage);
    }
    if certs.is_empty() {
        return Err(TlsError::InvalidMessage);
    }
    Ok((certs, stapled_ocsp))
}

/// Parse a CertificateVerify handshake message body.
fn parse_certificate_verify_message(body: &[u8]) -> Result<(x509::SigScheme, Vec<u8>), TlsError> {
    if body.len() < 4 {
        return Err(TlsError::InvalidMessage);
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if body.len() != sig_len.saturating_add(4) {
        return Err(TlsError::InvalidMessage);
    }
    let signature = body[4..].to_vec();
    use crate::crypto::rsa::RsaHash;
    let scheme = match alg {
        0x0804 => x509::SigScheme::RsaPss(RsaHash::Sha256, 32),
        0x0805 => x509::SigScheme::RsaPss(RsaHash::Sha384, 48),
        0x0806 => x509::SigScheme::RsaPss(RsaHash::Sha512, 64),
        // 0x0401/0501/0601 (RSA PKCS#1 v1.5) deliberately
        // absent: forbidden in CertificateVerify by
        // RFC 8446 §4.2.3, and no longer offered either.
        0x0403 => x509::SigScheme::Ecdsa(RsaHash::Sha256),
        0x0503 => x509::SigScheme::Ecdsa(RsaHash::Sha384),
        0x0603 => x509::SigScheme::Ecdsa(RsaHash::Sha512),
        _ => {
            println!("[tls] unknown CertificateVerify scheme 0x{:04x}", alg);
            return Err(TlsError::UnsupportedSignatureScheme);
        }
    };
    Ok((scheme, signature))
}

/// Verify the server's certificate chain AND its CertificateVerify
/// signature, in transcript order. `transcript` is CH..Certificate
/// (before CertificateVerify). Returns the validated leaf.
fn verify_certificate_message(
    cert_der: &[Vec<u8>],
    server_name: &str,
    transcript: &[u8],
    scheme: x509::SigScheme,
    signature: &[u8],
) -> Result<x509::Certificate, TlsError> {
    if transcript.len() > MAX_TRANSCRIPT_LEN {
        return Err(TlsError::CertificateError);
    }
    let leaf = match x509::verify_chain(cert_der, server_name, now_unix()) {
        Ok(leaf) => leaf,
        Err(e) => {
            println!("[tls] certificate chain verification failed: {:?}", e);
            return Err(TlsError::CertificateError);
        }
    };
    // CertificateVerify signs: 64 spaces || context || 0x00 ||
    // Hash(transcript CH..Certificate).
    let mut signed = Vec::with_capacity(64 + 33 + 32);
    signed.extend_from_slice(&[0x20; 64]);
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&sha256::hash(transcript));
    if let Err(e) = x509::verify_signature(scheme, &leaf.public_key, &signed, signature) {
        println!("[tls] CertificateVerify signature FAILED: {:?}", e);
        return Err(TlsError::CertificateError);
    }
    println!("[tls] certificate chain + CertificateVerify OK (CN={})", leaf.common_name);
    Ok(leaf)
}

/// Initialize TLS subsystem
pub fn init() {
    println!("[tls] TLS 1.3 subsystem initialized");
    println!("[tls] Supported: TLS 1.3 only, TLS_CHACHA20_POLY1305_SHA256, X25519");
    #[cfg(feature = "test-ca")]
    println!("[tls] Trust anchor: Mozilla roots + TEST-ONLY local CA (test-ca feature) — test builds only");
    #[cfg(not(feature = "test-ca"))]
    println!("[tls] Trust anchor: Mozilla roots only (TEST-ONLY CA not compiled in)");
    println!("[tls] No session resumption; no TLS 1.2; Mozilla root store (113 roots), ECDSA P-256/384/521");
}

/// Legacy entry point (serial `tls` command): real handshake to
/// `host` (hostname or literal IP; default port 443) and report the
/// result. Kept for compatibility with the old stub's signature.
pub fn connect(host: &str) -> Result<TlsConnection, TlsError> {
    // Strict host[:port]: a garbage port is an error, never a
    // silent 443 (the previous behaviour connected somewhere
    // the caller did not ask for); IPv6 literals are refused
    // explicitly (no IPv6 socket path exists yet) instead of
    // being split at the first colon into a nonsense name.
    let (name, port) = match host.split_once(':') {
        Some((h, p)) => {
            if h.is_empty() || p.contains(':') {
                return Err(TlsError::IoError);
            }
            match p.parse::<u16>() {
                Ok(port) if port != 0 => (h, port),
                _ => return Err(TlsError::IoError),
            }
        }
        None => (host, 443),
    };
    if name.is_empty() {
        return Err(TlsError::IoError);
    }
    let ip = match parse_ipv4(name) {
        Some(ip) => ip,
        None => crate::net::dns::resolve(name).ok_or(TlsError::IoError)?,
    };
    let mut stream = TlsStream::connect(name, ip, port)?;
    // Report-only snapshot: state/cipher/name/leaf cert. The
    // stream is closed below (close_notify sent), so the
    // snapshot carries NO secrets — it previously copied all
    // traffic secrets and keys with sequence numbers reset
    // to 0, a nonce-reuse kit for any later misuse.
    let conn = TlsConnection {
        state: stream.conn.state,
        cipher_suite: stream.conn.cipher_suite,
        server_name: stream.conn.server_name.clone(),
        client_random: [0; 32],
        private_key: None,
        transcript: Vec::new(),
        handshake_secret: [0; 32],
        client_handshake_secret: [0; 32],
        server_handshake_secret: [0; 32],
        master_secret: [0; 32],
        client_application_secret: [0; 32],
        server_application_secret: [0; 32],
        client_hs_key: [0; CHACHA_KEY_SIZE],
        server_hs_key: [0; CHACHA_KEY_SIZE],
        client_hs_iv: [0; NONCE_SIZE],
        server_hs_iv: [0; NONCE_SIZE],
        client_app_key: [0; CHACHA_KEY_SIZE],
        server_app_key: [0; CHACHA_KEY_SIZE],
        client_app_iv: [0; NONCE_SIZE],
        server_app_iv: [0; NONCE_SIZE],
        client_hs_seq: 0,
        server_hs_seq: 0,
        client_app_seq: 0,
        server_app_seq: 0,
        leaf_cert: stream.conn.leaf_cert.clone(),
    };
    stream.close();
    Ok(conn)
}

fn parse_ipv4(s: &str) -> Option<Ipv4Address> {
    // Canonical dotted decimal only: no leading zeros, signs
    // or spaces (Rust's u8 parser accepts "+1"; other parsers
    // read leading zeros as octal — ambiguity here would
    // send SNI/hostname validation and the socket to
    // different addresses). Non-canonical input is a
    // hostname and goes to DNS.
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty()
            || part.len() > 3
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        bytes[i] = part.parse().ok()?;
    }
    Some(Ipv4Address::new(bytes))
}
