//! Host regression tests for Rattle round 31 revocation.
//! Bugs verified pre-fix against this file (crafted DER,
//! stub signature verdict = signature starts 0xAA):
//!  - CRL version unchecked; extensions ignored wholesale
//!    (delta-CRL / issuing-distribution-point CRL treated
//!    as a full CRL, unknown critical extensions, entry
//!    certIssuer indirect-CRL entries); duplicate/unknown
//!    TBS fields, entry revocationDate/trailing data and
//!    empty serials accepted; nextUpdate < thisUpdate
//!    accepted; crl_status had no thisUpdate-future check.
//!  - OCSP trailing data at every level accepted;
//!    producedAt unvalidated; certStatus payloads
//!    unvalidated; nextUpdate < thisUpdate accepted;
//!    now = u64::MAX overflowed the freshness arithmetic.
//!  - name_tlv / der_len truncated lengths >= 65536.
//! Already fixed in LenaOS before this round (pinned in
//! the stale Rattle copy, ported back there): strict
//! parse_time ranges and CRL TBS/outer algorithm match.
//! Documented soft-fail fetch policy is unchanged.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round31_revocation_host_test.rs \
//!     -o /tmp/r31_rev && /tmp/r31_rev
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random in range, 2 above, 2 below, storage
//! type boundaries (u64::MAX now) and halfway points.

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub mod crypto {
    fn expand<const N: usize>(data: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        let mut h = 0xcbf29ce484222325u64;
        for (i, b) in data.iter().enumerate() {
            h ^= (*b as u64).wrapping_add(i as u64);
            h = h.wrapping_mul(0x100000001b3);
        }
        for i in 0..N {
            h ^= h << 13;
            h ^= h >> 7;
            out[i] = (h >> 32) as u8;
        }
        out
    }
    pub mod sha1 {
        pub fn hash(data: &[u8]) -> [u8; 20] { super::expand(data) }
        pub fn selftest() -> bool { true }
    }
    pub mod sha256 {
        pub fn hash(data: &[u8]) -> [u8; 32] { super::expand(data) }
    }
}

pub mod tls {
    pub mod x509 {
        pub mod eku {
            pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
            pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
            pub const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
        }
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum PublicKey { Rsa(Vec<u8>), Ec(Vec<u8>), Unknown }
        impl Default for PublicKey { fn default() -> Self { PublicKey::Unknown } }
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub enum SigScheme { #[default] RsaPkcs1Sha256, RsaPssSha256, EcdsaP256Sha256, Unknown }
        #[derive(Debug, Clone, Default)]
        pub struct Certificate {
            pub subject: Vec<u8>,
            pub issuer: Vec<u8>,
            pub serial: Vec<u8>,
            pub public_key: PublicKey,
            pub spki_bits: Vec<u8>,
            pub is_ca: Option<bool>,
            pub not_before: u64,
            pub not_after: u64,
            pub signature_scheme: SigScheme,
            pub tbs: Vec<u8>,
            pub signature: Vec<u8>,
            pub ocsp_urls: Vec<String>,
            pub crl_urls: Vec<String>,
            pub ekus: Vec<Vec<u8>>,
        }
        impl Certificate {
            pub fn eku_has(&self, eku: &[u8]) -> bool {
                self.ekus.iter().any(|e| e.as_slice() == eku)
            }
            pub fn eku_allows(&self, eku: &[u8]) -> bool {
                self.ekus.is_empty() || self.eku_has(eku)
            }
        }
        pub fn parse_sig_scheme(_v: &[u8]) -> Result<SigScheme, &'static str> {
            Ok(SigScheme::RsaPkcs1Sha256)
        }
        pub fn verify_signature(
            _s: SigScheme, _k: &PublicKey, _t: &[u8], signature: &[u8],
        ) -> Result<(), &'static str> {
            if signature.first() == Some(&0xAA) { Ok(()) } else { Err("stub sig") }
        }
        pub fn parse_certificate(_d: &[u8]) -> Result<Certificate, &'static str> {
            Err("stub parse")
        }
    }
}

pub mod net {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ipv4Address(pub [u8; 4]);
    impl Ipv4Address {
        pub fn from_octets(a: u8, b: u8, c: u8, d: u8) -> Self { Self([a, b, c, d]) }
        pub fn unspecified() -> Self { Self([0, 0, 0, 0]) }
    }
    #[derive(Debug, Clone, Copy)]
    pub struct NetworkConfig {
        pub ip: Ipv4Address, pub netmask: Ipv4Address,
        pub gateway: Ipv4Address, pub dns: Ipv4Address, pub dns2: Ipv4Address,
    }
    impl NetworkConfig {
        pub fn is_configured(&self) -> bool { self.ip.0 != [0, 0, 0, 0] }
    }
    pub fn get_config() -> NetworkConfig {
        NetworkConfig {
            ip: Ipv4Address([10, 0, 2, 15]), netmask: Ipv4Address([255, 255, 255, 0]),
            gateway: Ipv4Address([10, 0, 2, 2]), dns: Ipv4Address([8, 8, 8, 8]),
            dns2: Ipv4Address::unspecified(),
        }
    }
    pub fn set_config(_c: NetworkConfig) {}
    pub mod dhcp { pub fn start_dhcp() -> bool { false } }
    pub mod http {
        #[derive(Debug, Clone)]
        pub struct Request {
            pub url: String, pub body: Vec<u8>,
            pub no_cookies: bool, pub top_level: bool,
            pub headers: Vec<(String, String)>,
        }
        impl Request {
            pub fn get(url: &str) -> Result<Request, &'static str> {
                Ok(Request { url: url.into(), body: Vec::new(),
                    no_cookies: false, top_level: true, headers: Vec::new() })
            }
            pub fn post(url: &str, body: Vec<u8>) -> Result<Request, &'static str> {
                Ok(Request { url: url.into(), body,
                    no_cookies: false, top_level: true, headers: Vec::new() })
            }
            pub fn header(&mut self, n: &str, v: &str) {
                self.headers.push((n.into(), v.into()));
            }
        }
        pub struct Response { pub status: u16, pub body: Vec<u8> }
        pub struct Client;
        impl Client {
            pub fn new() -> Self { Client }
            pub fn request(&self, _r: &Request) -> Result<Response, &'static str> {
                Err("stub http")
            }
        }
    }
}

pub mod platform {
    pub mod fixtures {
        pub const CA_DER_HEX: &str = "";
        pub const GOOD_DER_HEX: &str = "";
        pub const REVOKED_DER_HEX: &str = "";
        pub const CRL_DER_HEX: &str = "";
        pub const OCSP_REVOKED_HEX: &str = "";
        pub const OCSP_GOOD_HEX: &str = "";
        pub const FIXTURE_NOW: u64 = 0;
    }
    pub mod fixtures76 {
        pub const CA76_DER_HEX: &str = "";
        pub const GOOD76_DER_HEX: &str = "";
        pub const REVOKED76_DER_HEX: &str = "";
        pub const CLIENT76_DER_HEX: &str = "";
        pub const CRL_PSS76_DER_HEX: &str = "";
        pub const OCSP_DELEGATED76_DER_HEX: &str = "";
        pub const OCSP_BADEKU76_DER_HEX: &str = "";
        pub const OCSP_PSS76_DER_HEX: &str = "";
        pub const FIXTURE76_NOW: u64 = 0;
    }
    #[path = "../../kernel/src/common/platform/revocation.rs"]
    pub mod revocation;
}

use platform::revocation::*;
use tls::x509::{Certificate, PublicKey};

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } }
        else { unsafe { FAIL += 1 } std::println!("FAIL {}", $n); }
    };
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 128 { out.push(n as u8); }
    else if n < 256 { out.extend_from_slice(&[0x81, n as u8]); }
    else if n < 65536 { out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]); }
    else { out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]); }
    out.extend_from_slice(value);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> { tlv(0x30, &parts.concat()) }
fn int(v: &[u8]) -> Vec<u8> { tlv(0x02, v) }
fn utc(s: &str) -> Vec<u8> { tlv(0x17, s.as_bytes()) }
fn gen(s: &str) -> Vec<u8> { tlv(0x18, s.as_bytes()) }
fn alg() -> Vec<u8> {
    seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
          tlv(0x05, &[])])
}
fn bitstring(sig: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(sig);
    tlv(0x03, &v)
}
fn name_contents() -> Vec<u8> {
    tlv(0x31, &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"Test CA")]))
}
fn issuer() -> Certificate {
    Certificate {
        subject: name_contents(), issuer: name_contents(), serial: vec![1],
        public_key: PublicKey::Rsa(vec![1, 2, 3]), spki_bits: vec![9, 8, 7, 6],
        is_ca: Some(true), not_before: 0, not_after: u64::MAX,
        ..Default::default()
    }
}
fn leaf(serial: &[u8]) -> Certificate {
    Certificate { serial: serial.to_vec(), issuer: name_contents(),
        ..Default::default() }
}
fn ext(oid: &[u8], critical: bool) -> Vec<u8> {
    let mut parts = vec![tlv(0x06, oid)];
    if critical { parts.push(tlv(0x01, &[0xFF])); }
    parts.push(tlv(0x04, &[0x02, 0x01, 0x05]));
    seq(&parts)
}
const OID_DELTA: &[u8] = &[0x55, 0x1d, 0x1b];       // 2.5.29.27
const OID_IDP: &[u8] = &[0x55, 0x1d, 0x1c];         // 2.5.29.28
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];         // 2.5.29.35
const OID_CRLNUM: &[u8] = &[0x55, 0x1d, 0x14];      // 2.5.29.20
const OID_CERTISSUER: &[u8] = &[0x55, 0x1d, 0x1d];  // 2.5.29.29
const OID_REASON: &[u8] = &[0x55, 0x1d, 0x15];      // 2.5.29.21
const OID_UNKNOWN: &[u8] = &[0x2a, 0x03, 0x04];     // 1.2.3.4

/// CRL with configurable TBS tail (after thisUpdate).
fn make_crl_tail(version: Option<&[u8]>, this: Vec<u8>, tail: Vec<Vec<u8>>) -> Vec<u8> {
    let iss = issuer();
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if let Some(v) = version { parts.push(int(v)); }
    parts.push(alg());
    parts.push(tlv(0x30, &iss.subject));
    parts.push(this);
    parts.extend(tail);
    seq(&[seq(&parts), alg(), bitstring(&[0xAA, 1, 2, 3])])
}
fn entry(serial: &[u8]) -> Vec<u8> { seq(&[int(serial), utc("261201000000Z")]) }
fn good_tail() -> Vec<Vec<u8>> {
    vec![utc("270120000000Z"), seq(&[entry(&[0x10, 0x01]), entry(&[0x00, 0xAB])])]
}
fn good_crl() -> Vec<u8> {
    make_crl_tail(Some(&[1]), utc("261220000000Z"), good_tail())
}

fn make_ocsp_opts(
    status: Vec<u8>, serial: &[u8], this: &str, next: Option<&str>,
    produced: Vec<u8>, single_tail: Vec<Vec<u8>>, tbs_tail: Vec<Vec<u8>>,
    basic_tail: Vec<Vec<u8>>, top_tail: Vec<Vec<u8>>,
) -> Vec<u8> {
    let iss = issuer();
    let name_hash = crypto::sha1::hash(&tlv(0x30, &iss.subject)).to_vec();
    let key_hash = crypto::sha1::hash(&iss.spki_bits).to_vec();
    let cert_id = seq(&[
        seq(&[tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]), tlv(0x05, &[])]),
        tlv(0x04, &name_hash), tlv(0x04, &key_hash), int(serial),
    ]);
    let mut single_parts = vec![cert_id, status, gen(this)];
    if let Some(n) = next { single_parts.push(tlv(0xA0, &gen(n))); }
    single_parts.extend(single_tail);
    let mut tbs_parts = vec![
        tlv(0xA1, &tlv(0x30, &iss.subject)), produced, seq(&[seq(&single_parts)]),
    ];
    tbs_parts.extend(tbs_tail);
    let mut basic_parts = vec![seq(&tbs_parts), alg(), bitstring(&[0xAA, 9])];
    basic_parts.extend(basic_tail);
    let rb = seq(&[tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]),
                   tlv(0x04, &seq(&basic_parts))]);
    let mut top_parts = vec![tlv(0x0A, &[0]), tlv(0xA0, &rb)];
    top_parts.extend(top_tail);
    seq(&top_parts)
}
fn make_ocsp(status_tag: u8, serial: &[u8], this: &str, next: Option<&str>) -> Vec<u8> {
    let status = if status_tag == 0xA1 {
        tlv(0xA1, &gen("20261201000000Z"))
    } else { tlv(status_tag, &[]) };
    make_ocsp_opts(status, serial, this, next, gen("20261220000000Z"),
        vec![], vec![], vec![], vec![])
}

fn main() {
    let iss = issuer();

    // ---- parse_time strictness via CRL thisUpdate ----
    // Boundaries: epoch, UTCTime year pivot, leap years.
    for (label, t, ok) in [
        ("epoch", utc("700101000000Z"), true),
        ("pre-epoch-1969", utc("691231235959Z"), false),
        ("utc-2049", utc("491231235959Z"), true),
        ("utc-1950-pre-epoch", utc("500101000000Z"), false),
        ("gen-1970", gen("19700101000000Z"), true),
        ("gen-1969", gen("19691231235959Z"), false),
        ("gen-9999", gen("99991231235959Z"), true),
        ("leap-2024-feb29", utc("240229000000Z"), true),
        ("nonleap-2023-feb29", utc("230229000000Z"), false),
        ("feb31", utc("260231000000Z"), false),
        ("apr31", utc("260431000000Z"), false),
        ("apr30", utc("260430000000Z"), true),
        ("hour23", utc("261220230000Z"), true),
        ("hour24", utc("261220240000Z"), false),
        ("hour99", utc("261220990000Z"), false),
        ("min59", utc("261220005900Z"), true),
        ("min60", utc("261220006000Z"), false),
        ("sec59", utc("261220000059Z"), true),
        ("sec60-leap", utc("261220000060Z"), false),
        ("sec99", utc("261220000099Z"), false),
        ("month00", utc("260020000000Z"), false),
        ("month13", utc("261320000000Z"), false),
        ("day00", utc("261200000000Z"), false),
        ("day32", utc("261232000000Z"), false),
        ("fractional", gen("20261220000000.5Z"), false),
        ("offset", utc("261220000000+0000"), false),
        ("no-z", utc("261220000000"), false),
        ("gen-no-seconds", gen("202612200000Z"), false),
        ("non-digit", utc("26122000000aZ"), false),
        ("empty", utc(""), false),
    ] {
        let der = make_crl_tail(Some(&[1]), t, vec![]);
        check!(&format!("time-{label}"), verify_crl(&der, &iss).is_ok() == ok);
    }
    // Exact epoch values at the boundaries.
    let der = make_crl_tail(Some(&[1]), utc("700101000000Z"), vec![]);
    check!("time-epoch-value",
        verify_crl(&der, &iss).map(|c| c.this_update) == Ok(0));
    let der = make_crl_tail(Some(&[1]), gen("20261220000000Z"), vec![]);
    check!("time-2026-value",
        verify_crl(&der, &iss).map(|c| c.this_update) == Ok(1_797_724_800));

    // ---- CRL structure / extensions ----
    let crl = verify_crl(&good_crl(), &iss).expect("good crl");
    check!("crl-revoked",
        crl_status(&crl, &[0x10, 0x01], Some(crl.this_update))
            == Ok(RevocationStatus::Revoked));
    check!("crl-good",
        crl_status(&crl, &[0x10, 0x02], Some(crl.this_update))
            == Ok(RevocationStatus::Good));
    for (label, v, ok) in [
        ("v1-absent", None, true), ("v0", Some(&[0u8][..]), true),
        ("v2", Some(&[1u8][..]), true), ("v3", Some(&[2u8][..]), false),
        ("v99", Some(&[99u8][..]), false), ("v-empty", Some(&[][..]), false),
        ("v-two-bytes", Some(&[0u8, 1][..]), false),
    ] {
        let der = make_crl_tail(v, utc("261220000000Z"), good_tail());
        check!(&format!("crl-version-{label}"), verify_crl(&der, &iss).is_ok() == ok);
    }
    let exts = |list: Vec<Vec<u8>>| vec![
        utc("270120000000Z"), seq(&[entry(&[0x10, 0x01])]),
        tlv(0xA0, &seq(&list)),
    ];
    for (label, tail, ok) in [
        ("aki", exts(vec![ext(OID_AKI, false)]), true),
        ("crlnum-critical", exts(vec![ext(OID_CRLNUM, true)]), true),
        ("delta", exts(vec![ext(OID_DELTA, true)]), false),
        ("delta-noncrit", exts(vec![ext(OID_DELTA, false)]), false),
        ("idp", exts(vec![ext(OID_IDP, true)]), false),
        ("unknown-critical", exts(vec![ext(OID_UNKNOWN, true)]), false),
        ("unknown-noncrit", exts(vec![ext(OID_UNKNOWN, false)]), true),
        ("dup-next", vec![utc("270120000000Z"), utc("270220000000Z")], false),
        ("unknown-tag", vec![tlv(0x04, b"x")], false),
        ("next-before-this", vec![utc("261219000000Z")], false),
        ("next-eq-this", vec![utc("261220000000Z")], true),
        ("two-entry-seqs", vec![seq(&[entry(&[1])]), seq(&[entry(&[2])])], false),
        ("entry-empty-serial", vec![seq(&[entry(&[])])], false),
        ("entry-bad-date", vec![seq(&[seq(&[int(&[1]), utc("261231990000Z")])])], false),
        ("entry-no-date", vec![seq(&[seq(&[int(&[1])])])], false),
        ("entry-trailing", vec![seq(&[seq(&[int(&[1]),
            utc("261201000000Z"), int(&[2])])])], false),
        ("entry-reason-ext", vec![seq(&[seq(&[int(&[1]),
            utc("261201000000Z"), seq(&[ext(OID_REASON, false)])])])], true),
        ("entry-certissuer-ext", vec![seq(&[seq(&[int(&[1]),
            utc("261201000000Z"), seq(&[ext(OID_CERTISSUER, false)])])])], false),
        ("entry-unknown-critical", vec![seq(&[seq(&[int(&[1]),
            utc("261201000000Z"), seq(&[ext(OID_UNKNOWN, true)])])])], false),
    ] {
        let der = make_crl_tail(Some(&[1]), utc("261220000000Z"), tail);
        check!(&format!("crl-{label}"), verify_crl(&der, &iss).is_ok() == ok);
    }
    // Extensions require v2.
    let der = make_crl_tail(None, utc("261220000000Z"),
        exts(vec![ext(OID_AKI, false)]));
    check!("crl-ext-without-v2", verify_crl(&der, &iss).is_err());
    // TBS/outer algorithm mismatch (already fixed pre-round).
    let iss2 = issuer();
    let tbs = seq(&[int(&[1]),
        seq(&[tlv(0x06, &[0x2a, 0x03])]), tlv(0x30, &iss2.subject),
        utc("261220000000Z")]);
    let der = seq(&[tbs, alg(), bitstring(&[0xAA, 1])]);
    check!("crl-alg-mismatch", verify_crl(&der, &iss).is_err());

    // crl_status freshness boundaries + type extremes.
    let t = crl.this_update;
    check!("crl-future-skew-eq",
        crl_status(&crl, &[2], Some(t - 3600)).is_ok());
    check!("crl-future-skew-plus1",
        crl_status(&crl, &[2], Some(t - 3601)).is_err());
    check!("crl-now-zero", crl_status(&crl, &[2], Some(0)).is_err());
    check!("crl-now-max", crl_status(&crl, &[2], Some(u64::MAX)).is_err());
    check!("crl-now-half-max",
        crl_status(&crl, &[2], Some(u64::MAX / 2)).is_err());
    check!("crl-next-eq-now",
        crl_status(&crl, &[2], crl.next_update).is_ok());
    check!("crl-next-plus1",
        crl_status(&crl, &[2], crl.next_update.map(|n| n + 1)).is_err());
    // Documented: no clock => no freshness verdict.
    check!("crl-no-clock", crl_status(&crl, &[2], None).is_ok());

    // ---- OCSP structure ----
    let good = make_ocsp(0x80, &[0x10, 0x02], "20261220000000Z",
        Some("20261227000000Z"));
    let verdict = verify_ocsp_response(&good, &leaf(&[0x10, 0x02]), &iss, None)
        .expect("ocsp good");
    let now = verdict.this_update;
    check!("ocsp-good", verdict.status == RevocationStatus::Good);
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0x30, 0x00]);
    check!("ocsp-trailing-top",
        verify_ocsp_response(&trailing, &leaf(&[0x10, 0x02]), &iss, Some(now)).is_err());
    for (label, der) in [
        ("single-tail", make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![int(&[1])], vec![], vec![], vec![])),
        ("tbs-tail", make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![int(&[1])], vec![], vec![])),
        ("basic-tail", make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![], vec![int(&[1])], vec![])),
        ("top-tail", make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![], vec![], vec![int(&[1])])),
        ("produced-bad", make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220990000Z"),
            vec![], vec![], vec![], vec![])),
        ("produced-future", make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261221020000Z"),
            vec![], vec![], vec![], vec![])),
        ("good-nonempty", make_ocsp_opts(tlv(0x80, &[0]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![], vec![], vec![])),
        ("unknown-nonempty", make_ocsp_opts(tlv(0x82, &[0]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![], vec![], vec![])),
        ("revoked-bad-time", make_ocsp_opts(tlv(0xA1, &gen("20261201990000Z")),
            &[0x10, 0x02], "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![], vec![], vec![])),
        ("revoked-empty", make_ocsp_opts(tlv(0xA1, &[]), &[0x10, 0x02],
            "20261220000000Z", None, gen("20261220000000Z"),
            vec![], vec![], vec![], vec![])),
        ("next-before-this", make_ocsp(0x80, &[0x10, 0x02],
            "20261220000000Z", Some("20261219000000Z"))),
        ("empty-serial", make_ocsp(0x80, &[], "20261220000000Z", None)),
    ] {
        let lf = if label == "empty-serial" { leaf(&[]) } else { leaf(&[0x10, 0x02]) };
        check!(&format!("ocsp-{label}"),
            verify_ocsp_response(&der, &lf, &iss, Some(now)).is_err());
    }
    // Single-response extensions [1] and TBS extensions [1] are legal.
    let der = make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02], "20261220000000Z",
        None, gen("20261220000000Z"),
        vec![tlv(0xA1, &seq(&[ext(OID_UNKNOWN, false)]))],
        vec![tlv(0xA1, &seq(&[ext(OID_UNKNOWN, false)]))], vec![], vec![]);
    check!("ocsp-extensions-ok",
        verify_ocsp_response(&der, &leaf(&[0x10, 0x02]), &iss, Some(now)).is_ok());
    let der = make_ocsp_opts(tlv(0x80, &[]), &[0x10, 0x02], "20261220000000Z",
        None, gen("20261220000000Z"),
        vec![tlv(0xA1, &seq(&[ext(OID_UNKNOWN, true)]))],
        vec![], vec![], vec![]);
    check!("ocsp-single-unknown-critical",
        verify_ocsp_response(&der, &leaf(&[0x10, 0x02]), &iss, Some(now)).is_err());
    // nextUpdate before thisUpdate, judged without a clock
    // (with one it would also read as stale).
    let der = make_ocsp(0x80, &[0x10, 0x02], "20261220000000Z",
        Some("20261219000000Z"));
    check!("ocsp-next-before-this-noclock",
        verify_ocsp_response(&der, &leaf(&[0x10, 0x02]), &iss, None).is_err());
    // Non-minimal DER lengths are refused (long form for a
    // short length, leading zero length byte).
    let mut nonmin = vec![0x30u8, 0x81, 0x03, 0x02, 0x01, 0x05];
    check!("crl-nonminimal-len", verify_crl(&nonmin, &iss).is_err());
    nonmin = vec![0x30u8, 0x82, 0x00, 0x03, 0x02, 0x01, 0x05];
    check!("crl-leading-zero-len", verify_crl(&nonmin, &iss).is_err());
    // Freshness boundaries + extremes (no overflow panic).
    check!("ocsp-now-max",
        verify_ocsp_response(&good, &leaf(&[0x10, 0x02]), &iss, Some(u64::MAX)).is_err());
    check!("ocsp-now-half-max",
        verify_ocsp_response(&good, &leaf(&[0x10, 0x02]), &iss,
            Some(u64::MAX / 2)).is_err());
    check!("ocsp-future-skew-eq",
        verify_ocsp_response(&good, &leaf(&[0x10, 0x02]), &iss, Some(now - 3600)).is_ok());
    check!("ocsp-future-skew-plus1",
        verify_ocsp_response(&good, &leaf(&[0x10, 0x02]), &iss, Some(now - 3601)).is_err());

    // ---- Length encoding boundaries (name_tlv / der_len) ----
    // Large issuer subject: CertID name hash must cover the
    // correctly encoded Name TLV at 255/256/65535/65536.
    for n in [127usize, 128, 255, 256, 65535, 65536, 70000] {
        let mut big = issuer();
        big.subject = vec![0x31u8; n];
        let name_hash = crypto::sha1::hash(&tlv(0x30, &big.subject)).to_vec();
        let key_hash = crypto::sha1::hash(&big.spki_bits).to_vec();
        let cert_id = seq(&[
            seq(&[tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]), tlv(0x05, &[])]),
            tlv(0x04, &name_hash), tlv(0x04, &key_hash), int(&[0x10, 0x02]),
        ]);
        let single = seq(&[cert_id, tlv(0x80, &[]), gen("20261220000000Z")]);
        let tbs = seq(&[tlv(0xA1, &tlv(0x30, &big.subject)),
            gen("20261220000000Z"), seq(&[single])]);
        let basic = seq(&[tbs, alg(), bitstring(&[0xAA, 9])]);
        let rb = seq(&[tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]),
                       tlv(0x04, &basic)]);
        let der = seq(&[tlv(0x0A, &[0]), tlv(0xA0, &rb)]);
        check!(&format!("ocsp-big-name-{n}"),
            verify_ocsp_response(&der, &leaf(&[0x10, 0x02]), &big, Some(now)).is_ok());
    }
    // OCSP request with large serials: outer DER length must
    // describe the whole buffer (parse it back minimally).
    for n in [1usize, 100, 127, 128, 255, 256, 65535, 65536] {
        let req = build_ocsp_request(&leaf(&vec![0x11u8; n]), &iss);
        let (hdr, declared) = if req[1] & 0x80 == 0 {
            (2usize, req[1] as usize)
        } else {
            let k = (req[1] & 0x7f) as usize;
            let mut v = 0usize;
            for i in 0..k { v = (v << 8) | req[2 + i] as usize; }
            (2 + k, v)
        };
        check!(&format!("ocsp-request-len-{n}"),
            req[0] == 0x30 && hdr + declared == req.len() && req.len() > 40);
    }

    // ---- Seeded random (Jeff): in-range, above, below ----
    let mut seed = 0x2545F491u64;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 33) as usize
    };
    for i in 0..12 {
        let serial: Vec<u8> = (0..1 + rnd() % 8)
            .map(|_| (rnd() % 256) as u8).collect();
        let status = [0x80u8, 0xA1, 0x82][rnd() % 3];
        let der = make_ocsp(status, &serial, "20261220000000Z", None);
        check!(&format!("ocsp-random-{i}"),
            verify_ocsp_response(&der, &leaf(&serial), &iss, Some(now)).is_ok());
        // Random trailing junk must be rejected.
        let mut junk = der.clone();
        junk.push((rnd() % 256) as u8);
        check!(&format!("ocsp-random-trailing-{i}"),
            verify_ocsp_response(&junk, &leaf(&serial), &iss, Some(now)).is_err());
        // Random CRL entry serial round-trips as Revoked.
        let tail = vec![utc("270120000000Z"), seq(&[entry(&serial)])];
        let cder = make_crl_tail(Some(&[1]), utc("261220000000Z"), tail);
        let c = verify_crl(&cder, &iss).expect("random crl");
        check!(&format!("crl-random-{i}"),
            crl_status(&c, &serial, Some(now)) == Ok(RevocationStatus::Revoked));
    }
    // Random invalid hours above the boundary, valid below.
    for i in 0..4 {
        let bad_h = 24 + rnd() % 76;
        let t = format!("261220{bad_h:02}0000Z");
        let der = make_crl_tail(Some(&[1]), utc(&t), vec![]);
        check!(&format!("time-random-bad-hour-{i}"), verify_crl(&der, &iss).is_err());
        let ok_h = rnd() % 24;
        let t = format!("261220{ok_h:02}0000Z");
        let der = make_crl_tail(Some(&[1]), utc(&t), vec![]);
        check!(&format!("time-random-ok-hour-{i}"), verify_crl(&der, &iss).is_ok());
    }

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
