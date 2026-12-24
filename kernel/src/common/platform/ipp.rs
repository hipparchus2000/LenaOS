// LENAOS-LINK: ce09c899-24c7-40c2-9bc9-5bf5a7cfa414 component=ipp-client area=printing mirrored=no
//! LenaOS 1.1 IPP client core (RFC 8010/8011 encoding,
//! RFC 8011 operations; pure logic, host-tested in
//! `tests/services11_host_test.rs`).
//!
//! Before 1.1 printing was one hard-coded Print-Job builder
//! and a parser that extracted only status + job-id. This
//! module is the general client: typed attribute encode/decode
//! (including multi-valued attributes and collections),
//! Print-Job with job-template options, Validate-Job,
//! Create-Job, Get-Printer-Attributes, Get-Jobs,
//! Get-Job-Attributes, Cancel-Job, status-code names, and the
//! HTTP/1.1 wrapper (Content-Length and chunked responses —
//! CUPS and several printer firmwares answer chunked).
//!
//! Discovery, URI validation, capability negotiation and
//! job polling live in `ipp_discovery.rs` (mirrored=no).
//! Honest limits: no TLS transport (`ipps://` printers are
//! discovered but refused, never downgraded), no
//! authentication, and document formats are whatever the
//! printer accepts directly (PDF/text) — there is still no
//! driver/PPD model.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// ============================ constants ============================

pub const IPP_PORT: u16 = 631;
pub const VERSION_1_1: (u8, u8) = (1, 1);

pub mod op {
    pub const PRINT_JOB: u16 = 0x0002;
    pub const PRINT_URI: u16 = 0x0003;
    pub const VALIDATE_JOB: u16 = 0x0004;
    pub const CREATE_JOB: u16 = 0x0005;
    pub const SEND_DOCUMENT: u16 = 0x0006;
    pub const CANCEL_JOB: u16 = 0x0008;
    pub const GET_JOB_ATTRIBUTES: u16 = 0x0009;
    pub const GET_JOBS: u16 = 0x000A;
    pub const GET_PRINTER_ATTRIBUTES: u16 = 0x000B;
    pub const HOLD_JOB: u16 = 0x000C;
    pub const RELEASE_JOB: u16 = 0x000D;
    pub const RESTART_JOB: u16 = 0x000E;
}

pub mod group {
    pub const OPERATION: u8 = 0x01;
    pub const JOB: u8 = 0x02;
    pub const END: u8 = 0x03;
    pub const PRINTER: u8 = 0x04;
    pub const UNSUPPORTED: u8 = 0x05;
}

pub mod tag {
    pub const UNSUPPORTED_VALUE: u8 = 0x10;
    pub const DEFAULT: u8 = 0x11;
    pub const UNKNOWN: u8 = 0x12;
    pub const NO_VALUE: u8 = 0x13;
    pub const NOT_SETTABLE: u8 = 0x15;
    pub const DELETE_ATTRIBUTE: u8 = 0x16;
    pub const ADMIN_DEFINE: u8 = 0x17;
    pub const INTEGER: u8 = 0x21;
    pub const BOOLEAN: u8 = 0x22;
    pub const ENUM: u8 = 0x23;
    pub const OCTET_STRING: u8 = 0x30;
    pub const DATE_TIME: u8 = 0x31;
    pub const RESOLUTION: u8 = 0x32;
    pub const RANGE: u8 = 0x33;
    pub const BEG_COLLECTION: u8 = 0x34;
    pub const TEXT_WITH_LANGUAGE: u8 = 0x35;
    pub const NAME_WITH_LANGUAGE: u8 = 0x36;
    pub const END_COLLECTION: u8 = 0x37;
    pub const TEXT: u8 = 0x41;
    pub const NAME: u8 = 0x42;
    pub const KEYWORD: u8 = 0x44;
    pub const URI: u8 = 0x45;
    pub const URI_SCHEME: u8 = 0x46;
    pub const CHARSET: u8 = 0x47;
    pub const LANGUAGE: u8 = 0x48;
    pub const MIME: u8 = 0x49;
    pub const MEMBER_NAME: u8 = 0x4A;
}

/// Human name for an IPP status code (RFC 8011 §13).
pub fn status_name(code: u16) -> &'static str {
    match code {
        0x0000 => "successful-ok",
        0x0001 => "successful-ok-ignored-or-substituted-attributes",
        0x0002 => "successful-ok-conflicting-attributes",
        0x0003 => "successful-ok-ignored-subscriptions",
        0x0004 => "successful-ok-ignored-notifications",
        0x0005 => "successful-ok-too-many-events",
        0x0006 => "successful-ok-but-cancel-subscription",
        0x0400 => "client-error-bad-request",
        0x0401 => "client-error-forbidden",
        0x0402 => "client-error-not-authenticated",
        0x0403 => "client-error-not-authorized",
        0x0404 => "client-error-not-possible",
        0x0405 => "client-error-timeout",
        0x0406 => "client-error-not-found",
        0x0407 => "client-error-gone",
        0x0408 => "client-error-request-entity-too-large",
        0x0409 => "client-error-request-value-too-long",
        0x040A => "client-error-document-format-not-supported",
        0x040B => "client-error-attributes-or-values-not-supported",
        0x040C => "client-error-uri-scheme-not-supported",
        0x040D => "client-error-charset-not-supported",
        0x040E => "client-error-conflicting-attributes",
        0x040F => "client-error-compression-not-supported",
        0x0410 => "client-error-compression-error",
        0x0411 => "client-error-document-format-error",
        0x0412 => "client-error-document-access-error",
        0x0414 => "client-error-attributes-not-settable",
        0x0415 => "client-error-ignored-all-subscriptions",
        0x0416 => "client-error-too-many-subscriptions",
        0x0417 => "client-error-ignored-all-notifications",
        0x0418 => "client-error-print-support-file-not-found",
        0x0500 => "server-error-internal-error",
        0x0501 => "server-error-operation-not-supported",
        0x0502 => "server-error-service-unavailable",
        0x0503 => "server-error-version-not-supported",
        0x0504 => "server-error-device-error",
        0x0505 => "server-error-temporary-error",
        0x0506 => "server-error-not-accepting-jobs",
        0x0507 => "server-error-busy",
        0x0508 => "server-error-job-canceled",
        0x0509 => "server-error-multiple-document-jobs-not-supported",
        0x050A => "server-error-printer-is-deactivated",
        0x050B => "server-error-too-many-jobs",
        0x050C => "server-error-too-many-documents",
        _ => "unknown-status",
    }
}

pub fn is_success(code: u16) -> bool {
    code < 0x0100
}

// ============================ values ============================

#[derive(Clone, Debug, PartialEq)]
pub enum AttrValue {
    Integer(i32),
    Boolean(bool),
    Enum(i32),
    Text(String),
    Name(String),
    Keyword(String),
    Uri(String),
    Charset(String),
    Language(String),
    Mime(String),
    OctetString(Vec<u8>),
    Range(i32, i32),
    /// (cross-feed, feed, units: 3=dpi, 4=dpcm)
    Resolution(i32, i32, u8),
    /// Raw 11-byte RFC 2579 date-time.
    DateTime([u8; 11]),
    /// Out-of-band tag (unsupported/no-value/unknown/...).
    OutOfBand(u8),
    Collection(Vec<(String, Vec<AttrValue>)>),
    /// A tag we do not model, kept raw rather than dropped.
    Raw(u8, Vec<u8>),
}

/// Printer-supplied text reaches the serial log, Settings
/// and the screen reader: control characters (newline, CR,
/// ESC) must never pass through raw, or a printer can forge
/// log lines / terminal escapes (slice-D pen test).
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

impl AttrValue {
    pub fn describe(&self) -> String {
        match self {
            AttrValue::Integer(v) | AttrValue::Enum(v) => format!("{}", v),
            AttrValue::Boolean(v) => format!("{}", v),
            AttrValue::Text(s)
            | AttrValue::Name(s)
            | AttrValue::Keyword(s)
            | AttrValue::Uri(s)
            | AttrValue::Charset(s)
            | AttrValue::Language(s)
            | AttrValue::Mime(s) => sanitize_text(s),
            AttrValue::OctetString(b) => format!("<{} bytes>", b.len()),
            AttrValue::Range(lo, hi) => format!("{}-{}", lo, hi),
            AttrValue::Resolution(x, y, u) => {
                format!("{}x{}{}", x, y, if *u == 3 { "dpi" } else { "dpcm" })
            }
            AttrValue::DateTime(d) => format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                u16::from_be_bytes([d[0], d[1]]),
                d[2], d[3], d[4], d[5], d[6]
            ),
            AttrValue::OutOfBand(t) => format!("<out-of-band {:#04x}>", t),
            AttrValue::Collection(members) => {
                let parts: Vec<String> = members
                    .iter()
                    .map(|(n, vs)| {
                        format!(
                            "{}={}",
                            sanitize_text(n),
                            vs.iter().map(|v| v.describe()).collect::<Vec<_>>().join(",")
                        )
                    })
                    .collect();
                format!("{{{}}}", parts.join(" "))
            }
            AttrValue::Raw(t, b) => format!("<tag {:#04x} {} bytes>", t, b.len()),
        }
    }
    fn tag_and_bytes(&self) -> (u8, Vec<u8>) {
        match self {
            AttrValue::Integer(v) => (tag::INTEGER, v.to_be_bytes().to_vec()),
            AttrValue::Enum(v) => (tag::ENUM, v.to_be_bytes().to_vec()),
            AttrValue::Boolean(v) => (tag::BOOLEAN, alloc::vec![*v as u8]),
            AttrValue::Text(s) => (tag::TEXT, s.as_bytes().to_vec()),
            AttrValue::Name(s) => (tag::NAME, s.as_bytes().to_vec()),
            AttrValue::Keyword(s) => (tag::KEYWORD, s.as_bytes().to_vec()),
            AttrValue::Uri(s) => (tag::URI, s.as_bytes().to_vec()),
            AttrValue::Charset(s) => (tag::CHARSET, s.as_bytes().to_vec()),
            AttrValue::Language(s) => (tag::LANGUAGE, s.as_bytes().to_vec()),
            AttrValue::Mime(s) => (tag::MIME, s.as_bytes().to_vec()),
            AttrValue::OctetString(b) => (tag::OCTET_STRING, b.clone()),
            AttrValue::Range(lo, hi) => {
                let mut b = lo.to_be_bytes().to_vec();
                b.extend_from_slice(&hi.to_be_bytes());
                (tag::RANGE, b)
            }
            AttrValue::Resolution(x, y, u) => {
                let mut b = x.to_be_bytes().to_vec();
                b.extend_from_slice(&y.to_be_bytes());
                b.push(*u);
                (tag::RESOLUTION, b)
            }
            AttrValue::DateTime(d) => (tag::DATE_TIME, d.to_vec()),
            AttrValue::OutOfBand(t) => (*t, Vec::new()),
            AttrValue::Raw(t, b) => (*t, b.clone()),
            // Collections encode structurally, not via this path.
            AttrValue::Collection(_) => (tag::BEG_COLLECTION, Vec::new()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    pub group: u8,
    pub name: String,
    pub values: Vec<AttrValue>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub version: (u8, u8),
    /// Operation-id in a request, status-code in a response.
    pub code: u16,
    pub request_id: i32,
    pub attributes: Vec<Attribute>,
    /// Bytes after end-of-attributes (the document, if any).
    pub data_len: usize,
}

impl Message {
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.name == name)
    }
    pub fn get_int(&self, name: &str) -> Option<i32> {
        match self.get(name)?.values.first()? {
            AttrValue::Integer(v) | AttrValue::Enum(v) => Some(*v),
            _ => None,
        }
    }
    pub fn get_text(&self, name: &str) -> Option<String> {
        self.get(name)?.values.first().map(|v| v.describe())
    }
    pub fn job_id(&self) -> Option<i32> {
        self.get_int("job-id")
    }
    /// One-line-per-attribute rendering for serial/Settings.
    pub fn describe_lines(&self, max: usize) -> Vec<String> {
        self.attributes
            .iter()
            .take(max)
            .map(|a| {
                format!(
                    "{} = {}",
                    sanitize_text(&a.name),
                    a.values
                        .iter()
                        .map(|v| v.describe())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect()
    }
}

// ============================ encoding ============================

fn encode_attr(out: &mut Vec<u8>, name: &str, value: &AttrValue) {
    if let AttrValue::Collection(members) = value {
        // begCollection (name, empty value), then each member
        // as memberAttrName + value(s) with empty names, then
        // endCollection (empty name/value). RFC 8010 §3.1.6.
        raw_attr(out, tag::BEG_COLLECTION, name, &[]);
        for (member_name, values) in members {
            raw_attr(out, tag::MEMBER_NAME, "", member_name.as_bytes());
            for v in values {
                encode_attr(out, "", v);
            }
        }
        raw_attr(out, tag::END_COLLECTION, "", &[]);
        return;
    }
    let (t, bytes) = value.tag_and_bytes();
    raw_attr(out, t, name, &bytes);
}

fn raw_attr(out: &mut Vec<u8>, value_tag: u8, name: &str, value: &[u8]) {
    // IPP length fields are u16; truncate, never wrap (the
    // Round-9 Rattle rule the old builder already followed).
    let name = &name.as_bytes()[..name.len().min(65535)];
    let value = &value[..value.len().min(65535)];
    out.push(value_tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// Job-template options for Print-Job / Validate-Job /
/// Create-Job. `None` fields are simply not sent (printer
/// defaults apply) — never guessed.
#[derive(Clone, Debug, Default)]
pub struct JobOptions {
    pub copies: Option<i32>,
    pub sides: Option<String>, // one-sided | two-sided-long-edge | ...
    pub media: Option<String>, // e.g. iso_a4_210x297mm
    pub orientation: Option<i32>, // 3 portrait, 4 landscape
    pub quality: Option<i32>,  // 3 draft, 4 normal, 5 high
    pub color_mode: Option<String>, // color | monochrome
    pub page_ranges: Option<(i32, i32)>,
}

impl JobOptions {
    fn encode_group(&self, out: &mut Vec<u8>) {
        let mut any = false;
        let mut emit = |out: &mut Vec<u8>, name: &str, v: AttrValue| {
            if !any {
                out.push(group::JOB);
                any = true;
            }
            encode_attr(out, name, &v);
        };
        if let Some(c) = self.copies {
            emit(out, "copies", AttrValue::Integer(c.clamp(1, 999)));
        }
        // Keywords are RFC 8011 `keyword` syntax (lowercase
        // letters, digits, '-' and '_', starting with a
        // letter): anything else — controls above all — is
        // dropped rather than sent to a printer parser.
        let keyword = |s: &str| -> bool {
            !s.is_empty()
                && s.len() <= 255
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                })
        };
        if let Some(s) = &self.sides {
            if keyword(s) {
                emit(out, "sides", AttrValue::Keyword(s.clone()));
            }
        }
        if let Some(m) = &self.media {
            if keyword(m) {
                emit(out, "media", AttrValue::Keyword(m.clone()));
            }
        }
        if let Some(o) = self.orientation {
            // RFC 8011 orientation-requested: 3 portrait,
            // 4 landscape, 5 reverse-landscape, 6 reverse-portrait.
            if (3..=6).contains(&o) {
                emit(out, "orientation-requested", AttrValue::Enum(o));
            }
        }
        if let Some(q) = self.quality {
            // print-quality: 3 draft, 4 normal, 5 high.
            if (3..=5).contains(&q) {
                emit(out, "print-quality", AttrValue::Enum(q));
            }
        }
        if let Some(c) = &self.color_mode {
            if keyword(c) {
                emit(out, "print-color-mode", AttrValue::Keyword(c.clone()));
            }
        }
        if let Some((lo, hi)) = self.page_ranges {
            if lo >= 1 && hi >= lo {
                emit(out, "page-ranges", AttrValue::Range(lo, hi));
            }
        }
    }
}

fn request_head(operation: u16, request_id: i32, printer_uri: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[VERSION_1_1.0, VERSION_1_1.1]);
    out.extend_from_slice(&operation.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(group::OPERATION);
    encode_attr(&mut out, "attributes-charset", &AttrValue::Charset("utf-8".into()));
    encode_attr(
        &mut out,
        "attributes-natural-language",
        &AttrValue::Language("en".into()),
    );
    encode_attr(&mut out, "printer-uri", &AttrValue::Uri(printer_uri.into()));
    out
}

pub fn print_job_request(
    printer_uri: &str,
    job_name: &str,
    format: &str,
    document: &[u8],
    options: &JobOptions,
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(op::PRINT_JOB, request_id, printer_uri);
    encode_attr(&mut out, "job-name", &AttrValue::Name(job_name.into()));
    encode_attr(&mut out, "document-format", &AttrValue::Mime(format.into()));
    options.encode_group(&mut out);
    out.push(group::END);
    out.extend_from_slice(document);
    out
}

pub fn validate_job_request(
    printer_uri: &str,
    format: &str,
    options: &JobOptions,
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(op::VALIDATE_JOB, request_id, printer_uri);
    encode_attr(&mut out, "document-format", &AttrValue::Mime(format.into()));
    options.encode_group(&mut out);
    out.push(group::END);
    out
}

/// Create-Job (RFC 8011 §4.2.4): start a multi-document
/// job; documents follow via Send-Document. The printer
/// answers with job-id / job-uri.
pub fn create_job_request(
    printer_uri: &str,
    job_name: &str,
    options: &JobOptions,
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(op::CREATE_JOB, request_id, printer_uri);
    encode_attr(&mut out, "job-name", &AttrValue::Name(job_name.into()));
    options.encode_group(&mut out);
    out.push(group::END);
    out
}

/// Send-Document (RFC 8011 §4.2.5): one document of a
/// Create-Job job. `last_document` closes the job.
pub fn send_document_request(
    printer_uri: &str,
    job_id: i32,
    format: &str,
    last_document: bool,
    document: &[u8],
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(op::SEND_DOCUMENT, request_id, printer_uri);
    encode_attr(&mut out, "job-id", &AttrValue::Integer(job_id));
    encode_attr(&mut out, "document-format", &AttrValue::Mime(format.into()));
    encode_attr(
        &mut out,
        "last-document",
        &AttrValue::Boolean(last_document),
    );
    out.push(group::END);
    out.extend_from_slice(document);
    out
}

pub fn get_printer_attributes_request(
    printer_uri: &str,
    requested: &[&str],
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(op::GET_PRINTER_ATTRIBUTES, request_id, printer_uri);
    if !requested.is_empty() {
        // requested-attributes is 1setOf keyword: first value
        // carries the name, the rest are additional values.
        for (i, name) in requested.iter().enumerate() {
            encode_attr(
                &mut out,
                if i == 0 { "requested-attributes" } else { "" },
                &AttrValue::Keyword(name.to_string()),
            );
        }
    }
    out.push(group::END);
    out
}

pub fn get_jobs_request(
    printer_uri: &str,
    which: &str, // not-completed | completed | all
    limit: i32,
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(op::GET_JOBS, request_id, printer_uri);
    encode_attr(&mut out, "which-jobs", &AttrValue::Keyword(which.into()));
    if limit > 0 {
        encode_attr(&mut out, "limit", &AttrValue::Integer(limit));
    }
    out.push(group::END);
    out
}

pub fn job_request(
    operation: u16, // Cancel-Job / Get-Job-Attributes / Hold / Release
    printer_uri: &str,
    job_id: i32,
    request_id: i32,
) -> Vec<u8> {
    let mut out = request_head(operation, request_id, printer_uri);
    encode_attr(&mut out, "job-id", &AttrValue::Integer(job_id));
    out.push(group::END);
    out
}

// ============================ decoding ============================

pub const MAX_ATTRIBUTES: usize = 512;
/// Total values across all attributes (additional values
/// and collection members included). Counting attributes
/// alone let one attribute carry 200k values (slice-D pen
/// test): allocation must be bounded by a value cap too.
pub const MAX_VALUES: usize = 4096;
const MAX_COLLECTION_DEPTH: usize = 4;

struct Reader<'a> {
    body: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8, &'static str> {
        let b = *self.body.get(self.pos).ok_or("ipp: truncated")?;
        self.pos += 1;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self
            .body
            .get(self.pos..self.pos + 2)
            .ok_or("ipp: truncated")?;
        self.pos += 2;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let b = self
            .body
            .get(self.pos..self.pos.checked_add(n).ok_or("ipp: overflow")?)
            .ok_or("ipp: truncated attribute")?;
        self.pos += n;
        Ok(b)
    }
    /// One value-tag/name/value triple. Delimiter tags are
    /// returned as (tag, "", []) with `is_delimiter` implied
    /// by tag < 0x10.
    fn triple(&mut self) -> Result<(u8, String, Vec<u8>), &'static str> {
        let t = self.u8()?;
        if t < 0x10 {
            return Ok((t, String::new(), Vec::new()));
        }
        let name_len = self.u16()? as usize;
        let name = String::from_utf8_lossy(self.bytes(name_len)?).into_owned();
        let value_len = self.u16()? as usize;
        let value = self.bytes(value_len)?.to_vec();
        Ok((t, name, value))
    }
}

fn decode_value(t: u8, raw: &[u8]) -> AttrValue {
    let text = || String::from_utf8_lossy(raw).into_owned();
    let i32v = |raw: &[u8]| -> Option<i32> {
        raw.try_into().ok().map(i32::from_be_bytes)
    };
    match t {
        tag::INTEGER => i32v(raw).map(AttrValue::Integer).unwrap_or(AttrValue::Raw(t, raw.to_vec())),
        tag::ENUM => i32v(raw).map(AttrValue::Enum).unwrap_or(AttrValue::Raw(t, raw.to_vec())),
        tag::BOOLEAN => raw
            .first()
            .map(|b| AttrValue::Boolean(*b != 0))
            .unwrap_or(AttrValue::Raw(t, raw.to_vec())),
        tag::TEXT | tag::TEXT_WITH_LANGUAGE => AttrValue::Text(text()),
        tag::NAME | tag::NAME_WITH_LANGUAGE => AttrValue::Name(text()),
        tag::KEYWORD => AttrValue::Keyword(text()),
        tag::URI | tag::URI_SCHEME => AttrValue::Uri(text()),
        tag::CHARSET => AttrValue::Charset(text()),
        tag::LANGUAGE => AttrValue::Language(text()),
        tag::MIME => AttrValue::Mime(text()),
        tag::OCTET_STRING => AttrValue::OctetString(raw.to_vec()),
        tag::RANGE if raw.len() == 8 => AttrValue::Range(
            i32::from_be_bytes(raw[0..4].try_into().unwrap()),
            i32::from_be_bytes(raw[4..8].try_into().unwrap()),
        ),
        tag::RESOLUTION if raw.len() == 9 => AttrValue::Resolution(
            i32::from_be_bytes(raw[0..4].try_into().unwrap()),
            i32::from_be_bytes(raw[4..8].try_into().unwrap()),
            raw[8],
        ),
        tag::DATE_TIME if raw.len() == 11 => {
            let mut d = [0u8; 11];
            d.copy_from_slice(raw);
            AttrValue::DateTime(d)
        }
        0x10..=0x1F => AttrValue::OutOfBand(t),
        _ => AttrValue::Raw(t, raw.to_vec()),
    }
}

/// Parse a whole IPP message (request or response). Fails
/// closed on truncation, absurd attribute counts and
/// collection nesting past the cap; unknown tags are kept raw.
pub fn parse_message(body: &[u8]) -> Result<Message, &'static str> {
    if body.len() < 8 {
        return Err("ipp: short message");
    }
    let version = (body[0], body[1]);
    let code = u16::from_be_bytes([body[2], body[3]]);
    let request_id = i32::from_be_bytes(body[4..8].try_into().unwrap());
    let mut r = Reader { body, pos: 8 };
    let mut attributes: Vec<Attribute> = Vec::new();
    let mut total_values = 0usize;
    let mut current_group = group::OPERATION;
    loop {
        if r.pos >= body.len() {
            return Err("ipp: missing end-of-attributes");
        }
        let (t, name, raw) = r.triple()?;
        if t == group::END {
            break;
        }
        if t < 0x10 {
            current_group = t;
            continue;
        }
        if attributes.len() >= MAX_ATTRIBUTES && !name.is_empty() {
            return Err("ipp: too many attributes");
        }
        total_values += 1;
        if total_values > MAX_VALUES {
            return Err("ipp: too many values");
        }
        if t == tag::BEG_COLLECTION {
            let members = parse_collection(&mut r, 1, &mut total_values)?;
            push_value(
                &mut attributes,
                current_group,
                name,
                AttrValue::Collection(members),
            );
            continue;
        }
        push_value(&mut attributes, current_group, name, decode_value(t, &raw));
    }
    Ok(Message {
        version,
        code,
        request_id,
        attributes,
        data_len: body.len() - r.pos,
    })
}

fn push_value(attrs: &mut Vec<Attribute>, group_tag: u8, name: String, value: AttrValue) {
    if name.is_empty() {
        // Additional value of the previous attribute.
        if let Some(last) = attrs.last_mut() {
            last.values.push(value);
            return;
        }
        // Orphan additional value: keep it visible, unnamed.
        attrs.push(Attribute {
            group: group_tag,
            name: String::new(),
            values: alloc::vec![value],
        });
    } else {
        attrs.push(Attribute {
            group: group_tag,
            name,
            values: alloc::vec![value],
        });
    }
}

fn parse_collection(
    r: &mut Reader,
    depth: usize,
    total_values: &mut usize,
) -> Result<Vec<(String, Vec<AttrValue>)>, &'static str> {
    if depth > MAX_COLLECTION_DEPTH {
        return Err("ipp: collection nested too deep");
    }
    let mut members: Vec<(String, Vec<AttrValue>)> = Vec::new();
    loop {
        let (t, _name, raw) = r.triple()?;
        match t {
            tag::END_COLLECTION => return Ok(members),
            tag::MEMBER_NAME => {
                members.push((String::from_utf8_lossy(&raw).into_owned(), Vec::new()));
            }
            tag::BEG_COLLECTION => {
                *total_values += 1;
                if *total_values > MAX_VALUES {
                    return Err("ipp: too many values");
                }
                let nested = parse_collection(r, depth + 1, total_values)?;
                match members.last_mut() {
                    Some((_, vs)) => vs.push(AttrValue::Collection(nested)),
                    None => return Err("ipp: collection value without member name"),
                }
            }
            t if t < 0x10 => return Err("ipp: delimiter inside collection"),
            t => match members.last_mut() {
                Some((_, vs)) => {
                    *total_values += 1;
                    if *total_values > MAX_VALUES {
                        return Err("ipp: too many values");
                    }
                    vs.push(decode_value(t, &raw));
                }
                None => return Err("ipp: collection value without member name"),
            },
        }
        if members.len() > MAX_ATTRIBUTES {
            return Err("ipp: too many collection members");
        }
    }
}

// ============================ HTTP wrapper ============================

pub fn build_http_request(host: &str, port: u16, path: &str, body: &[u8]) -> Vec<u8> {
    // Host/path come from printer configuration: strip
    // anything that could break out of the request line or
    // Host header (controls, space) rather than emitting a
    // header-injection shape at a printer (slice-D pen test).
    let clean = |s: &str| -> String {
        // Truncate at the first control/space: what follows
        // it was an injection attempt, not part of the value.
        s.chars()
            .take_while(|c| !c.is_control() && *c != ' ')
            .collect()
    };
    let host = clean(host);
    let mut path = clean(path);
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    let mut out = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path,
        host,
        port,
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// Split an HTTP response into (status, body), decoding
/// chunked transfer-encoding and honouring Content-Length.
/// Bounded: the caller caps the raw read; this never
/// allocates beyond the input size.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), &'static str> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("ipp: no HTTP header terminator")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("ipp: empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("ipp: bad HTTP status line")?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                // Duplicates must agree; differing lengths are
                // a response-smuggling shape, refused outright
                // (same rule as the browser HTTP client).
                let n: usize = v.parse().map_err(|_| "ipp: bad content-length")?;
                if let Some(prev) = content_length {
                    if prev != n {
                        return Err("ipp: conflicting content-length");
                    }
                }
                content_length = Some(n);
            }
        }
    }
    let body = &raw[split + 4..];
    if chunked {
        let mut out = Vec::new();
        let mut pos = 0usize;
        loop {
            let eol = body[pos..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("ipp: truncated chunk header")?
                + pos;
            let size_str = String::from_utf8_lossy(&body[pos..eol]).into_owned();
            let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| "ipp: bad chunk size")?;
            pos = eol + 2;
            if size == 0 {
                break;
            }
            // Checked arithmetic: a chunk size near
            // usize::MAX used to wrap this sum and panic on
            // the slice — a hostile printer crashing the
            // kernel (slice-D pen test).
            let end = pos
                .checked_add(size)
                .and_then(|e| e.checked_add(2))
                .ok_or("ipp: chunk size overflow")?;
            if end > body.len() {
                return Err("ipp: truncated chunk");
            }
            if &body[pos + size..end] != b"\r\n" {
                return Err("ipp: chunk not CRLF terminated");
            }
            out.extend_from_slice(&body[pos..pos + size]);
            pos = end;
        }
        Ok((status, out))
    } else if let Some(n) = content_length {
        if body.len() < n {
            return Err("ipp: short HTTP body");
        }
        Ok((status, body[..n].to_vec()))
    } else {
        Ok((status, body.to_vec()))
    }
}

pub fn selftest() -> (u32, u32) {
    let mut pass = 0;
    let mut fail = 0;
    let mut check = |ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
        }
    };
    let opts = JobOptions {
        copies: Some(2),
        sides: Some("two-sided-long-edge".into()),
        ..Default::default()
    };
    let req = print_job_request("ipp://10.0.2.2:631/ipp/print", "t", "text/plain", b"hi\n", &opts, 7);
    let parsed = parse_message(&req);
    check(matches!(&parsed, Ok(m) if m.code == op::PRINT_JOB
        && m.request_id == 7 && m.data_len == 3
        && m.get_int("copies") == Some(2)));
    check(status_name(0x040A) == "client-error-document-format-not-supported");
    let http = build_http_request("10.0.2.2", 631, "/ipp/print", &req);
    check(http.starts_with(b"POST /ipp/print HTTP/1.1"));
    let mut resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    resp.extend_from_slice(format!("{:x}\r\n", req.len()).as_bytes());
    resp.extend_from_slice(&req);
    resp.extend_from_slice(b"\r\n0\r\n\r\n");
    check(matches!(parse_http_response(&resp), Ok((200, b)) if b == req));
    check(parse_message(&[1, 1, 0]).is_err());
    // Slice-D pen test: hostile chunk size must refuse,
    // never panic; Create-Job/Send-Document roundtrip.
    check(parse_http_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n",
    )
    .is_err());
    let create = create_job_request(
        "ipp://10.0.2.2:631/ipp/print", "doc", &JobOptions::default(), 3,
    );
    check(matches!(parse_message(&create), Ok(m) if m.code == op::CREATE_JOB));
    let send = send_document_request(
        "ipp://10.0.2.2:631/ipp/print", 42, "text/plain", true, b"hi", 4,
    );
    check(matches!(parse_message(&send), Ok(m) if m.code == op::SEND_DOCUMENT
        && m.job_id() == Some(42) && m.data_len == 2));
    (pass, fail)
}
