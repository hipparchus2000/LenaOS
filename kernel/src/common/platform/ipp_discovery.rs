// LENAOS-LINK: 69ed9857-081f-4e2d-beef-05f8d6c83370 component=ipp-discovery area=printing mirrored=no
//! IPP Everywhere discovery + negotiation + job polling
//! (1.1, LenaOS-only, mirrored=no; pure logic, host-tested in
//! `tests/services11_host_test.rs`, socket glue in
//! `platform/mod.rs`, design notes in
//! `docs/IPP-DISCOVERY.md`).
//!
//! Three bounded pieces on top of the IPP client core
//! (`ipp.rs`):
//!
//! 1. **mDNS/DNS-SD discovery** (RFC 6762/6763): PTR query
//!    for `_ipp._tcp.local` and `_ipps._tcp.local`, response
//!    parsing (PTR/SRV/TXT/A/AAAA, compression pointers),
//!    assembly into printer records, and a TTL cache with
//!    goodbye (TTL 0) handling. Every count, name, label and
//!    TXT entry is capped; malformed packets fail closed.
//! 2. **Printer-URI validation + capability negotiation**:
//!    strict `ipp://`/`ipps://` URI parsing (no userinfo,
//!    fragment, controls or dot-segments — a discovered URI
//!    must never become a header-injection shape), then
//!    Get-Printer-Attributes capabilities checked against the
//!    job the user asked for, with every substitution
//!    reported rather than silently applied.
//! 3. **Job polling state machine**: Get-Job-Attributes
//!    polling with bounded attempts, deadline and backoff;
//!    terminal job states are sticky.
//!
//! Honest limits: `_ipps` printers are discovered and listed,
//! but the IPP-over-TLS transport is not wired yet, so they
//! are refused at print time — never silently downgraded to
//! plain `ipp://`. Discovery is IPv4 mDNS only (AAAA records
//! are recorded, not used); there is no DNS-SD over unicast
//! DNS, no wide-area service discovery, and no continuous
//! browsing — discovery runs for a bounded window on demand.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::ipp::{op, AttrValue, JobOptions, Message};

// ============================ bounds ============================

/// Largest mDNS packet we will parse. Real responses are
/// normally one Ethernet frame; anything bigger is refused
/// whole rather than partially trusted.
pub const MAX_MDNS_PACKET: usize = 4096;
/// Records (answer + authority + additional) per packet.
pub const MAX_MDNS_RECORDS: usize = 128;
/// Questions echoed in a response.
pub const MAX_MDNS_QUESTIONS: usize = 16;
/// Printers held in the discovery cache.
pub const MAX_PRINTERS: usize = 16;
/// TXT key/value pairs kept per printer.
pub const MAX_TXT_ENTRIES: usize = 32;
/// Document formats kept from a TXT `pdl` list.
pub const MAX_TXT_FORMATS: usize = 16;
/// Values kept per capability attribute.
pub const MAX_CAP_VALUES: usize = 64;
/// Longest printer URI accepted.
pub const MAX_URI_LEN: usize = 1024;
/// Longest resource path (`rp`) accepted.
pub const MAX_PATH_LEN: usize = 512;
/// mDNS group + port (RFC 6762).
pub const MDNS_IPV4: [u8; 4] = [224, 0, 0, 251];
pub const MDNS_PORT: u16 = 5353;
/// Cache expiry cap: a printer claiming a week-long TTL is
/// re-asked within two hours anyway.
const MAX_TTL_S: u32 = 7200;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
/// Top bit of the qclass: "unicast response requested"
/// (RFC 6762 §5.4). Lets us hear replies addressed to our
/// ephemeral port even where multicast reception is filtered.
const QU_BIT: u16 = 0x8000;
/// Top bit of a record class: cache-flush (RFC 6762 §10.2).
const CACHE_FLUSH_BIT: u16 = 0x8000;

// ============================ service kind ============================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    /// `_ipp._tcp` — plain HTTP transport.
    Ipp,
    /// `_ipps._tcp` — TLS transport (discovered, not yet
    /// printable; see module limits).
    Ipps,
}

impl ServiceKind {
    pub const ALL: [ServiceKind; 2] = [ServiceKind::Ipp, ServiceKind::Ipps];
    pub fn service_name(&self) -> &'static str {
        match self {
            ServiceKind::Ipp => "_ipp._tcp.local",
            ServiceKind::Ipps => "_ipps._tcp.local",
        }
    }
    pub fn scheme(&self) -> &'static str {
        match self {
            ServiceKind::Ipp => "ipp",
            ServiceKind::Ipps => "ipps",
        }
    }
    pub fn needs_tls(&self) -> bool {
        matches!(self, ServiceKind::Ipps)
    }
    fn from_service_name(name: &str) -> Option<ServiceKind> {
        ServiceKind::ALL
            .iter()
            .copied()
            .find(|k| name.eq_ignore_ascii_case(k.service_name()))
    }
    /// PTR owner for this service, including DNS-SD subtype
    /// owners (`_universal._sub._ipp._tcp.local`, which IPP
    /// Everywhere printers advertise alongside the base type).
    fn from_ptr_owner(name: &str) -> Option<ServiceKind> {
        if let Some(kind) = ServiceKind::from_service_name(name) {
            return Some(kind);
        }
        let lower = name.to_ascii_lowercase();
        ServiceKind::ALL.iter().copied().find(|k| {
            lower.ends_with(&format!("._sub.{}", k.service_name()))
        })
    }
}

// ============================ printer URI ============================

/// A validated `ipp://` / `ipps://` printer URI. Constructed
/// only through [`PrinterUri::parse`], so every field is
/// already safe to put in an IPP `printer-uri` attribute, an
/// HTTP request line and a Host header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrinterUri {
    pub service: ServiceKind,
    /// Hostname (lowercased), IPv4 literal, or IPv6 literal
    /// without brackets.
    pub host: String,
    pub port: u16,
    /// Resource path, always starting with `/`.
    pub path: String,
}

impl PrinterUri {
    pub fn parse(uri: &str) -> Result<PrinterUri, &'static str> {
        if uri.is_empty() || uri.len() > MAX_URI_LEN {
            return Err("ipp-uri: empty or too long");
        }
        if uri.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\') {
            return Err("ipp-uri: control/space/backslash");
        }
        let (scheme, rest) = uri.split_once("://").ok_or("ipp-uri: no scheme")?;
        let service = if scheme.eq_ignore_ascii_case("ipp") {
            ServiceKind::Ipp
        } else if scheme.eq_ignore_ascii_case("ipps") {
            ServiceKind::Ipps
        } else {
            return Err("ipp-uri: scheme is not ipp/ipps");
        };
        if rest.contains('#') || rest.contains('?') {
            return Err("ipp-uri: fragment/query not accepted");
        }
        let (authority, raw_path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("ipp-uri: empty host or userinfo");
        }
        let (host, port) = parse_authority(authority)?;
        let path = validate_resource_path(raw_path)?;
        Ok(PrinterUri { service, host, port, path })
    }

    pub fn canonical(&self) -> String {
        if self.host.contains(':') {
            format!("{}://[{}]:{}{}", self.service.scheme(), self.host, self.port, self.path)
        } else {
            format!("{}://{}:{}{}", self.service.scheme(), self.host, self.port, self.path)
        }
    }

    /// The host as an IPv4 endpoint, when it is a literal.
    pub fn ipv4(&self) -> Option<[u8; 4]> {
        parse_ipv4_strict(&self.host)
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16), &'static str> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or("ipp-uri: unclosed IPv6 bracket")?;
        let port = match tail {
            "" => super::ipp::IPP_PORT,
            _ => parse_port(tail.strip_prefix(':').ok_or("ipp-uri: junk after IPv6 host")?)?,
        };
        if !valid_ipv6(host) {
            return Err("ipp-uri: bad IPv6 host");
        }
        (host.to_ascii_lowercase(), port)
    } else {
        // A bare colon can only be the port separator; more
        // than one means an unbracketed IPv6 literal.
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, parse_port(p)?),
            Some(_) => return Err("ipp-uri: IPv6 host needs brackets"),
            None => (authority, super::ipp::IPP_PORT),
        };
        (validate_hostname(host)?, port)
    };
    Ok((host, port))
}

fn parse_port(s: &str) -> Result<u16, &'static str> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("ipp-uri: bad port");
    }
    // No leading zeros: "0631" is a parser-differential shape.
    if s.len() > 1 && s.starts_with('0') {
        return Err("ipp-uri: port has leading zero");
    }
    let port: u32 = s.parse().map_err(|_| "ipp-uri: bad port")?;
    if port == 0 || port > 65535 {
        return Err("ipp-uri: port out of range");
    }
    Ok(port as u16)
}

/// Strict dotted-quad: four decimal octets, no leading zeros
/// (octal ambiguity), and not an address a printer endpoint
/// can never be (unspecified, multicast, broadcast).
pub fn parse_ipv4_strict(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for slot in out.iter_mut() {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    if out == [0, 0, 0, 0] || out[0] >= 224 {
        return None; // unspecified / multicast / broadcast
    }
    Some(out)
}

fn validate_hostname(host: &str) -> Result<String, &'static str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return Err("ipp-uri: bad host length");
    }
    if let Some(ip) = parse_ipv4_strict(host) {
        return Ok(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
    }
    // All-numeric dotted forms that are not a strict IPv4
    // literal (999.1.1.1, 1.2.3, 010.0.0.1) are refused, not
    // reinterpreted as hostnames some other parser resolves
    // differently.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err("ipp-uri: malformed IPv4 host");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("ipp-uri: bad host label");
        }
        let bytes = label.as_bytes();
        let edge_ok = |b: u8| b.is_ascii_alphanumeric();
        if !edge_ok(bytes[0]) || !edge_ok(bytes[bytes.len() - 1]) {
            return Err("ipp-uri: host label starts/ends badly");
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err("ipp-uri: bad host character");
        }
    }
    Ok(host.to_ascii_lowercase())
}

/// Syntactic IPv6 check: hex groups, at most one `::`, an
/// optional strict-IPv4 tail, no zone id. The transport is
/// IPv4-only today; this exists so a discovered IPv6 URI is
/// validated and reported honestly instead of mangled.
fn valid_ipv6(s: &str) -> bool {
    if s.is_empty() || s.len() > 45 || s.contains('%') {
        return false;
    }
    let (head, tail, compressed) = match s.split_once("::") {
        Some((h, t)) => {
            if t.contains("::") {
                return false;
            }
            (h, t, true)
        }
        None => (s, "", false),
    };
    let mut groups = 0usize;
    for part in [head, tail] {
        if part.is_empty() {
            continue;
        }
        for group in part.split(':') {
            if group.contains('.') {
                // Embedded IPv4 counts as two groups and must
                // be the final component.
                if parse_ipv4_strict(group).is_none() {
                    return false;
                }
                groups += 2;
            } else {
                if group.is_empty()
                    || group.len() > 4
                    || !group.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return false;
                }
                groups += 1;
            }
        }
    }
    if compressed {
        groups < 8
    } else {
        groups == 8
    }
}

/// Validate a resource path from a URI or a TXT `rp` value.
/// `rp` arrives without a leading slash (`ipp/print`); a URI
/// path arrives with one. Empty means the IPP Everywhere
/// default queue. Dot-segments, encoded separators and
/// anything that could break an HTTP request line are
/// refused, never normalised away.
pub fn validate_resource_path(raw: &str) -> Result<String, &'static str> {
    let path = raw.strip_prefix('/').unwrap_or(raw);
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Ok("/ipp/print".to_string());
    }
    if path.len() > MAX_PATH_LEN {
        return Err("ipp-uri: path too long");
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("ipp-uri: empty or dot path segment");
        }
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hex = bytes.get(i + 1..i + 3).ok_or("ipp-uri: truncated % escape")?;
            if !hex.iter().all(|c| c.is_ascii_hexdigit()) {
                return Err("ipp-uri: bad % escape");
            }
            let value = u8::from_str_radix(
                core::str::from_utf8(hex).map_err(|_| "ipp-uri: bad % escape")?,
                16,
            )
            .map_err(|_| "ipp-uri: bad % escape")?;
            // Encoded controls, separators and dots are how a
            // path smuggles a different path past validation.
            if value < 0x21 || value == 0x7f || matches!(value, b'/' | b'\\' | b'.' | b'%' | b'?' | b'#') {
                return Err("ipp-uri: encoded separator/control in path");
            }
            i += 3;
            continue;
        }
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b'!' | b'$' | b'&' | b'\''
                | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@');
        if !ok {
            return Err("ipp-uri: bad path character");
        }
        i += 1;
    }
    Ok(format!("/{}", path))
}

// ============================ DNS wire ============================

fn encode_dns_name(out: &mut Vec<u8>, name: &str) -> Result<(), &'static str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err("mdns: bad name length");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.bytes().any(|b| b.is_ascii_control()) {
            return Err("mdns: bad label");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// PTR query for both printer services, unicast-response bit
/// set. ID 0 and no recursion-desired, per RFC 6762.
pub fn build_mdns_query() -> Vec<u8> {
    build_query(&[
        (ServiceKind::Ipp.service_name(), TYPE_PTR),
        (ServiceKind::Ipps.service_name(), TYPE_PTR),
    ])
    .unwrap_or_default()
}

/// Follow-up SRV+TXT query for one service instance whose
/// PTR arrived without the records needed to use it.
pub fn build_instance_query(instance: &str) -> Result<Vec<u8>, &'static str> {
    build_query(&[(instance, TYPE_SRV), (instance, TYPE_TXT)])
}

fn build_query(questions: &[(&str, u16)]) -> Result<Vec<u8>, &'static str> {
    if questions.is_empty() || questions.len() > MAX_MDNS_QUESTIONS {
        return Err("mdns: bad question count");
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0]); // ID: 0 for mDNS
    out.extend_from_slice(&[0, 0]); // flags: standard query
    out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts
    for (name, qtype) in questions {
        encode_dns_name(&mut out, name)?;
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&(CLASS_IN | QU_BIT).to_be_bytes());
    }
    Ok(out)
}

/// Bounded name decode with compression. Pointers must go
/// strictly backwards (a forward/self pointer is a loop
/// shape), jumps and total length are capped, reserved
/// label types are refused. Returns (name, next_offset);
/// `next_offset` is where the record continues, i.e. after
/// the first pointer if one was followed.
fn decode_dns_name(data: &[u8], offset: usize) -> Result<(String, usize), &'static str> {
    let mut name = String::new();
    let mut pos = offset;
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let len = *data.get(pos).ok_or("mdns: truncated name")? as usize;
        if len == 0 {
            return Ok((name, next.unwrap_or(pos + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let b2 = *data.get(pos + 1).ok_or("mdns: truncated pointer")? as usize;
            let target = ((len & 0x3F) << 8) | b2;
            if target >= pos {
                return Err("mdns: compression pointer not backwards");
            }
            jumps += 1;
            if jumps > 16 {
                return Err("mdns: too many compression jumps");
            }
            if next.is_none() {
                next = Some(pos + 2);
            }
            pos = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err("mdns: reserved label type");
        }
        let start = pos + 1;
        let end = start.checked_add(len).ok_or("mdns: name overflow")?;
        let label = data.get(start..end).ok_or("mdns: truncated label")?;
        let label = core::str::from_utf8(label).map_err(|_| "mdns: label not UTF-8")?;
        if label.chars().any(|c| c.is_control()) {
            return Err("mdns: control in label");
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        if name.len() > 255 {
            return Err("mdns: name too long");
        }
        pos = end;
    }
}

/// TXT rdata: length-prefixed `key=value` strings (RFC 6763
/// §6). Keys are case-insensitive and stored lowercased; the
/// first occurrence of a key wins; a bare key means boolean
/// true. Control characters anywhere refuse the record.
pub fn parse_txt_rdata(rdata: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        let entry = rdata.get(pos..pos + len).ok_or("mdns: truncated TXT entry")?;
        pos += len;
        if entry.is_empty() {
            continue; // padding / the empty-TXT marker
        }
        let entry = core::str::from_utf8(entry).map_err(|_| "mdns: TXT not UTF-8")?;
        if entry.chars().any(|c| c.is_control()) {
            return Err("mdns: control in TXT");
        }
        let (key, value) = match entry.split_once('=') {
            Some((k, v)) => (k, v),
            None => (entry, ""),
        };
        if key.is_empty()
            || key.len() > 32
            || !key.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'=')
        {
            return Err("mdns: bad TXT key");
        }
        let key = key.to_ascii_lowercase();
        if out.iter().any(|(k, _)| *k == key) {
            continue;
        }
        if out.len() >= MAX_TXT_ENTRIES {
            return Err("mdns: too many TXT entries");
        }
        out.push((key, value.to_string()));
    }
    Ok(out)
}

pub fn txt_get<'a>(txt: &'a [(String, String)], key: &str) -> Option<&'a str> {
    txt.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

// ============================ discovery records ============================

#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveredPrinter {
    /// Instance display name (`Office Laser`), sanitised.
    pub instance: String,
    pub service: ServiceKind,
    /// SRV target hostname.
    pub host_name: String,
    pub ipv4: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
    pub port: u16,
    /// Validated URI; host is the A-record address when one
    /// was supplied, else the SRV hostname.
    pub uri: PrinterUri,
    /// TXT `ty` model string, when present.
    pub model: Option<String>,
    /// TXT `pdl` document formats (lowercased).
    pub formats: Vec<String>,
    pub txt: Vec<(String, String)>,
    pub ttl_s: u32,
    pub last_seen_ms: u64,
    pub expires_at_ms: u64,
}

impl DiscoveredPrinter {
    pub fn describe(&self) -> String {
        let mut line = format!(
            "{} [{}] {}",
            super::ipp::sanitize_text(&self.instance),
            self.service.service_name(),
            self.uri.canonical()
        );
        if let Some(model) = &self.model {
            line.push_str(&format!(" ({})", super::ipp::sanitize_text(model)));
        }
        if !self.formats.is_empty() {
            line.push_str(&format!(" formats: {}", self.formats.join(",")));
        }
        if self.service.needs_tls() {
            line.push_str(" (TLS transport not yet wired; will not downgrade)");
        } else if self.ipv4.is_none() {
            line.push_str(" (no A record; hostname may not resolve)");
        }
        line
    }
}

/// What one response packet told us.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedDiscovery {
    pub printers: Vec<DiscoveredPrinter>,
    /// (instance, service) pairs withdrawn with TTL 0.
    pub goodbyes: Vec<(String, ServiceKind)>,
    /// Instances seen via PTR without usable SRV/TXT yet;
    /// the caller may send [`build_instance_query`] for them.
    pub incomplete: Vec<String>,
}

struct RawRecord {
    name: String,
    rtype: u16,
    ttl: u32,
    rdata_start: usize,
    rdata_len: usize,
}

/// Parse one mDNS response packet. Fails closed: any
/// structural malformation refuses the whole packet rather
/// than trusting the records that happened to parse.
pub fn parse_mdns_response(data: &[u8], now_ms: u64) -> Result<ParsedDiscovery, &'static str> {
    if data.len() < 12 || data.len() > MAX_MDNS_PACKET {
        return Err("mdns: packet size out of bounds");
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 {
        return Err("mdns: not a response");
    }
    if flags & 0x7800 != 0 {
        return Err("mdns: nonzero opcode");
    }
    if flags & 0x000F != 0 {
        return Err("mdns: error rcode");
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let ns = u16::from_be_bytes([data[8], data[9]]) as usize;
    let ar = u16::from_be_bytes([data[10], data[11]]) as usize;
    if qd > MAX_MDNS_QUESTIONS || an + ns + ar > MAX_MDNS_RECORDS {
        return Err("mdns: too many questions/records");
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, next) = decode_dns_name(data, pos)?;
        pos = next.checked_add(4).ok_or("mdns: truncated question")?;
        if pos > data.len() {
            return Err("mdns: truncated question");
        }
    }
    let mut records: Vec<RawRecord> = Vec::new();
    for _ in 0..(an + ns + ar) {
        let (name, next) = decode_dns_name(data, pos)?;
        pos = next;
        let fixed = data.get(pos..pos + 10).ok_or("mdns: truncated record")?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]) & !CACHE_FLUSH_BIT;
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        pos += 10;
        if pos.checked_add(rdlen).map_or(true, |end| end > data.len()) {
            return Err("mdns: truncated rdata");
        }
        if class == CLASS_IN {
            records.push(RawRecord { name, rtype, ttl, rdata_start: pos, rdata_len: rdlen });
        }
        pos += rdlen;
    }
    assemble(data, &records, now_ms)
}

fn assemble(
    data: &[u8],
    records: &[RawRecord],
    now_ms: u64,
) -> Result<ParsedDiscovery, &'static str> {
    let mut out = ParsedDiscovery::default();
    // PTR records for the two printer services name the
    // instances; everything else is looked up by owner name.
    for ptr in records.iter().filter(|r| r.rtype == TYPE_PTR) {
        let Some(service) = ServiceKind::from_ptr_owner(&ptr.name) else {
            continue;
        };
        let (instance_full, _) = decode_dns_name(data, ptr.rdata_start)?;
        // Instance names hang under the base service even
        // when the PTR owner is a subtype; accept either
        // suffix, preferring the owner actually used.
        let owner_suffix = format!(".{}", ptr.name);
        let base_suffix = format!(".{}", service.service_name());
        let Some(instance) = strip_suffix_ci(&instance_full, &owner_suffix)
            .or_else(|| strip_suffix_ci(&instance_full, &base_suffix))
        else {
            continue; // PTR target is not under this service
        };
        if instance.is_empty() || instance.len() > 128 {
            continue;
        }
        if ptr.ttl == 0 {
            out.goodbyes.push((instance.to_string(), service));
            continue;
        }
        match build_printer(data, records, instance, &instance_full, service, ptr.ttl, now_ms)? {
            Some(printer) => {
                if !out
                    .printers
                    .iter()
                    .any(|p| p.service == service && p.instance.eq_ignore_ascii_case(instance))
                {
                    out.printers.push(printer);
                }
            }
            None => {
                if !out.incomplete.iter().any(|i| i.eq_ignore_ascii_case(&instance_full)) {
                    out.incomplete.push(instance_full);
                }
            }
        }
    }
    // A TTL-0 SRV/TXT for an instance we otherwise assembled
    // is a withdrawal, not a printer: drop and report it.
    let withdrawn: Vec<(String, ServiceKind)> = records
        .iter()
        .filter(|r| r.ttl == 0 && (r.rtype == TYPE_SRV || r.rtype == TYPE_TXT))
        .filter_map(|r| {
            ServiceKind::ALL.iter().copied().find_map(|service| {
                let suffix = format!(".{}", service.service_name());
                strip_suffix_ci(&r.name, &suffix).map(|i| (i.to_string(), service))
            })
        })
        .collect();
    for (instance, service) in withdrawn {
        out.printers
            .retain(|p| !(p.service == service && p.instance.eq_ignore_ascii_case(&instance)));
        if !out
            .goodbyes
            .iter()
            .any(|(i, s)| *s == service && i.eq_ignore_ascii_case(&instance))
        {
            out.goodbyes.push((instance, service));
        }
    }
    Ok(out)
}

fn strip_suffix_ci<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    // get() slicing: a hostile multibyte name must not panic
    // on a non-char-boundary cut.
    if name.len() <= suffix.len() {
        return None;
    }
    let cut = name.len() - suffix.len();
    match (name.get(..cut), name.get(cut..)) {
        (Some(head), Some(tail)) if tail.eq_ignore_ascii_case(suffix) => Some(head),
        _ => None,
    }
}

/// Assemble one printer from its SRV/TXT/A/AAAA records.
/// `Ok(None)` = not enough records yet (incomplete);
/// `Err` = a record we rely on is malformed.
fn build_printer(
    data: &[u8],
    records: &[RawRecord],
    instance: &str,
    instance_full: &str,
    service: ServiceKind,
    ptr_ttl: u32,
    now_ms: u64,
) -> Result<Option<DiscoveredPrinter>, &'static str> {
    // SRV: lowest priority, then highest weight, then first.
    let mut srv: Option<(u16, u16, u16, String, u32)> = None;
    for r in records
        .iter()
        .filter(|r| r.rtype == TYPE_SRV && r.name.eq_ignore_ascii_case(instance_full))
    {
        if r.rdata_len < 7 {
            return Err("mdns: short SRV rdata");
        }
        let d = &data[r.rdata_start..r.rdata_start + r.rdata_len];
        let priority = u16::from_be_bytes([d[0], d[1]]);
        let weight = u16::from_be_bytes([d[2], d[3]]);
        let port = u16::from_be_bytes([d[4], d[5]]);
        let (target, _) = decode_dns_name(data, r.rdata_start + 6)?;
        let better = match &srv {
            None => true,
            Some((p, w, _, _, _)) => priority < *p || (priority == *p && weight > *w),
        };
        if better {
            srv = Some((priority, weight, port, target, r.ttl));
        }
    }
    let Some((_, _, port, host_name, srv_ttl)) = srv else {
        return Ok(None);
    };
    if port == 0 || host_name.is_empty() {
        return Ok(None);
    }
    // TXT is required by IPP Everywhere (rp/pdl live there);
    // without it the instance is incomplete, not guessed.
    let mut txt: Option<(Vec<(String, String)>, u32)> = None;
    for r in records
        .iter()
        .filter(|r| r.rtype == TYPE_TXT && r.name.eq_ignore_ascii_case(instance_full))
    {
        let parsed = parse_txt_rdata(&data[r.rdata_start..r.rdata_start + r.rdata_len])?;
        if txt.is_none() {
            txt = Some((parsed, r.ttl));
        }
    }
    let Some((txt, txt_ttl)) = txt else {
        return Ok(None);
    };
    // Addresses for the SRV target. A records that are not
    // usable endpoints are ignored, never trusted.
    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut addr_ttl = u32::MAX;
    for r in records.iter().filter(|r| r.name.eq_ignore_ascii_case(&host_name)) {
        match r.rtype {
            TYPE_A if r.rdata_len == 4 && ipv4.is_none() => {
                let d = &data[r.rdata_start..r.rdata_start + 4];
                let candidate = [d[0], d[1], d[2], d[3]];
                if candidate != [0, 0, 0, 0] && candidate[0] < 224 {
                    ipv4 = Some(candidate);
                    addr_ttl = addr_ttl.min(r.ttl);
                }
            }
            TYPE_AAAA if r.rdata_len == 16 && ipv6.is_none() => {
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&data[r.rdata_start..r.rdata_start + 16]);
                ipv6 = Some(addr);
                addr_ttl = addr_ttl.min(r.ttl);
            }
            _ => {}
        }
    }
    // Resource path: TXT rp, validated. A hostile rp refuses
    // the printer outright rather than falling back to a
    // default queue the advertiser did not name.
    let path = match txt_get(&txt, "rp") {
        Some(rp) => validate_resource_path(rp)?,
        None => "/ipp/print".to_string(),
    };
    let host_for_uri = match ipv4 {
        Some(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
        None => host_name.clone(),
    };
    let uri = PrinterUri::parse(&format!(
        "{}://{}:{}{}",
        service.scheme(),
        host_for_uri,
        port,
        path
    ))?;
    let formats = txt_get(&txt, "pdl")
        .map(|pdl| {
            pdl.split(',')
                .map(|f| f.trim().to_ascii_lowercase())
                .filter(|f| valid_mime(f))
                .take(MAX_TXT_FORMATS)
                .collect()
        })
        .unwrap_or_default();
    let model = txt_get(&txt, "ty")
        .map(|ty| super::ipp::sanitize_text(ty).chars().take(128).collect::<String>())
        .filter(|ty| !ty.is_empty());
    let ttl_s = ptr_ttl.min(srv_ttl).min(txt_ttl).min(addr_ttl).min(MAX_TTL_S);
    if ttl_s == 0 {
        return Ok(None); // withdrawal handled by the caller
    }
    Ok(Some(DiscoveredPrinter {
        instance: super::ipp::sanitize_text(instance),
        service,
        host_name,
        ipv4,
        ipv6,
        port,
        uri,
        model,
        formats,
        txt,
        ttl_s,
        last_seen_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(ttl_s as u64 * 1000),
    }))
}

fn valid_mime(s: &str) -> bool {
    let Some((top, sub)) = s.split_once('/') else {
        return false;
    };
    !top.is_empty()
        && !sub.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'-' | b'.' | b'+' | b'_' | b'!')
        })
}

// ============================ discovery cache ============================

#[derive(Clone, Debug, Default)]
pub struct DiscoveryCache {
    printers: Vec<DiscoveredPrinter>,
    /// New printers refused because the cache was full.
    pub dropped_full: u32,
}

impl DiscoveryCache {
    pub const fn new() -> DiscoveryCache {
        DiscoveryCache { printers: Vec::new(), dropped_full: 0 }
    }

    /// Ingest one parsed packet. Returns how many printers
    /// were added or refreshed.
    pub fn ingest(&mut self, parsed: ParsedDiscovery, now_ms: u64) -> usize {
        self.prune(now_ms);
        for (instance, service) in &parsed.goodbyes {
            self.printers.retain(|p| {
                !(p.service == *service && p.instance.eq_ignore_ascii_case(instance))
            });
        }
        let mut updated = 0;
        for printer in parsed.printers {
            if let Some(existing) = self.printers.iter_mut().find(|p| {
                p.service == printer.service
                    && p.instance.eq_ignore_ascii_case(&printer.instance)
            }) {
                *existing = printer;
                updated += 1;
            } else if self.printers.len() < MAX_PRINTERS {
                self.printers.push(printer);
                updated += 1;
            } else {
                self.dropped_full = self.dropped_full.saturating_add(1);
            }
        }
        updated
    }

    pub fn ingest_packet(&mut self, data: &[u8], now_ms: u64) -> Result<ParsedDiscovery, &'static str> {
        let parsed = parse_mdns_response(data, now_ms)?;
        let report = parsed.clone();
        self.ingest(parsed, now_ms);
        Ok(report)
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.printers.retain(|p| p.expires_at_ms > now_ms);
    }

    /// Live printers, plain IPP before IPPS, then by name —
    /// the order a picker should offer them in.
    pub fn list(&mut self, now_ms: u64) -> Vec<DiscoveredPrinter> {
        self.prune(now_ms);
        let mut out = self.printers.clone();
        out.sort_by(|a, b| {
            a.service
                .needs_tls()
                .cmp(&b.service.needs_tls())
                .then_with(|| a.instance.to_ascii_lowercase().cmp(&b.instance.to_ascii_lowercase()))
        });
        out
    }

    pub fn len(&self) -> usize {
        self.printers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.printers.is_empty()
    }
}

// ============================ capabilities ============================

/// The Get-Printer-Attributes subset negotiation needs.
/// Missing attributes stay `None`/empty = "printer did not
/// say", which negotiation treats differently from "printer
/// said no".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PrinterCapabilities {
    pub name: Option<String>,
    pub state: Option<i32>, // 3 idle, 4 processing, 5 stopped
    pub state_reasons: Vec<String>,
    pub accepting_jobs: Option<bool>,
    pub formats: Vec<String>,
    pub media_supported: Vec<String>,
    pub sides_supported: Vec<String>,
    pub color_modes: Vec<String>,
    pub operations_supported: Vec<i32>,
    pub versions_supported: Vec<String>,
    pub copies_range: Option<(i32, i32)>,
    pub orientation_supported: Vec<i32>,
    pub quality_supported: Vec<i32>,
    pub resolutions: Vec<(i32, i32, u8)>,
    pub queued_job_count: Option<i32>,
}

fn cap_texts(msg: &Message, name: &str) -> Vec<String> {
    let Some(attr) = msg.get(name) else {
        return Vec::new();
    };
    attr.values
        .iter()
        .take(MAX_CAP_VALUES)
        .filter_map(|v| match v {
            AttrValue::Text(s)
            | AttrValue::Name(s)
            | AttrValue::Keyword(s)
            | AttrValue::Uri(s)
            | AttrValue::Mime(s) => Some(super::ipp::sanitize_text(s)),
            _ => None,
        })
        .collect()
}

fn cap_ints(msg: &Message, name: &str) -> Vec<i32> {
    let Some(attr) = msg.get(name) else {
        return Vec::new();
    };
    attr.values
        .iter()
        .take(MAX_CAP_VALUES)
        .filter_map(|v| match v {
            AttrValue::Integer(i) | AttrValue::Enum(i) => Some(*i),
            _ => None,
        })
        .collect()
}

impl PrinterCapabilities {
    pub fn from_message(msg: &Message) -> PrinterCapabilities {
        let copies_range = msg.get("copies-supported").and_then(|a| {
            a.values.iter().find_map(|v| match v {
                AttrValue::Range(lo, hi) if *lo >= 1 && hi >= lo => Some((*lo, *hi)),
                _ => None,
            })
        });
        let resolutions = msg
            .get("printer-resolution-supported")
            .map(|a| {
                a.values
                    .iter()
                    .take(MAX_CAP_VALUES)
                    .filter_map(|v| match v {
                        AttrValue::Resolution(x, y, u) => Some((*x, *y, *u)),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        PrinterCapabilities {
            name: msg.get_text("printer-name"),
            state: msg.get_int("printer-state"),
            state_reasons: cap_texts(msg, "printer-state-reasons"),
            accepting_jobs: msg.get("printer-is-accepting-jobs").and_then(|a| {
                a.values.iter().find_map(|v| match v {
                    AttrValue::Boolean(b) => Some(*b),
                    _ => None,
                })
            }),
            formats: cap_texts(msg, "document-format-supported")
                .iter()
                .map(|f| f.to_ascii_lowercase())
                .collect(),
            media_supported: cap_texts(msg, "media-supported"),
            sides_supported: cap_texts(msg, "sides-supported"),
            color_modes: cap_texts(msg, "print-color-mode-supported"),
            operations_supported: cap_ints(msg, "operations-supported"),
            versions_supported: cap_texts(msg, "ipp-versions-supported"),
            copies_range,
            orientation_supported: cap_ints(msg, "orientation-requested-supported"),
            quality_supported: cap_ints(msg, "print-quality-supported"),
            resolutions,
            queued_job_count: msg.get_int("queued-job-count"),
        }
    }

    /// Attribute names to ask for in Get-Printer-Attributes.
    pub fn requested_attributes() -> &'static [&'static str] {
        &[
            "printer-name",
            "printer-state",
            "printer-state-reasons",
            "printer-is-accepting-jobs",
            "document-format-supported",
            "media-supported",
            "sides-supported",
            "print-color-mode-supported",
            "operations-supported",
            "ipp-versions-supported",
            "copies-supported",
            "orientation-requested-supported",
            "print-quality-supported",
            "printer-resolution-supported",
            "printer-resolution-default",
            "queued-job-count",
        ]
    }
}

#[derive(Clone, Debug)]
pub struct NegotiationRequest {
    /// Document formats we can supply, best first.
    pub format_preferences: Vec<String>,
    pub options: JobOptions,
    /// Two-sided output is a requirement, not a preference.
    pub require_duplex: bool,
    /// Colour output is a requirement, not a preference.
    pub require_color: bool,
    /// The named media is a requirement, not a preference.
    pub require_media: bool,
}

#[derive(Clone, Debug)]
pub struct NegotiatedJob {
    pub format: String,
    pub options: JobOptions,
    /// Every substitution/clamp applied, in plain words.
    pub notes: Vec<String>,
}

/// Check a job against reported capabilities. Unsupported
/// preferences are dropped with a note; unsupported
/// requirements, a stopped/non-accepting printer, no common
/// document format, or no Print-Job operation are errors.
/// Unknown capabilities (attribute absent) never block.
pub fn negotiate(
    caps: &PrinterCapabilities,
    req: &NegotiationRequest,
) -> Result<NegotiatedJob, String> {
    let mut notes: Vec<String> = Vec::new();
    if caps.accepting_jobs == Some(false) {
        return Err("printer is not accepting jobs".to_string());
    }
    if caps.state == Some(5) {
        let reasons = if caps.state_reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", caps.state_reasons.join(", "))
        };
        return Err(format!("printer is stopped{}", reasons));
    }
    if caps.state == Some(4) {
        notes.push("printer is busy; job will queue".to_string());
    }
    if !caps.operations_supported.is_empty()
        && !caps.operations_supported.contains(&(op::PRINT_JOB as i32))
    {
        return Err("printer does not support Print-Job".to_string());
    }
    if !caps.versions_supported.is_empty() {
        let known = ["1.1", "2.0", "2.1", "2.2"];
        if !caps.versions_supported.iter().any(|v| known.contains(&v.as_str())) {
            return Err(format!(
                "no common IPP version (printer offers {})",
                caps.versions_supported.join(", ")
            ));
        }
        if !caps.versions_supported.iter().any(|v| v == "1.1") {
            notes.push("printer lists no IPP 1.1; sending 1.1 anyway".to_string());
        }
    }
    if req.format_preferences.is_empty() {
        return Err("no document format to offer".to_string());
    }
    let format = if caps.formats.is_empty() {
        notes.push(format!(
            "printer did not report formats; trying {}",
            req.format_preferences[0]
        ));
        req.format_preferences[0].to_ascii_lowercase()
    } else {
        match req
            .format_preferences
            .iter()
            .map(|f| f.to_ascii_lowercase())
            .find(|f| caps.formats.contains(f))
        {
            Some(f) => f,
            None => {
                return Err(format!(
                    "no common document format (printer takes {})",
                    caps.formats.join(", ")
                ))
            }
        }
    };

    let mut options = req.options.clone();
    if let Some((lo, hi)) = caps.copies_range {
        if let Some(copies) = options.copies {
            let clamped = copies.clamp(lo, hi);
            if clamped != copies {
                notes.push(format!("copies {} clamped to {} (printer range {}-{})", copies, clamped, lo, hi));
                options.copies = Some(clamped);
            }
        }
    }
    let check_keyword = |desired: &mut Option<String>,
                         supported: &[String],
                         label: &str,
                         required: bool,
                         notes: &mut Vec<String>|
     -> Result<(), String> {
        if let Some(want) = desired.clone() {
            if !supported.is_empty() && !supported.iter().any(|s| s.eq_ignore_ascii_case(&want)) {
                if required {
                    return Err(format!(
                        "{} {} not supported (printer offers {})",
                        label,
                        want,
                        supported.join(", ")
                    ));
                }
                notes.push(format!("{} {} not supported; using printer default", label, want));
                *desired = None;
            }
        }
        Ok(())
    };
    let duplex_wanted = options
        .sides
        .as_deref()
        .map_or(false, |s| s.starts_with("two-sided"));
    check_keyword(
        &mut options.sides,
        &caps.sides_supported,
        "sides",
        req.require_duplex && duplex_wanted,
        &mut notes,
    )?;
    check_keyword(
        &mut options.media,
        &caps.media_supported,
        "media",
        req.require_media,
        &mut notes,
    )?;
    // Colour: falling back to monochrome is a substitution
    // the user should see; the reverse never happens.
    if let Some(mode) = options.color_mode.clone() {
        if !caps.color_modes.is_empty()
            && !caps.color_modes.iter().any(|m| m.eq_ignore_ascii_case(&mode))
        {
            if mode.eq_ignore_ascii_case("color")
                && caps.color_modes.iter().any(|m| m.eq_ignore_ascii_case("monochrome"))
            {
                if req.require_color {
                    return Err("colour not supported (printer is monochrome)".to_string());
                }
                notes.push("colour not supported; printing monochrome".to_string());
                options.color_mode = Some("monochrome".to_string());
            } else if req.require_color && mode.eq_ignore_ascii_case("color") {
                return Err(format!(
                    "colour mode {} not supported (printer offers {})",
                    mode,
                    caps.color_modes.join(", ")
                ));
            } else {
                notes.push(format!("colour mode {} not supported; using printer default", mode));
                options.color_mode = None;
            }
        }
    }
    if let Some(orientation) = options.orientation {
        if !caps.orientation_supported.is_empty()
            && !caps.orientation_supported.contains(&orientation)
        {
            notes.push(format!(
                "orientation {} not supported; using printer default",
                orientation
            ));
            options.orientation = None;
        }
    }
    if let Some(quality) = options.quality {
        if !caps.quality_supported.is_empty() && !caps.quality_supported.contains(&quality) {
            notes.push(format!(
                "print quality {} not supported; using printer default",
                quality
            ));
            options.quality = None;
        }
    }
    if let Some((lo, hi)) = options.page_ranges {
        if lo < 1 || hi < lo {
            return Err(format!("bad page range {}-{}", lo, hi));
        }
    }
    Ok(NegotiatedJob { format, options, notes })
}

// ============================ job polling ============================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    Pending,
    PendingHeld,
    Processing,
    ProcessingStopped,
    Canceled,
    Aborted,
    Completed,
    Unknown(i32),
}

impl JobState {
    pub fn from_enum(value: i32) -> JobState {
        match value {
            3 => JobState::Pending,
            4 => JobState::PendingHeld,
            5 => JobState::Processing,
            6 => JobState::ProcessingStopped,
            7 => JobState::Canceled,
            8 => JobState::Aborted,
            9 => JobState::Completed,
            other => JobState::Unknown(other),
        }
    }
    pub fn is_terminal(&self) -> bool {
        matches!(self, JobState::Canceled | JobState::Aborted | JobState::Completed)
    }
    pub fn name(&self) -> &'static str {
        match self {
            JobState::Pending => "pending",
            JobState::PendingHeld => "pending-held",
            JobState::Processing => "processing",
            JobState::ProcessingStopped => "processing-stopped",
            JobState::Canceled => "canceled",
            JobState::Aborted => "aborted",
            JobState::Completed => "completed",
            JobState::Unknown(_) => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollAction {
    /// Send Get-Job-Attributes now.
    PollNow,
    /// Sleep this many ms, then ask again.
    Wait(u64),
    /// Terminal job state reached.
    Finished(JobState),
    /// Deadline or attempt cap reached without a terminal
    /// state. The job may still print; we stopped watching.
    TimedOut,
    /// Polling itself failed (repeated errors / job gone).
    Failed(String),
}

pub const POLL_MIN_INTERVAL_MS: u64 = 250;
pub const POLL_MAX_INTERVAL_MS: u64 = 15_000;
pub const POLL_MAX_ATTEMPTS: u32 = 240;
pub const POLL_MAX_TIMEOUT_MS: u64 = 600_000;
const POLL_MAX_CONSECUTIVE_ERRORS: u32 = 3;

/// Bounded Get-Job-Attributes polling. Pure state machine:
/// the caller owns sockets and sleeping, this owns when to
/// poll, backoff, and what the answers mean.
#[derive(Clone, Debug)]
pub struct JobPoller {
    pub job_id: i32,
    pub state: Option<JobState>,
    pub state_reasons: Vec<String>,
    pub impressions_completed: Option<i32>,
    pub attempts: u32,
    pub consecutive_errors: u32,
    interval_ms: u64,
    next_poll_at_ms: u64,
    deadline_ms: u64,
    terminal: Option<PollAction>,
}

impl JobPoller {
    pub fn new(job_id: i32, now_ms: u64, timeout_ms: u64, initial_interval_ms: u64) -> JobPoller {
        let timeout = timeout_ms.clamp(1_000, POLL_MAX_TIMEOUT_MS);
        JobPoller {
            job_id,
            state: None,
            state_reasons: Vec::new(),
            impressions_completed: None,
            attempts: 0,
            consecutive_errors: 0,
            interval_ms: initial_interval_ms.clamp(POLL_MIN_INTERVAL_MS, 5_000),
            next_poll_at_ms: now_ms,
            deadline_ms: now_ms.saturating_add(timeout),
            terminal: None,
        }
    }

    pub fn action(&mut self, now_ms: u64) -> PollAction {
        if let Some(done) = &self.terminal {
            return done.clone();
        }
        if now_ms >= self.deadline_ms || self.attempts >= POLL_MAX_ATTEMPTS {
            self.terminal = Some(PollAction::TimedOut);
            return PollAction::TimedOut;
        }
        if now_ms >= self.next_poll_at_ms {
            PollAction::PollNow
        } else {
            PollAction::Wait(self.next_poll_at_ms - now_ms)
        }
    }

    /// Record that a poll was sent; schedules the next one
    /// with doubling backoff up to the cap.
    pub fn record_poll_sent(&mut self, now_ms: u64) {
        if self.terminal.is_some() {
            return;
        }
        self.attempts = self.attempts.saturating_add(1);
        self.next_poll_at_ms = now_ms.saturating_add(self.interval_ms);
        self.interval_ms = (self.interval_ms * 2).min(POLL_MAX_INTERVAL_MS);
    }

    pub fn record_response(&mut self, now_ms: u64, msg: &Message) -> PollAction {
        if let Some(done) = &self.terminal {
            return done.clone();
        }
        if !super::ipp::is_success(msg.code) {
            // A purged job answers not-found/gone. That is
            // not proof it printed, so it is a polling
            // failure, never a guessed completion.
            if msg.code == 0x0406 || msg.code == 0x0407 {
                self.terminal = Some(PollAction::Failed(format!(
                    "job {} no longer known to printer ({})",
                    self.job_id,
                    super::ipp::status_name(msg.code)
                )));
                return self.terminal.clone().unwrap();
            }
            return self.record_error(
                now_ms,
                format!("printer answered {}", super::ipp::status_name(msg.code)),
            );
        }
        if let Some(id) = msg.job_id() {
            if id != self.job_id {
                return self.record_error(now_ms, "response for a different job-id".to_string());
            }
        }
        let Some(state_value) = msg.get_int("job-state") else {
            return self.record_error(now_ms, "response has no job-state".to_string());
        };
        self.consecutive_errors = 0;
        let state = JobState::from_enum(state_value);
        self.state = Some(state);
        self.state_reasons = cap_texts(msg, "job-state-reasons");
        if let Some(impressions) = msg.get_int("job-impressions-completed") {
            // Progress never runs backwards in our report,
            // even if a printer restarts its counter.
            self.impressions_completed = Some(
                self.impressions_completed
                    .map_or(impressions, |prev| prev.max(impressions)),
            );
        }
        if state.is_terminal() {
            self.terminal = Some(PollAction::Finished(state));
            return PollAction::Finished(state);
        }
        if matches!(state, JobState::Unknown(_)) {
            // Unknown enum: a future job-state we do not
            // model. Keep watching (it may transition to a
            // known state); the deadline and attempt cap
            // bound how long nonsense can hold the poller.
            self.consecutive_errors = 1;
        }
        self.action(now_ms)
    }

    pub fn record_transport_error(&mut self, now_ms: u64, error: &str) -> PollAction {
        if let Some(done) = &self.terminal {
            return done.clone();
        }
        self.record_error(now_ms, error.to_string())
    }

    fn record_error(&mut self, now_ms: u64, error: String) -> PollAction {
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        if self.consecutive_errors >= POLL_MAX_CONSECUTIVE_ERRORS {
            self.terminal = Some(PollAction::Failed(format!(
                "job {} polling failed after {} errors (last: {})",
                self.job_id, self.consecutive_errors, error
            )));
            return self.terminal.clone().unwrap();
        }
        // Errors back off at least as hard as normal polls.
        self.next_poll_at_ms = self
            .next_poll_at_ms
            .max(now_ms.saturating_add(self.interval_ms));
        self.action(now_ms)
    }

    pub fn describe(&self) -> String {
        let state = self.state.map(|s| s.name()).unwrap_or("not polled yet");
        let mut line = format!(
            "job {} {} ({} poll(s))",
            self.job_id, state, self.attempts
        );
        if !self.state_reasons.is_empty() {
            line.push_str(&format!(" [{}]", self.state_reasons.join(", ")));
        }
        if let Some(n) = self.impressions_completed {
            line.push_str(&format!(" impressions {}", n));
        }
        line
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
    let query = build_mdns_query();
    check(query.len() > 12 && query[4] == 0 && query[5] == 2);
    check(PrinterUri::parse("ipp://192.168.1.50:631/ipp/print").is_ok());
    check(PrinterUri::parse("ipp://192.168.1.50/ipp/print").map(|u| u.port) == Ok(631));
    check(PrinterUri::parse("http://192.168.1.50/ipp/print").is_err());
    check(PrinterUri::parse("ipp://user@192.168.1.50/ipp/print").is_err());
    check(PrinterUri::parse("ipp://192.168.1.50/ipp/../admin").is_err());
    check(validate_resource_path("ipp/print") == Ok("/ipp/print".to_string()));
    check(parse_txt_rdata(&[5, b'r', b'p']).is_err());
    let caps = PrinterCapabilities {
        accepting_jobs: Some(true),
        state: Some(3),
        formats: alloc::vec!["application/pdf".to_string()],
        ..Default::default()
    };
    let negotiated = negotiate(
        &caps,
        &NegotiationRequest {
            format_preferences: alloc::vec!["text/plain".to_string(), "application/pdf".to_string()],
            options: JobOptions::default(),
            require_duplex: false,
            require_color: false,
            require_media: false,
        },
    );
    check(matches!(negotiated, Ok(n) if n.format == "application/pdf"));
    let mut poller = JobPoller::new(7, 0, 60_000, 1_000);
    check(poller.action(0) == PollAction::PollNow);
    poller.record_poll_sent(0);
    check(matches!(poller.action(0), PollAction::Wait(_)));
    check(JobState::from_enum(9).is_terminal() && !JobState::from_enum(5).is_terminal());
    (pass, fail)
}
