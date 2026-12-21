// LENAOS-LINK: 2550d7d9-3fb6-5a6a-9bb5-d3d5b28cbb09 component=cookies area=cookies
//! Cookie jar (Stage 72, browser leftovers).
//!
//! One global jar shared by every HTTP caller — navigation,
//! <script src>, fetch/XHR, <img> — because it lives in the HTTP
//! client, not in a page: `Client::request_depth` asks for the
//! `Cookie` header before each hop (so redirect hops get cookies
//! set by the previous hop) and stores `Set-Cookie` from every
//! response, including redirect responses that callers never see.
//! `document.cookie` (js.rs) reads/writes the same jar through
//! `document_cookie` / `set_document_cookie`.
//!
//! Rules implemented (RFC 6265 / 6265bis, subset):
//! - name=value plus Path, Domain, Expires, Max-Age (wins over
//!   Expires), Secure, HttpOnly, SameSite (Stage 74, below);
//!   unknown attributes are parsed and ignored.
//! - SameSite (Stage 74): Strict / Lax / None, enforced on
//!   sending. No attribute (or an unrecognised value) defaults
//!   to Lax, as in current browsers. `SameSite=None` without
//!   `Secure` is rejected outright, so a None cookie is only
//!   ever stored from https (or localhost) and only sent over
//!   https. Sending is decided against the request context the
//!   HTTP client carries (see `RequestContext`): the initiator
//!   (the page that caused the request; None for a typed /
//!   history top-level navigation) and whether this is a
//!   top-level navigation with a safe method.
//!     * same-site request: every cookie is sent;
//!     * cross-site subresource / fetch / XHR / img / script:
//!       only SameSite=None cookies are sent;
//!     * cross-site top-level navigation, safe method
//!       (GET/HEAD): Lax and None, never Strict;
//!     * cross-site top-level navigation, unsafe method:
//!       only None (Chrome's 2-minute Lax-Allow-Unsafe POST
//!       heuristic is NOT implemented);
//!     * no initiator (typed URL, back/forward): everything,
//!       including Strict — it is a first-party context.
//!   "Site" is schemeful (http://a.example and
//!   https://a.example are cross-site) and uses the registrable
//!   domain: last two labels, last three for a small built-in
//!   list of two-level public suffixes (co.uk and friends).
//!   There is no full public-suffix list in-tree, so a host
//!   under an unlisted two-level suffix is treated as
//!   same-site with its siblings — documented limit
//!   (github.io and friends are in the list below). IP hosts and localhost are their own site, port
//!   is ignored, as in the spec. A redirect to a different
//!   site makes the rest of the chain cross-site (the HTTP
//!   client rewrites the initiator on such a hop), so a typed
//!   navigation that redirects cross-site does not carry the
//!   target's Strict cookies. document.cookie is unaffected
//!   by SameSite: the page is the top-level document, a
//!   first-party context (there are no cross-site iframes in
//!   this engine), so all non-HttpOnly cookies for the page
//!   host are visible; setting one obeys the same
//!   None-requires-Secure rule.
//! - No Domain attribute = host-only cookie. A Domain attribute
//!   must domain-match the request host or the cookie is rejected;
//!   for IP hosts only an exact match is accepted (no suffix).
//!   A Domain that is a public suffix (single label, or in the
//!   two-level suffix list below: co.uk, github.io, ...) is
//!   rejected, so no supercookies for sibling sites (round 28).
//!   Cookie names must be RFC 7230 tokens and values must not
//!   contain control characters, so a stored cookie can never
//!   inject CR/LF into an outgoing Cookie header (round 28).
//!   `__Secure-` requires Secure; `__Host-` requires Secure,
//!   an explicit Path=/ and no Domain attribute (round 28).
//! - Default path is the directory of the request path.
//! - Send matching: domain (exact for host-only, dot-boundary
//!   suffix otherwise), path (equal / prefix ending in '/' /
//!   prefix followed by '/'), expiry, Secure only over https.
//! - A Secure cookie set from a non-secure origin is rejected
//!   (as in Chrome), except for localhost / 127.0.0.1, which
//!   are also sent their Secure cookies over http (round 28:
//!   previously stored from localhost but never sent).
//! - HttpOnly cookies are sent but hidden from document.cookie,
//!   and JS cannot overwrite or delete them.
//! - Max-Age <= 0 or a past Expires deletes the cookie.
//! - Persistent cookies (with an expiry) survive reboot in
//!   /COOKIES.TXT on the boot disk, same pattern as Stage 70's
//!   /WEBSTOR.TXT. Session cookies are memory-only.
//!
//! Limits: 200 cookies, name+value <= 4096 bytes. If the wall
//! clock is unknown (no RTC/NTP), Max-Age/Expires cannot be
//! honoured as absolute times: a positive Max-Age degrades to a
//! session cookie (deletion via Max-Age <= 0 still works).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use super::Url;
use crate::println;

/// SameSite mode (Stage 74). `Lax` is the default when the
/// attribute is absent or unrecognised.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            SameSite::Strict => "strict",
            SameSite::Lax => "lax",
            SameSite::None => "none",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("strict") {
            Some(SameSite::Strict)
        } else if s.eq_ignore_ascii_case("lax") {
            Some(SameSite::Lax)
        } else if s.eq_ignore_ascii_case("none") {
            Some(SameSite::None)
        } else {
            None
        }
    }
}

/// Who caused a request, for SameSite sending decisions
/// (Stage 74). Built by the HTTP client from the request's
/// initiator / top-level flag; `document.cookie` does not use
/// it (first-party context, see the module header).
#[derive(Clone, Copy)]
pub struct RequestContext<'a> {
    /// URL of the page that initiated the request, or None
    /// for a typed / history top-level navigation (no
    /// initiator: a first-party context).
    pub initiator: Option<&'a str>,
    /// True for a top-level navigation (address bar, history,
    /// and their redirect chains); false for subresources,
    /// fetch/XHR, <img>, <script>.
    pub top_level: bool,
    /// GET/HEAD (RFC 9110 safe methods, as far as Lax cares).
    pub method_safe: bool,
    /// App/user cookie partition (permissions): cookies never
    /// cross between apps, users or web origins.
    pub partition: &'a str,
}

#[derive(Clone)]
struct Cookie {
    name: String,
    value: String,
    domain: String, // lowercase, no leading dot
    host_only: bool,
    path: String,
    expires: Option<u64>, // unix seconds; None = session
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    partition: String,
    seq: u64, // creation order, for send ordering / eviction
}

static JAR: Mutex<Vec<Cookie>> = Mutex::new(Vec::new());
static LOADED: Mutex<bool> = Mutex::new(false);
static SEQ: Mutex<u64> = Mutex::new(0);

const MAX_COOKIES: usize = 200;
const MAX_PAIR: usize = 4096;

fn now_unix() -> Option<u64> {
    crate::drivers::timer::wall_clock_unix()
}

fn next_seq() -> u64 {
    let mut s = SEQ.lock();
    *s = s.saturating_add(1);
    *s
}

// ---- persistence (/COOKIES.TXT, tab-separated, %-escaped) ----

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    // Counted (round 28): every step consumes at least one
    // input byte, so b.len() steps always suffice.
    for _step in 0..b.len() {
        if i >= b.len() {
            break;
        }
        if b[i] == b'%' && i.saturating_add(2) < b.len() {
            if let Ok(v) = u8::from_str_radix(
                core::str::from_utf8(&b[i.saturating_add(1)..i.saturating_add(3)])
                    .unwrap_or(""),
                16,
            ) {
                out.push(v);
                i = i.saturating_add(3);
                continue;
            }
        }
        out.push(b[i]);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn load() {
    let mut loaded = LOADED.lock();
    if *loaded {
        return;
    }
    *loaded = true;
    drop(loaded);
    if let Some(data) = crate::fs::boot_disk::read_file("/COOKIES.TXT") {
        if let Ok(text) = core::str::from_utf8(&data) {
            let now = now_unix();
            let mut jar = JAR.lock();
            for line in text.lines() {
                let f: Vec<&str> = line.split('\t').collect();
                // 8 fields: pre-Stage-74 file (SameSite defaults
                // to Lax). 9 fields: + SameSite mode.
                if f.len() != 8 && f.len() != 9 && f.len() != 10 {
                    continue;
                }
                let expires: u64 = match f[5].parse() {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if let Some(n) = now {
                    if expires <= n {
                        continue;
                    }
                }
                let cookie = Cookie {
                    name: unesc(f[0]),
                    value: unesc(f[1]),
                    domain: unesc(f[2]),
                    host_only: f[3] == "1",
                    path: unesc(f[4]),
                    expires: Some(expires),
                    secure: f[6] == "1",
                    http_only: f[7] == "1",
                    same_site: if f.len() >= 9 {
                        SameSite::parse(f[8]).unwrap_or(SameSite::Lax)
                    } else {
                        SameSite::Lax
                    },
                    partition: if f.len() == 10 {
                        unesc(f[9])
                    } else {
                        String::from("browser")
                    },
                    seq: 0, // renumbered below, file order = age order
                };
                // Round 28: the file is not trusted to obey
                // the jar limits. Same name/value validation
                // as Set-Cookie (a %-escaped CR/LF in the
                // file must not reach an outgoing header),
                // duplicates replace, and the 200 cap holds
                // during load (oldest first in the file).
                if !valid_cookie_name(&cookie.name)
                    || !valid_cookie_value(&cookie.value)
                    || cookie.domain.is_empty()
                    || cookie.name.len().saturating_add(cookie.value.len()) > MAX_PAIR
                {
                    continue;
                }
                if let Some(old) = jar.iter_mut().find(|c| {
                    c.name == cookie.name
                        && c.domain == cookie.domain
                        && c.path == cookie.path
                        && c.partition == cookie.partition
                }) {
                    *old = cookie;
                } else {
                    if jar.len() >= MAX_COOKIES {
                        jar.remove(0);
                    }
                    jar.push(cookie);
                }
            }
            let n = jar.len();
            for (i, c) in jar.iter_mut().enumerate() {
                c.seq = (i as u64).saturating_add(1);
            }
            *SEQ.lock() = n as u64;
            if n > 0 {
                println!("[cookies] loaded {} persistent cookie(s)", n);
            }
        }
    }
}

fn persist() {
    let jar = JAR.lock();
    let mut text = String::new();
    for c in jar.iter() {
        if let Some(exp) = c.expires {
            text.push_str(&alloc::format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc(&c.name),
                esc(&c.value),
                esc(&c.domain),
                if c.host_only { 1 } else { 0 },
                esc(&c.path),
                exp,
                if c.secure { 1 } else { 0 },
                if c.http_only { 1 } else { 0 },
                c.same_site.as_str(),
                esc(&c.partition),
            ));
        }
    }
    drop(jar);
    crate::platform::permissions::with_system_broker(|| {
        crate::fs::boot_disk::write_file("/COOKIES.TXT", text.as_bytes())
    });
}

// ---- matching ----

fn is_ip(host: &str) -> bool {
    !host.is_empty()
        && host.chars().all(|c| c.is_ascii_digit() || c == '.')
        && host.contains('.')
}

/// RFC 6265 §5.1.3 domain-match: identical, or host ends with
/// "." + domain (never for IP hosts).
fn domain_match(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    if is_ip(host) {
        return false;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// RFC 6265 §5.1.4 path-match.
fn path_match(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if req_path.starts_with(cookie_path) {
        if cookie_path.ends_with('/') {
            return true;
        }
        return req_path.as_bytes().get(cookie_path.len()) == Some(&b'/');
    }
    false
}

/// RFC 6265 §5.1.4 default-path: directory of the request path.
fn default_path(req_path: &str) -> String {
    if !req_path.starts_with('/') {
        return String::from("/");
    }
    match req_path.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(i) => String::from(&req_path[..i]),
    }
}

fn matches(c: &Cookie, scheme: &str, host: &str, path: &str, now: Option<u64>) -> bool {
    if let (Some(exp), Some(n)) = (c.expires, now) {
        if exp <= n {
            return false;
        }
    }
    let host = host.to_ascii_lowercase();
    // Secure cookies are sent over https, and to localhost /
    // 127.0.0.1 over http (potentially trustworthy; round 28
    // fix: they could be set from localhost but never sent).
    if c.secure && scheme != "https" && host != "localhost" && host != "127.0.0.1" {
        return false;
    }
    let domain_ok = if c.host_only {
        host == c.domain
    } else {
        domain_match(&host, &c.domain)
    };
    domain_ok && path_match(path, &c.path)
}

/// Two-level public suffixes recognised when computing a
/// site (Stage 74). Deliberately small — the common ones —
/// rather than the full public-suffix list; see the module
/// header for the consequence.
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk", "nhs.uk", "police.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz", "school.nz",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ad.jp", "ed.jp", "gr.jp", "lg.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw",
    "co.kr", "or.kr", "ne.kr", "ac.kr", "go.kr", "re.kr", "pe.kr",
    "co.in", "com.in", "net.in", "org.in", "ac.in", "gov.in", "edu.in", "firm.in", "gen.in", "ind.in",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
    "co.za", "org.za", "net.za", "ac.za", "gov.za", "edu.za",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg", "per.sg",
    "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.pl", "net.pl", "org.pl", "edu.pl", "gov.pl",
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
    "com.tr", "net.tr", "org.tr", "edu.tr", "gov.tr", "bel.tr", "info.tr",
    "com.co", "net.co", "org.co", "edu.co", "gov.co",
    "com.pe", "net.pe", "org.pe", "edu.pe", "gob.pe",
    "com.ve", "net.ve", "org.ve", "edu.ve", "gob.ve",
    "com.my", "net.my", "org.my", "edu.my", "gov.my",
    "co.id", "or.id", "ac.id", "go.id", "sch.id", "web.id", "my.id",
    "co.th", "or.th", "ac.th", "go.th", "in.th", "net.th",
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
    "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph",
    "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
    "com.bd", "net.bd", "org.bd", "ac.bd", "gov.bd",
    "com.eg", "net.eg", "org.eg", "edu.eg", "gov.eg",
    "com.ng", "net.ng", "org.ng", "edu.ng", "gov.ng",
    "com.ua", "net.ua", "org.ua", "edu.ua", "gov.ua", "in.ua",
    "com.ru", "net.ru", "org.ru",
    "github.io", "gitlab.io", "herokuapp.com", "appspot.com", "firebaseapp.com",
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "s3.amazonaws.com",
    "azurewebsites.net", "cloudfront.net", "blogspot.com", "wordpress.com",
];

/// Registrable domain ("site" without scheme) for a host:
/// the host itself for IPs, localhost and single labels;
/// otherwise eTLD+1 per the small suffix list above.
pub fn registrable_domain(host: &str) -> String
{
    // Round 28 fix iteration (proved-build goals): counted
    // scans with sentinel dot positions (no Option), the
    // trimmed ASCII-lowercased host built byte by byte
    // (non-ASCII chars copied whole via push_str of the
    // char segment, so length is preserved exactly), and
    // the suffix built the same way instead of slicing.
    // That is what makes the ensures length bound follow
    // from the loop invariants: each step appends at most
    // the bytes it consumes. Behaviour is unchanged.
    let bytes = host.as_bytes();
    // Trim trailing dots: end is just past the last
    // non-dot byte (0 for an all-dots / empty host).
    let mut end = 0usize;
    for ti in 0..bytes.len() {
        if bytes[ti] != b'.' {
            end = ti.saturating_add(1);
        }
    }
    let mut lower = String::new();
    let mut dots = 0usize;
    let mut last = 0usize;
    let mut second = 0usize;
    let mut third = 0usize;
    // pending = bytes seen so far of an unfinished
    // non-ASCII char starting at char_start.
    let mut pending = 0usize;
    let mut char_len = 0usize;
    let mut char_start = 0usize;
    for i in 0..end {
        let b = bytes[i];
        if pending > 0 {
            pending = pending.saturating_add(1);
            if pending >= char_len {
                lower.push_str(
                    host.get(char_start..i.saturating_add(1)).unwrap_or(""),
                );
                pending = 0;
                char_start = i.saturating_add(1);
            }
        } else if b < 128 {
            lower.push(b.to_ascii_lowercase() as char);
            char_start = i.saturating_add(1);
            if b == b'.' {
                third = second;
                second = last;
                last = i;
                dots = dots.saturating_add(1);
            }
        } else {
            char_start = i;
            pending = 1;
            char_len = if b >= 240 {
                4
            } else if b >= 224 {
                3
            } else {
                2
            };
        }
    }
    let _ = last;
    if end == 0 || is_ip(&lower) || dots == 0 {
        return lower;
    }
    if dots <= 1 {
        return lower;
    }
    // dots >= 2, so `second` is the second-last dot.
    let last_two = lower.get(second.saturating_add(1)..).unwrap_or("");
    let cut = if TWO_LEVEL_SUFFIXES.contains(&last_two) {
        // eTLD is two labels: site is three (or the whole
        // host if it has exactly three labels, dots == 2).
        if dots >= 3 {
            third.saturating_add(1)
        } else {
            0
        }
    } else {
        second.saturating_add(1)
    };
    let lbytes = lower.as_bytes();
    let mut site = String::new();
    let mut spend = 0usize;
    let mut schar_len = 0usize;
    let mut schar_start = cut;
    for j in cut..lbytes.len() {
        let b = lbytes.get(j).copied().unwrap_or(0);
        if spend > 0 {
            spend = spend.saturating_add(1);
            if spend >= schar_len {
                site.push_str(
                    lower.get(schar_start..j.saturating_add(1)).unwrap_or(""),
                );
                spend = 0;
                schar_start = j.saturating_add(1);
            }
        } else if b < 128 {
            site.push(b as char);
            schar_start = j.saturating_add(1);
        } else {
            schar_start = j;
            spend = 1;
            schar_len = if b >= 240 {
                4
            } else if b >= 224 {
                3
            } else {
                2
            };
        }
    }
    site
}

/// Schemeful same-site test between an initiator URL and a
/// target (scheme, host). Unparseable initiator = cross-site
/// (fail closed: Strict/Lax withheld).
fn is_same_site(initiator: &str, scheme: &str, host: &str) -> bool {
    let Ok(u) = Url::parse(initiator) else {
        return false;
    };
    u.scheme.eq_ignore_ascii_case(scheme)
        && registrable_domain(&u.host) == registrable_domain(host)
}

/// May this cookie be sent in this request context?
/// (Stage 74; see the module header for the table.)
fn same_site_allows(c: &Cookie, scheme: &str, host: &str, ctx: &RequestContext) -> bool {
    let Some(initiator) = ctx.initiator else {
        return true; // typed / history navigation: first-party
    };
    if is_same_site(initiator, scheme, host) {
        return true;
    }
    // Cross-site from here.
    match c.same_site {
        SameSite::None => true,
        SameSite::Strict => false,
        SameSite::Lax => ctx.top_level && ctx.method_safe,
    }
}

// ---- Set-Cookie parsing ----

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    // Saturating throughout (round 28): callers validate
    // the date, so values are small; this only removes
    // overflow obligations at the type extremes.
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = if y >= 0 { y } else { y.saturating_sub(399) } / 400;
    let yoe = y.saturating_sub(era.saturating_mul(400));
    let mp = (m.saturating_add(9)) % 12;
    let doy = (153i64.saturating_mul(mp as i64).saturating_add(2)) / 5
        + (d as i64).saturating_sub(1);
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100)
        .saturating_add(doy);
    era.saturating_mul(146097)
        .saturating_add(doe)
        .saturating_sub(719468)
}

/// Parse an Expires date. Accepts IMF-fixdate
/// ("Wed, 21 Oct 2015 07:28:00 GMT") and the looser RFC 850 /
/// asctime shapes by scanning for a month name, a day, a year
/// and an hh:mm:ss time, in any order.
fn parse_expires(s: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let lower = s.to_ascii_lowercase();
    // Round 28 fix iteration: counted scans and sentinel
    // values throughout (no iterator closures indexing
    // bytes, no Option day/year), capped digit values.
    // Behaviour is unchanged: month is the first in list
    // order contained in the string, as `position` gave.
    let mut month = 0u32;
    for mi in 0..12usize {
        if month == 0 && lower.contains(MONTHS.get(mi).copied().unwrap_or("")) {
            month = (mi as u32).saturating_add(1);
        }
    }
    if month == 0 {
        return None;
    }
    // Time hh:mm:ss. Round 28: fields are range-checked
    // (hour <= 23, minute/second <= 59; an out-of-range or
    // unparseable field rejects the date). Before, a huge
    // hour overflowed `hh * 3600` and panicked, and
    // 99:99:99 was accepted. The time span is blanked out
    // of `scrubbed` so its numbers cannot be mistaken for
    // the day or year below (before, a missing day was
    // silently taken from the hour).
    let bytes = lower.as_bytes();
    let mut colon = bytes.len();
    let mut has_colon = false;
    for ci in 0..bytes.len() {
        if !has_colon && bytes[ci] == b':' {
            colon = ci;
            has_colon = true;
        }
    }
    let (mut hh, mut mm, mut ss) = (0u32, 0u32, 0u32);
    let mut scrubbed = lower.clone();
    if has_colon {
        // Span start: just past the last non-digit before
        // the colon. Span end: first byte at/after the
        // colon that is neither a digit nor a colon.
        let mut start = 0usize;
        for si in 0..colon {
            if !bytes[si].is_ascii_digit() {
                start = si.saturating_add(1);
            }
        }
        let mut end = bytes.len();
        let mut found_end = false;
        for ei in colon..bytes.len() {
            if !found_end && !(bytes[ei].is_ascii_digit() || bytes[ei] == b':') {
                end = ei;
                found_end = true;
            }
        }
        // Fields split on ':'; hh required, mm/ss optional
        // but must be non-empty when present, extras
        // ignored -- exactly the split/parse shape this
        // replaces. Values cap at 1000, past every limit,
        // so a huge field rejects like an overflowing
        // parse did.
        let mut field = 0usize;
        let mut cur = 0u32;
        let mut curlen = 0usize;
        let mut bad = false;
        for fi in start..end.saturating_add(1) {
            let b = if fi < end {
                bytes.get(fi).copied().unwrap_or(b':')
            } else {
                b':'
            };
            if b == b':' {
                if field == 0 {
                    if curlen == 0 {
                        bad = true;
                    }
                    hh = cur;
                } else if field == 1 {
                    if curlen == 0 {
                        bad = true;
                    }
                    mm = cur;
                } else if field == 2 {
                    if curlen == 0 {
                        bad = true;
                    }
                    ss = cur;
                }
                field = field.saturating_add(1);
                cur = 0;
                curlen = 0;
            } else if b.is_ascii_digit() {
                cur = cur
                    .saturating_mul(10)
                    .saturating_add((b - b'0') as u32);
                if cur > 1000 {
                    cur = 1000;
                }
                curlen = curlen.saturating_add(1);
            } else {
                // Unreachable: the span construction above
                // leaves only digits and colons in
                // start..end. The guard states that for
                // the proof (the loop invariant does not
                // carry the span contents); a non-digit
                // field rejects the date, as a failed
                // parse did.
                bad = true;
            }
        }
        if bad || hh > 23 || mm > 59 || ss > 59 {
            return None;
        }
        let mut blanked: Vec<u8> = scrubbed.into_bytes();
        for bi in start..end {
            if let Some(b) = blanked.get_mut(bi) {
                *b = b' ';
            }
        }
        scrubbed = String::from_utf8_lossy(&blanked).into_owned();
    }
    // Numbers outside the time: day (1..=31) and year,
    // 0 = not seen yet (valid values are never 0). One
    // counted pass over digit runs, flushed on each
    // separator and at the end; values cap at 100000,
    // past every accepted range, so an overflowing token
    // is ignored like an unparseable one was. A 4-digit
    // year overwrites, a day and a 2-digit year are
    // first-wins -- as before.
    let sbytes = scrubbed.as_bytes();
    let mut day = 0u32;
    let mut year = 0u32;
    let mut cur = 0u32;
    let mut curlen = 0usize;
    for ti in 0..sbytes.len().saturating_add(1) {
        let b = sbytes.get(ti).copied().unwrap_or(b' ');
        if b.is_ascii_digit() {
            cur = cur
                .saturating_mul(10)
                .saturating_add((b - b'0') as u32);
            if cur > 100000 {
                cur = 100000;
            }
            curlen = curlen.saturating_add(1);
        } else {
            if curlen == 4 && (1601..=9999).contains(&cur) {
                year = cur;
            } else if day == 0 && (1..=31).contains(&cur) && curlen <= 2 {
                day = cur;
            } else if year == 0 && curlen == 2 {
                // 2-digit year (RFC 850): 70..=99 -> 19xx,
                // else 20xx. cur <= 99 here (2 digits);
                // the min() states it for the proof.
                year = if cur >= 70 {
                    1900u32.saturating_add(cur.min(99))
                } else {
                    2000u32.saturating_add(cur.min(99))
                };
            }
            cur = 0;
            curlen = 0;
        }
    }
    if year == 0 || day == 0 {
        return None;
    }
    // Round 28: the day must exist in the month (31 Feb
    // previously rolled over into March).
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month: u32 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if day > days_in_month {
        return None;
    }
    let days = days_from_civil(year as i64, month, day);
    let unix = days
        .saturating_mul(86400)
        .saturating_add((hh as i64).saturating_mul(3600))
        .saturating_add((mm as i64).saturating_mul(60))
        .saturating_add(ss as i64);
    if unix < 0 {
        Some(0)
    } else {
        Some(unix as u64)
    }
}

/// Round 28: cookie names must be RFC 7230 tokens. Before,
/// spaces and even CR/LF were accepted and later emitted
/// verbatim in the outgoing Cookie header (injection).
fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-'
                        | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                )
        })
}

/// Round 28: values must not contain control characters
/// (CR/LF header injection); spaces and other printable
/// characters keep their previous behaviour.
fn valid_cookie_value(value: &str) -> bool {
    value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

enum Parsed {
    Store(Cookie),
    Delete { name: String, domain: String, path: String, partition: String },
}

/// Parse one Set-Cookie header value (or a document.cookie
/// assignment when `from_js`) in the context of a request to
/// scheme://host + req_path.
fn parse_set_cookie(
    header: &str,
    scheme: &str,
    host: &str,
    req_path: &str,
    from_js: bool,
    partition: &str,
) -> Option<Parsed> {
    let host_l = host.to_ascii_lowercase();
    let mut parts = header.split(';');
    let first = parts.next()?.trim();
    let (name, value) = match first.split_once('=') {
        Some((n, v)) => (n.trim(), v.trim()),
        None => return None,
    };
    if !valid_cookie_name(name)
        || name.len().saturating_add(value.len()) > MAX_PAIR
    {
        return None;
    }
    // Strip one pair of surrounding quotes from the value.
    // get(), not indexing (round 28 fix iteration): the
    // range is in bounds and on char boundaries (the
    // quotes are ASCII), so this is the same slice with
    // no fits obligation.
    let value = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value
            .get(1..value.len().saturating_sub(1))
            .unwrap_or(value)
    } else {
        value
    };
    if !valid_cookie_value(value) {
        return None;
    }

    let mut domain: Option<String> = None;
    let mut path: Option<String> = None;
    let mut had_path_attr = false;
    let mut expires: Option<u64> = None;
    let mut max_age: Option<i64> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = SameSite::Lax; // default (Stage 74)

    for attr in parts {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (k, v) = match attr.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
            None => (attr.to_ascii_lowercase(), ""),
        };
        match k.as_str() {
            "domain" => {
                let d = v.trim_start_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    domain = Some(d);
                }
            }
            "path" => {
                had_path_attr = true;
                if v.starts_with('/') {
                    path = Some(v.to_string());
                }
            }
            "expires" => expires = parse_expires(v),
            "max-age" => max_age = v.parse::<i64>().ok(),
            "secure" => secure = true,
            // JS cannot create HttpOnly cookies; the attribute is
            // ignored in a document.cookie assignment.
            "httponly" => {
                if !from_js {
                    http_only = true;
                }
            }
            "samesite" => {
                // Unrecognised value: attribute ignored, the
                // Lax default stands (RFC 6265bis).
                if let Some(mode) = SameSite::parse(v) {
                    same_site = mode;
                }
            }
            _ => {} // unknown attributes: parsed, ignored.
        }
    }

    let had_domain_attr = domain.is_some();
    let (domain, host_only) = match domain {
        Some(d) => {
            if !domain_match(&host_l, &d) {
                return None; // foreign domain: reject
            }
            // Round 28: no supercookies. A Domain that is a
            // public suffix -- a single label (Domain=com)
            // or a listed two-level suffix (Domain=co.uk,
            // Domain=github.io) -- is rejected unless it is
            // the host itself. Empty labels are rejected too.
            let single_label = !d.contains('.');
            if (single_label && d != host_l)
                || TWO_LEVEL_SUFFIXES.contains(&d.as_str())
                || d.starts_with('.')
                || d.ends_with('.')
                || d.contains("..")
                || !d.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'
                })
            {
                return None;
            }
            (d, false)
        }
        None => (host_l.clone(), true),
    };
    let path = path.unwrap_or_else(|| default_path(req_path));

    if secure && scheme != "https" && host_l != "localhost" && host_l != "127.0.0.1" {
        return None; // Secure from an insecure origin: reject
    }
    if same_site == SameSite::None && !secure {
        // RFC 6265bis: SameSite=None requires Secure. The
        // whole cookie is rejected, not downgraded to Lax.
        return None;
    }
    // Round 28: name prefixes (case-insensitive).
    // __Secure- requires Secure; __Host- additionally
    // requires an explicit Path=/ and no Domain attribute.
    let name_l = name.to_ascii_lowercase();
    if name_l.starts_with("__secure-") && !secure {
        return None;
    }
    if name_l.starts_with("__host-")
        && (!secure || had_domain_attr || !had_path_attr || path != "/")
    {
        return None;
    }

    let now = now_unix();
    // Max-Age takes precedence over Expires.
    let expiry: Option<Option<u64>> = if let Some(ma) = max_age {
        if ma <= 0 {
            Some(None) // delete now
        } else {
            match now {
                Some(n) => Some(Some(n.saturating_add(ma as u64))),
                None => Some(None), // no clock: session (see header)
            }
        }
    } else if let Some(exp) = expires {
        if let Some(n) = now {
            if exp <= n {
                Some(None) // already expired: delete
            } else {
                Some(Some(exp))
            }
        } else {
            Some(Some(exp))
        }
    } else {
        None // session cookie
    };

    match expiry {
        // Delete marker: expiry resolved to "past".
        Some(None) if max_age.map(|ma| ma <= 0).unwrap_or(false)
            || (max_age.is_none()
                && expires.is_some()
                && now.map(|n| expires.unwrap() <= n).unwrap_or(false)) =>
        {
            Some(Parsed::Delete {
                name: name.to_string(),
                domain,
                path,
                partition: partition.to_string(),
            })
        }
        _ => Some(Parsed::Store(Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            host_only,
            path,
            expires: expiry.unwrap_or_default(),
            secure,
            http_only,
            same_site,
            partition: partition.to_string(),
            seq: 0, // assigned on store
        })),
    }
}

fn apply(parsed: Parsed, from_js: bool) {
    load();
    let mut changed_persistent = false;
    {
        let mut jar = JAR.lock();
        match parsed {
            Parsed::Delete { name, domain, path, partition } => {
                let before = jar.len();
                jar.retain(|c| {
                    !(c.name == name
                        && c.domain == domain
                        && c.path == path
                        && c.partition == partition
                        && !(from_js && c.http_only))
                });
                if jar.len() != before {
                    changed_persistent = true;
                }
            }
            Parsed::Store(mut cookie) => {
                // JS must not overwrite an HttpOnly cookie.
                if from_js
                    && jar.iter().any(|c| {
                        c.name == cookie.name
                            && c.domain == cookie.domain
                            && c.path == cookie.path
                            && c.partition == cookie.partition
                            && c.http_only
                    })
                {
                    return;
                }
                // Replace same name/domain/path, keeping the
                // original creation order (RFC 6265 §5.3).
                if let Some(old) = jar.iter_mut().find(|c| {
                    c.name == cookie.name
                        && c.domain == cookie.domain
                        && c.path == cookie.path
                        && c.partition == cookie.partition
                }) {
                    cookie.seq = old.seq;
                    if old.expires.is_some() || cookie.expires.is_some() {
                        changed_persistent = true;
                    }
                    *old = cookie;
                } else {
                    cookie.seq = next_seq();
                    if cookie.expires.is_some() {
                        changed_persistent = true;
                    }
                    jar.push(cookie);
                    // Evict oldest if over the cap. One
                    // eviction suffices on every reachable
                    // state (round 28): load() caps the jar
                    // at MAX_COOKIES, replace does not grow
                    // it, and this push adds at most one, so
                    // the jar is at most MAX_COOKIES + 1 here.
                    if jar.len() > MAX_COOKIES {
                        let oldest = jar
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, c)| c.seq)
                            .map(|(i, _)| i)
                            .unwrap_or(0);
                        jar.remove(oldest);
                    }
                }
            }
        }
    }
    if changed_persistent {
        persist();
    }
}

// ---- public API ----

/// Store every Set-Cookie from a response to `url`.
pub fn store_from_response(url: &Url, set_cookies: &[String], partition: &str) {
    for h in set_cookies {
        if let Some(p) = parse_set_cookie(h, &url.scheme, &url.host, &url.path, false, partition) {
            println!("[cookies] Set-Cookie stored for {} (path {})", url.host, url.path);
            apply(p, false);
        } else {
            println!("[cookies] Set-Cookie rejected for {}", url.host);
        }
    }
}

/// The `Cookie` header value for a request to `url` in
/// context `ctx` (Stage 74: SameSite is enforced here),
/// if any cookie matches. Expired cookies are pruned.
pub fn header_for(url: &Url, ctx: &RequestContext) -> Option<String> {
    load();
    let now = now_unix();
    let mut jar = JAR.lock();
    if let Some(n) = now {
        let before = jar.len();
        jar.retain(|c| c.expires.map(|e| e > n).unwrap_or(true));
        if jar.len() != before {
            drop(jar);
            persist();
            jar = JAR.lock();
        }
    }
    let mut hits: Vec<&Cookie> = jar
        .iter()
        .filter(|c| {
            c.partition == ctx.partition
                && matches(c, &url.scheme, &url.host, &url.path, now)
                && same_site_allows(c, &url.scheme, &url.host, ctx)
        })
        .collect();
    if hits.is_empty() {
        return None;
    }
    // Longer paths first, then earlier creation first.
    hits.sort_by(|a, b| {
        b.path
            .len()
            .cmp(&a.path.len())
            .then(a.seq.cmp(&b.seq))
    });
    Some(
        hits.iter()
            .map(|c| alloc::format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

/// Split a page URL into (scheme, host, path) for document.cookie.
fn split_page_url(url: &str) -> Option<(String, String, String)> {
    let u = Url::parse(url).ok()?;
    if (u.scheme != "http" && u.scheme != "https") || u.host.is_empty() {
        return None;
    }
    Some((u.scheme, u.host, u.path))
}

/// `document.cookie` getter: matching non-HttpOnly cookies for
/// the page URL as "name=value; name2=value2".
pub fn document_cookie(page_url: &str, partition: &str) -> String {
    let (scheme, host, path) = match split_page_url(page_url) {
        Some(t) => t,
        None => return String::new(),
    };
    load();
    let now = now_unix();
    let jar = JAR.lock();
    let mut hits: Vec<&Cookie> = jar
        .iter()
        .filter(|c| c.partition == partition && !c.http_only && matches(c, &scheme, &host, &path, now))
        .collect();
    hits.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.seq.cmp(&b.seq)));
    hits.iter()
        .map(|c| alloc::format!("{}={}", c.name, c.value))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `document.cookie` setter: parse one cookie assignment.
pub fn set_document_cookie(page_url: &str, assignment: &str, partition: &str) {
    let (scheme, host, path) = match split_page_url(page_url) {
        Some(t) => t,
        None => return,
    };
    if let Some(p) = parse_set_cookie(assignment, &scheme, &host, &path, true, partition) {
        apply(p, true);
    }
}

/// Number of cookies in the jar (diagnostics / tests).
pub fn count() -> usize {
    load();
    JAR.lock().len()
}
