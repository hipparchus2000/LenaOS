//! Host test for the LenaOS 1.1 services slices:
//! accessibility queue/theme/magnifier
//! (`platform/accessibility11.rs`), IPP client
//! (`platform/ipp.rs`) + discovery/negotiation/polling
//! (`platform/ipp_discovery.rs`, mirrored=no), backup/sync
//! manifest diff
//! (`platform/sync_manifest.rs`) and power policy
//! (`platform/power_policy.rs`).
//!
//! Compiles standalone, no cargo / no kernel build:
//!   rustc -O --edition 2021 tests/services11_host_test.rs -o /tmp/services11_host_test
//!   /tmp/services11_host_test
//!
//! Boundary discipline (Jeff's testing recipe): limits are
//! probed at limit-1 / limit / limit+1, thresholds either
//! side, and malformed wire/manifest input must fail closed.

extern crate alloc;

#[path = "../kernel/src/common/platform/accessibility11.rs"]
mod accessibility11;
mod platform {
    #[path = "../../kernel/src/common/platform/ipp.rs"]
    pub mod ipp;
    #[path = "../../kernel/src/common/platform/ipp_discovery.rs"]
    pub mod ipp_discovery;
}
use platform::ipp;
use platform::ipp_discovery::*;
#[path = "../kernel/src/common/platform/power_policy.rs"]
mod power_policy;
#[path = "../kernel/src/common/platform/sync_manifest.rs"]
mod sync_manifest;

use accessibility11::*;
use ipp::*;
use power_policy::*;
use sync_manifest::*;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 };
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
fn entry(path: &str, size: u64, h: char) -> Entry {
    Entry {
        category: "userfiles".into(),
        path: path.into(),
        size,
        hash: hash(h),
    }
}


// ---- IPP discovery fixture builders ----

fn enc_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_record(out: &mut Vec<u8>, owner: &[u8], rtype: u16, class: u16, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(owner);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

/// One-printer mDNS response with compression pointers:
/// PTR (answer) + SRV/TXT/A (additional). `ttl` applies to
/// every record; `complete=false` sends the PTR alone.
fn printer_response(
    service: &str,
    instance: &str,
    host: &str,
    ip: [u8; 4],
    port: u16,
    rp: &str,
    ttl: u32,
    complete: bool,
) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[2] = 0x84; // QR + authoritative
    out[7] = 1; // ANCOUNT = 1 (PTR)
    if complete {
        out[11] = 3; // ARCOUNT = SRV + TXT + A
    }
    // PTR owner = service name at offset 12; instance rdata
    // is one label + pointer back to it.
    let owner = enc_dns_name(service);
    let instance_rdata_at = 12 + owner.len() + 10;
    let mut instance_rdata = vec![instance.len() as u8];
    instance_rdata.extend_from_slice(instance.as_bytes());
    instance_rdata.extend_from_slice(&[0xC0, 12]);
    dns_record(&mut out, &owner, 12, 1, ttl, &instance_rdata);
    if !complete {
        return out;
    }
    let instance_owner = [0xC0, instance_rdata_at as u8];
    // SRV: priority 0, weight 0, port, target host.
    let mut srv = vec![0, 0, 0, 0];
    srv.extend_from_slice(&port.to_be_bytes());
    srv.extend_from_slice(&enc_dns_name(host));
    dns_record(&mut out, &instance_owner, 33, 0x8001, ttl, &srv);
    // TXT.
    let mut txt = Vec::new();
    for entry in [
        "txtversion=1".to_string(),
        format!("rp={}", rp),
        "ty=Office Laser 4000".to_string(),
        "pdl=application/pdf,text/plain,image/pwg-raster".to_string(),
        "Color=T".to_string(),
        "Duplex=T".to_string(),
    ] {
        txt.push(entry.len() as u8);
        txt.extend_from_slice(entry.as_bytes());
    }
    dns_record(&mut out, &instance_owner, 16, 0x8001, ttl, &txt);
    // A record for the SRV target.
    dns_record(&mut out, &enc_dns_name(host), 1, 0x8001, ttl, &ip);
    out
}

fn job_message(code: u16, job_id: i32, state: Option<i32>) -> Message {
    let mut attributes = vec![Attribute {
        group: group::JOB,
        name: "job-id".into(),
        values: vec![AttrValue::Integer(job_id)],
    }];
    if let Some(state) = state {
        attributes.push(Attribute {
            group: group::JOB,
            name: "job-state".into(),
            values: vec![AttrValue::Enum(state)],
        });
    }
    Message { version: (1, 1), code, request_id: 1, attributes, data_len: 0 }
}

/// Deterministic LCG for the seeded-random legs.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn main() {
    // ---------- announcement queue ----------
    let mut q = AnnounceQueue::new();
    check!(q.is_empty() && q.pop_next().is_none(), "empty queue");
    // FIFO within polite, coalescing repeats.
    q.push("Notification", "mail", Priority::Polite);
    q.push("Notification", "chat", Priority::Polite);
    check!(
        q.push("Notification", "mail", Priority::Polite) == PushOutcome::Coalesced,
        "duplicate coalesces"
    );
    check!(q.len() == 2, "coalesce does not grow queue");
    let first = q.pop_next().unwrap();
    check!(first.text == "mail" && first.repeat == 2, "repeat counted");
    check!(first.spoken().contains("2 times"), "repeat spoken");
    // Assertive evicts stale polite, jumps ahead of polite.
    q.push("Notification", "later", Priority::Polite);
    let out = q.push("Window", "Files", Priority::Assertive);
    check!(matches!(out, PushOutcome::QueuedEvicting(2)), "assertive evicts polite backlog");
    check!(q.peek().unwrap().kind == "Window", "assertive first");
    // Alert clears everything.
    q.push("Window", "Browser", Priority::Assertive);
    q.push("Error", "disk full", Priority::Alert);
    check!(q.len() == 1 && q.peek().unwrap().priority == Priority::Alert, "alert clears");
    q.clear();
    // Cap: fill to QUEUE_CAP, then polite drops, assertive evicts.
    for i in 0..QUEUE_CAP {
        q.push("Notification", &format!("n{}", i), Priority::Polite);
    }
    check!(q.len() == QUEUE_CAP, "queue at cap");
    check!(
        q.push("Notification", "one too many", Priority::Polite)
            == PushOutcome::DroppedIncoming
            || q.len() == QUEUE_CAP,
        "polite at cap bounded"
    );
    // (Polite at cap evicts oldest polite or drops; either way bounded.)
    check!(q.len() <= QUEUE_CAP, "never over cap");
    let before = q.dropped + q.evicted;
    q.push("Window", "Settings", Priority::Assertive);
    check!(q.len() == 1, "assertive cleared polite cap-full queue");
    check!(q.dropped + q.evicted > before, "evictions accounted");
    // Text cap.
    let long = "x".repeat(ANNOUNCE_TEXT_CAP + 50);
    let mut q2 = AnnounceQueue::new();
    q2.push("Test", &long, Priority::Polite);
    check!(
        q2.peek().unwrap().text.chars().count() == ANNOUNCE_TEXT_CAP,
        "text capped"
    );

    // ---------- contrast themes ----------
    for theme in ContrastTheme::ALL {
        let p = theme.palette();
        if theme.is_high_contrast() {
            check!(
                contrast_ratio_x100(p.text, p.window_bg) >= 700,
                "high-contrast theme clears WCAG AAA 7:1"
            );
            check!(
                contrast_ratio_x100(p.menu_bar_text, p.menu_bar_bg) >= 700,
                "menu bar AAA"
            );
        }
        check!(ContrastTheme::from_name(theme.name()) == Some(theme), "theme name round-trip");
    }
    check!(contrast_ratio_x100(0xFF000000, 0xFFFFFFFF) >= 2000, "black/white ~21:1");
    check!(contrast_ratio_x100(0xFFFFFFFF, 0xFFFFFFFF) == 100, "same colour 1:1");
    check!(ContrastTheme::Normal.next() == ContrastTheme::HighDark, "theme cycle");
    check!(ContrastTheme::Inverted.next() == ContrastTheme::Normal, "theme cycle wraps");
    check!(ContrastTheme::from_name("on") == Some(ContrastTheme::HighDark), "legacy on");
    check!(ContrastTheme::from_name("bogus").is_none(), "bogus theme rejected");

    // ---------- magnification ----------
    check!(parse_magnifier("1") == Some(10), "1x");
    check!(parse_magnifier("1.5") == Some(15), "1.5x");
    check!(parse_magnifier("4.0x") == Some(40), "4.0x suffix");
    check!(parse_magnifier("0.5").is_none(), "below range rejected");
    check!(parse_magnifier("4.5").is_none(), "above range rejected");
    check!(parse_magnifier("2.3").is_none(), "non-half-step rejected");
    check!(parse_magnifier("").is_none() && parse_magnifier("abc").is_none(), "junk rejected");
    check!(clamp_magnifier_tenths(0) == 10, "clamp low");
    check!(clamp_magnifier_tenths(999) == 40, "clamp high");
    check!(clamp_magnifier_tenths(23) == 25, "snap to half step");
    check!(next_magnifier_tenths(35) == 40 && next_magnifier_tenths(40) == 10, "cycle wraps");
    check!(magnifier_label(10) == "1x" && magnifier_label(25) == "2.5x", "labels");
    check!(magnifier_src_index(100, 20) == 50, "2x src index");
    check!(magnifier_src_index(100, 15) == 66, "1.5x src index");
    check!(magnifier_src_index(0, 40) == 0, "origin");

    // ---------- IPP encode/decode ----------
    let opts = JobOptions {
        copies: Some(2),
        sides: Some("two-sided-long-edge".into()),
        media: Some("iso_a4_210x297mm".into()),
        orientation: Some(4),
        quality: Some(5),
        color_mode: Some("monochrome".into()),
        page_ranges: Some((1, 3)),
    };
    let req = print_job_request(
        "ipp://192.168.1.50:631/ipp/print",
        "report.pdf",
        "application/pdf",
        b"%PDF-fake",
        &opts,
        42,
    );
    let m = parse_message(&req).expect("print-job parses");
    check!(m.code == op::PRINT_JOB && m.request_id == 42, "op + request-id");
    check!(m.data_len == 9, "document follows attributes");
    check!(m.get_int("copies") == Some(2), "copies");
    check!(m.get_text("sides").as_deref() == Some("two-sided-long-edge"), "sides");
    check!(m.get_text("printer-uri").unwrap().contains("192.168.1.50"), "uri");
    check!(
        m.get("page-ranges").unwrap().values[0] == AttrValue::Range(1, 3),
        "range value"
    );
    check!(
        m.attributes.iter().any(|a| a.group == group::JOB && a.name == "copies"),
        "job group tag"
    );
    // Copies clamped to sane range.
    let req = print_job_request("ipp://x/ipp/print", "t", "text/plain", b"", &JobOptions {
        copies: Some(100000),
        ..Default::default()
    }, 1);
    check!(parse_message(&req).unwrap().get_int("copies") == Some(999), "copies clamp");

    // Get-Printer-Attributes with 1setOf requested-attributes.
    let req = get_printer_attributes_request(
        "ipp://x/ipp/print",
        &["printer-name", "printer-state", "document-format-supported"],
        2,
    );
    let m = parse_message(&req).unwrap();
    check!(m.code == op::GET_PRINTER_ATTRIBUTES, "gpa op");
    check!(m.get("requested-attributes").unwrap().values.len() == 3, "1setOf values");

    // Cancel / get-jobs builders.
    let m = parse_message(&job_request(op::CANCEL_JOB, "ipp://x/ipp/print", 7, 3)).unwrap();
    check!(m.code == op::CANCEL_JOB && m.job_id() == Some(7), "cancel-job");
    let m = parse_message(&get_jobs_request("ipp://x/ipp/print", "not-completed", 10, 4)).unwrap();
    check!(m.get_int("limit") == Some(10), "get-jobs limit");

    // Response fixture: printer attributes incl. multi-valued
    // keyword set, enum, boolean, resolution, collection,
    // out-of-band unsupported.
    let mut resp = vec![1u8, 1, 0, 0, 0, 0, 0, 9, group::PRINTER];
    let attr = |resp: &mut Vec<u8>, t: u8, name: &str, v: &[u8]| {
        resp.push(t);
        resp.extend_from_slice(&(name.len() as u16).to_be_bytes());
        resp.extend_from_slice(name.as_bytes());
        resp.extend_from_slice(&(v.len() as u16).to_be_bytes());
        resp.extend_from_slice(v);
    };
    attr(&mut resp, tag::NAME, "printer-name", b"Office Laser");
    attr(&mut resp, tag::ENUM, "printer-state", &3i32.to_be_bytes());
    attr(&mut resp, tag::BOOLEAN, "printer-is-accepting-jobs", &[1]);
    attr(&mut resp, tag::KEYWORD, "document-format-supported", b"application/pdf");
    attr(&mut resp, tag::KEYWORD, "", b"text/plain");
    attr(&mut resp, tag::KEYWORD, "", b"image/pwg-raster");
    let mut res = 600i32.to_be_bytes().to_vec();
    res.extend_from_slice(&600i32.to_be_bytes());
    res.push(3);
    attr(&mut resp, tag::RESOLUTION, "printer-resolution-default", &res);
    attr(&mut resp, tag::UNSUPPORTED_VALUE, "finishings-supported", &[]);
    // Collection: media-col-ready { media-size {x=21000 y=29700} }
    attr(&mut resp, tag::BEG_COLLECTION, "media-col-ready", &[]);
    attr(&mut resp, tag::MEMBER_NAME, "", b"media-size");
    attr(&mut resp, tag::BEG_COLLECTION, "", &[]);
    attr(&mut resp, tag::MEMBER_NAME, "", b"x-dimension");
    attr(&mut resp, tag::INTEGER, "", &21000i32.to_be_bytes());
    attr(&mut resp, tag::MEMBER_NAME, "", b"y-dimension");
    attr(&mut resp, tag::INTEGER, "", &29700i32.to_be_bytes());
    attr(&mut resp, tag::END_COLLECTION, "", &[]);
    attr(&mut resp, tag::END_COLLECTION, "", &[]);
    resp.push(group::END);
    let m = parse_message(&resp).expect("printer attrs parse");
    check!(m.code == 0 && is_success(m.code), "successful-ok");
    check!(m.get_text("printer-name").as_deref() == Some("Office Laser"), "name attr");
    check!(m.get_int("printer-state") == Some(3), "enum attr");
    check!(
        m.get("document-format-supported").unwrap().values.len() == 3,
        "multi-valued formats"
    );
    check!(
        m.get_text("printer-resolution-default").as_deref() == Some("600x600dpi"),
        "resolution describe"
    );
    check!(
        m.get_text("media-col-ready").unwrap().contains("x-dimension=21000"),
        "nested collection"
    );
    check!(
        matches!(m.get("finishings-supported").unwrap().values[0], AttrValue::OutOfBand(0x10)),
        "out-of-band kept"
    );
    // Malformed input fails closed.
    check!(parse_message(&[]).is_err(), "empty rejected");
    check!(parse_message(&[1, 1, 0, 0, 0, 0, 0]).is_err(), "short rejected");
    check!(parse_message(&resp[..resp.len() - 3]).is_err(), "truncated rejected");
    let mut bad = resp.clone();
    bad[10] = 0xFF; // corrupt a name length
    bad[11] = 0xFF;
    check!(parse_message(&bad).is_err(), "absurd length rejected");
    check!(status_name(0x0506) == "server-error-not-accepting-jobs", "status names");
    check!(!is_success(0x0400) && is_success(0x0001), "success range");

    // HTTP wrapper: content-length and chunked.
    let http = build_http_request("10.0.0.5", 631, "/ipp/print", b"BODY");
    check!(http.starts_with(b"POST /ipp/print HTTP/1.1\r\nHost: 10.0.0.5:631"), "http head");
    let (st, body) = parse_http_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: 4\r\n\r\nBODYextra",
    )
    .unwrap();
    check!(st == 200 && body == b"BODY", "content-length body");
    let (st, body) = parse_http_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nBODY\r\n3\r\nbye\r\n0\r\n\r\n",
    )
    .unwrap();
    check!(st == 200 && body == b"BODYbye", "chunked body");
    check!(parse_http_response(b"nonsense").is_err(), "bad http rejected");
    check!(
        parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nshort").is_err(),
        "short body rejected"
    );

    // ---------- IPP discovery: mDNS/DNS-SD ----------
    // Query shape: two PTR questions, QU bit on both.
    let query = build_mdns_query();
    check!(query[4] == 0 && query[5] == 2, "mdns query qdcount 2");
    check!(
        query.windows(5).any(|w| w == b"_ipp\x04") || query.windows(4).any(|w| w == b"_ipp"),
        "mdns query asks _ipp"
    );
    check!(
        query.windows(5).any(|w| w == b"_ipps"),
        "mdns query asks _ipps"
    );
    check!(
        query.windows(2).filter(|w| *w == [0x80, 0x01]).count() == 2,
        "mdns query QU bit on both questions"
    );

    // Complete _ipp response assembles into a printer.
    let resp = printer_response(
        "_ipp._tcp.local", "Office Laser", "laser.local",
        [192, 168, 1, 50], 631, "ipp/print", 4500, true,
    );
    let parsed = parse_mdns_response(&resp, 1_000).expect("ipp response parses");
    check!(parsed.printers.len() == 1 && parsed.goodbyes.is_empty(), "one printer discovered");
    let printer = &parsed.printers[0];
    check!(printer.instance == "Office Laser", "instance name");
    check!(printer.service == ServiceKind::Ipp, "service kind ipp");
    check!(
        printer.uri.canonical() == "ipp://192.168.1.50:631/ipp/print",
        "uri built from A record + rp"
    );
    check!(printer.ipv4 == Some([192, 168, 1, 50]), "ipv4 from A record");
    check!(printer.model.as_deref() == Some("Office Laser 4000"), "ty model");
    check!(
        printer.formats == vec!["application/pdf", "text/plain", "image/pwg-raster"],
        "pdl formats"
    );
    check!(printer.ttl_s == 4500, "ttl is min of records");
    check!(printer.expires_at_ms == 1_000 + 4_500_000, "expiry from ttl");

    // _ipps is discovered and labelled, never downgraded.
    let resp_tls = printer_response(
        "_ipps._tcp.local", "Secure Laser", "laser.local",
        [192, 168, 1, 50], 631, "ipp/print", 4500, true,
    );
    let parsed_tls = parse_mdns_response(&resp_tls, 0).unwrap();
    check!(parsed_tls.printers[0].service == ServiceKind::Ipps, "service kind ipps");
    check!(
        parsed_tls.printers[0].uri.canonical().starts_with("ipps://"),
        "ipps uri keeps scheme"
    );
    check!(
        parsed_tls.printers[0].describe().contains("will not downgrade"),
        "ipps describe warns"
    );

    // Subtype PTR owner (_universal._sub._ipp._tcp.local,
    // the IPP Everywhere spelling) also discovers. The
    // fixture builder hangs the instance under the owner
    // name, so build it by hand: reuse the base response and
    // check the owner matcher through a subtype response
    // whose PTR target is the base instance name.
    let subtype = printer_response(
        "_universal._sub._ipp._tcp.local", "Office Laser", "laser.local",
        [192, 168, 1, 50], 631, "ipp/print/", 4500, true,
    );
    // Fixture instance is under the subtype owner; SRV/TXT
    // owners point at it, so assembly must still find them
    // or report incomplete — never a wrong printer.
    let parsed = parse_mdns_response(&subtype, 0).unwrap();
    check!(
        parsed.printers.len() == 1 && parsed.printers[0].instance == "Office Laser",
        "subtype ptr recognised with clean instance name"
    );
    check!(
        validate_resource_path("ipp/print/").unwrap() == "/ipp/print",
        "trailing slash rp accepted"
    );

    // Multibyte instance names survive suffix stripping.
    let cafe = printer_response(
        "_ipp._tcp.local", "Caf\u{e9} Laser", "cafe.local",
        [192, 168, 1, 51], 631, "ipp/print", 4500, true,
    );
    let parsed = parse_mdns_response(&cafe, 0).unwrap();
    check!(
        parsed.printers.len() == 1 && parsed.printers[0].instance == "Caf\u{e9} Laser",
        "multibyte instance name"
    );

    // PTR alone is incomplete, and a follow-up query builds.
    let resp_ptr_only = printer_response(
        "_ipp._tcp.local", "Office Laser", "laser.local",
        [192, 168, 1, 50], 631, "ipp/print", 4500, false,
    );
    let parsed = parse_mdns_response(&resp_ptr_only, 0).unwrap();
    check!(parsed.printers.is_empty() && parsed.incomplete.len() == 1, "ptr-only incomplete");
    check!(build_instance_query(&parsed.incomplete[0]).is_ok(), "follow-up query builds");

    // Cache: ingest, expiry boundary (limit-1 / limit),
    // goodbye removal.
    let mut cache = DiscoveryCache::new();
    cache.ingest(parse_mdns_response(&resp, 0).unwrap(), 0);
    check!(cache.len() == 1, "cache holds printer");
    check!(cache.list(4_499_999).len() == 1, "alive at expiry-1ms");
    check!(cache.list(4_500_000).is_empty(), "expired at expiry");
    cache.ingest(parse_mdns_response(&resp, 0).unwrap(), 0);
    let goodbye = printer_response(
        "_ipp._tcp.local", "Office Laser", "laser.local",
        [192, 168, 1, 50], 631, "ipp/print", 0, false,
    );
    let parsed_bye = parse_mdns_response(&goodbye, 10).unwrap();
    check!(parsed_bye.goodbyes.len() == 1, "ttl0 ptr is goodbye");
    cache.ingest(parsed_bye, 10);
    check!(cache.is_empty(), "goodbye removes from cache");

    // Cache cap boundary: 15 / 16 / 17 distinct printers.
    let mut cache = DiscoveryCache::new();
    for i in 0..(MAX_PRINTERS + 1) {
        let r = printer_response(
            "_ipp._tcp.local", &format!("Printer {}", i), "h.local",
            [10, 0, 0, 9], 631, "ipp/print", 600, true,
        );
        cache.ingest(parse_mdns_response(&r, 0).unwrap(), 0);
        if i == MAX_PRINTERS - 2 {
            check!(cache.len() == MAX_PRINTERS - 1, "cache at cap-1");
        }
        if i == MAX_PRINTERS - 1 {
            check!(cache.len() == MAX_PRINTERS, "cache at cap");
        }
    }
    check!(cache.len() == MAX_PRINTERS && cache.dropped_full == 1, "cache cap+1 refused");
    // Refreshing an existing printer at cap still works.
    let r = printer_response(
        "_ipp._tcp.local", "Printer 0", "h.local",
        [10, 0, 0, 10], 631, "ipp/print", 600, true,
    );
    cache.ingest(parse_mdns_response(&r, 0).unwrap(), 0);
    check!(
        cache.list(0).iter().any(|p| p.ipv4 == Some([10, 0, 0, 10])),
        "refresh at cap updates"
    );

    // Malformed wire input fails closed.
    check!(parse_mdns_response(&[], 0).is_err(), "empty packet rejected");
    check!(parse_mdns_response(&resp[..resp.len() - 2], 0).is_err(), "truncated rejected");
    let mut query_packet = resp.clone();
    query_packet[2] = 0; // QR clear: a query, not a response
    check!(parse_mdns_response(&query_packet, 0).is_err(), "query packet rejected");
    let mut rcode = resp.clone();
    rcode[3] = 3; // NXDOMAIN rcode
    check!(parse_mdns_response(&rcode, 0).is_err(), "error rcode rejected");
    let mut counts = resp.clone();
    counts[6] = 0xFF;
    counts[7] = 0xFF; // absurd answer count
    check!(parse_mdns_response(&counts, 0).is_err(), "absurd record count rejected");
    // Compression pointer to itself (loop shape).
    let mut loopy = vec![0u8; 12];
    loopy[2] = 0x84;
    loopy[7] = 1;
    loopy.extend_from_slice(&[0xC0, 12]); // owner points at itself
    loopy.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 60, 0, 0]);
    check!(parse_mdns_response(&loopy, 0).is_err(), "self pointer rejected");
    // Forward pointer.
    let mut forward = loopy.clone();
    forward[13] = 40;
    forward.resize(64, 0);
    check!(parse_mdns_response(&forward, 0).is_err(), "forward pointer rejected");
    // Reserved label type (0x40).
    let mut reserved = vec![0u8; 12];
    reserved[2] = 0x84;
    reserved[7] = 1;
    reserved.push(0x40);
    reserved.extend_from_slice(&[0u8; 20]);
    check!(parse_mdns_response(&reserved, 0).is_err(), "reserved label rejected");
    // Packet size boundary: pad to limit / limit+1.
    let mut padded = resp.clone();
    padded.resize(MAX_MDNS_PACKET, 0);
    check!(parse_mdns_response(&padded, 0).is_ok(), "packet at size limit ok");
    padded.push(0);
    check!(parse_mdns_response(&padded, 0).is_err(), "packet at limit+1 rejected");
    // Hostile rp refuses the printer, no default-queue fallback.
    let hostile = printer_response(
        "_ipp._tcp.local", "Evil", "evil.local",
        [10, 0, 0, 66], 631, "../../admin", 600, true,
    );
    check!(parse_mdns_response(&hostile, 0).is_err(), "dotdot rp rejected");
    let hostile2 = printer_response(
        "_ipp._tcp.local", "Evil", "evil.local",
        [10, 0, 0, 66], 631, "ipp/%2e%2e/admin", 600, true,
    );
    check!(parse_mdns_response(&hostile2, 0).is_err(), "encoded dotdot rp rejected");
    // SRV port 0 / multicast A record: no usable endpoint.
    let port0 = printer_response(
        "_ipp._tcp.local", "Zero", "z.local",
        [10, 0, 0, 7], 0, "ipp/print", 600, true,
    );
    check!(
        parse_mdns_response(&port0, 0).unwrap().printers.is_empty(),
        "srv port 0 not a printer"
    );
    let mcast_a = printer_response(
        "_ipp._tcp.local", "Group", "g.local",
        [224, 0, 0, 251], 631, "ipp/print", 600, true,
    );
    let parsed = parse_mdns_response(&mcast_a, 0).unwrap();
    check!(
        parsed.printers.len() == 1 && parsed.printers[0].ipv4.is_none(),
        "multicast A record ignored, hostname uri kept"
    );
    // Instance label boundary: 63 ok, 64 is a reserved type.
    let long63 = printer_response(
        "_ipp._tcp.local", &"A".repeat(63), "h.local",
        [10, 0, 0, 8], 631, "ipp/print", 600, true,
    );
    check!(parse_mdns_response(&long63, 0).unwrap().printers.len() == 1, "63-byte label ok");
    let long64 = printer_response(
        "_ipp._tcp.local", &"A".repeat(64), "h.local",
        [10, 0, 0, 8], 631, "ipp/print", 600, true,
    );
    check!(parse_mdns_response(&long64, 0).is_err(), "64-byte label rejected");

    // TXT parsing boundaries and malformed shapes.
    let txt_of = |n: usize| -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..n {
            let entry = format!("k{}=v", i);
            out.push(entry.len() as u8);
            out.extend_from_slice(entry.as_bytes());
        }
        out
    };
    check!(parse_txt_rdata(&txt_of(MAX_TXT_ENTRIES - 1)).is_ok(), "txt entries cap-1");
    check!(parse_txt_rdata(&txt_of(MAX_TXT_ENTRIES)).is_ok(), "txt entries cap");
    check!(parse_txt_rdata(&txt_of(MAX_TXT_ENTRIES + 1)).is_err(), "txt entries cap+1");
    check!(parse_txt_rdata(&[0]).unwrap().is_empty(), "empty txt marker");
    check!(parse_txt_rdata(&[5, b'r', b'p']).is_err(), "truncated txt rejected");
    check!(parse_txt_rdata(&[3, b'a', b'=', 1]).is_err(), "control in txt rejected");
    let dup = parse_txt_rdata(&[4, b'r', b'p', b'=', b'a', 4, b'R', b'P', b'=', b'b']).unwrap();
    check!(txt_get(&dup, "rp") == Some("a"), "txt duplicate key first wins");
    let bare = parse_txt_rdata(&[5, b'C', b'o', b'l', b'o', b'r']).unwrap();
    check!(txt_get(&bare, "color") == Some(""), "txt bare key is boolean");

    // ---------- printer URI validation ----------
    for good in [
        "ipp://192.168.1.50:631/ipp/print",
        "ipp://192.168.1.50/ipp/print",
        "ipps://printer.local:631/ipp/print",
        "ipp://printer.local",
        "ipp://my_printer.local/ipp/print",
        "ipp://[2001:db8::1]:631/ipp/print",
        "ipp://[::1]/ipp/print",
        "IPP://PRINTER.LOCAL/ipp/print",
        "ipp://10.0.0.1:1/ipp/print",
        "ipp://10.0.0.1:65535/ipp/print",
    ] {
        check!(PrinterUri::parse(good).is_ok(), "valid uri accepted");
    }
    check!(
        PrinterUri::parse("ipp://printer.local").unwrap().path == "/ipp/print",
        "empty path defaults to ipp/print"
    );
    check!(
        PrinterUri::parse("IPP://PRINTER.LOCAL/ipp/print").unwrap().canonical()
            == "ipp://printer.local:631/ipp/print",
        "uri canonicalised"
    );
    for bad in [
        "http://192.168.1.50/ipp/print",
        "ipp://user@192.168.1.50/ipp/print",
        "ipp://192.168.1.50/ipp/print#frag",
        "ipp://192.168.1.50/ipp/print?x=1",
        "ipp://192.168.1.50:0/ipp/print",
        "ipp://192.168.1.50:65536/ipp/print",
        "ipp://192.168.1.50:0631/ipp/print",
        "ipp://999.1.1.1/ipp/print",
        "ipp://010.0.0.1/ipp/print",
        "ipp://1.2.3/ipp/print",
        "ipp://0.0.0.0/ipp/print",
        "ipp://224.0.0.251/ipp/print",
        "ipp:///ipp/print",
        "ipp://-bad.local/ipp/print",
        "ipp://bad-.local/ipp/print",
        "ipp://bad..local/ipp/print",
        "ipp://2001:db8::1/ipp/print",
        "ipp://[2001:db8::1%25eth0]/ipp/print",
        "ipp://[2001:db8:::1]/ipp/print",
        "ipp://printer.local/ipp/../admin",
        "ipp://printer.local/ipp/./print",
        "ipp://printer.local/ipp//print",
        "ipp://printer.local/ipp/%2fadmin",
        "ipp://printer.local/ipp/%zz",
        "ipp://printer.local/ipp/pr int",
        "ipp://printer.local\\ipp\\print",
        "ipp://printer.local/ipp/print\r\nInjected: x",
        "",
        "printer.local/ipp/print",
    ] {
        check!(PrinterUri::parse(bad).is_err(), "invalid uri rejected");
    }
    // Path length boundary: limit / limit+1.
    check!(validate_resource_path(&"a".repeat(MAX_PATH_LEN)).is_ok(), "path at limit");
    check!(validate_resource_path(&"a".repeat(MAX_PATH_LEN + 1)).is_err(), "path limit+1");
    check!(validate_resource_path("").unwrap() == "/ipp/print", "empty rp defaults");
    // URI length boundary.
    let long_uri = format!("ipp://h.local/{}", "a".repeat(MAX_URI_LEN));
    check!(PrinterUri::parse(&long_uri).is_err(), "uri over length cap rejected");

    // ---------- capability negotiation ----------
    let base_caps = PrinterCapabilities {
        name: Some("Office Laser".into()),
        state: Some(3),
        accepting_jobs: Some(true),
        formats: vec!["application/pdf".into(), "text/plain".into()],
        media_supported: vec!["iso_a4_210x297mm".into()],
        sides_supported: vec!["one-sided".into(), "two-sided-long-edge".into()],
        color_modes: vec!["color".into(), "monochrome".into()],
        operations_supported: vec![2, 4, 8, 9, 10, 11],
        versions_supported: vec!["1.1".into(), "2.0".into()],
        copies_range: Some((1, 99)),
        orientation_supported: vec![3, 4],
        quality_supported: vec![3, 4, 5],
        ..Default::default()
    };
    let req = |prefs: &[&str], options: JobOptions| NegotiationRequest {
        format_preferences: prefs.iter().map(|f| f.to_string()).collect(),
        options,
        require_duplex: false,
        require_color: false,
        require_media: false,
    };
    let n = negotiate(&base_caps, &req(&["text/plain", "application/pdf"], JobOptions::default())).unwrap();
    check!(n.format == "text/plain" && n.notes.is_empty(), "first common format wins");
    check!(
        negotiate(&base_caps, &req(&["image/png"], JobOptions::default())).is_err(),
        "no common format refused"
    );
    let mut caps = base_caps.clone();
    caps.formats.clear();
    let n = negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).unwrap();
    check!(n.format == "application/pdf" && n.notes.len() == 1, "unknown formats tried with note");
    let mut caps = base_caps.clone();
    caps.accepting_jobs = Some(false);
    check!(negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).is_err(), "not accepting refused");
    let mut caps = base_caps.clone();
    caps.state = Some(5);
    caps.state_reasons = vec!["media-empty".into()];
    let err = negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).unwrap_err();
    check!(err.contains("media-empty"), "stopped reason reported");
    let mut caps = base_caps.clone();
    caps.state = Some(4);
    let n = negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).unwrap();
    check!(n.notes.iter().any(|x| x.contains("busy")), "busy noted, not refused");
    let mut caps = base_caps.clone();
    caps.operations_supported = vec![11];
    check!(negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).is_err(), "no print-job op refused");
    let mut caps = base_caps.clone();
    caps.versions_supported = vec!["1.0".into()];
    check!(negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).is_err(), "ipp 1.0 only refused");
    let mut caps = base_caps.clone();
    caps.versions_supported = vec!["2.0".into()];
    let n = negotiate(&caps, &req(&["application/pdf"], JobOptions::default())).unwrap();
    check!(n.notes.iter().any(|x| x.contains("1.1")), "2.0-only noted");
    // Copies clamp at range boundaries.
    for (want, got) in [(1, 1), (99, 99), (100, 99), (0, 1)] {
        let n = negotiate(&base_caps, &req(&["application/pdf"], JobOptions {
            copies: Some(want),
            ..Default::default()
        })).unwrap();
        check!(n.options.copies == Some(got), "copies clamped to printer range");
    }
    // Sides: preference dropped with note, requirement refused.
    let mut caps = base_caps.clone();
    caps.sides_supported = vec!["one-sided".into()];
    let duplex = JobOptions { sides: Some("two-sided-long-edge".into()), ..Default::default() };
    let n = negotiate(&caps, &req(&["application/pdf"], duplex.clone())).unwrap();
    check!(n.options.sides.is_none() && !n.notes.is_empty(), "unsupported duplex dropped with note");
    let mut r = req(&["application/pdf"], duplex);
    r.require_duplex = true;
    check!(negotiate(&caps, &r).is_err(), "required duplex refused when unsupported");
    // Colour -> monochrome substitution vs requirement.
    let mut caps = base_caps.clone();
    caps.color_modes = vec!["monochrome".into()];
    let colour = JobOptions { color_mode: Some("color".into()), ..Default::default() };
    let n = negotiate(&caps, &req(&["application/pdf"], colour.clone())).unwrap();
    check!(n.options.color_mode.as_deref() == Some("monochrome"), "colour falls back to mono with note");
    let mut r = req(&["application/pdf"], colour);
    r.require_color = true;
    check!(negotiate(&caps, &r).is_err(), "required colour refused on mono printer");
    // Media requirement, orientation/quality drops, bad ranges.
    let media = JobOptions { media: Some("na_letter_8.5x11in".into()), ..Default::default() };
    let n = negotiate(&base_caps, &req(&["application/pdf"], media.clone())).unwrap();
    check!(n.options.media.is_none(), "unsupported media dropped");
    let mut r = req(&["application/pdf"], media);
    r.require_media = true;
    check!(negotiate(&base_caps, &r).is_err(), "required media refused");
    let n = negotiate(&base_caps, &req(&["application/pdf"], JobOptions {
        orientation: Some(6),
        quality: Some(5),
        ..Default::default()
    })).unwrap();
    check!(n.options.orientation.is_none() && n.options.quality == Some(5), "orientation dropped, quality kept");
    check!(
        negotiate(&base_caps, &req(&["application/pdf"], JobOptions {
            page_ranges: Some((5, 2)),
            ..Default::default()
        })).is_err(),
        "inverted page range refused"
    );
    // Capabilities parsed from a wire message.
    let mut resp = vec![2u8, 0, 0, 0, 0, 0, 0, 9, group::PRINTER];
    let attr = |resp: &mut Vec<u8>, t: u8, name: &str, v: &[u8]| {
        resp.push(t);
        resp.extend_from_slice(&(name.len() as u16).to_be_bytes());
        resp.extend_from_slice(name.as_bytes());
        resp.extend_from_slice(&(v.len() as u16).to_be_bytes());
        resp.extend_from_slice(v);
    };
    attr(&mut resp, tag::NAME, "printer-name", b"Office Laser");
    attr(&mut resp, tag::ENUM, "printer-state", &3i32.to_be_bytes());
    attr(&mut resp, tag::BOOLEAN, "printer-is-accepting-jobs", &[1]);
    attr(&mut resp, tag::MIME, "document-format-supported", b"application/pdf");
    attr(&mut resp, tag::ENUM, "operations-supported", &2i32.to_be_bytes());
    attr(&mut resp, tag::ENUM, "", &11i32.to_be_bytes());
    attr(&mut resp, tag::KEYWORD, "ipp-versions-supported", b"1.1");
    let mut range = 1i32.to_be_bytes().to_vec();
    range.extend_from_slice(&99i32.to_be_bytes());
    attr(&mut resp, tag::RANGE, "copies-supported", &range);
    resp.push(group::END);
    let caps = PrinterCapabilities::from_message(&parse_message(&resp).unwrap());
    check!(caps.name.as_deref() == Some("Office Laser"), "caps name from wire");
    check!(caps.operations_supported == vec![2, 11], "caps operations from wire");
    check!(caps.copies_range == Some((1, 99)), "caps copies range from wire");
    check!(caps.accepting_jobs == Some(true), "caps accepting from wire");

    // ---------- job polling state machine ----------
    for (value, state, terminal) in [
        (3, JobState::Pending, false),
        (4, JobState::PendingHeld, false),
        (5, JobState::Processing, false),
        (6, JobState::ProcessingStopped, false),
        (7, JobState::Canceled, true),
        (8, JobState::Aborted, true),
        (9, JobState::Completed, true),
    ] {
        check!(JobState::from_enum(value) == state && state.is_terminal() == terminal, "job-state enum mapping");
    }
    check!(matches!(JobState::from_enum(42), JobState::Unknown(42)), "unknown job-state kept");
    // Happy path with backoff: poll, wait, processing, completed.
    let mut poller = JobPoller::new(7, 0, 120_000, 1_000);
    check!(poller.action(0) == PollAction::PollNow, "first poll immediate");
    poller.record_poll_sent(0);
    check!(poller.action(0) == PollAction::Wait(1_000), "backoff first interval");
    check!(poller.action(999) == PollAction::Wait(1), "wait boundary-1");
    check!(poller.action(1_000) == PollAction::PollNow, "poll at boundary");
    poller.record_poll_sent(1_000);
    check!(
        poller.record_response(1_100, &job_message(0, 7, Some(5))) == PollAction::Wait(1_900),
        "processing waits with doubled interval"
    );
    check!(poller.state == Some(JobState::Processing), "processing state recorded");
    poller.record_poll_sent(3_100);
    check!(
        poller.record_response(3_200, &job_message(0, 7, Some(9)))
            == PollAction::Finished(JobState::Completed),
        "completed is terminal"
    );
    // Terminal is sticky against later contradictory answers.
    check!(
        poller.record_response(4_000, &job_message(0, 7, Some(5)))
            == PollAction::Finished(JobState::Completed),
        "terminal state sticky"
    );
    check!(poller.action(999_999) == PollAction::Finished(JobState::Completed), "finished action sticky");
    // Backoff cap.
    let mut poller = JobPoller::new(7, 0, 600_000, 5_000);
    let mut now = 0u64;
    for _ in 0..6 {
        poller.record_poll_sent(now);
        now = match poller.action(now) {
            PollAction::Wait(ms) => now + ms,
            _ => now,
        };
    }
    check!(poller.action(now - 1) == PollAction::Wait(1), "backoff capped at max interval");
    // Deadline boundary.
    let mut poller = JobPoller::new(7, 0, 10_000, 1_000);
    check!(poller.action(9_999) != PollAction::TimedOut, "before deadline not timed out");
    check!(poller.action(10_000) == PollAction::TimedOut, "at deadline timed out");
    // Attempt cap.
    let mut poller = JobPoller::new(7, 0, 600_000, 250);
    for i in 0..POLL_MAX_ATTEMPTS {
        poller.record_poll_sent(i as u64);
    }
    check!(poller.action(0) == PollAction::TimedOut, "attempt cap times out");
    // Errors: two tolerated, third fails; success resets.
    let mut poller = JobPoller::new(7, 0, 120_000, 250);
    poller.record_poll_sent(0);
    check!(matches!(poller.record_transport_error(0, "boom"), PollAction::Wait(_)), "one error tolerated");
    poller.record_poll_sent(1_000);
    check!(matches!(poller.record_transport_error(1_000, "boom"), PollAction::Wait(_)), "two errors tolerated");
    poller.record_poll_sent(2_000);
    poller.record_response(2_000, &job_message(0, 7, Some(5)));
    check!(poller.consecutive_errors == 0, "success resets error count");
    poller.record_poll_sent(3_000);
    poller.record_transport_error(3_000, "boom");
    poller.record_poll_sent(4_000);
    poller.record_transport_error(4_000, "boom");
    poller.record_poll_sent(5_000);
    check!(
        matches!(poller.record_transport_error(5_000, "boom"), PollAction::Failed(_)),
        "third consecutive error fails polling"
    );
    // Job purged (not-found) is a failure, never a guessed completion.
    let mut poller = JobPoller::new(7, 0, 120_000, 250);
    poller.record_poll_sent(0);
    poller.record_response(0, &job_message(0, 7, Some(5)));
    poller.record_poll_sent(1_000);
    check!(
        matches!(poller.record_response(1_000, &job_message(0x0406, 7, None)), PollAction::Failed(_)),
        "not-found fails, not completes"
    );
    // Wrong job-id / missing state count as errors.
    let mut poller = JobPoller::new(7, 0, 120_000, 250);
    poller.record_poll_sent(0);
    poller.record_response(0, &job_message(0, 8, Some(9)));
    check!(poller.state.is_none() && poller.consecutive_errors == 1, "wrong job-id ignored as error");
    poller.record_poll_sent(1_000);
    poller.record_response(1_000, &job_message(0, 7, None));
    check!(poller.consecutive_errors == 2, "missing job-state is an error");
    // Impressions never run backwards.
    let mut poller = JobPoller::new(7, 0, 120_000, 250);
    let mut msg = job_message(0, 7, Some(5));
    msg.attributes.push(Attribute {
        group: group::JOB,
        name: "job-impressions-completed".into(),
        values: vec![AttrValue::Integer(3)],
    });
    poller.record_poll_sent(0);
    poller.record_response(0, &msg);
    let mut msg = job_message(0, 7, Some(5));
    msg.attributes.push(Attribute {
        group: group::JOB,
        name: "job-impressions-completed".into(),
        values: vec![AttrValue::Integer(1)],
    });
    poller.record_poll_sent(1_000);
    poller.record_response(1_000, &msg);
    check!(poller.impressions_completed == Some(3), "impressions monotonic");

    // ---------- seeded-random / malformed fuzz ----------
    // Random packets, mutated fixtures, random URIs and TXT:
    // parsers must never panic, and anything accepted must
    // satisfy the invariants (bounded printers, re-parseable
    // canonical URI).
    let mut rng = Lcg(0x1995EED);
    for _ in 0..2000 {
        let len = rng.below(600);
        let packet: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if let Ok(parsed) = parse_mdns_response(&packet, 0) {
            check!(parsed.printers.len() <= MAX_MDNS_RECORDS, "fuzz printers bounded");
        }
        let mut mutated = resp.clone();
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(mutated.len());
            mutated[at] = rng.next() as u8;
        }
        if let Ok(parsed) = parse_mdns_response(&mutated, 0) {
            for p in &parsed.printers {
                check!(
                    PrinterUri::parse(&p.uri.canonical()).is_ok(),
                    "fuzz printer uri re-parses"
                );
            }
        }
        let alphabet = b"ipp:/.aZ09-_[]%@?#\\ \r\n";
        let uri: String = (0..rng.below(80))
            .map(|_| alphabet[rng.below(alphabet.len())] as char)
            .collect();
        if let Ok(parsed) = PrinterUri::parse(&uri) {
            check!(
                PrinterUri::parse(&parsed.canonical()) == Ok(parsed),
                "fuzz uri canonical round-trips"
            );
        }
        let txt: Vec<u8> = (0..rng.below(300)).map(|_| rng.next() as u8).collect();
        if let Ok(entries) = parse_txt_rdata(&txt) {
            check!(entries.len() <= MAX_TXT_ENTRIES, "fuzz txt bounded");
        }
    }

    // ---------- manifest diff ----------
    let old = Manifest::from_entries(vec![
        entry("/HOME/A.TXT", 3, 'a'),
        entry("/HOME/B.TXT", 3, 'b'),
        entry("/HOME/C.TXT", 3, 'c'),
        entry("/HOME/GONE.TXT", 5, 'e'),
    ]);
    let new = Manifest::from_entries(vec![
        entry("/HOME/A.TXT", 3, 'a'),       // unchanged
        entry("/HOME/B.TXT", 4, 'd'),       // changed
        entry("/HOME/RENAMED.TXT", 3, 'c'), // rename of C
        entry("/HOME/NEW.TXT", 9, 'f'),     // added
    ]);
    let d = diff(&old, &new);
    check!(d.unchanged == 1, "unchanged count");
    check!(d.changed.len() == 1 && d.changed[0].1.path == "/HOME/B.TXT", "changed");
    check!(d.renamed.len() == 1 && d.renamed[0].1.path == "/HOME/RENAMED.TXT", "renamed by hash");
    check!(d.added.len() == 1 && d.deleted.len() == 1, "added/deleted");
    check!(d.transfer_bytes() == 4 + 9, "transfer bytes exclude rename/unchanged");
    check!(!d.is_empty() && diff(&old, &old).is_empty(), "identity diff empty");
    // Case-insensitive path identity (FAT heritage).
    let lower = Manifest::from_entries(vec![entry("/home/a.txt", 3, 'a')]);
    let upper = Manifest::from_entries(vec![entry("/HOME/A.TXT", 3, 'a')]);
    check!(diff(&lower, &upper).unchanged == 1, "path case-insensitive");
    // Ambiguous rename (same hash twice) stays delete+add.
    let old2 = Manifest::from_entries(vec![entry("/X", 3, 'a'), entry("/Y", 3, 'a')]);
    let new2 = Manifest::from_entries(vec![entry("/Z", 3, 'a')]);
    let d2 = diff(&old2, &new2);
    check!(d2.renamed.is_empty() && d2.added.len() == 1 && d2.deleted.len() == 2, "ambiguous rename not guessed");
    // Parse/serialise round-trip + metadata lines + errors.
    let text = format!(
        "# LenaOS backup manifest v1\ncreated=2026-12-22 10:00\nsecrets=excluded\n{}",
        old.serialise().lines().skip(1).collect::<Vec<_>>().join("\n")
    );
    check!(Manifest::parse(&text).unwrap() == old, "manifest round-trip with metadata");
    check!(Manifest::parse("userfiles|/X|1|zz\n").is_err(), "bad hash rejected");
    check!(Manifest::parse("userfiles|/X|big|").is_err(), "bad size rejected");
    check!(Manifest::parse("garbage line\n").is_err(), "garbage rejected");
    check!(Manifest::parse(&format!("userfiles|/../ETC|1|{}\n", hash('a'))).is_err(), "dotdot path rejected");

    // ---------- three-way sync ----------
    let base = Manifest::from_entries(vec![
        entry("/A", 1, 'a'),
        entry("/B", 1, 'b'),
        entry("/C", 1, 'c'),
        entry("/D", 1, 'd'),
        entry("/E", 1, 'e'),
    ]);
    let local = Manifest::from_entries(vec![
        entry("/A", 2, 'f'), // changed locally -> upload
        entry("/B", 1, 'b'), // unchanged, remote changed -> download
        // C deleted locally, remote unchanged -> delete remote
        entry("/D", 2, 'f'), // both changed differently -> conflict
        // E deleted locally, remote changed -> conflict
        entry("/NEWLOCAL", 1, 'a'),
    ]);
    let remote = Manifest::from_entries(vec![
        entry("/A", 1, 'a'),
        entry("/B", 2, 'f'),
        entry("/C", 1, 'c'),
        entry("/D", 3, 'a'),
        entry("/E", 2, 'f'),
        entry("/NEWREMOTE", 1, 'b'),
    ]);
    let plan = three_way(&base, &local, &remote);
    let find = |p: &str| plan.iter().find(|a| a.describe().contains(p)).unwrap();
    check!(matches!(find("/A"), SyncAction::Upload(_)), "upload");
    check!(matches!(find("/B"), SyncAction::Download(_)), "download");
    check!(matches!(find("/C"), SyncAction::DeleteRemote(_)), "delete remote");
    check!(find("/D").is_conflict(), "both-changed conflict");
    check!(find("/E").is_conflict(), "delete-vs-change conflict");
    check!(matches!(find("/NEWLOCAL"), SyncAction::Upload(_)), "new local uploads");
    check!(matches!(find("/NEWREMOTE"), SyncAction::Download(_)), "new remote downloads");
    // Identical change both sides is not a conflict.
    let both = Manifest::from_entries(vec![entry("/A", 2, 'f')]);
    let plan = three_way(
        &Manifest::from_entries(vec![entry("/A", 1, 'a')]),
        &both,
        &both,
    );
    check!(matches!(plan[0], SyncAction::Unchanged(_)), "identical change ok");

    // ---------- power policy ----------
    let mut pm = PowerManager::default();
    // AC: dim 300, off 600, sleep never. Boundaries either side.
    check!(pm.tick(299, PowerSource::Ac, None).is_empty(), "before dim");
    check!(pm.tick(300, PowerSource::Ac, None) == vec![Action::DimDisplay], "at dim");
    check!(pm.tick(599, PowerSource::Ac, None).is_empty(), "before off");
    check!(pm.tick(600, PowerSource::Ac, None) == vec![Action::DisplayOff], "at off");
    check!(pm.tick(99999, PowerSource::Ac, None).is_empty(), "AC sleep never by default");
    check!(pm.activity() == vec![Action::DisplayOn], "activity wakes");
    check!(pm.activity().is_empty(), "activity when active is silent");
    // Battery: dim 120, off 300, sleep 900 (advisory, auto off).
    check!(pm.tick(119, PowerSource::Battery, Some(80)).is_empty(), "battery before dim");
    check!(pm.tick(120, PowerSource::Battery, Some(80)) == vec![Action::DimDisplay], "battery dim");
    let a = pm.tick(900, PowerSource::Battery, Some(80));
    check!(
        a == vec![Action::DisplayOff, Action::SleepDue { auto: false }],
        "sleep due advisory"
    );
    check!(pm.state == PowerState::SleepDue, "sleep-due state");
    pm.activity();
    // Auto-sleep opt-in flips the flag, nothing else.
    pm.policy.auto_sleep = true;
    let a = pm.tick(900, PowerSource::Battery, Some(80));
    check!(a.contains(&Action::SleepDue { auto: true }), "auto-sleep flag");
    pm.activity();
    // Battery thresholds: low 20, critical 7, hysteresis +3.
    let a = pm.tick(0, PowerSource::Battery, Some(21));
    check!(!a.iter().any(|x| matches!(x, Action::WarnLowBattery { .. })), "21% no warn");
    let a = pm.tick(0, PowerSource::Battery, Some(20));
    check!(a.iter().any(|x| matches!(x, Action::WarnLowBattery { pct: 20 })), "20% warns");
    let a = pm.tick(0, PowerSource::Battery, Some(19));
    check!(!a.iter().any(|x| matches!(x, Action::WarnLowBattery { .. })), "warn once");
    let a = pm.tick(0, PowerSource::Battery, Some(7));
    check!(
        a.iter().any(|x| matches!(x, Action::CriticalBattery { pct: 7, .. })),
        "7% critical"
    );
    let a = pm.tick(0, PowerSource::Battery, Some(23));
    check!(!a.iter().any(|x| matches!(x, Action::BatteryRecovered { .. })), "hysteresis holds");
    let a = pm.tick(0, PowerSource::Battery, Some(24));
    check!(a.iter().any(|x| matches!(x, Action::BatteryRecovered { .. })), "recovered past hysteresis");
    // On AC, low pct does not warn (charging).
    let a = pm.tick(0, PowerSource::Ac, Some(10));
    check!(!a.iter().any(|x| matches!(x, Action::WarnLowBattery { .. })), "AC no low warn");
    // Inhibit holds Active but battery warnings still fire.
    pm.inhibited = true;
    let a = pm.tick(99999, PowerSource::Battery, Some(15));
    check!(!a.iter().any(|x| matches!(x, Action::SleepDue { .. } | Action::DisplayOff)), "inhibit blocks sleep");
    check!(a.iter().any(|x| matches!(x, Action::WarnLowBattery { .. })), "inhibit still warns battery");
    check!(pm.state == PowerState::Active, "inhibit holds active");
    // Policy normalisation: out-of-order timeouts clamped up,
    // critical below low.
    let p = Policy {
        ac: Timeouts { dim_s: 600, display_off_s: 300, sleep_s: 100 },
        battery_low_pct: 10,
        battery_critical_pct: 50,
        ..Policy::default()
    }
    .normalised();
    check!(p.ac.display_off_s == 600 && p.ac.sleep_s == 600, "timeouts normalised");
    check!(p.battery_critical_pct < p.battery_low_pct, "critical below low");

    // In-module selftests agree.
    check!(accessibility11::selftest().1 == 0, "a11y11 selftest");
    check!(ipp::selftest().1 == 0, "ipp selftest");
    check!(platform::ipp_discovery::selftest().1 == 0, "ipp discovery selftest");
    check!(sync_manifest::selftest().1 == 0, "sync selftest");
    check!(power_policy::selftest().1 == 0, "power selftest");

    println!("services11 host test: {} checks passed", unsafe { CHECKS });
}
