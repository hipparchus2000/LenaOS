//! Host test for the LenaOS 1.1 services slices:
//! accessibility queue/theme/magnifier
//! (`platform/accessibility11.rs`), IPP client
//! (`platform/ipp.rs`), backup/sync manifest diff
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
#[path = "../kernel/src/common/platform/ipp.rs"]
mod ipp;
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
    check!(sync_manifest::selftest().1 == 0, "sync selftest");
    check!(power_policy::selftest().1 == 0, "power selftest");

    println!("services11 host test: {} checks passed", unsafe { CHECKS });
}
