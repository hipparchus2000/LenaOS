//! Host regression tests for the Rattle round 28
//! bundle2-podcast bug merge-backs. Reproduced pre-fix
//! on contract-stripped Rattle (overflow-checks on):
//!   - play with resume=u32::MAX from /PODCAST.TXT
//!     panicked: attempt to multiply with overflow
//!     (resume * 1000; wrapped in release). Saturating
//!     mul/add and elapsed subtraction now.
//!   - attr_value substring match: enclosure
//!     data-url="http://bad" shadowed url="http://good"
//!     (same data-xmlUrl= in OPML, data-rel=/data-href=
//!     in Atom). Attribute name must now start the
//!     string or follow whitespace.
//!   - Atom episodes uncapped (201 entries -> 201)
//!     where RSS caps at 200. Same cap now.
//!   - add_feed accepted a newline in the URL, which
//!     injected extra /PODCAST.TXT lines (forged pos=
//!     resume). http(s)-only, no whitespace now;
//!     parse_opml likewise rejects bare "http" prefixes
//!     ("httpevil://..." never reloaded from config).
//!   - Phantom elements: <itemized>/<entrypoint>/
//!     <enclosurex>/<linkfoo> parsed as real ones.
//!   - make_opml did not escape < > in title/url.
//!   - handle_command mapped unparsable/overflowing
//!     indices to feed/episode 0 (wrong episode played).
//!   - load_config kept duplicate feed/position lines.
//!
//! The real kernel module is included with host stubs
//! for its edges (boot disk, HTTP, timer, MP3 probe,
//! music player, notify; SHA-256 edge is a deterministic
//! stub digest, not cryptography -- guid identity only).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round28_podcast_host_test.rs -o /tmp/r28_podcast
//!   /tmp/r28_podcast
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random values in the good range, 2 above, 2
//! below, storage-type boundaries and halfway points.

extern crate alloc;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod fs {
    pub mod boot_disk {
        use alloc::collections::BTreeMap;
        use alloc::string::String;
        use alloc::vec::Vec;
        pub static FILES: std::sync::Mutex<Option<BTreeMap<String, Vec<u8>>>> =
            std::sync::Mutex::new(None);
        pub fn seed(path: &str, data: &[u8]) {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .insert(path.to_string(), data.to_vec());
        }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().as_ref().and_then(|m| m.get(path).cloned())
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            snapshot(path)
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            seed(path, data);
            true
        }
        pub fn is_file(path: &str) -> bool {
            snapshot(path).is_some()
        }
        pub fn create_dir(_path: &str) -> Result<(), String> {
            Ok(())
        }
    }
}

pub mod net {
    pub mod http {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub struct Response {
            pub status: u16,
            pub body: Vec<u8>,
        }
        pub static QUEUE: std::sync::Mutex<Vec<Result<Response, String>>> =
            std::sync::Mutex::new(Vec::new());
        pub fn queue(status: u16, body: &[u8]) {
            QUEUE.lock().unwrap().push(Ok(Response { status, body: body.to_vec() }));
        }
        pub fn get(_url: &str) -> Result<Response, String> {
            let mut q = QUEUE.lock().unwrap();
            if q.is_empty() {
                Err(String::from("no queued response"))
            } else {
                q.remove(0)
            }
        }
    }
}

pub mod crypto {
    pub mod sha256 {
        // Deterministic stub digest (FNV-1a expanded);
        // guid identity only, not SHA-256.
        pub fn hash(data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            for round in 0..4u64 {
                let mut h: u64 = 0xcbf29ce484222325 ^ round.wrapping_mul(0x9E3779B97F4A7C15);
                for &b in data {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                out[round as usize * 8..round as usize * 8 + 8]
                    .copy_from_slice(&h.to_be_bytes());
            }
            out
        }
    }
}

pub mod drivers {
    pub mod timer {
        pub static NOW: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
        pub fn elapsed_ms() -> u64 {
            *NOW.lock().unwrap()
        }
        pub fn advance_ms(v: u64) {
            let mut n = NOW.lock().unwrap();
            *n = n.saturating_add(v);
        }
    }
    pub mod audio {
        pub mod mp3 {
            pub static PROBE: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(Some(128));
            pub fn probe(_data: &[u8]) -> Option<u32> {
                *PROBE.lock().unwrap()
            }
        }
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
pub fn ensure_network() -> bool {
    true
}
pub mod notify {
    use alloc::string::String;
    use alloc::vec::Vec;
    pub static POSTS: std::sync::Mutex<Vec<(String, String, String)>> =
        std::sync::Mutex::new(Vec::new());
    pub fn post(app: &str, title: &str, body: &str) {
        POSTS.lock().unwrap().push((app.into(), title.into(), body.into()));
    }
}
pub mod music {
    use alloc::string::String;
    use alloc::vec::Vec;
    pub static PLAYS: std::sync::Mutex<Vec<(String, u32)>> =
        std::sync::Mutex::new(Vec::new());
    pub static ADVANCE_MS: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
    pub fn play_mp3_file(path: &str, offset_ms: u32) -> bool {
        PLAYS.lock().unwrap().push((path.into(), offset_ms));
        crate::drivers::timer::advance_ms(*ADVANCE_MS.lock().unwrap());
        true
    }
}
#[path = "../kernel/src/common/bundle2/podcast.rs"]
pub mod podcast;

use podcast::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}

fn rss_n(n: usize) -> String {
    let mut s = String::from("<rss><channel><title>R</title>");
    for i in 0..n {
        s.push_str(&format!(
            "<item><title>E{}</title><guid>g{}</guid><enclosure url=\"http://x.test/{}.mp3\"/></item>",
            i, i, i
        ));
    }
    s.push_str("</channel></rss>");
    s
}
fn atom_n(n: usize) -> String {
    let mut s = String::from("<feed><title>A</title>");
    for i in 0..n {
        s.push_str(&format!(
            "<entry><title>E{}</title><id>urn:{}</id><link rel=\"enclosure\" href=\"http://x.test/{}.mp3\"/></entry>",
            i, i, i
        ));
    }
    s.push_str("</feed>");
    s
}

fn main() {
    // Attr shadowing / phantoms / OPML scheme / escaping.
    let shadow = r#"<rss><channel><title>T</title><item><title>E</title><guid>g1</guid><enclosure data-url="http://bad.test/x.mp3" url="http://good.test/x.mp3"/></item></channel></rss>"#;
    check!("data-url does not shadow", parse_feed(shadow).episodes[0].url == "http://good.test/x.mp3");
    check!(
        "data-xmlUrl does not shadow",
        parse_opml(r#"<outline data-xmlUrl="http://bad.test/f" xmlUrl="http://good.test/f"/>"#)
            == vec!["http://good.test/f".to_string()]
    );
    check!(
        "phantom itemized/entrypoint",
        parse_feed(r#"<rss><channel><title>T</title><itemized><title>X</title><enclosure url="http://x.test/e.mp3"/></itemized></channel></rss>"#)
            .episodes
            .is_empty()
            && parse_feed(r#"<feed><title>T</title><entrypoint><title>X</title><link rel="enclosure" href="http://x.test/e.mp3"/></entrypoint></feed>"#)
                .episodes
                .is_empty()
    );
    check!("opml httpevil dropped", parse_opml(r#"<outline xmlUrl="httpevil://x.test/f"/>"#).is_empty());
    let esc = vec![Feed {
        url: "http://x.test/f?a=<b>".into(),
        title: "A <B> & \"C\"".into(),
        episodes: vec![],
    }];
    check!(
        "make_opml escapes and round-trips",
        make_opml(&esc).contains("A &lt;B&gt; &amp; &quot;C&quot;")
            && parse_opml(&make_opml(&esc)) == vec!["http://x.test/f?a=<b>".to_string()]
    );

    // Caps: limit-1/limit/limit+1, seeded random 3 in /
    // 2 above / 2 below (Jeff).
    for (n, want) in [(199usize, 199usize), (200, 200), (201, 200)] {
        check!("rss cap", parse_feed(&rss_n(n)).episodes.len() == want);
        check!("atom cap", parse_feed(&atom_n(n)).episodes.len() == want);
    }
    let mut rng: u64 = 0x1234_5678_9abc_def0;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for (lo, hi) in [(1usize, 199usize), (1, 199), (1, 199), (201, 400), (201, 400), (0, 0), (0, 1)] {
        let n = lo + (next() % ((hi - lo + 1) as u64)) as usize;
        check!("cap seeded", parse_feed(&atom_n(n)).episodes.len() == n.min(200));
    }
    // Entity codepoint boundaries.
    let title_of = |e: &str| parse_feed(&format!("<rss><channel><title>{}</title></channel></rss>", e)).title;
    check!("entity limit", title_of("&#x10FFFF;") == "\u{10FFFF}");
    check!("entity limit+1 dropped", title_of("&#x110000;").is_empty());
    check!("entity u32 max dropped", title_of("&#4294967295;").is_empty());

    // Seeded config: duplicate lines, resume boundaries
    // (threshold 4294967, type max/halfway, in/above).
    let resumes: [u32; 8] = [4294966, 4294967, 4294968, u32::MAX, u32::MAX / 2, 0, 12345, 5000000];
    let key = |guid: &str| hex_encode(&crypto::sha256::hash(guid.as_bytes())[..8]);
    let mut cfg = String::from("http://example.test/feed.xml\nhttp://example.test/feed.xml\n");
    for (i, secs) in resumes.iter().enumerate() {
        cfg.push_str(&format!("pos={}:{}\n", key(&format!("ep{}", i)), secs));
    }
    cfg.push_str(&format!("pos={}:777\n", key("ep5"))); // duplicate, first wins
    fs::boot_disk::seed(CONFIG, cfg.as_bytes());
    let mut feed_xml = String::from("<rss><channel><title>Seeded</title>");
    for i in 0..resumes.len() {
        feed_xml.push_str(&format!(
            "<item><title>Ep{}</title><guid>ep{}</guid><enclosure url=\"http://x.test/ep{}.mp3\"/></item>",
            i, i, i
        ));
    }
    feed_xml.push_str("</channel></rss>");
    net::http::queue(200, feed_xml.as_bytes());
    refresh();
    for (i, secs) in resumes.iter().enumerate() {
        net::http::queue(200, b"fake mp3");
        check!("download seeded", download(0, i).is_ok());
        play(0, i); // pre-fix: panicked at resume >= 4294968
        check!(
            "resume offset saturating",
            music::PLAYS.lock().unwrap().last().map(|(_, o)| *o)
                == Some(secs.saturating_mul(1000))
        );
    }
    let saved = String::from_utf8_lossy(&fs::boot_disk::snapshot(CONFIG).unwrap()).into_owned();
    check!("config dedup", saved.matches("http://example.test/feed.xml").count() == 1);
    check!("pos max kept", saved.contains(&format!("pos={}:4294967295\n", key("ep3"))));
    // Played time saturates at MAX.
    *music::ADVANCE_MS.lock().unwrap() = (u32::MAX as u64 + 10) * 1000;
    play(0, 3);
    let saved = String::from_utf8_lossy(&fs::boot_disk::snapshot(CONFIG).unwrap()).into_owned();
    check!("played saturates", saved.contains(&format!("pos={}:4294967295\n", key("ep3"))));
    *music::ADVANCE_MS.lock().unwrap() = 0;

    // add_feed validation (config injection etc.).
    check!("newline url rejected", add_feed("http://x.test/f.xml\npos=deadbeef:999999").is_err());
    check!("ftp/httpevil/empty rejected", add_feed("ftp://x.test/f").is_err() && add_feed("httpevil://x.test/f").is_err() && add_feed("").is_err());
    check!("duplicate rejected", add_feed("http://example.test/feed.xml").is_err());

    // Bad indices must not play feed/episode 0.
    let before = music::PLAYS.lock().unwrap().len();
    handle_command("play 99999999999999999999999999 0");
    handle_command("episodes -1");
    play(usize::MAX, usize::MAX);
    check!("bad indices no play", music::PLAYS.lock().unwrap().len() == before);
    check!("download usize max err", download(usize::MAX, 0).is_err());

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
