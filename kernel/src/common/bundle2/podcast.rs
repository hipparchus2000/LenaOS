// LENAOS-LINK: 8eddff50-6dba-566f-b881-1d2bc90c8ac2 component=bundle2-podcast area=bundle2-podcast
//! Podcast player: RSS/Atom subscriptions, episode download,
//! playback with resume position, OPML import/export.
//!
//! Subscriptions persist in /PODCAST.TXT (one feed URL per line);
//! downloaded episodes land in /PODCAST/; resume positions in
//! /PODCAST.TXT as `pos=<guid-hash>:<seconds>` lines. Feeds are
//! fetched with the existing HTTP/HTTPS client; parsing is a
//! bounded, tolerant XML scan (no DOM): channel title, item
//! title/guid/pubDate/enclosure. Playback shares the music MP3
//! path, starting at the saved offset.
//!
//! Limits: MP3 enclosures only (the kernel decoder); no chapter
//! marks, no variable speed, downloads are whole-file (cap 64 MiB).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use super::music::play_mp3_file;
use crate::println;

pub const CONFIG: &str = "/PODCAST.TXT";
const MAX_FEED_BYTES: usize = 4 * 1024 * 1024;
const MAX_EPISODE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct Episode {
    pub title: String,
    pub guid: String,
    pub url: String,
    pub published: String,
    pub duration: String,
}

#[derive(Clone, Debug)]
pub struct Feed {
    pub url: String,
    pub title: String,
    pub episodes: Vec<Episode>,
}

struct State {
    feeds: Vec<Feed>,
    positions: Vec<(String, u32)>, // guid-hash -> seconds
    loaded: bool,
}

static STATE: Mutex<State> = Mutex::new(State { feeds: Vec::new(), positions: Vec::new(), loaded: false });

fn guid_key(guid: &str) -> String {
    // Guarded slice: same 8 bytes (the digest is 32),
    // no slice-bounds goal resting on the digest length.
    let digest = crate::crypto::sha256::hash(guid.as_bytes());
    super::hex_encode(digest.get(..8).unwrap_or(&[]))
}

fn load_config() {
    let mut st = STATE.lock();
    if st.loaded {
        return;
    }
    st.loaded = true;
    if let Some(data) = crate::fs::boot_disk::read_file(CONFIG) {
        for line in String::from_utf8_lossy(&data).lines() {
            let line = line.trim();
            if let Some(pos) = line.strip_prefix("pos=") {
                if let Some((k, v)) = pos.split_once(':') {
                    if let Ok(secs) = v.parse() {
                        // First position for a key wins (play
                        // finds/updates the first); duplicates
                        // in a hand-edited file are dropped.
                        if !st.positions.iter().any(|(key, _)| key == k) {
                            st.positions.push((String::from(k), secs));
                        }
                    }
                }
            } else if line.starts_with("http://") || line.starts_with("https://") {
                if !st.feeds.iter().any(|f| f.url == line) {
                    st.feeds.push(Feed { url: String::from(line), title: String::new(), episodes: Vec::new() });
                }
            }
        }
    }
}

fn save_config() {
    let st = STATE.lock();
    let mut text = String::new();
    for f in &st.feeds {
        text.push_str(&f.url);
        text.push('\n');
    }
    for (k, secs) in &st.positions {
        text.push_str(&format!("pos={}:{}\n", k, secs));
    }
    drop(st);
    if !crate::fs::boot_disk::write_file(CONFIG, text.as_bytes()) {
        println!("[podcast] WARNING: could not write {}", CONFIG);
    }
}

// ============================ feed parsing ============================

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    // Counted loop (round 28): each pass consumes at
    // least "&;" (2 chars), so s.len() + 1 passes bound
    // it; guarded get() slices carry no bounds goal.
    for _step in 0..s.len().saturating_add(1) {
        let Some(idx) = rest.find('&') else { break };
        out.push_str(rest.get(..idx).unwrap_or(""));
        let tail = rest.get(idx..).unwrap_or("");
        let Some(semi) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let entity = tail.get(1..semi).unwrap_or("");
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Some(c) = u32::from_str_radix(entity.get(2..).unwrap_or(""), 16).ok().and_then(char::from_u32) {
                    out.push(c);
                }
            }
            _ if entity.starts_with('#') => {
                if let Some(c) = entity.get(1..).unwrap_or("").parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(c);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = tail.get(semi.saturating_add(1)..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn strip_cdata(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix("<![CDATA[").and_then(|v| v.strip_suffix("]]>")).unwrap_or(t)
}

/// Text of the first `<tag>...</tag>` in `xml` (namespace prefix
/// on the tag in the document is tolerated by also trying the
/// bare local name search the caller passes).
fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let mut search = xml;
    // Counted loop (round 28): a rejected match advances
    // search past "<tag" (>= 1 char), so xml.len() + 1
    // passes bound it; guarded get() slices throughout.
    for _step in 0..xml.len().saturating_add(1) {
        let start = search.find(&open)?;
        let after = search.get(start.saturating_add(open.len())..).unwrap_or("");
        // Next char must end the tag name (>, space, /).
        match after.chars().next() {
            Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('/') => {}
            _ => {
                search = after;
                continue;
            }
        }
        let gt = after.find('>')?;
        if after.get(..gt).unwrap_or("").ends_with('/') {
            return Some(String::new());
        }
        let content = after.get(gt.saturating_add(1)..).unwrap_or("");
        let close = format!("</{}>", tag);
        let end = content.find(&close)?;
        return Some(xml_unescape(strip_cdata(content.get(..end).unwrap_or(""))));
    }
    None
}

fn attr_value(tag_xml: &str, attr: &str) -> Option<String> {
    // attr="..." or attr='...'. The attribute name must
    // start the string or follow whitespace, so a longer
    // attribute ending in the same name (data-url= when
    // looking for url=, data-xmlUrl= for xmlUrl=) does
    // not shadow the real one (round 28 bug: the first
    // substring match won, enclosure/OPML URLs could be
    // taken from data-* attributes).
    let needle = format!("{}=", attr);
    let mut search = tag_xml;
    // Counted loop: a rejected match advances >= 1 char.
    for _step in 0..tag_xml.len().saturating_add(1) {
        let start = search.find(&needle)?;
        let before_ok = start == 0
            || matches!(
                search.get(..start).unwrap_or("").chars().last(),
                Some(' ') | Some('\t') | Some('\n') | Some('\r')
            );
        if !before_ok {
            search = search.get(start.saturating_add(1)..).unwrap_or("");
            continue;
        }
        let rest = search.get(start.saturating_add(needle.len())..).unwrap_or("");
        let quote = rest.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let end = rest.get(1..).unwrap_or("").find(quote)?;
        return Some(xml_unescape(rest.get(1..1usize.saturating_add(end)).unwrap_or("")));
    }
    None
}

/// Parse an RSS 2.0 / Atom feed. Pure; selftest-fed.
pub fn parse_feed(xml: &str) -> Feed {
    let mut feed = Feed { url: String::new(), title: String::new(), episodes: Vec::new() };
    // Channel/feed title is the first <title> before the first item.
    let first_item = xml.find("<item").unwrap_or(xml.len()).min(xml.find("<entry").unwrap_or(xml.len()));
    feed.title = tag_text(xml.get(..first_item).unwrap_or(""), "title").unwrap_or_default();
    for chunk in xml.split("<item").skip(1) {
        // "<itemized>" etc. is not an item: the char after
        // "<item" must end the tag name (round 28).
        if !matches!(chunk.chars().next(), Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('/')) {
            continue;
        }
        let item = chunk.split("</item>").next().unwrap_or(chunk);
        let mut ep = Episode {
            title: tag_text(item, "title").unwrap_or_default(),
            guid: tag_text(item, "guid").unwrap_or_default(),
            published: tag_text(item, "pubDate").unwrap_or_default(),
            duration: tag_text(item, "itunes:duration").unwrap_or_default(),
            url: String::new(),
        };
        // Enclosure scan: "<enclosurex ...>" is not an
        // enclosure; keep scanning past phantoms. Counted
        // loop: each pass advances past "<enclosure".
        let mut search = item;
        for _step in 0..item.len().saturating_add(1) {
            let Some(enc_start) = search.find("<enclosure") else { break };
            let enc = search.get(enc_start..).unwrap_or("");
            if matches!(
                enc.get(10..).unwrap_or("").chars().next(),
                Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('/')
            ) {
                let enc_end = enc.find('>').unwrap_or(enc.len());
                ep.url = attr_value(enc.get(..enc_end).unwrap_or(""), "url").unwrap_or_default();
                break;
            }
            search = enc.get(10..).unwrap_or("");
        }
        if ep.guid.is_empty() {
            ep.guid = ep.url.clone();
        }
        if !ep.url.is_empty() {
            feed.episodes.push(ep);
        }
        if feed.episodes.len() >= 200 {
            break;
        }
    }
    if feed.episodes.is_empty() {
        // Atom entries with <link rel="enclosure" href="..."/>.
        for chunk in xml.split("<entry").skip(1) {
            // "<entrypoint>" etc. is not an entry.
            if !matches!(chunk.chars().next(), Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('/')) {
                continue;
            }
            let entry = chunk.split("</entry>").next().unwrap_or(chunk);
            let mut ep = Episode {
                title: tag_text(entry, "title").unwrap_or_default(),
                guid: tag_text(entry, "id").unwrap_or_default(),
                published: tag_text(entry, "updated").unwrap_or_default(),
                duration: String::new(),
                url: String::new(),
            };
            let mut search = entry;
            // Counted loop: each pass advances past the
            // "<link...>" tag (or the loop bound ends it).
            for _step in 0..entry.len().saturating_add(1) {
                let Some(ls) = search.find("<link") else { break };
                let link = search.get(ls..).unwrap_or("");
                let end = link.find('>').unwrap_or(link.len());
                let tag = link.get(..end).unwrap_or("");
                // "<linkfoo ...>" is not a link element.
                if matches!(
                    link.get(5..).unwrap_or("").chars().next(),
                    Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('/')
                ) && attr_value(tag, "rel").as_deref() == Some("enclosure")
                {
                    ep.url = attr_value(tag, "href").unwrap_or_default();
                    break;
                }
                search = link.get(end..).unwrap_or("");
            }
            if ep.guid.is_empty() {
                ep.guid = ep.url.clone();
            }
            if !ep.url.is_empty() {
                feed.episodes.push(ep);
            }
            // Same 200-episode cap as RSS (round 28: Atom
            // was uncapped, 201+ entries all kept).
            if feed.episodes.len() >= 200 {
                break;
            }
        }
    }
    feed
}

/// OPML: extract xmlUrl attributes. Pure.
pub fn parse_opml(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut search = xml;
    // Counted loop: each pass advances past "xmlUrl".
    for _step in 0..xml.len().saturating_add(1) {
        let Some(idx) = search.find("xmlUrl") else { break };
        let tail = search.get(idx..).unwrap_or("");
        // "data-xmlUrl=" is not xmlUrl: the tail slice
        // would hide the name char before the match, so
        // check it here (round 28).
        let name_char = match search.get(..idx).unwrap_or("").chars().last() {
            Some(c) => c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'),
            None => false,
        };
        if !name_char {
            if let Some(url) = attr_value(tail, "xmlUrl") {
                // http(s) only: a bare "http" prefix accepted
                // e.g. "httpevil://..." (round 28), which then
                // never reloads from /PODCAST.TXT.
                if (url.starts_with("http://") || url.starts_with("https://")) && !out.contains(&url) {
                    out.push(url);
                }
            }
        }
        search = tail.get(6..).unwrap_or("");
    }
    out
}

pub fn make_opml(feeds: &[Feed]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<opml version=\"2.0\"><head><title>LenaOS podcasts</title></head><body>\n",
    );
    for f in feeds {
        // Escape &, <, > and the attribute quote (& first).
        let title = f.title.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
        let url = f.url.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
        out.push_str(&format!("<outline text=\"{}\" type=\"rss\" xmlUrl=\"{}\"/>\n", title, url));
    }
    out.push_str("</body></opml>\n");
    out
}

// ============================ operations ============================

fn fetch(url: &str) -> Result<Vec<u8>, String> {
    super::ensure_network();
    let resp = crate::net::http::get(url).map_err(|e| format!("fetch {} failed: {:?}", url, e))?;
    if resp.status != 200 {
        return Err(format!("fetch {} -> HTTP {}", url, resp.status));
    }
    Ok(resp.body)
}

pub fn add_feed(url: &str) -> Result<(), String> {
    // Subscriptions persist one URL per line in
    // /PODCAST.TXT and reload only http(s) lines: reject
    // anything else, and any whitespace (a newline in
    // the URL would inject extra config lines, e.g. a
    // forged pos= resume position; round 28).
    if !(url.starts_with("http://") || url.starts_with("https://"))
        || url.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
    {
        return Err(String::from("feed URL must be http(s) with no whitespace"));
    }
    load_config();
    {
        let st = STATE.lock();
        if st.feeds.iter().any(|f| f.url == url) {
            return Err(String::from("already subscribed"));
        }
    }
    let data = fetch(url)?;
    if data.len() > MAX_FEED_BYTES {
        return Err(String::from("feed too large"));
    }
    let mut feed = parse_feed(&String::from_utf8_lossy(&data));
    if feed.episodes.is_empty() {
        return Err(String::from("no episodes with enclosures in feed"));
    }
    feed.url = String::from(url);
    println!("[podcast] subscribed: {} ({} episodes)", feed.title, feed.episodes.len());
    STATE.lock().feeds.push(feed);
    save_config();
    Ok(())
}

pub fn refresh() {
    load_config();
    let urls: Vec<String> = STATE.lock().feeds.iter().map(|f| f.url.clone()).collect();
    for url in urls {
        match fetch(&url) {
            Ok(data) if data.len() <= MAX_FEED_BYTES => {
                let parsed = parse_feed(&String::from_utf8_lossy(&data));
                let mut st = STATE.lock();
                if let Some(f) = st.feeds.iter_mut().find(|f| f.url == url) {
                    f.title = parsed.title;
                    f.episodes = parsed.episodes;
                    println!("[podcast] {}: {} episodes", f.title, f.episodes.len());
                }
            }
            Ok(_) => println!("[podcast] {} too large, skipped", url),
            Err(e) => println!("[podcast] refresh failed: {}", e),
        }
    }
}

fn episode_path(ep: &Episode) -> String {
    let key = guid_key(&ep.guid);
    format!("/PODCAST/{}.MP3", key.get(..8).unwrap_or(&key).to_ascii_uppercase())
}

pub fn download(feed_idx: usize, ep_idx: usize) -> Result<String, String> {
    load_config();
    let ep = {
        let st = STATE.lock();
        st.feeds
            .get(feed_idx)
            .and_then(|f| f.episodes.get(ep_idx))
            .cloned()
            .ok_or("no such episode (podcast refresh first)")?
    };
    let _ = crate::fs::boot_disk::create_dir("/PODCAST");
    let path = episode_path(&ep);
    if crate::fs::boot_disk::is_file(&path) {
        println!("[podcast] already downloaded: {}", path);
        return Ok(path);
    }
    println!("[podcast] downloading {} from {}", ep.title, ep.url);
    let data = fetch(&ep.url)?;
    if data.len() > MAX_EPISODE_BYTES {
        return Err(String::from("episode too large"));
    }
    if crate::drivers::audio::mp3::probe(&data).is_none() {
        return Err(String::from("downloaded file is not MP3 (only MP3 enclosures supported)"));
    }
    if !crate::fs::boot_disk::write_file(&path, &data) {
        return Err(format!("could not write {}", path));
    }
    println!("[podcast] downloaded {} bytes to {}", data.len(), path);
    super::notify::post("Podcast", &ep.title, "Episode downloaded");
    Ok(path)
}

pub fn play(feed_idx: usize, ep_idx: usize) {
    match download(feed_idx, ep_idx) {
        Ok(path) => {
            let (guid, title) = {
                let st = STATE.lock();
                match st.feeds.get(feed_idx).and_then(|f| f.episodes.get(ep_idx)) {
                    Some(ep) => (ep.guid.clone(), ep.title.clone()),
                    None => {
                        println!("[podcast] play FAILED: no such episode");
                        return;
                    }
                }
            };
            let key = guid_key(&guid);
            let resume = STATE
                .lock()
                .positions
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, s)| *s)
                .unwrap_or(0);
            println!("[podcast] playing {} (resume {}s)", title, resume);
            let started = crate::drivers::timer::elapsed_ms();
            // Saturating throughout (round 28): the resume
            // position comes from /PODCAST.TXT and can be
            // u32::MAX, where resume * 1000 panicked with
            // overflow checks (wrapped in release).
            play_mp3_file(&path, resume.saturating_mul(1000));
            let played = (crate::drivers::timer::elapsed_ms().saturating_sub(started) / 1000).min(u32::MAX as u64) as u32;
            // Blocking playback: if it returned, the episode ended
            // (or failed); record the furthest position reached.
            let mut st = STATE.lock();
            if let Some(slot) = st.positions.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = resume.saturating_add(played);
            } else {
                st.positions.push((key, resume.saturating_add(played)));
            }
            drop(st);
            save_config();
        }
        Err(e) => println!("[podcast] play FAILED: {}", e),
    }
}

pub fn handle_command(rest: &str) {
    load_config();
    let (sub, arg) = match rest.split_once(' ') {
        Some((s, a)) => (s, a.trim()),
        None => (rest, ""),
    };
    match sub {
        "" | "list" => {
            let st = STATE.lock();
            if st.feeds.is_empty() {
                println!("[podcast] no subscriptions (podcast add <feed-url>)");
            }
            for (i, f) in st.feeds.iter().enumerate() {
                println!("[podcast] {}: {} ({} episodes) {}", i, f.title, f.episodes.len(), f.url);
            }
        }
        "add" => {
            if arg.is_empty() {
                println!("Usage: podcast add <feed-url>");
            } else if let Err(e) = add_feed(arg) {
                println!("[podcast] add FAILED: {}", e);
            }
        }
        "remove" => {
            if let Ok(i) = arg.parse::<usize>() {
                let mut st = STATE.lock();
                if i < st.feeds.len() {
                    let f = st.feeds.remove(i);
                    drop(st);
                    save_config();
                    println!("[podcast] unsubscribed {}", f.url);
                } else {
                    println!("[podcast] no feed {}", i);
                }
            } else {
                println!("Usage: podcast remove <index>");
            }
        }
        "refresh" => refresh(),
        "episodes" => {
            // Empty arg defaults to feed 0; a present but
            // unparsable index (incl. overflow) is an
            // error, not silently feed 0 (round 28).
            let feed_idx: usize = if arg.is_empty() {
                0
            } else {
                match arg.parse() {
                    Ok(i) => i,
                    Err(_) => {
                        println!("Usage: podcast episodes <feed>");
                        return;
                    }
                }
            };
            let st = STATE.lock();
            match st.feeds.get(feed_idx) {
                Some(f) => {
                    for (i, ep) in f.episodes.iter().take(50).enumerate() {
                        println!("[podcast] {}.{} {} [{}] {}", feed_idx, i, ep.title, ep.duration, ep.published);
                    }
                    if f.episodes.is_empty() {
                        println!("[podcast] no episodes loaded (podcast refresh)");
                    }
                }
                None => println!("[podcast] no feed {} (podcast list)", feed_idx),
            }
        }
        "download" | "play" => {
            let mut parts = arg.split_whitespace();
            let mut idx = [0usize; 2];
            let mut bad = false;
            for slot in idx.iter_mut() {
                match parts.next() {
                    None => {}
                    Some(v) => match v.parse() {
                        Ok(i) => *slot = i,
                        Err(_) => bad = true,
                    },
                }
            }
            if bad {
                println!("Usage: podcast download|play <feed> <ep>");
                return;
            }
            let [feed_idx, ep_idx] = idx;
            if sub == "play" {
                play(feed_idx, ep_idx);
            } else if let Err(e) = download(feed_idx, ep_idx) {
                println!("[podcast] download FAILED: {}", e);
            }
        }
        "opml" => {
            // podcast opml export <path> | import <path>
            let mut parts = arg.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("export"), Some(path)) => {
                    let xml = make_opml(&STATE.lock().feeds);
                    if crate::fs::boot_disk::write_file(path, xml.as_bytes()) {
                        println!("[podcast] OPML exported to {}", path);
                    } else {
                        println!("[podcast] OPML export FAILED");
                    }
                }
                (Some("import"), Some(path)) => {
                    match crate::fs::boot_disk::read_file(path) {
                        Some(data) => {
                            let urls = parse_opml(&String::from_utf8_lossy(&data));
                            println!("[podcast] OPML: {} feeds", urls.len());
                            for url in urls {
                                if let Err(e) = add_feed(&url) {
                                    println!("[podcast] import {}: {}", url, e);
                                }
                            }
                        }
                        None => println!("[podcast] cannot read {}", path),
                    }
                }
                _ => println!("Usage: podcast opml export|import <path>"),
            }
        }
        _ => println!("Usage: podcast [add <url>|list|remove <i>|refresh|episodes <feed>|download <feed> <ep>|play <feed> <ep>|opml export|import <path>]"),
    }
}
