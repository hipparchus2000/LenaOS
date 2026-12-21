//! Host regression tests for the Rattle round 27
//! bundle2-music bug merge-back:
//!   match_score overflowed on long unrelated strings:
//!   edit_distance returns usize::MAX/2 over 64 chars,
//!   then `dist * 700` panicked with overflow checks
//!   (wrapped in release, edit_score coincidentally 0).
//!   Saturating multiplication now, score still 0;
//!   token_score likewise, result clamped to 1000.
//! Reproduced pre-fix on contract-stripped Rattle:
//!   thread panicked: attempt to multiply with overflow
//!   match_score("a"*100, "b"*100)
//!
//! The real kernel module is included with host stubs
//! for its edges (boot disk, audio, RNG, whisper).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_r27_music_host_test.rs -o /tmp/r27_music
//!   /tmp/r27_music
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
        use alloc::string::String;
        use alloc::vec::Vec;
        pub fn list_dir(_dir: &str) -> Option<Vec<String>> {
            None
        }
        pub fn is_dir(_path: &str) -> bool {
            false
        }
        pub fn read_file(_path: &str) -> Option<Vec<u8>> {
            Some(alloc::vec![1u8])
        }
    }
}

pub mod drivers {
    pub mod audio {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub static PLAYED: std::sync::Mutex<Vec<(usize, u32)>> =
            std::sync::Mutex::new(Vec::new());
        pub mod mp3 {
            use alloc::string::String;
            use alloc::vec::Vec;
            pub fn decode(_data: &[u8]) -> Result<(Vec<i16>, u32, u16), String> {
                Ok(((0..1000).map(|i| i as i16).collect(), 1000, 1))
            }
        }
        pub fn play_pcm(samples: &[i16], rate: u32) -> Result<String, String> {
            PLAYED.lock().unwrap().push((samples.len(), rate));
            Ok(String::from("stub"))
        }
    }
}

pub mod crypto {
    pub mod rng {
        pub fn random_u64() -> u64 {
            0x9E37_79B9_7F4A_7C15
        }
    }
}

pub mod ai {
    pub mod whisper {
        use alloc::string::String;
        pub fn transcribe_source(_model: &str, _source: &str) -> Option<String> {
            None
        }
    }
}

#[path = "../kernel/src/common/bundle2/music.rs"]
mod music;
use music::*;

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

fn main() {
    // The bug: >64-char unrelated strings (edit cutoff
    // 64: limit-1/limit/limit+1, above, far above).
    for n in [63usize, 64, 65, 66, 100, 1000] {
        check!(
            "long unrelated bounded",
            match_score(&"a".repeat(n), &"b".repeat(n)) <= 1000
        );
    }
    check!(
        "65 unrelated zero, no overflow",
        match_score(&"a".repeat(65), &"b".repeat(65)) == 0
    );
    check!(
        "100 unrelated zero, no overflow",
        match_score(&"a".repeat(100), &"b".repeat(100)) == 0
    );
    check!(
        "long exact/containment",
        match_score(&"word ".repeat(30), &"word ".repeat(30)) == 1000
            && match_score(&"a".repeat(100), &format!("{}b", "a".repeat(100))) == 850
    );
    check!("exact/substring/empty", match_score("the testers", "The Testers") == 1000
        && match_score("a", "Blue Sky Band") == 850
        && match_score("", "x") == 0
        && match_score("x", "") == 0);
    check!("edit boundaries", match_score("abcd", "abce") == 525
        && match_score("abc", "abd") == 467);
    // Seeded random: 3 in-range, 2 above cutoff, 2 below.
    let mut rng: u64 = 0x1234_5678_9abc_def0;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for (lo, hi) in [(1usize, 64usize), (1, 64), (1, 64), (65, 300), (65, 300), (0, 1), (0, 1)] {
        let n = lo + (next() % ((hi - lo + 1) as u64)) as usize;
        let q: String = (0..n).map(|_| (b'a' + (next() % 26) as u8) as char).collect();
        let v: String = (0..n).map(|_| (b'a' + (next() % 26) as u8) as char).collect();
        check!("seeded random bounded", match_score(&q, &v) <= 1000);
    }
    // parse_voice: to_ascii_lowercase preserves byte
    // length, non-ASCII queries slice safely.
    check!(
        "voice nonascii artist",
        parse_voice("play artist İSTANBUL ĞÜŞİÖÇ")
            == VoiceCommand::PlayArtist("İSTANBUL ĞÜŞİÖÇ".into())
    );
    check!(
        "voice nonascii by",
        parse_voice("play Şarkı by İbrahim")
            == VoiceCommand::PlaySongBy("Şarkı".into(), "İbrahim".into())
    );
    check!(
        "voice transport",
        parse_voice("next") == VoiceCommand::Next
            && parse_voice("shuffle off") == VoiceCommand::Shuffle(false)
            && matches!(parse_voice(""), VoiceCommand::Unknown(_))
    );
    // parse_id3: truncated frame clamped, huge ext header.
    fn wrap(major: u8, flags: u8, frames: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"ID3");
        out.extend_from_slice(&[major, 0, flags]);
        let size = frames.len();
        out.extend_from_slice(&[
            ((size >> 21) & 0x7F) as u8,
            ((size >> 14) & 0x7F) as u8,
            ((size >> 7) & 0x7F) as u8,
            (size & 0x7F) as u8,
        ]);
        out.extend_from_slice(frames);
        out
    }
    let mut trunc = Vec::new();
    trunc.extend_from_slice(b"TIT2");
    trunc.extend_from_slice(&u32::MAX.to_be_bytes());
    trunc.extend_from_slice(&[0, 0, 3]);
    trunc.extend_from_slice(b"Clamped");
    check!("id3 truncated clamped", parse_id3(&wrap(3, 0, &trunc)).0 == "Clamped");
    let mut ext = Vec::new();
    ext.extend_from_slice(&u32::MAX.to_be_bytes());
    ext.extend_from_slice(b"TIT2");
    check!("id3 ext huge empty", parse_id3(&wrap(3, 0x40, &ext)).0 == "");
    check!("id3 short/not", parse_id3(b"ID3").0 == "" && parse_id3(b"hello world!").0 == "");
    check!(
        "m3u",
        parse_m3u("#EXTM3U\n/a.mp3\r\n\n/b.mp3\n")
            == vec!["/a.mp3".to_string(), "/b.mp3".to_string()]
    );
    // play_mp3_file offset boundaries (1000 samples @1000Hz):
    // below/at/above duration, u32 type max.
    for (off, left) in [(0u32, 1000usize), (999, 1), (1000, 0), (1001, 0), (u32::MAX, 0)] {
        check!(
            "play offset boundary",
            play_mp3_file("/MUSIC/x.mp3", off)
                && drivers::audio::PLAYED.lock().unwrap().last() == Some(&(left, 1000))
        );
    }
    check!("scan empty stub fs", scan() == (0, 0));
    execute(VoiceCommand::Unknown("blah".into()));
    handle_command("status");

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
