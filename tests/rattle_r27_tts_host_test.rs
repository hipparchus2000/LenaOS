//! Host regression tests for the Rattle round 27
//! tts proof slice (LENAOS-LINK
//! a0c3f9fe-ba7a-5c1a-828d-d1cf5f739982):
//!   1. phonemise panicked on non-ASCII letters
//!      ("café", Arabic, a lone "£"): word_phonemes
//!      kept an unused `let rest = &word[i..]`
//!      byte slice, which panics inside a
//!      multi-byte char. Removed; ASCII letters
//!      phonemise, non-ASCII bytes are skipped.
//!   2. ordinal_word sliced w[..len-1] (same
//!      panic class, unprovable fits goal) —
//!      strip_suffix now; expand_number sliced
//!      t[1..] after '-' — strip_prefix now;
//!      ONES[c - '0'] indexing — digit_word match.
//!   3. synthesise float state is bounded by
//!      literal guards (round 27 proof shaping,
//!      pcm pattern): identical PCM on true
//!      values, pinned by FNV-1a checksums below
//!      (matching pre-guard output), saturating
//!      total/idx, bounded casts from IEEE bits.
//!
//! The real kernel modules are included directly
//! (ai::math + drivers::audio::tts), like
//! tests/rattle_round26_host_test.rs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_r27_tts_host_test.rs -o /tmp/r27_tts_test
//!   /tmp/r27_tts_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random values in the good range, 2
//! above, 2 below, storage-type boundaries and
//! halfway points. Checks run under catch_unwind
//! so one panic does not hide the rest.

extern crate alloc;

#[path = "../kernel/src/common/ai/math.rs"]
mod math_impl;
pub mod ai {
    pub mod math {
        pub use crate::math_impl::*;
    }
}

#[path = "../kernel/src/common/drivers/audio/tts.rs"]
mod tts;

use tts::{phonemise, synthesise, SYNTH_RATE};

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {{
        let r = std::panic::catch_unwind(|| $cond);
        match r {
            Ok(true) => unsafe { PASS += 1 },
            _ => {
                unsafe { FAIL += 1 }
                println!("FAIL {}", $name);
            }
        }
    }};
}

fn names(text: &str) -> Vec<&'static str> {
    phonemise(text).iter().map(|p| p.0).collect()
}

fn fnv(t: &str) -> u64 {
    synthesise(t).0.iter().fold(0xcbf29ce484222325u64, |h, v| {
        (h ^ (*v as u16 as u64)).wrapping_mul(0x100000001b3)
    })
}

fn main() {
    check!("rate", SYNTH_RATE == 22050);
    // Bug 1: non-ASCII no longer panics.
    check!(
        "non-ascii fixed",
        names("caf\u{00E9}") == ["K", "AE", "F"]
            && phonemise("\u{627}\u{644}").is_empty()
            && phonemise("\u{00A3}").is_empty()
            && names("na\u{00EF}ve") == ["N", "AE", "V"]
            && synthesise("caf\u{00E9}").0.len() > 0
    );
    // Bug 2 sites: ordinal y-suffix, minus,
    // digit words at boundaries.
    check!(
        "ordinal/minus/digits",
        names("42nd")
            == ["F", "AO", "R", "T", "IY", "SIL", "S", "EH", "K", "AH", "N", "D"]
            && names("20th").len() > 0
            && names("-5") == ["M", "IH", "N", "AH", "Z", "SIL", "F", "AY", "V"]
            && names("007")
                == ["Z", "ER", "OW", "SIL", "Z", "ER", "OW", "SIL", "S", "EH", "V", "EH", "N"]
            && names("0") == ["Z", "ER", "OW"]
            && names("9") == ["N", "AY", "N"]
    );
    // Number boundaries: thousand/million steps
    // limit-1/limit/limit+1, u64 type extreme
    // reads, u64::MAX+1 (parse overflow) vanishes,
    // halfway-ish values read.
    check!(
        "number boundaries",
        !names("999").is_empty()
            && !names("1000").is_empty()
            && !names("1001").is_empty()
            && !names("999999").is_empty()
            && !names("1000000").is_empty()
            && !names("1000001").is_empty()
            && !names("18446744073709551615").is_empty()
            && phonemise("18446744073709551616").is_empty()
            && !names("9223372036854775807").is_empty()
            && !names("500000000").is_empty()
    );
    // Bug 3: PCM bit-identical to pre-guard
    // output; peak normalisation; empty is empty.
    check!(
        "pcm identity",
        fnv("hello") == 0x9e07cbe88c6810b4
            && fnv("hello world") == 0x98e8ef4a6e4a9d1c
            && fnv("the quick brown fox jumps over the lazy dog")
                == 0x0902568f6a2398ad
            && fnv("123") == 0x31bdb5b86ba667fe
            && synthesise("hello").0.len() == 9293
            && synthesise("").0.is_empty()
            && synthesise("....").0.is_empty()
    );
    // Seeded random (xorshift, deterministic):
    // random ASCII and random unicode text never
    // panics; peak is 0 or 23999..=24000 (trunc
    // toward zero can land the peak at 23999).
    let mut seed: u32 = 0x2727_2727;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let mut ok = true;
    for _ in 0..200 {
        let len = (rnd() % 40) as usize;
        let text: String = (0..len)
            .map(|_| (32 + (rnd() % 95) as u8) as char)
            .collect();
        let ph = phonemise(&text);
        let (pcm, ph2) = synthesise(&text);
        if ph != ph2 || ph.is_empty() != pcm.is_empty() {
            ok = false;
        }
        let pk = pcm.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
        if !(pk == 0 || (23999..=24000).contains(&pk)) {
            ok = false;
        }
    }
    for _ in 0..200 {
        let len = (rnd() % 20) as usize;
        let text: String = (0..len)
            .filter_map(|_| char::from_u32(rnd() % 0x110000))
            .collect();
        let _ = phonemise(&text);
        let _ = synthesise(&text);
    }
    check!("seeded random", ok);

    unsafe {
        println!("r27 tts host test: {}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 {
            std::process::exit(1);
        }
    }
}
