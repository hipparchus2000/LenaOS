//! Host regression tests for Rattle round 30 regex.
//! The last proved-build error was a false loop
//! invariant in the Rattle component (name_len, a
//! codepoint counter, claimed equal to length name,
//! the UTF-8 byte length -- false for multibyte
//! group names). No LenaOS behaviour changed; these
//! tests pin the multibyte named-group behaviour on
//! the kernel side so both sides stay in step: a
//! name is never truncated by its byte length.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round30_regex_host_test.rs \
//!     -o /tmp/r30_test && /tmp/r30_test
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random in range, 2 above, 2 below.

extern crate alloc;

#[path = "../kernel/src/common/browser/regex.rs"]
pub mod regex;
use regex::Regex;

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

fn name_of(pat: &str) -> Option<String> {
    Regex::compile(pat, "").ok()?.group_names.into_iter().next()?
}

fn main() {
    // Empty / 1-char / ASCII names (boundaries).
    check!("empty-name", name_of("(?<>a)") == Some(String::new()));
    check!("one-char-name", name_of("(?<x>a)") == Some("x".into()));
    check!("ascii-name", name_of("(?<year>a)") == Some("year".into()));
    // 2-, 3- and 4-byte chars: byte length != codepoints.
    for (label, ch, bytes) in [("2byte", '\u{e9}', 2usize),
                               ("3byte", '\u{20ac}', 3),
                               ("4byte", '\u{1f600}', 4)] {
        for n in [1usize, 2, 9, 10, 11, 100] {
            let name: String = std::iter::repeat(ch).take(n).collect();
            let pat = std::format!("(?<{name}>a)");
            let got = name_of(&pat);
            check!(&std::format!("{label}-name-{n}"),
                got.as_deref() == Some(name.as_str())
                    && got.map(|g| g.len()) == Some(n * bytes));
        }
    }
    // The exact differential case: 10 emoji in a
    // 16-codepoint pattern (40 name bytes).
    let pat = "(?<".to_string() + &"\u{1f600}".repeat(10) + ">a)";
    check!("10-emoji-name",
        name_of(&pat) == Some("\u{1f600}".repeat(10)));
    // Seeded-random mixed-width names, lengths in
    // range and above the small cases.
    let pool = ['a', 'Z', '_', '\u{e9}', '\u{20ac}', '\u{1f600}'];
    let mut seed = 0x2545F491u64;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 33) as usize
    };
    let mut lens = vec![3usize, 17, 64];
    for _ in 0..3 { lens.push(1 + rnd() % 64); }
    for _ in 0..2 { lens.push(65 + rnd() % 500); }
    for n in lens {
        let name: String = (0..n).map(|_| pool[rnd() % pool.len()]).collect();
        let pat = std::format!("(?<{name}>a)(b)");
        let rx = Regex::compile(&pat, "").unwrap();
        check!(&std::format!("random-name-{n}"),
            rx.group_names == vec![Some(name), None]
                && rx.group_count == 2
                && rx.exec_from("ab", 0).map(|m| (m.start, m.end))
                    == Some((0, 2)));
    }
    // Long multibyte name (well past any byte cap a
    // guard might have imposed).
    let name = "\u{1f600}".repeat(10_000);
    let pat = std::format!("(?<{name}>a)");
    check!("long-emoji-name", name_of(&pat) == Some(name));
    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
