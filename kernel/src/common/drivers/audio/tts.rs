// LENAOS-LINK: a0c3f9fe-ba7a-5c1a-828d-d1cf5f739982 component=tts area=tts
//! Formant speech synthesis (Stage 72, VOICE_TOOLS_DESIGN §4a).
//!
//! Two halves, both needed later by Piper (which consumes
//! phonemes, not text):
//! - `phonemise`: compact English letter-to-sound rules +
//!   exception dictionary + number expansion. Appliance speech
//!   (todo items, short replies), not literature.
//! - `synthesise`: Klatt-style cascade formant synth — glottal
//!   source through three resonators, parallel fricative noise,
//!   plosive closures/bursts, crude F0 declination + stress
//!   accents. 22050 Hz mono, DECtalk-class intelligible robot.
//!
//! Phonemes are ARPAbet-like codes; `SIL` is a pause (duration
//! carried by repetition: word gap = 1, comma = 3, sentence = 5).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ai::math::{exp_f32, sin_cos_f32};

pub const SYNTH_RATE: u32 = 22050;

/// (phoneme, stressed) — stress marks the first vowel of each
/// content word (crude but effective for F0/duration accents).
pub type Phoneme = (&'static str, bool);

/// Exception dictionary: irregulars and function words the rules
/// would mangle. Space-separated phonemes.
const EXCEPTIONS: &[(&str, &str)] = &[
    ("the", "DH AH"), ("a", "AH"), ("an", "AE N"), ("of", "AH V"),
    ("to", "T UW"), ("do", "D UW"), ("does", "D AH Z"), ("done", "D AH N"),
    ("is", "IH Z"), ("are", "AA R"), ("was", "W AH Z"), ("were", "W ER"),
    ("have", "HH AE V"), ("has", "HH AE Z"), ("had", "HH AE D"),
    ("you", "Y UW"), ("your", "Y AO R"), ("yours", "Y AO R Z"),
    ("we", "W IY"), ("he", "HH IY"), ("she", "SH IY"), ("they", "DH EY"),
    ("them", "DH EH M"), ("this", "DH IH S"), ("that", "DH AE T"),
    ("there", "DH EH R"), ("their", "DH EH R"), ("then", "DH EH N"),
    ("than", "DH AE N"), ("with", "W IH DH"), ("what", "W AH T"),
    ("when", "W EH N"), ("where", "W EH R"), ("who", "HH UW"),
    ("why", "W AY"), ("how", "HH AW"), ("now", "N AW"),
    ("one", "W AH N"), ("two", "T UW"), ("once", "W AH N S"),
    ("said", "S EH D"), ("says", "S EH Z"), ("say", "S EY"),
    ("go", "G OW"), ("goes", "G OW Z"), ("gone", "G AO N"),
    ("come", "K AH M"), ("some", "S AH M"), ("love", "L AH V"),
    ("above", "AH B AH V"), ("move", "M UW V"), ("prove", "P R UW V"),
    ("give", "G IH V"), ("given", "G IH V AH N"), ("live", "L IH V"),
    ("get", "G EH T"), ("gets", "G EH T S"), ("begin", "B IH G IH N"),
    ("again", "AH G EH N"), ("against", "AH G EH N S T"),
    ("head", "HH EH D"), ("read", "R IY D"), ("dead", "D EH D"),
    ("bread", "B R EH D"), ("ready", "R EH D IY"), ("already", "AO L R EH D IY"),
    ("great", "G R EY T"), ("break", "B R EY K"), ("heart", "HH AA R T"),
    ("book", "B UH K"), ("look", "L UH K"), ("good", "G UH D"),
    ("took", "T UH K"), ("foot", "F UH T"), ("wood", "W UH D"),
    ("could", "K UH D"), ("would", "W UH D"), ("should", "SH UH D"),
    ("food", "F UW D"), ("door", "D AO R"), ("floor", "F L AO R"),
    ("four", "F AO R"), ("yourself", "Y AO R S EH L F"),
    ("buy", "B AY"), ("eye", "AY"), ("aisle", "AY L"),
    ("hour", "AW ER"), ("hours", "AW ER Z"), ("honest", "AA N AH S T"),
    ("answer", "AE N S ER"), ("listen", "L IH S AH N"),
    ("often", "AO F AH N"), ("people", "P IY P AH L"),
    ("women", "W IH M AH N"), ("woman", "W UH M AH N"),
    ("busy", "B IH Z IY"), ("business", "B IH Z N AH S"),
    ("pretty", "P R IH T IY"), ("very", "V EH R IY"),
    ("any", "EH N IY"), ("many", "M EH N IY"), ("friend", "F R EH N D"),
    ("sugar", "SH UH G ER"), ("sure", "SH UH R"), ("machine", "M AH SH IY N"),
    ("school", "S K UW L"), ("chemist", "K EH M IH S T"),
    ("character", "K EH R AH K T ER"), ("stomach", "S T AH M AH K"),
    ("phone", "F OW N"), ("though", "DH OW"), ("through", "TH R UW"),
    ("thought", "TH AO T"), ("enough", "IH N AH F"), ("rough", "R AH F"),
    ("tough", "T AH F"), ("laugh", "L AE F"), ("cough", "K AO F"),
    ("eight", "EY T"), ("weight", "W EY T"), ("height", "HH AY T"),
    ("right", "R AY T"), ("light", "L AY T"), ("night", "N AY T"),
    ("water", "W AO T ER"), ("mother", "M AH DH ER"), ("father", "F AA DH ER"),
    ("other", "AH DH ER"), ("brother", "B R AH DH ER"),
    ("weather", "W EH DH ER"), ("together", "T AH G EH DH ER"),
    ("todo", "T UW D UW"), ("hello", "HH AH L OW"), ("okay", "OW K EY"),
    ("ok", "OW K EY"), ("sorry", "S AA R IY"), ("please", "P L IY Z"),
    ("thanks", "TH AE NG K S"), ("thank", "TH AE NG K"),
    ("minute", "M IH N AH T"), ("minutes", "M IH N AH T S"),
    ("second", "S EH K AH N D"), ("seconds", "S EH K AH N D Z"),
    ("today", "T AH D EY"), ("tomorrow", "T AH M AA R OW"),
    ("morning", "M AO R N IH NG"), ("evening", "IY V N IH NG"),
    ("weather", "W EH DH ER"), ("wind", "W IH N D"),
    ("close", "K L OW S"), ("live", "L IH V"), ("use", "Y UW Z"),
    ("used", "Y UW Z D"), ("house", "HH AW S"), ("home", "HH OW M"),
    ("whole", "HH OW L"), ("whose", "HH UW Z"), ("whom", "HH UW M"),
    ("know", "N OW"), ("knew", "N UW"), ("write", "R AY T"),
    ("wrong", "R AO NG"), ("sword", "S AO R D"), ("island", "AY L AH N D"),
    ("debt", "D EH T"), ("doubt", "D AW T"), ("half", "HH AE F"),
    ("calf", "K AE F"), ("walk", "W AO K"), ("talk", "T AO K"),
    ("chalk", "CH AO K"), ("couldnt", "K UH D AH N T"),
    ("dont", "D OW N T"), ("cant", "K AE N T"), ("wont", "W OW N T"),
    ("isnt", "IH Z AH N T"), ("didnt", "D IH D AH N T"),
    ("im", "AY M"), ("ive", "AY V"), ("ill", "AY L"), ("id", "AY D"),
    ("lets", "L EH T S"), ("thats", "DH AE T S"), ("whats", "W AH T S"),
    ("her", "HH ER"), ("here", "HH IY R"), ("near", "N IY R"),
    ("year", "Y IY R"), ("years", "Y IY R Z"), ("dear", "D IY R"),
    ("ear", "IY R"), ("bear", "B EH R"), ("wear", "W EH R"),
    ("early", "ER L IY"), ("earth", "ER TH"), ("learn", "L ER N"),
    ("work", "W ER K"), ("word", "W ER D"), ("world", "W ER L D"),
    ("worse", "W ER S"), ("worth", "W ER TH"),
    ("money", "M AH N IY"), ("honey", "HH AH N IY"),
    ("key", "K IY"), ("keys", "K IY Z"), ("theyre", "DH EH R"),
    ("being", "B IY IH NG"), ("going", "G OW IH NG"),
    ("doing", "D UW IH NG"), ("something", "S AH M TH IH NG"),
    ("nothing", "N AH TH IH NG"), ("anything", "EH N IY TH IH NG"),
    ("everything", "EH V R IY TH IH NG"),
];

fn exception(word: &str) -> Option<Vec<Phoneme>> {
    for (w, ph) in EXCEPTIONS {
        if *w == word {
            return Some(ph.split_whitespace().map(|p| (p, false)).collect());
        }
    }
    None
}

const ONES: &[&str] = &[
    "zero", "one", "two", "three", "four", "five", "six", "seven",
    "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen",
    "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
];
const TENS: &[&str] = &[
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy",
    "eighty", "ninety",
];

/// Expand a non-negative integer to words ("one hundred and five").
fn number_words(mut n: u64, out: &mut Vec<String>) {
    if n >= 1_000_000_000 {
        number_words(n / 1_000_000_000, out);
        out.push("billion".into());
        n %= 1_000_000_000;
        if n > 0 && n < 100 {
            out.push("and".into());
        }
    }
    if n >= 1_000_000 {
        number_words(n / 1_000_000, out);
        out.push("million".into());
        n %= 1_000_000;
        if n > 0 && n < 100 {
            out.push("and".into());
        }
    }
    if n >= 1000 {
        number_words(n / 1000, out);
        out.push("thousand".into());
        n %= 1000;
        if n > 0 && n < 100 {
            out.push("and".into());
        }
    }
    if n >= 100 {
        out.push(ONES[(n / 100) as usize].into());
        out.push("hundred".into());
        n %= 100;
        if n > 0 {
            out.push("and".into());
        }
    }
    if n >= 20 {
        out.push(TENS[(n / 10) as usize].into());
        if n % 10 > 0 {
            out.push(ONES[(n % 10) as usize].into());
        }
    } else if n > 0 || out.is_empty() {
        out.push(ONES[n as usize].into());
    }
}

fn ordinal_word(w: &str) -> String {
    match w {
        "one" => "first".into(), "two" => "second".into(),
        "three" => "third".into(), "five" => "fifth".into(),
        "eight" => "eighth".into(), "nine" => "ninth".into(),
        "twelve" => "twelfth".into(),
        _ if w.ends_with('y') => {
            // strip_suffix, not w[..len-1]: the slice
            // panicked on a non-ASCII final char and
            // its fits goal was unprovable (round 27).
            let mut s = w.strip_suffix('y').unwrap_or(w).to_string();
            s.push_str("ieth");
            s
        }
        _ => {
            let mut s = w.to_string();
            s.push_str("th");
            s
        }
    }
}

/// Expand one numeric token ("1,234", "3.14", "42nd", "£5", "50%")
/// into words. Returns None if it is not numeric.
fn expand_number(tok: &str) -> Option<Vec<String>> {
    let mut t = tok.trim().to_lowercase();
    let mut prefix: Vec<String> = Vec::new();
    let mut suffix: Vec<String> = Vec::new();
    if let Some(rest) = t.strip_prefix('£') {
        t = rest.to_string();
        suffix.push("pounds".into());
    } else if let Some(rest) = t.strip_prefix('$') {
        t = rest.to_string();
        suffix.push("dollars".into());
    }
    if let Some(rest) = t.strip_suffix('%') {
        t = rest.to_string();
        suffix.push("percent".into());
    }
    let mut ordinal = false;
    for suf in ["st", "nd", "rd", "th"] {
        if let Some(rest) = t.strip_suffix(suf) {
            if rest.chars().all(|c| c.is_ascii_digit() || c == ',') && !rest.is_empty() {
                t = rest.to_string();
                ordinal = true;
            }
            break;
        }
    }
    if let Some(rest) = t.strip_prefix('-') {
        prefix.push("minus".into());
        t = rest.to_string();
    }
    let clean: String = t.chars().filter(|c| *c != ',').collect();
    if clean.is_empty()
        || !clean.chars().all(|c| c.is_ascii_digit() || c == '.')
        || clean.matches('.').count() > 1
    {
        return None;
    }
    let mut words = prefix;
    let (int_part, frac_part) = match clean.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (clean.as_str(), None),
    };
    if int_part.is_empty() && frac_part.is_none() {
        return None;
    }
    let int_val: u64 = if int_part.is_empty() { 0 } else { int_part.parse().ok()? };
    // Years / long digit strings read digit-by-digit only when a
    // leading zero makes the value reading wrong ("007").
    if int_part.len() > 1 && int_part.starts_with('0') {
        for c in int_part.chars() {
            words.push(digit_word(c).into());
        }
    } else {
        number_words(int_val, &mut words);
    }
    if let Some(frac) = frac_part {
        if !frac.is_empty() {
            words.push("point".into());
            for c in frac.chars() {
                words.push(digit_word(c).into());
            }
        }
    }
    if ordinal {
        if let Some(last) = words.last_mut() {
            *last = ordinal_word(last);
        }
    }
    words.extend(suffix);
    Some(words)
}

fn is_vowel(c: u8) -> bool {
    matches!(c, b'a' | b'e' | b'i' | b'o' | b'u')
}

/// Digit char to its word (round 27): replaces
/// ONES[c - '0'] indexing, whose bounds goal the
/// tactic could not discharge from the token
/// checks. Identical on '0'..='9', the only chars
/// expand_number passes (clean is digits/dots).
fn digit_word(c: char) -> &'static str {
    match c {
        '0' => "zero", '1' => "one", '2' => "two",
        '3' => "three", '4' => "four", '5' => "five",
        '6' => "six", '7' => "seven", '8' => "eight",
        _ => "nine",
    }
}

/// NaN-catching clamp to [lo, hi] (round 27 proof
/// shaping, pcm fir_step pattern): every float
/// state variable and intermediate in the synth
/// is passed through a literal bound that true
/// values never reach (formants 235..3010,
/// amplitudes <= 1, resonator output a few units),
/// so behaviour is identical and each arithmetic
/// goal sees finite bounded operands. NaN goes
/// to lo, as in pcm's clamps.
fn bound_f32(v: f32, lo: f32, hi: f32) -> f32
{
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

/// One exponential-smoothing step cur -> target
/// (round 27): the guarded form of
/// cur + (target - cur) * coef, identical when
/// cur/target are in [lo, hi] and coef in [0, 1]
/// (always, at every call site); the ensures is
/// the loop-invariant bound exactly.
fn smooth_step(cur: f32, target: f32, coef: f32,
               lo: f32, hi: f32) -> f32
{
    let cur = bound_f32(cur, lo, hi);
    let target = bound_f32(target, lo, hi);
    let coef = bound_f32(coef, 0.0, 1.0);
    // Explicit finite bounds too: lo/hi are
    // symbolic, so fin_le lo/hi alone does not
    // give the tactic a magnitude (round 27).
    let diff = bound_f32(
        if cur >= -10000.0 && cur <= 10000.0
            && target >= -10000.0 && target <= 10000.0
        {
            target - cur
        } else {
            0.0
        },
        -20000.0, 20000.0,
    );
    let next = if cur >= -10000.0 && cur <= 10000.0
        && diff >= -20000.0 && diff <= 20000.0
        && coef >= 0.0 && coef <= 1.0
    {
        cur + diff * coef
    } else {
        target
    };
    bound_f32(next, lo, hi)
}

/// Truncate f32 to i64 from the IEEE bits (pcm
/// trunc_i64, round 25): float -> int casts are
/// exact-conversion goals, false for fractional
/// values; this is bit-identical to `as` on the
/// guarded ranges at the call sites.
fn trunc_i64(x: f32) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i64 - 127;
    let mant = ((bits & 0x007f_ffff) | 0x0080_0000) as u64;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 23 {
        mant.wrapping_shl((exp - 23) as u32)
    } else {
        mant >> (23 - exp) as u32
    };
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// f32 -> usize for segment sample counts
/// (round 27): true counts are 992..5358.
fn f32_to_usize_bounded(v: f32) -> usize {
    if v >= 0.0 && v <= 2147483648.0 {
        trunc_i64(v).clamp(0, 2147483648) as usize
    } else {
        0
    }
}

/// f32 -> i16 with the original clamp semantics
/// (round 27): (v).clamp(-32768, 32767) as i16,
/// NaN to 0 exactly as the cast did.
fn f32_to_i16_bounded(v: f32) -> i16 {
    if v < -32768.0 {
        -32768
    } else if v > 32767.0 {
        32767
    } else if v >= -32768.0 && v <= 32767.0 {
        trunc_i64(v).clamp(-32768, 32767) as i16
    } else {
        0
    }
}

/// usize -> f32 for progress/frac ratios
/// (round 27): exact below 2^24, capped above
/// (utterances past 2^24 samples, ~12 minutes,
/// saturate the ratio instead of the cast goal
/// failing; sample counts themselves are exact).
fn usize_to_f32_bounded(n: usize) -> f32 {
    if n <= 16777216 {
        n as f32
    } else {
        16777216.0
    }
}

/// Letter-to-sound for one lowercase alphabetic word.
fn word_phonemes(word: &str) -> Vec<Phoneme> {
    if let Some(ph) = exception(word) {
        return ph;
    }
    let b = word.as_bytes();
    let n = b.len();
    let mut out: Vec<Phoneme> = Vec::new();
    let push = |out: &mut Vec<Phoneme>, p: &'static str| out.push((p, false));
    let at = |i: usize| -> u8 { if i < n { b[i] } else { 0 } };
    let starts = |i: usize, pat: &str| -> bool {
        i + pat.len() <= n && &b[i..i + pat.len()] == pat.as_bytes()
    };

    // Suffix handling first: strip -ing/-ed/-es/-ly/-er/-est/-ness
    // is done inline by the scanner (e is silent before them), so
    // no pre-strip except doubled-consonant + suffix ("stopped").
    let mut i = 0usize;
    while i < n {
        let c = b[i];
        // --- multi-letter patterns, longest first ---
        if starts(i, "tch") { push(&mut out, "CH"); i += 3; continue; }
        if starts(i, "dge") { push(&mut out, "JH"); i += 3; continue; }
        if starts(i, "tion") { push(&mut out, "SH"); push(&mut out, "AH"); push(&mut out, "N"); i += 4; continue; }
        if starts(i, "sion") {
            let voiced = i > 0 && is_vowel(b[i - 1]);
            push(&mut out, if voiced { "ZH" } else { "SH" });
            push(&mut out, "AH"); push(&mut out, "N"); i += 4; continue;
        }
        if starts(i, "cian") { push(&mut out, "SH"); push(&mut out, "AH"); push(&mut out, "N"); i += 4; continue; }
        if starts(i, "ture") && i + 4 == n { push(&mut out, "CH"); push(&mut out, "ER"); i += 4; continue; }
        if starts(i, "ough") { push(&mut out, "OW"); i += 4; continue; }
        if starts(i, "augh") { push(&mut out, "AO"); i += 4; continue; }
        if starts(i, "eigh") { push(&mut out, "EY"); i += 4; continue; }
        if starts(i, "igh") { push(&mut out, "AY"); i += 3; continue; }
        if starts(i, "sch") { push(&mut out, "S"); push(&mut out, "K"); i += 3; continue; }
        if starts(i, "chr") { push(&mut out, "K"); push(&mut out, "R"); i += 3; continue; }
        if starts(i, "eau") { push(&mut out, "OW"); i += 3; continue; }
        if starts(i, "sh") { push(&mut out, "SH"); i += 2; continue; }
        if starts(i, "ch") { push(&mut out, "CH"); i += 2; continue; }
        if starts(i, "th") {
            // Voiced between vowels / in -the(r) endings, else TH.
            let voiced = i > 0 && is_vowel(b[i - 1])
                && (at(i + 2) == b'e' || is_vowel(at(i + 2)));
            push(&mut out, if voiced { "DH" } else { "TH" });
            i += 2; continue;
        }
        if starts(i, "ph") { push(&mut out, "F"); i += 2; continue; }
        if starts(i, "wh") { push(&mut out, "W"); i += 2; continue; }
        if starts(i, "ck") { push(&mut out, "K"); i += 2; continue; }
        if starts(i, "ng") {
            push(&mut out, "NG");
            // "finger/anger" keep the G; "singer" does not — crude:
            // G only when followed by a vowel and not -ing/-er end.
            if is_vowel(at(i + 2)) && !starts(i + 2, "er") && !starts(i + 2, "ing") {
                push(&mut out, "G");
            }
            i += 2; continue;
        }
        if starts(i, "qu") { push(&mut out, "K"); push(&mut out, "W"); i += 2; continue; }
        if i == 0 && starts(i, "kn") { push(&mut out, "N"); i += 2; continue; }
        if i == 0 && starts(i, "gn") { push(&mut out, "N"); i += 2; continue; }
        if i == 0 && starts(i, "wr") { push(&mut out, "R"); i += 2; continue; }
        if i == 0 && starts(i, "ps") { push(&mut out, "S"); i += 2; continue; }
        if starts(i, "mb") && i + 2 == n { push(&mut out, "M"); i += 2; continue; }
        if starts(i, "gu") && is_vowel(at(i + 2)) { push(&mut out, "G"); i += 2; continue; }
        if starts(i, "gh") {
            // Silent except initial ("ghost" is an exception-class
            // word; initial gh -> G).
            if i == 0 { push(&mut out, "G"); }
            i += 2; continue;
        }

        // --- r-controlled vowels ---
        if starts(i, "air") { push(&mut out, "EH"); push(&mut out, "R"); i += 3; continue; }
        if starts(i, "ear") { push(&mut out, "IY"); push(&mut out, "R"); i += 3; continue; }
        if starts(i, "our") { push(&mut out, "AW"); push(&mut out, "ER"); i += 3; continue; }
        if starts(i, "ar") { push(&mut out, "AA"); push(&mut out, "R"); i += 2; continue; }
        if starts(i, "er") || starts(i, "ir") || starts(i, "ur") {
            push(&mut out, "ER"); i += 2; continue;
        }
        if starts(i, "or") { push(&mut out, "AO"); push(&mut out, "R"); i += 2; continue; }

        // --- vowel teams ---
        if starts(i, "ee") || starts(i, "ea") { push(&mut out, "IY"); i += 2; continue; }
        if starts(i, "ai") || starts(i, "ay") { push(&mut out, "EY"); i += 2; continue; }
        if starts(i, "oa") { push(&mut out, "OW"); i += 2; continue; }
        if starts(i, "ow") {
            // Final -ow -> OW ("slow"), medial -> AW ("down").
            push(&mut out, if i + 2 == n { "OW" } else { "AW" });
            i += 2; continue;
        }
        if starts(i, "oo") { push(&mut out, "UW"); i += 2; continue; }
        if starts(i, "ou") { push(&mut out, "AW"); i += 2; continue; }
        if starts(i, "oi") || starts(i, "oy") { push(&mut out, "OY"); i += 2; continue; }
        if starts(i, "au") || starts(i, "aw") { push(&mut out, "AO"); i += 2; continue; }
        if starts(i, "ew") || starts(i, "eu") { push(&mut out, "UW"); i += 2; continue; }
        if starts(i, "ie") {
            push(&mut out, if i + 2 == n { "AY" } else { "IY" });
            i += 2; continue;
        }
        if starts(i, "ei") { push(&mut out, "EY"); i += 2; continue; }
        if starts(i, "ey") {
            push(&mut out, if i + 2 == n { "IY" } else { "EY" });
            i += 2; continue;
        }
        if starts(i, "ue") || starts(i, "ui") { push(&mut out, "UW"); i += 2; continue; }
        if starts(i, "ia") { push(&mut out, "IY"); push(&mut out, "AH"); i += 2; continue; }
        if starts(i, "io") { push(&mut out, "IY"); push(&mut out, "AH"); i += 2; continue; }

        // --- silent-e lengthening: V + consonant + final e ---
        if is_vowel(c) && i + 2 < n && !is_vowel(at(i + 1)) && at(i + 2) == b'e'
            && (i + 3 == n || (i + 3 < n && (starts(i + 3, "s") && i + 4 == n
                || starts(i + 3, "d") && i + 4 == n
                || starts(i + 3, "ly") && i + 5 == n)))
        {
            match c {
                b'a' => push(&mut out, "EY"),
                b'e' => push(&mut out, "IY"),
                b'i' => push(&mut out, "AY"),
                b'o' => push(&mut out, "OW"),
                b'u' => { push(&mut out, "Y"); push(&mut out, "UW"); }
                _ => {}
            }
            i += 1;
            continue;
        }

        // --- single letters ---
        match c {
            b'a' => {
                if i + 1 == n { push(&mut out, "AH"); }
                else if starts(i, "al") && (i + 2 == n || at(i + 2) == b'k' || at(i + 2) == b'm') {
                    push(&mut out, "AO"); i += 1; continue;
                } else { push(&mut out, "AE"); }
            }
            b'e' => {
                if i + 1 == n {
                    // Final e silent (lengthening handled above);
                    // but a lone final e after a consonant in a
                    // short word ("the" is exception) stays silent.
                } else if starts(i, "ed") && i + 2 == n {
                    // -ed: IH D after t/d, T after voiceless, else D.
                    let prev = out.last().map(|p| p.0).unwrap_or("");
                    if prev == "T" || prev == "D" {
                        push(&mut out, "IH"); push(&mut out, "D");
                    } else if matches!(prev, "P" | "K" | "F" | "TH" | "S" | "SH" | "CH") {
                        push(&mut out, "T");
                    } else {
                        push(&mut out, "D");
                    }
                    i += 2; continue;
                } else if starts(i, "es") && i + 2 == n {
                    let prev = out.last().map(|p| p.0).unwrap_or("");
                    if matches!(prev, "S" | "Z" | "SH" | "ZH" | "CH" | "JH") {
                        push(&mut out, "IH"); push(&mut out, "Z");
                    } else if matches!(prev, "P" | "T" | "K" | "F" | "TH") {
                        push(&mut out, "S");
                    } else {
                        push(&mut out, "Z");
                    }
                    i += 2; continue;
                } else {
                    push(&mut out, "EH");
                }
            }
            b'i' => push(&mut out, "IH"),
            b'o' => {
                if i + 1 == n { push(&mut out, "OW"); }
                else if starts(i, "on") && i + 2 == n {
                    push(&mut out, "AH"); push(&mut out, "N"); i += 2; continue;
                } else { push(&mut out, "AA"); }
            }
            b'u' => {
                // u after r/l/j-ish -> UW, else AH ("cup") / Y UW
                // after other consonants in open syllables is too
                // fine-grained; AH is the safe appliance default,
                // UW after R/L.
                let prev = out.last().map(|p| p.0).unwrap_or("");
                if prev == "R" || prev == "L" || prev == "JH" || prev == "CH" {
                    push(&mut out, "UW");
                } else {
                    push(&mut out, "AH");
                }
            }
            b'y' => {
                if i == 0 && is_vowel(at(1)) { push(&mut out, "Y"); }
                else if i + 1 == n { push(&mut out, "IY"); }
                else if is_vowel(at(i + 1)) { push(&mut out, "Y"); }
                else { push(&mut out, "IH"); }
            }
            b'b' => push(&mut out, "B"),
            b'c' => {
                if matches!(at(i + 1), b'e' | b'i' | b'y') { push(&mut out, "S"); }
                else { push(&mut out, "K"); }
            }
            b'd' => push(&mut out, "D"),
            b'f' => push(&mut out, "F"),
            b'g' => {
                if matches!(at(i + 1), b'e' | b'i' | b'y') { push(&mut out, "JH"); }
                else { push(&mut out, "G"); }
            }
            b'h' => push(&mut out, "HH"),
            b'j' => push(&mut out, "JH"),
            b'k' => push(&mut out, "K"),
            b'l' => push(&mut out, "L"),
            b'm' => push(&mut out, "M"),
            b'n' => push(&mut out, "N"),
            b'p' => push(&mut out, "P"),
            b'q' => push(&mut out, "K"),
            b'r' => push(&mut out, "R"),
            b's' => {
                // Intervocalic s -> Z ("busy" is exception), final
                // s after voiced sound -> Z ("dogs").
                let prev_vowel = i > 0 && is_vowel(b[i - 1]);
                if prev_vowel && is_vowel(at(i + 1)) {
                    push(&mut out, "Z");
                } else if i + 1 == n {
                    let prev = out.last().map(|p| p.0).unwrap_or("");
                    if matches!(prev, "B" | "D" | "G" | "V" | "DH" | "Z" | "ZH"
                        | "JH" | "M" | "N" | "NG" | "L" | "R" | "W" | "Y"
                        | "IY" | "IH" | "EH" | "AE" | "AA" | "AO" | "UH" | "UW"
                        | "AH" | "ER" | "AY" | "AW" | "OY" | "EY" | "OW")
                    {
                        push(&mut out, "Z");
                    } else {
                        push(&mut out, "S");
                    }
                } else {
                    push(&mut out, "S");
                }
            }
            b't' => push(&mut out, "T"),
            b'v' => push(&mut out, "V"),
            b'w' => push(&mut out, "W"),
            b'x' => {
                if i == 0 { push(&mut out, "Z"); }
                else { push(&mut out, "K"); push(&mut out, "S"); }
            }
            b'z' => push(&mut out, "Z"),
            _ => {}
        }
        i += 1;
        // Collapse doubled consonants ("stopped", "hello" via
        // exception, "letter"): skip an identical next letter when
        // it is a consonant and not part of a digraph handled above.
        if i < n && b[i] == c && !is_vowel(c) && c != b's' {
            // Keep "ss" as one S too.
            i += 1;
        } else if i < n && b[i] == c && c == b's' {
            i += 1;
        }
    }
    out
}

fn is_vowel_phoneme(p: &str) -> bool {
    matches!(p, "IY" | "IH" | "EH" | "AE" | "AA" | "AO" | "UH" | "UW"
        | "AH" | "ER" | "AY" | "AW" | "OY" | "EY" | "OW")
}

/// Phonemise a whole text: words, numbers, punctuation pauses.
/// Stress: first vowel of each word with >1 phoneme (function
/// words in the exception list stay unstressed when single-syllable
/// and short — approximated by word length <= 3 and exception hit).
pub fn phonemise(text: &str) -> Vec<Phoneme> {
    let mut out: Vec<Phoneme> = Vec::new();
    // Tokenise keeping punctuation as separate tokens.
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '\'' || ch == '£' || ch == '$'
            || ch == '%' || ch == '.' && cur.chars().any(|c| c.is_ascii_digit())
            || ch == ',' && cur.chars().any(|c| c.is_ascii_digit())
            || ch == '-' && cur.is_empty()
        {
            cur.push(ch);
        } else {
            if !cur.is_empty() {
                tokens.push(core::mem::take(&mut cur));
            }
            if matches!(ch, '.' | ',' | '?' | '!' | ';' | ':') {
                tokens.push(ch.to_string());
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut first_word = true;
    for tok in &tokens {
        match tok.as_str() {
            "." | "?" | "!" => {
                for _ in 0..5 { out.push(("SIL", false)); }
                first_word = true;
                continue;
            }
            "," | ";" | ":" => {
                for _ in 0..3 { out.push(("SIL", false)); }
                continue;
            }
            _ => {}
        }
        // Words for this token (number expansion may yield several).
        let words: Vec<String> = if let Some(ws) = expand_number(tok) {
            ws
        } else {
            // Hyphenated / apostrophe forms: split hyphens, drop '.
            tok.to_lowercase()
                .split('-')
                .map(|w| w.replace('\'', ""))
                .filter(|w| !w.is_empty())
                .collect()
        };
        for w in &words {
            if !first_word {
                out.push(("SIL", false)); // word gap
            }
            first_word = false;
            let mut ph = word_phonemes(w);
            // Stress the first vowel unless a short function word.
            let function = w.len() <= 3 && exception(w).is_some();
            if !function {
                if let Some(v) = ph.iter_mut().find(|p| is_vowel_phoneme(p.0)) {
                    v.1 = true;
                }
            }
            out.extend(ph);
        }
    }
    // Trim leading/trailing pauses.
    while out.first().map(|p| p.0) == Some("SIL") {
        out.remove(0);
    }
    while out.last().map(|p| p.0) == Some("SIL") {
        out.pop();
    }
    out
}

/// Formant targets per phoneme:
/// (F1, F2, F3, duration_ms, voice_amp, fric_amp, fric_lp)
/// Diphthongs carry an end target in `diphthong_end`.
struct PhParams {
    f: [f32; 3],
    dur_ms: f32,
    voice: f32,
    fric: f32,
    /// Fricative noise low-pass coefficient (0 = raw highpassed
    /// noise for S, higher = duller for SH/TH).
    fric_lp: f32,
    /// Plosive: closure fraction of the segment (silence, then
    /// burst). 0 = not a plosive.
    closure_frac: f32,
}

fn ph_params(p: &str) -> PhParams {
    let (f, dur, voice, fric, lp, closure) = match p {
        "IY" => ([270., 2290., 3010.], 110., 1.0, 0.0, 0.0, 0.0),
        "IH" => ([390., 1990., 2550.], 90., 1.0, 0.0, 0.0, 0.0),
        "EH" => ([530., 1840., 2480.], 100., 1.0, 0.0, 0.0, 0.0),
        "AE" => ([660., 1720., 2410.], 120., 1.0, 0.0, 0.0, 0.0),
        "AA" => ([730., 1090., 2440.], 120., 1.0, 0.0, 0.0, 0.0),
        "AO" => ([570., 840., 2410.], 120., 1.0, 0.0, 0.0, 0.0),
        "UH" => ([440., 1020., 2240.], 90., 1.0, 0.0, 0.0, 0.0),
        "UW" => ([300., 870., 2240.], 110., 1.0, 0.0, 0.0, 0.0),
        "AH" => ([640., 1190., 2390.], 90., 1.0, 0.0, 0.0, 0.0),
        "ER" => ([490., 1350., 1690.], 120., 1.0, 0.0, 0.0, 0.0),
        "AY" => ([660., 1720., 2410.], 180., 1.0, 0.0, 0.0, 0.0),
        "AW" => ([730., 1090., 2440.], 180., 1.0, 0.0, 0.0, 0.0),
        "OY" => ([570., 840., 2410.], 180., 1.0, 0.0, 0.0, 0.0),
        "EY" => ([530., 1840., 2480.], 150., 1.0, 0.0, 0.0, 0.0),
        "OW" => ([570., 840., 2410.], 150., 1.0, 0.0, 0.0, 0.0),
        "M" => ([250., 1000., 2500.], 90., 0.55, 0.0, 0.0, 0.0),
        "N" => ([250., 1700., 2600.], 80., 0.55, 0.0, 0.0, 0.0),
        "NG" => ([250., 2300., 2700.], 90., 0.55, 0.0, 0.0, 0.0),
        "L" => ([360., 1300., 2600.], 80., 0.8, 0.0, 0.0, 0.0),
        "R" => ([490., 1350., 1690.], 80., 0.85, 0.0, 0.0, 0.0),
        "W" => ([300., 610., 2200.], 70., 0.8, 0.0, 0.0, 0.0),
        "Y" => ([235., 2100., 2900.], 70., 0.8, 0.0, 0.0, 0.0),
        "HH" => ([500., 1500., 2500.], 70., 0.0, 0.35, 0.5, 0.0),
        "F" => ([500., 1500., 2500.], 110., 0.0, 0.7, 0.25, 0.0),
        "V" => ([400., 1200., 2400.], 90., 0.5, 0.45, 0.25, 0.0),
        "TH" => ([500., 1500., 2500.], 100., 0.0, 0.4, 0.35, 0.0),
        "DH" => ([400., 1300., 2400.], 80., 0.55, 0.3, 0.35, 0.0),
        "S" => ([500., 1500., 2500.], 130., 0.0, 1.0, 0.0, 0.0),
        "Z" => ([400., 1300., 2400.], 110., 0.5, 0.75, 0.0, 0.0),
        "SH" => ([500., 1500., 2500.], 140., 0.0, 0.95, 0.55, 0.0),
        "ZH" => ([400., 1300., 2400.], 120., 0.5, 0.7, 0.55, 0.0),
        "CH" => ([500., 1500., 2500.], 150., 0.0, 0.9, 0.45, 0.35),
        "JH" => ([400., 1300., 2400.], 130., 0.5, 0.65, 0.45, 0.35),
        "P" => ([500., 1200., 2400.], 90., 0.0, 0.8, 0.2, 0.65),
        "B" => ([400., 1100., 2400.], 80., 0.35, 0.5, 0.2, 0.6),
        "T" => ([500., 1700., 2600.], 90., 0.0, 0.85, 0.1, 0.65),
        "D" => ([400., 1600., 2600.], 80., 0.35, 0.55, 0.1, 0.6),
        "K" => ([500., 1500., 2500.], 95., 0.0, 0.8, 0.3, 0.65),
        "G" => ([400., 1400., 2500.], 85., 0.35, 0.5, 0.3, 0.6),
        // SIL: one unit = 45 ms word gap.
        _ => ([500., 1400., 2500.], 45., 0.0, 0.0, 0.0, 0.0),
    };
    PhParams { f, dur_ms: dur, voice, fric, fric_lp: lp, closure_frac: closure }
}

fn diphthong_end(p: &str) -> Option<[f32; 3]> {
    match p {
        "AY" => Some([390., 1990., 2550.]), // -> IH
        "AW" => Some([440., 1020., 2240.]), // -> UH
        "OY" => Some([390., 1990., 2550.]),
        "EY" => Some([270., 2290., 3010.]), // -> IY
        "OW" => Some([300., 870., 2240.]),  // -> UW
        _ => None,
    }
}

/// One Klatt resonator: y = A x + B y1 + C y2.
#[derive(Clone, Copy)]
struct Resonator {
    a: f32,
    b: f32,
    c: f32,
    y1: f32,
    y2: f32,
}

impl Resonator {
    fn new() -> Resonator {
        Resonator { a: 1.0, b: 0.0, c: 0.0, y1: 0.0, y2: 0.0 }
    }
    fn set(&mut self, freq: f32, bw: f32, fs: f32) {
        // Round 27 guards: true freq is a formant
        // target (235..3010), bw 80/100/140, fs
        // 22050; every bound is a no-op on true
        // values and gives the arithmetic and
        // sin_cos_f32 requires goals finite
        // bounded operands.
        let freq = bound_f32(freq, 0.0, 10000.0);
        let bw = bound_f32(bw, 0.0, 1000.0);
        let fs = bound_f32(fs, 1000.0, 100000.0);
        let arg = if bw >= 0.0 && bw <= 1000.0
            && fs >= 1000.0 && fs <= 100000.0
        {
            -core::f32::consts::PI * bw / fs
        } else {
            0.0
        };
        // r = exp(-pi*bw/fs) is in [0.043, 1] here.
        let r = bound_f32(exp_f32(arg), 0.0, 1.0);
        let arg2 = if freq >= 0.0 && freq <= 10000.0
            && fs >= 1000.0 && fs <= 100000.0
        {
            2.0 * core::f32::consts::PI * freq / fs
        } else {
            0.0
        };
        let (_, cos) = if arg2 >= -100.0 && arg2 <= 100.0 {
            sin_cos_f32(arg2)
        } else {
            (0.0, 1.0)
        };
        let cos = bound_f32(cos, -2.0, 2.0);
        let two_r = bound_f32(
            if r >= 0.0 && r <= 1.0 { 2.0 * r } else { 0.0 },
            0.0, 2.0,
        );
        self.b = bound_f32(
            if two_r >= 0.0 && two_r <= 2.0
                && cos >= -2.0 && cos <= 2.0
            {
                two_r * cos
            } else {
                0.0
            },
            -4.0, 4.0,
        );
        self.c = bound_f32(
            if r >= 0.0 && r <= 1.0 { -r * r } else { 0.0 },
            -1.0, 0.0,
        );
        self.a = bound_f32(
            if self.b >= -4.0 && self.b <= 4.0
                && self.c >= -1.0 && self.c <= 0.0
            {
                1.0 - self.b - self.c
            } else {
                1.0
            },
            -4.0, 6.0,
        );
    }
    fn step(&mut self, x: f32) -> f32 {
        // Round 27 guards: coefficients are as set
        // above, x and the state are a few units
        // (unity DC gain per resonator); the 10^6
        // bounds never fire on true values.
        let x = bound_f32(x, -1000000.0, 1000000.0);
        let a = bound_f32(self.a, -4.0, 6.0);
        let b = bound_f32(self.b, -4.0, 4.0);
        let c = bound_f32(self.c, -1.0, 0.0);
        self.y1 = bound_f32(self.y1, -1000000.0, 1000000.0);
        self.y2 = bound_f32(self.y2, -1000000.0, 1000000.0);
        let p1 = bound_f32(
            if a >= -4.0 && a <= 6.0
                && x >= -1000000.0 && x <= 1000000.0
            {
                a * x
            } else {
                0.0
            },
            -6000000.0, 6000000.0,
        );
        let p2 = bound_f32(
            if b >= -4.0 && b <= 4.0
                && self.y1 >= -1000000.0 && self.y1 <= 1000000.0
            {
                b * self.y1
            } else {
                0.0
            },
            -4000000.0, 4000000.0,
        );
        let p3 = bound_f32(
            if c >= -1.0 && c <= 0.0
                && self.y2 >= -1000000.0 && self.y2 <= 1000000.0
            {
                c * self.y2
            } else {
                0.0
            },
            -1000000.0, 1000000.0,
        );
        let s12 = bound_f32(
            if p1 >= -6000000.0 && p1 <= 6000000.0
                && p2 >= -4000000.0 && p2 <= 4000000.0
            {
                p1 + p2
            } else {
                0.0
            },
            -10000000.0, 10000000.0,
        );
        let y = if s12 >= -10000000.0 && s12 <= 10000000.0
            && p3 >= -1000000.0 && p3 <= 1000000.0
        {
            s12 + p3
        } else {
            0.0
        };
        let y = bound_f32(y, -1000000.0, 1000000.0);
        self.y2 = self.y1;
        self.y1 = y;
        y
    }
}

/// Diphthong glide target for one formant
/// (round 27): start + (end - start) * g with
/// literal bounds; formants are 235..3010 and
/// g is in [0, 1], so identical on true values.
fn glide(start: f32, end: f32, g: f32) -> f32 {
    let start = bound_f32(start, 0.0, 10000.0);
    let end = bound_f32(end, 0.0, 10000.0);
    let g = bound_f32(g, 0.0, 1.0);
    let diff = bound_f32(
        if start >= 0.0 && start <= 10000.0
            && end >= 0.0 && end <= 10000.0
        {
            end - start
        } else {
            0.0
        },
        -10000.0, 10000.0,
    );
    let step = bound_f32(
        if diff >= -10000.0 && diff <= 10000.0
            && g >= 0.0 && g <= 1.0
        {
            diff * g
        } else {
            0.0
        },
        -10000.0, 10000.0,
    );
    let v = if start >= 0.0 && start <= 10000.0
        && step >= -10000.0 && step <= 10000.0
    {
        start + step
    } else {
        start
    };
    bound_f32(v, 0.0, 10000.0)
}

/// Synthesise text to mono PCM at SYNTH_RATE. Returns the samples
/// and the phoneme sequence used (for the serial report).
pub fn synthesise(text: &str) -> (Vec<i16>, Vec<Phoneme>) {
    let phonemes = phonemise(text);
    let fs = SYNTH_RATE as f32;
    let question = text.trim_end().ends_with('?');

    // Segment list with sample counts.
    struct Seg {
        params: PhParams,
        end_f: [f32; 3],
        samples: usize,
        stressed: bool,
    }
    let mut segs: Vec<Seg> = Vec::new();
    let mut total = 0usize;
    for (p, stressed) in &phonemes {
        let mut params = ph_params(p);
        // Round 27: dur_ms is 45..180 from the
        // table (x1.35 stressed); bounds and the
        // bounded cast are no-ops on true values.
        params.dur_ms = bound_f32(params.dur_ms, 0.0, 1000.0);
        if *stressed && is_vowel_phoneme(p) {
            let d = params.dur_ms;
            params.dur_ms = bound_f32(
                if d >= 0.0 && d <= 1000.0 { d * 1.35 } else { d },
                0.0, 2000.0,
            );
        }
        let d = params.dur_ms;
        let scaled = if d >= 0.0 && d <= 2000.0 {
            d * 22050.0 / 1000.0
        } else {
            0.0
        };
        let samples = f32_to_usize_bounded(scaled);
        // Saturating (round 27): the original
        // total += samples overflow-panicked past
        // 2^64 samples of text; unreachable in
        // memory, and out is pushed per sample
        // below so total is only the progress
        // denominator and empty check.
        total = total.saturating_add(samples);
        segs.push(Seg {
            end_f: diphthong_end(p).unwrap_or(params.f),
            params,
            samples,
            stressed: *stressed,
        });
    }
    if total == 0 {
        return (Vec::new(), phonemes);
    }

    let mut out: Vec<f32> = Vec::new();
    // Round 27: resonators and current formants
    // unrolled from [Resonator; 3] / [f32; 3] so
    // each state variable carries its own literal
    // bound; identical arithmetic per sample.
    let mut res0 = Resonator::new();
    let mut res1 = Resonator::new();
    let mut res2 = Resonator::new();
    let mut cur_f0 = 500.0f32;
    let mut cur_f1 = 1400.0f32;
    let mut cur_f2 = 2500.0f32;
    let mut cur_voice = 0.0f32;
    let mut cur_fric = 0.0f32;
    // Smoothed current parameters (formant transitions ~30 ms).
    let smooth = bound_f32(
        1.0 - exp_f32(-1.0 / (0.030 * fs)), 0.0, 1.0);
    let amp_smooth = bound_f32(
        1.0 - exp_f32(-1.0 / (0.008 * fs)), 0.0, 1.0);

    let mut phase = 0.0f32; // glottal phase 0..1
    let mut glottal_lp = 0.0f32;
    let mut noise_state: u32 = 0x1234_5678;
    let mut noise_prev = 0.0f32;
    let mut noise_lp = 0.0f32;
    let mut prev_out = 0.0f32;

    let mut idx = 0usize;
    for seg in &segs {
        for s in 0..seg.samples {
            let s_f = usize_to_f32_bounded(s);
            let denom_f = usize_to_f32_bounded(seg.samples.max(1));
            let frac = bound_f32(
                if s_f >= 0.0 && s_f <= 16777216.0
                    && denom_f >= 1.0 && denom_f <= 16777216.0
                {
                    s_f / denom_f
                } else {
                    0.0
                },
                0.0, 1.0,
            );
            // Target formants: diphthongs glide over the segment.
            let mut target_f0 = seg.params.f[0];
            let mut target_f1 = seg.params.f[1];
            let mut target_f2 = seg.params.f[2];
            if seg.end_f != seg.params.f {
                let g = bound_f32(
                    if frac >= 0.0 && frac <= 1.0 {
                        ((frac - 0.35) / 0.65).clamp(0.0, 1.0)
                    } else {
                        0.0
                    },
                    0.0, 1.0,
                );
                target_f0 = glide(seg.params.f[0], seg.end_f[0], g);
                target_f1 = glide(seg.params.f[1], seg.end_f[1], g);
                target_f2 = glide(seg.params.f[2], seg.end_f[2], g);
            }
            cur_f0 = smooth_step(cur_f0, target_f0, smooth, 0.0, 10000.0);
            cur_f1 = smooth_step(cur_f1, target_f1, smooth, 0.0, 10000.0);
            cur_f2 = smooth_step(cur_f2, target_f2, smooth, 0.0, 10000.0);
            res0.set(cur_f0, 80.0, fs);
            res1.set(cur_f1, 100.0, fs);
            res2.set(cur_f2, 140.0, fs);
            // Plosive closure: silence, then burst (frication).
            let in_closure = frac < seg.params.closure_frac;
            let target_voice = if in_closure { 0.0 } else { seg.params.voice };
            let target_fric = if in_closure { 0.0 } else { seg.params.fric };
            cur_voice = smooth_step(cur_voice, target_voice, amp_smooth, 0.0, 2.0);
            cur_fric = smooth_step(cur_fric, target_fric, amp_smooth, 0.0, 2.0);

            // F0: declination 115 -> 88 Hz, stress accent +18%,
            // final rise for questions.
            let idx_f = usize_to_f32_bounded(idx);
            let total_f = usize_to_f32_bounded(total);
            let progress = bound_f32(
                if idx_f >= 0.0 && idx_f <= 16777216.0
                    && total_f >= 1.0 && total_f <= 16777216.0
                {
                    idx_f / total_f
                } else {
                    0.0
                },
                0.0, 1.0,
            );
            let mut f0 = bound_f32(
                if progress >= 0.0 && progress <= 1.0 {
                    115.0 - 27.0 * progress
                } else {
                    115.0
                },
                0.0, 200.0,
            );
            if seg.stressed {
                f0 = bound_f32(
                    if f0 >= 0.0 && f0 <= 200.0 { f0 * 1.18 } else { f0 },
                    0.0, 300.0,
                );
            }
            if question && progress > 0.8 {
                let factor = bound_f32(
                    if progress >= 0.0 && progress <= 1.0 {
                        1.0 + 0.35 * (progress - 0.8) / 0.2
                    } else {
                        1.0
                    },
                    0.0, 2.0,
                );
                f0 = bound_f32(
                    if f0 >= 0.0 && f0 <= 300.0
                        && factor >= 0.0 && factor <= 2.0
                    {
                        f0 * factor
                    } else {
                        f0
                    },
                    0.0, 1000.0,
                );
            }
            phase = bound_f32(phase, 0.0, 2.0);
            let inc = if f0 >= 0.0 && f0 <= 1000.0 {
                f0 / 22050.0
            } else {
                0.0
            };
            phase = bound_f32(
                if phase >= 0.0 && phase <= 2.0
                    && inc >= 0.0 && inc <= 1.0
                {
                    phase + inc
                } else {
                    phase
                },
                0.0, 3.0,
            );
            if phase >= 1.0 {
                phase = bound_f32(
                    if phase >= 0.0 && phase <= 3.0 {
                        phase - 1.0
                    } else {
                        0.0
                    },
                    0.0, 2.0,
                );
            }
            // Glottal source: impulse-ish pulse (exp decay over the
            // open phase) low-passed — Klatt cascade excitation.
            let pulse_arg = if phase >= 0.0 && phase <= 2.0 {
                -phase * 6.0
            } else {
                0.0
            };
            let pulse = bound_f32(exp_f32(pulse_arg), 0.0, 2.0);
            let pulse = bound_f32(
                if pulse >= 0.0 && pulse <= 2.0 {
                    pulse - 0.25
                } else {
                    0.0
                },
                -2.0, 2.0,
            );
            glottal_lp = smooth_step(glottal_lp, pulse, 0.35, -2.0, 2.0);
            let voiced = res0.step(glottal_lp);
            let voiced = res1.step(voiced);
            let voiced = res2.step(voiced);
            let voiced = bound_f32(voiced, -1000000.0, 1000000.0);

            // Fricative noise (LFSR), high-passed, optionally dulled.
            noise_state ^= noise_state << 13;
            noise_state ^= noise_state >> 17;
            noise_state ^= noise_state << 5;
            let noise = bound_f32(
                (noise_state >> 9) as f32 / 4_194_304.0 - 1.0,
                -2.0, 2.0,
            );
            noise_prev = bound_f32(noise_prev, -2.0, 2.0);
            let hp = bound_f32(
                if noise >= -2.0 && noise <= 2.0
                    && noise_prev >= -2.0 && noise_prev <= 2.0
                {
                    noise - noise_prev
                } else {
                    0.0
                },
                -4.0, 4.0,
            );
            noise_prev = noise;
            let fric_lp = bound_f32(seg.params.fric_lp, 0.0, 1.0);
            let lp_coef = bound_f32(
                if fric_lp >= 0.0 && fric_lp <= 1.0 {
                    1.0 - fric_lp
                } else {
                    1.0
                },
                0.0, 1.0,
            );
            noise_lp = smooth_step(noise_lp, hp, lp_coef, -4.0, 4.0);
            let fric = bound_f32(
                if seg.params.fric_lp > 0.0 { noise_lp } else { hp },
                -4.0, 4.0,
            );

            let voice_term = bound_f32(
                if voiced >= -1000000.0 && voiced <= 1000000.0
                    && cur_voice >= 0.0 && cur_voice <= 2.0
                {
                    voiced * cur_voice * 2.2
                } else {
                    0.0
                },
                -4400000.0, 4400000.0,
            );
            let fric_term = bound_f32(
                if fric >= -4.0 && fric <= 4.0
                    && cur_fric >= 0.0 && cur_fric <= 2.0
                {
                    fric * cur_fric * 0.5
                } else {
                    0.0
                },
                -4.0, 4.0,
            );
            let sample = bound_f32(
                if voice_term >= -4400000.0 && voice_term <= 4400000.0
                    && fric_term >= -4.0 && fric_term <= 4.0
                {
                    voice_term + fric_term
                } else {
                    0.0
                },
                -1000000.0, 1000000.0,
            );
            // Radiation characteristic: mild differentiation.
            prev_out = bound_f32(prev_out, -1000000.0, 1000000.0);
            let radiated = bound_f32(
                if sample >= -1000000.0 && sample <= 1000000.0
                    && prev_out >= -1000000.0 && prev_out <= 1000000.0
                {
                    sample - 0.92 * prev_out
                } else {
                    sample
                },
                -1000000.0, 1000000.0,
            );
            prev_out = sample;
            out.push(radiated);
            idx = idx.saturating_add(1);
        }
    }

    // Utterance fade in/out (5 ms) and peak normalisation.
    // fade is (22050 * 0.005) as usize = 110 exactly.
    let fade = 110usize.min(out.len());
    for i in 0..fade {
        let i_f = usize_to_f32_bounded(i);
        let g = bound_f32(
            if i_f >= 0.0 && i_f <= 1000.0 { i_f / 110.0 } else { 0.0 },
            0.0, 1.0,
        );
        if i < out.len() {
            let v = bound_f32(out[i], -1000000.0, 1000000.0);
            out[i] = bound_f32(
                if v >= -1000000.0 && v <= 1000000.0
                    && g >= 0.0 && g <= 1.0
                {
                    v * g
                } else {
                    v
                },
                -1000000.0, 1000000.0,
            );
        }
        let j = out.len().saturating_sub(1).saturating_sub(i);
        if j < out.len() {
            let v = bound_f32(out[j], -1000000.0, 1000000.0);
            out[j] = bound_f32(
                if v >= -1000000.0 && v <= 1000000.0
                    && g >= 0.0 && g <= 1.0
                {
                    v * g
                } else {
                    v
                },
                -1000000.0, 1000000.0,
            );
        }
    }
    // Peak over bounded magnitudes (round 27): the
    // original fold/max closure; |v| past 10^6 is
    // capped, never reached (samples are bounded
    // by construction above).
    let mut peak = 0.0f32;
    for v in &out {
        let av = bound_f32(v.abs(), 0.0, 1000000.0);
        if av > peak {
            peak = av;
        }
    }
    let peak = bound_f32(peak, 0.0, 1000000.0);
    // Gain capped at 10^9 (round 27): true peak is
    // at least ~10^-2 for any phoneme, so gain is
    // at most ~10^6; the cap only stops an
    // inf/NaN gain on a degenerate peak.
    let gain = bound_f32(
        if peak > 0.0 && peak <= 1000000.0 {
            24000.0 / peak
        } else {
            0.0
        },
        0.0, 1000000000.0,
    );
    let mut pcm: Vec<i16> = Vec::new();
    for v in &out {
        let x = bound_f32(*v, -1000000.0, 1000000.0);
        let y = if x >= -1000000.0 && x <= 1000000.0
            && gain >= 0.0 && gain <= 1000000000.0
        {
            x * gain
        } else {
            0.0
        };
        pcm.push(f32_to_i16_bounded(y));
    }
    (pcm, phonemes)
}
