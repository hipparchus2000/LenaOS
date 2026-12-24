// LENAOS-LINK: 641bb45d-3f5d-5b0c-9f07-ba859d4ccd15 component=html area=html
//! HTML Parser
//!
//! Parses HTML documents into a DOM tree.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::browser::BrowserError;
use crate::println;

/// Round 35: hard cap on open-element stack depth. Excess
/// start tags are flattened (the element is dropped, its
/// children/text flow into the deepest kept ancestor, and
/// its end tag is swallowed) rather than nesting without
/// bound, so recursive Clone/Drop and every tree walk stay
/// within a conservative stack budget. 512 is far above
/// real-world nesting and well below a stack-overflow depth.
const MAX_DOM_DEPTH: usize = 512;
/// Cap on `:not/:is/:has` selector nesting and on compounds
/// per complex selector, bounding matching recursion.
const MAX_SELECTOR_DEPTH: usize = 64;
const MAX_SELECTOR_PARTS: usize = 256;

/// HTML Document
pub struct Document {
    /// Document type
    pub doctype: Option<String>,
    /// Root element (<html>)
    pub root: Element,
    /// Document scripts
    pub scripts: Vec<Script>,
    /// Document stylesheets
    pub stylesheets: Vec<StylesheetRef>,
    /// Images fetched for `content: url(...)` declarations,
    /// keyed by the url() text as written in the stylesheet
    /// or inline style. Layout makes the element/pseudo a
    /// replaced box with this image.
    pub fetched_images: Vec<(String, alloc::sync::Arc<crate::browser::image::Image>)>,
}

impl Document {
    /// Get total element count
    pub fn element_count(&self) -> usize {
        self.root.count_descendants()
    }
}

/// HTML Element
#[derive(Clone)]
pub struct Element {
    /// Tag name
    pub tag: String,
    /// Attributes
    pub attributes: Vec<(String, String)>,
    /// Child nodes
    pub children: Vec<Node>,
    /// Computed styles (filled by CSS engine)
    pub computed_styles: Vec<(String, String)>,
    /// Stage 72: decoded <img> image, filled by the browser
    /// after scripts run (None = not loaded / failed / not img).
    pub image: Option<alloc::sync::Arc<crate::browser::image::Image>>,
    /// Stage 77: the `src` value `image` was loaded from (or
    /// last attempted — failures are recorded too, so the
    /// post-load sweep does not refetch a broken URL on every
    /// timer tick). None = never attempted. JS changing `src`
    /// makes this stale, which is exactly what the sweep keys
    /// on for timer/click-added images.
    pub image_src: Option<String>,
    /// Namespace URI (createElementNS / parsed SVG/MathML);
    /// None = HTML namespace for ordinary parsed elements,
    /// Some("") is not used — null namespace is `namespace`
    /// Some with `namespace_null`... see below.
    pub namespace: Option<String>,
    /// True when explicitly created with a null namespace
    /// (createElementNS(null, ...)): namespaceURI is null,
    /// not the HTML namespace.
    pub namespace_null: bool,
    /// Namespace prefix (createElementNS qualified name), if any.
    pub prefix: Option<String>,
    /// Per-attribute namespace metadata, keyed by qualified
    /// name: (qualified name, namespace URI, prefix). Only
    /// attributes set via setAttributeNS/setAttributeNodeNS
    /// appear; plain attributes are in no namespace.
    pub attr_namespaces: Vec<(String, Option<String>, Option<String>)>,
    /// Fetched <iframe src> content: (body, content type),
    /// filled by the browser shell after navigation (like
    /// `image` for <img>). None = not fetched / no src.
    pub iframe_content: Option<(String, String)>,
}

impl Element {
    /// Create new element
    pub fn new(tag: &str) -> Self {
        Self {
            tag: String::from(tag),
            attributes: Vec::new(),
            children: Vec::new(),
            computed_styles: Vec::new(),
            image: None,
            image_src: None,
            namespace: None,
            namespace_null: false,
            prefix: None,
            attr_namespaces: Vec::new(),
            iframe_content: None,
        }
    }

    /// Get attribute value
    pub fn get_attr(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.attributes {
            if k == name {
                return Some(v);
            }
        }
        None
    }

    /// Count all descendant elements (iterative: a crafted
    /// or deeply nested tree must not overflow the stack).
    pub fn count_descendants(&self) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<&Element> = alloc::vec![self];
        while let Some(elem) = stack.pop() {
            count += 1;
            for child in &elem.children {
                if let Node::Element(child_elem) = child {
                    stack.push(child_elem);
                }
            }
        }
        count
    }
}

/// DOM Node
#[derive(Clone)]
pub enum Node {
    Element(Element),
    Text(String),
    Comment(String),
}

/// Script element
pub struct Script {
    /// Script source URL (if external)
    pub src: Option<String>,
    /// Script content (if inline)
    pub content: Vec<u8>,
    /// Async loading
    pub async_: bool,
    /// Deferred loading
    pub defer: bool,
    /// Stage 63 (modules): `<script type="module">` — runs as a
    /// module (its own scope, import / export allowed).
    pub is_module: bool,
}

/// Stylesheet reference
pub struct StylesheetRef {
    /// URL (if external)
    pub href: Option<String>,
    /// Inline content
    pub content: String,
}

/// HTML Token
#[derive(Debug, Clone)]
enum Token {
    Doctype(String),
    StartTag(String, Vec<(String, String)>, bool),
    EndTag(String),
    Text(String),
    Comment(String),
    /// Processing instruction: (target, data).
    ProcessingInstruction(String, String),
    EOF,
}

/// Tokenize HTML
struct Tokenizer<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Tokenizer<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn consume_whitespace(&mut self) {
        while let Some(ch) = self.peek() {
            if !ch.is_ascii_whitespace() {
                break;
            }
            self.next();
        }
    }

    fn consume_until(&mut self, target: u8) -> String {
        // Decode UTF-8 properly: the old byte-as-char push turned
        // every non-ASCII byte into a Latin-1 char, mangling
        // e.g. a pound sign in page text, attributes and script
        // string literals into two bogus characters.
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == target {
                break;
            }
            self.next();
        }
        String::from_utf8_lossy(&self.input[start..self.pos]).into_owned()
    }

    fn tokenize(&mut self) -> Vec<Token> {
        let mut tokens = Vec::new();

        while self.pos < self.input.len() {
            if let Some(ch) = self.peek() {
                if ch == b'<' {
                    // Parse tag
                    self.next(); // consume '<'
                    // Stray '<': only '!', '?', '/' or an ASCII
                    // letter can open markup. Anything else
                    // (space, digit, EOF, ...) is literal text,
                    // as in browsers: "a < b>" and "<3>" keep
                    // their text instead of swallowing it into
                    // a bogus element.
                    match self.peek() {
                        Some(b'!') | Some(b'?') | Some(b'/') => {}
                        Some(c) if c.is_ascii_alphabetic() => {}
                        _ => {
                            tokens.push(Token::Text(String::from("<")));
                            continue;
                        }
                    }

                    if self.peek() == Some(b'!') {
                        // Doctype or comment
                        self.next(); // consume '!'
                        if self.peek() == Some(b'-') && self.input.get(self.pos + 1) == Some(&b'-') {
                            // Comment: scan to the closing "-->"
                            // (or "--!>"). The old code stopped at
                            // the first '-' and skipped only two
                            // bytes, leaving the closing '>' as a
                            // stray text node in the body — every
                            // page containing a comment (including
                            // WPT's blank.html reference) rendered
                            // a spurious '>' glyph.
                            self.pos += 2; // skip '--'
                            let start = self.pos;
                            // Abrupt closings "<!-->" and "<!--->".
                            if self.peek() == Some(b'>') {
                                self.next();
                                tokens.push(Token::Comment(String::new()));
                            } else if self.peek() == Some(b'-')
                                && self.input.get(self.pos + 1) == Some(&b'>')
                            {
                                self.pos += 2;
                                tokens.push(Token::Comment(String::new()));
                            } else {
                                let mut end = self.input.len();
                                let mut i = self.pos;
                                while i + 1 < self.input.len() {
                                    if self.input[i] == b'-'
                                        && self.input[i + 1] == b'-'
                                    {
                                        if self.input.get(i + 2) == Some(&b'>') {
                                            end = i;
                                            self.pos = i + 3;
                                            break;
                                        }
                                        if self.input.get(i + 2) == Some(&b'!')
                                            && self.input.get(i + 3) == Some(&b'>')
                                        {
                                            end = i;
                                            self.pos = i + 4;
                                            break;
                                        }
                                    }
                                    i += 1;
                                }
                                if end == self.input.len() {
                                    self.pos = self.input.len();
                                }
                                let comment = String::from_utf8_lossy(
                                    &self.input[start..end],
                                )
                                .replace('\0', "\u{fffd}");
                                tokens.push(Token::Comment(comment));
                            }
                        } else if self.input[self.pos..]
                            .starts_with(b"[CDATA[")
                        {
                            // CDATA section: literal text.
                            self.pos += 7;
                            let start = self.pos;
                            let mut end = self.input.len();
                            let mut i = self.pos;
                            while i + 2 < self.input.len() {
                                if &self.input[i..i + 3] == b"]]>"
                                {
                                    end = i;
                                    self.pos = i + 3;
                                    break;
                                }
                                i += 1;
                            }
                            if end == self.input.len() {
                                self.pos = self.input.len();
                            }
                            let text = String::from_utf8_lossy(
                                &self.input[start..end])
                                .replace('\0', "\u{fffd}");
                            if !text.is_empty() {
                                tokens.push(Token::Text(text));
                            }
                        } else {
                            // Doctype (consume the closing '>'
                            // too — leaving it made a stray ">"
                            // text node the first body child of
                            // every implied-structure page, shifting
                            // layout by a line; dominant WPT
                            // reftest failure).
                            let content = self.consume_until(b'>');
                            self.next();
                            tokens.push(Token::Doctype(content));
                        }
                    } else if self.peek() == Some(b'?') {
                        // Processing instruction <?target data?>
                        // (HTML spec now parses these as PI nodes;
                        // the XML declaration <?xml ...?> is not
                        // a PI and is dropped).
                        self.next(); // consume '?'
                        let start = self.pos;
                        let mut end = self.input.len();
                        let mut i = self.pos;
                        while i + 1 < self.input.len() {
                            if self.input[i] == b'?'
                                && self.input[i + 1] == b'>'
                            {
                                end = i;
                                self.pos = i + 2;
                                break;
                            }
                            i += 1;
                        }
                        if end == self.input.len() {
                            // Unterminated: bogus comment to '>'.
                            let content = self.consume_until(b'>');
                            self.next();
                            tokens.push(Token::Comment(
                                alloc::format!("?{}", content)));
                        } else {
                            let inner = String::from_utf8_lossy(
                                &self.input[start..end])
                                .replace('\0', "\u{fffd}");
                            let inner = inner.trim_start();
                            let (target, data) = match inner
                                .find(|c: char| c.is_whitespace())
                            {
                                Some(j) => (
                                    inner[..j].to_string(),
                                    inner[j..].trim_start().to_string()),
                                None => (inner.to_string(), String::new()),
                            };
                            if !target.eq_ignore_ascii_case("xml")
                                && !target.is_empty()
                            {
                                tokens.push(
                                    Token::ProcessingInstruction(
                                        target, data));
                            }
                        }
                    } else if self.peek() == Some(b'/') {
                        // End tag
                        self.next(); // consume '/'
                        let tag = self.parse_tag_name();
                        self.consume_until(b'>');
                        self.next(); // consume '>'
                        tokens.push(Token::EndTag(tag));
                    } else {
                        // Start tag. EOF inside a tag discards
                        // the token (WHATWG "EOF in tag"): an
                        // unterminated "<div", "<div a=" or
                        // "<div a=\"x" creates no element and,
                        // crucially, returns instead of looping.
                        let Some((tag, attrs, self_closing)) =
                            self.parse_start_tag()
                        else {
                            continue;
                        };
                        let is_raw = (tag == "script" || tag == "style"
                            || tag == "textarea" || tag == "title") && !self_closing;
                        tokens.push(Token::StartTag(tag.clone(), attrs, self_closing));
                        if !self_closing
                            && (tag == "pre" || tag == "listing")
                        {
                            // HTML parsing: a newline immediately
                            // following a <pre>/<listing> start
                            // tag is stripped (it is authoring
                            // convenience, not content). Without
                            // this every such block gained a
                            // blank first line.
                            if self.input[self.pos..].starts_with(b"\r\n") {
                                self.pos += 2;
                            } else if matches!(
                                self.input.get(self.pos),
                                Some(b'\n') | Some(b'\r')
                            ) {
                                self.pos += 1;
                            }
                        }
                        if is_raw {
                            // Raw text until the matching end tag:
                            // script/style content is not HTML, and
                            // JS routinely contains `<` (e.g.
                            // `i < 5`), which the tag parser would
                            // otherwise chew into bogus attributes —
                            // and, with a char it cannot consume as
                            // a name, loop forever growing the attrs
                            // Vec until the heap is exhausted
                            // (TK-22: 192KB alloc panic on the first
                            // JS test page). The end tag itself is
                            // left for the main loop to tokenize.
                            let end = match tag.as_str() {
                                "script" => "</script",
                                "style" => "</style",
                                "textarea" => "</textarea",
                                _ => "</title",
                            };
                            let text = self.consume_raw_until(end);
                            // A newline immediately following a
                            // <textarea> start tag is stripped,
                            // as for <pre> (before entity
                            // decoding: &#10; is content).
                            let text = if tag == "textarea" {
                                text.strip_prefix("\r\n")
                                    .or_else(|| text.strip_prefix('\n'))
                                    .or_else(|| text.strip_prefix('\r'))
                                    .map(|t| t.to_string())
                                    .unwrap_or(text)
                            } else {
                                text
                            };
                            // script/style are raw text (no entity
                            // decoding); textarea/title are RCDATA
                            // (entities decoded, tags not parsed).
                            let text = if tag == "textarea" || tag == "title" {
                                decode_entities(&text)
                            } else {
                                text
                            };
                            let text = text.replace('\0', "\u{fffd}");
                            if !text.is_empty() {
                                tokens.push(Token::Text(text));
                            }
                        }
                    }
                } else {
                    // Text content
                    let text = decode_entities(&self.consume_until(b'<'))
                        .replace('\0', "\u{fffd}");
                    if !text.is_empty() {
                        tokens.push(Token::Text(text));
                    }
                }
            } else {
                break;
            }
        }

        tokens.push(Token::EOF);
        tokens
    }

    /// Consume raw text until `end` (case-insensitive, e.g.
    /// `"</script"`), without consuming `end` itself. The
    /// name must be followed by whitespace, '/', '>' or EOF:
    /// "</scriptx>" is script text, not an end tag.
    fn consume_raw_until(&mut self, end: &str) -> String {
        let end_bytes = end.as_bytes();
        let start = self.pos;
        while self.pos < self.input.len() {
            if self.input[self.pos] == b'<' {
                let mut matches = true;
                for (i, &b) in end_bytes.iter().enumerate() {
                    match self.input.get(self.pos + i) {
                        Some(&c) if c.to_ascii_lowercase() == b => {}
                        _ => {
                            matches = false;
                            break;
                        }
                    }
                }
                if matches {
                    match self.input.get(self.pos + end_bytes.len()) {
                        None => break,
                        Some(&c)
                            if c.is_ascii_whitespace()
                                || c == b'/'
                                || c == b'>' =>
                        {
                            break;
                        }
                        _ => {}
                    }
                }
            }
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.input[start..self.pos]).into_owned()
    }

    fn parse_tag_name(&mut self) -> String {
        self.consume_whitespace();
        let mut name = String::new();
        
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric()
                || matches!(ch, b'-' | b'_' | b':' | b'.')
            {
                name.push(ch.to_ascii_lowercase() as char);
                self.next();
            } else {
                break;
            }
        }
        
        name
    }

    /// Parse a start tag after '<'. Returns None on EOF
    /// anywhere inside the tag (the token is discarded);
    /// every loop path either consumes input or returns, so
    /// no malformed tag can spin.
    fn parse_start_tag(
        &mut self,
    ) -> Option<(String, Vec<(String, String)>, bool)> {
        let tag = self.parse_tag_name();
        let mut attrs: Vec<(String, String)> = Vec::new();

        // Parse attributes
        loop {
            self.consume_whitespace();
            match self.peek() {
                None => return None, // EOF in tag
                Some(b'>') => break,
                // '/' is the self-closing marker only when
                // immediately before '>'; a stray '/' (e.g.
                // "<div / >" or "<div /x>") is a separator.
                Some(b'/')
                    if self.input.get(self.pos + 1) == Some(&b'>') =>
                {
                    break;
                }
                Some(b'/') => {
                    self.next();
                    continue;
                }
                _ => {}
            }

            let name = self.parse_attr_name();
            if name.is_empty() {
                // Nameless attribute ("=x"): consume and drop
                // it, value included. Any other stray char is
                // consumed one at a time (progress guard).
                if self.peek() == Some(b'=') {
                    self.next(); // consume '='
                    let _ = self.parse_attr_value();
                } else {
                    self.next();
                }
                continue;
            }
            // Whitespace may surround '=': class = "x".
            self.consume_whitespace();
            let value = if self.peek() == Some(b'=') {
                self.next(); // consume '='
                self.parse_attr_value()
            } else {
                String::new()
            };
            // Duplicate attributes: the first wins and later
            // ones are dropped (WHATWG), so get_attr, the
            // attribute list and serialization all agree.
            if !attrs.iter().any(|(k, _)| k == &name) {
                attrs.push((name, value));
            }
        }

        // Consume self-closing marker if present
        let mut self_closing = false;
        if self.peek() == Some(b'/') {
            self.next();
            self_closing = true;
        }

        // Consume '>'
        if self.peek() == Some(b'>') {
            self.next();
        } else {
            return None;
        }

        Some((tag, attrs, self_closing))
    }

    fn parse_attr_name(&mut self) -> String {
        let mut name = String::new();
        
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric()
                || matches!(ch, b'-' | b'_' | b':' | b'.' | b'@')
            {
                name.push(ch.to_ascii_lowercase() as char);
                self.next();
            } else {
                break;
            }
        }
        
        name
    }

    fn parse_attr_value(&mut self) -> String {
        self.consume_whitespace();
        let quote = self.peek();
        if quote == Some(b'"') || quote == Some(b'\'') {
            self.next(); // consume quote
            let value = self.consume_until(quote.unwrap());
            self.next(); // consume closing quote
            decode_entities(&value).replace('\0', "\u{fffd}")
        } else {
            let start = self.pos;
            while let Some(ch) = self.peek() {
                if ch.is_ascii_whitespace() || ch == b'>' {
                    break;
                }
                // A trailing '/' before '>' is the self-closing
                // marker, not part of the value.
                if ch == b'/' && self.input.get(self.pos + 1) == Some(&b'>') {
                    break;
                }
                self.next();
            }
            decode_entities(
                &String::from_utf8_lossy(&self.input[start..self.pos])
                    .into_owned(),
            )
            .replace('\0', "\u{fffd}")
        }
    }
}

/// Decode the common HTML entities in text / attribute values
/// (`&amp; &lt; &gt; &quot; &apos; &nbsp;` and numeric `&#..;` /
/// `&#x..;`). Unknown or malformed entities are left as written.
/// A numeric reference to NUL, a surrogate or a value above
/// U+10FFFF decodes to U+FFFD (WHATWG), however many digits
/// or leading zeroes it is written with.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return String::from(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let semi = tail.find(';').filter(|&j| j <= 32);
        let decoded: Option<(char, usize)> = semi.and_then(|j| {
            let body = &tail[1..j];
            let ch = match body {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{00a0}'),
                "copy" => Some('\u{00a9}'),
                "reg" => Some('\u{00ae}'),
                "trade" => Some('\u{2122}'),
                "hellip" => Some('\u{2026}'),
                "mdash" => Some('\u{2014}'),
                "ndash" => Some('\u{2013}'),
                "lsquo" => Some('\u{2018}'),
                "rsquo" => Some('\u{2019}'),
                "ldquo" => Some('\u{201c}'),
                "rdquo" => Some('\u{201d}'),
                "pound" => Some('\u{00a3}'),
                "euro" => Some('\u{20ac}'),
                "deg" => Some('\u{00b0}'),
                "middot" => Some('\u{00b7}'),
                "laquo" => Some('\u{00ab}'),
                "raquo" => Some('\u{00bb}'),
                "times" => Some('\u{00d7}'),
                "divide" => Some('\u{00f7}'),
                "plusmn" => Some('\u{00b1}'),
                "minus" => Some('\u{2212}'),
                "le" => Some('\u{2264}'),
                "ge" => Some('\u{2265}'),
                "ne" => Some('\u{2260}'),
                "rarr" => Some('\u{2192}'),
                "larr" => Some('\u{2190}'),
                "uarr" => Some('\u{2191}'),
                "darr" => Some('\u{2193}'),
                "check" => Some('\u{2713}'),
                "cross" => Some('\u{2717}'),
                "star" => Some('\u{2605}'),
                _ => {
                    // Numeric reference: saturate above the
                    // Unicode range instead of failing to parse,
                    // then map NUL / surrogates / out-of-range
                    // to U+FFFD.
                    let numeric: Option<u32> =
                        if let Some(hex) = body
                            .strip_prefix("#x")
                            .or_else(|| body.strip_prefix("#X"))
                        {
                            if hex.is_empty()
                                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                None
                            } else {
                                let mut v: u32 = 0;
                                for b in hex.bytes() {
                                    v = v
                                        .saturating_mul(16)
                                        .saturating_add(
                                            (b as char)
                                                .to_digit(16)
                                                .unwrap_or(0),
                                        );
                                    if v > 0x10FFFF {
                                        v = 0x110000;
                                        break;
                                    }
                                }
                                Some(v)
                            }
                        } else if let Some(dec) = body.strip_prefix('#') {
                            if dec.is_empty()
                                || !dec.bytes().all(|b| b.is_ascii_digit())
                            {
                                None
                            } else {
                                let mut v: u32 = 0;
                                for b in dec.bytes() {
                                    v = v
                                        .saturating_mul(10)
                                        .saturating_add((b - b'0') as u32);
                                    if v > 0x10FFFF {
                                        v = 0x110000;
                                        break;
                                    }
                                }
                                Some(v)
                            }
                        } else {
                            None
                        };
                    numeric.map(|v| {
                        if v == 0 {
                            '\u{fffd}'
                        } else {
                            char::from_u32(v).unwrap_or('\u{fffd}')
                        }
                    })
                }
            };
            ch.map(|c| (c, j + 1))
        });
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &tail[used..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Build DOM from tokens
struct DomBuilder {
    stack: Vec<Element>,
    scripts: Vec<Script>,
    stylesheets: Vec<StylesheetRef>,
    /// Top-level nodes with no parent element (TK2-26): a bare
    /// fragment (`<h1>…</h1><p>…</p>`, no html/body wrapper) used to
    /// drop every element here, leaving an empty `<html>`. They are
    /// collected and wrapped in an implicit `<body>` at the end.
    orphans: Vec<Node>,
    /// The finished <html> root, once closed. Kept out of the
    /// stack: pushing it back there made close_to(</html>) loop
    /// forever (pop, re-attach, pop, ...).
    root: Option<Element>,
    /// Start tags flattened by the MAX_DOM_DEPTH cap, in
    /// order. Their children flow into the deepest kept
    /// ancestor; a matching end tag pops from here instead
    /// of closing a kept ancestor of the same name.
    suppressed: Vec<String>,
}

impl DomBuilder {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            scripts: Vec::new(),
            stylesheets: Vec::new(),
            orphans: Vec::new(),
            root: None,
            suppressed: Vec::new(),
        }
    }

    /// Attach a finished element to its parent (or the orphan
    /// list / root slot at the top level).
    fn attach(&mut self, elem: Element) {
        if let Some(parent) = self.stack.last_mut() {
            parent.children.push(Node::Element(elem));
        } else if elem.tag == "html" && self.root.is_none() {
            self.root = Some(elem);
        } else {
            self.orphans.push(Node::Element(elem));
        }
    }

    /// Pop elements up to and including the nearest open `tag`,
    /// folding each into its parent. Returns false when no such
    /// element is open (a stray end tag, which is ignored rather
    /// than popping the wrong element — the old builder popped
    /// one element per end tag whatever its name).
    fn close_to(&mut self, tag: &str) -> bool {
        // A flattened (depth-capped) element is innermost:
        // its end tag folds it and anything flattened above
        // it, without touching kept ancestors. Tag compare
        // is case-insensitive so </foreignObject> closes the
        // case-adjusted element.
        if let Some(pos) = self
            .suppressed
            .iter()
            .rposition(|t| t.eq_ignore_ascii_case(tag))
        {
            self.suppressed.truncate(pos);
            return true;
        }
        let Some(pos) = self
            .stack
            .iter()
            .rposition(|e| e.tag.eq_ignore_ascii_case(tag))
        else {
            return false;
        };
        // Closing a kept element also folds every flattened
        // descendant still open above it.
        self.suppressed.clear();
        while self.stack.len() > pos {
            let elem = self.stack.pop().unwrap();
            // Capture script/style text however the element
            // is closed -- by its own end tag, an ancestor's,
            // or an implied close -- not only as the target.
            if elem.tag == "script" || elem.tag == "style" {
                self.capture_raw(&elem);
            }
            self.attach(elem);
        }
        true
    }

    /// Record inline script/style text into the script/stylesheet
    /// lists (the entries were pushed at the start tag).
    fn capture_raw(&mut self, elem: &Element) {
        match elem.tag.as_str() {
            "script" => {
                if let Some(last) = self.scripts.last_mut() {
                    if last.src.is_none() {
                        let mut content = Vec::new();
                        for child in &elem.children {
                            if let Node::Text(text) = child {
                                content.extend_from_slice(text.as_bytes());
                            }
                        }
                        last.content = content;
                    }
                }
            }
            "style" => {
                if let Some(last) = self.stylesheets.last_mut() {
                    if last.href.is_none() {
                        let mut content = String::new();
                        for child in &elem.children {
                            if let Node::Text(text) = child {
                                content.push_str(text);
                            }
                        }
                        last.content = content;
                    }
                }
            }
            _ => {}
        }
    }

    /// Implied end tags: a start tag that closes an open element
    /// of the given kinds (`<li>` closes `<li>`, a block closes
    /// `<p>`, `<td>` closes `<td>`, ...). Only the innermost
    /// matching open element is closed, and only when nothing
    /// but phrasing content sits above it — approximated by
    /// scanning down to the nearest scope boundary.
    fn implied_close(&mut self, incoming: &str) {
        const P_CLOSERS: &[&str] = &[
            "address", "article", "aside", "blockquote", "div", "dl",
            "fieldset", "figure", "footer", "form", "h1", "h2", "h3",
            "h4", "h5", "h6", "header", "hr", "main", "nav", "ol",
            "p", "pre", "section", "table", "ul",
        ];
        let closes: &[&str] = match incoming {
            "li" => &["li", "p"],
            "dt" | "dd" => &["dt", "dd", "p"],
            "td" | "th" => &["td", "th"],
            "tr" => &["td", "th", "tr"],
            "thead" | "tbody" | "tfoot" => &["td", "th", "tr", "thead", "tbody", "tfoot"],
            "option" => &["option"],
            "optgroup" => &["option", "optgroup"],
            "body" => &["head"],
            _ if P_CLOSERS.contains(&incoming) => &["p"],
            _ => &[],
        };
        if closes.is_empty() {
            return;
        }
        // Close repeatedly (a <tr> closes an open <td> then <tr>).
        loop {
            let mut target: Option<&str> = None;
            for e in self.stack.iter().rev() {
                if closes.contains(&e.tag.as_str()) {
                    target = Some(match e.tag.as_str() {
                        "li" => "li", "p" => "p", "dt" => "dt", "dd" => "dd",
                        "td" => "td", "th" => "th", "tr" => "tr",
                        "thead" => "thead", "tbody" => "tbody",
                        "tfoot" => "tfoot", "option" => "option",
                        "optgroup" => "optgroup", _ => "head",
                    });
                    break;
                }
                // Scope boundaries stop the scan.
                if matches!(e.tag.as_str(),
                    "html" | "body" | "table" | "ul" | "ol" | "select" | "button")
                {
                    break;
                }
            }
            match target {
                Some(t) => {
                    if !self.close_to(t) {
                        break;
                    }
                }
                None => break,
            }
        }
    }

    fn build(mut self, tokens: &[Token]) -> Result<Document, BrowserError> {
        let mut doctype = None;
        const VOID_ELEMENTS: &[&str] = &[
            "area", "base", "br", "col", "embed", "hr",
            "img", "input", "link", "meta", "source",
            "track", "wbr",
        ];

        for token in tokens {
            match token {
                Token::Doctype(dt) => {
                    doctype = Some(dt.clone());
                }
                Token::StartTag(tag, attrs, self_closing) => {
                    self.implied_close(tag);
                    // Foreign content: <svg>/<math> subtrees are
                    // in the SVG/MathML namespace; HTML
                    // integration points (foreignObject &c.)
                    // switch their children back to HTML. In
                    // foreign content the tokenizer's lowercased
                    // names get their spec case back
                    // (foreignObject, viewBox, ...), which is
                    // also what makes the integration-point
                    // check below reachable at all.
                    let parent_namespace = self
                        .stack
                        .last()
                        .and_then(|p| p.namespace.clone());
                    let parent_integration = self
                        .stack
                        .last()
                        .map(|p| {
                            matches!(
                                p.tag.as_str(),
                                "foreignObject" | "desc" | "title"
                                    | "annotation-xml"
                            )
                        })
                        .unwrap_or(false);
                    let foreign = tag == "svg"
                        || tag == "math"
                        || (parent_namespace.is_some()
                            && !parent_integration);
                    let elem_tag = if foreign {
                        adjust_foreign_tag(tag)
                    } else {
                        tag.clone()
                    };
                    let mut elem = Element::new(&elem_tag);
                    elem.attributes = attrs.clone();
                    if foreign {
                        for (name, _) in elem.attributes.iter_mut() {
                            *name = adjust_foreign_attr(name);
                        }
                    }
                    elem.namespace = match tag.as_str() {
                        "svg" => Some(String::from(
                            "http://www.w3.org/2000/svg")),
                        "math" => Some(String::from(
                            "http://www.w3.org/1998/Math/MathML")),
                        _ if parent_integration => None,
                        _ => parent_namespace,
                    };

                    match tag.as_str() {
                        "script" => {
                            let src = elem.get_attr("src").map(String::from);
                            let async_ = elem.get_attr("async").is_some();
                            let defer = elem.get_attr("defer").is_some();
                            // type is an ASCII case-insensitive
                            // keyword, whitespace-trimmed.
                            let is_module = elem
                                .get_attr("type")
                                .map(|t| {
                                    t.trim()
                                        .eq_ignore_ascii_case("module")
                                })
                                .unwrap_or(false);
                            self.scripts.push(Script {
                                src,
                                content: Vec::new(),
                                async_,
                                defer,
                                is_module,
                            });
                        }
                        "link" => {
                            // rel is a case-insensitive token
                            // list; "alternate stylesheet" is an
                            // alternate sheet, not the primary.
                            let rel = elem.get_attr("rel").unwrap_or("");
                            let mut is_stylesheet = false;
                            let mut is_alternate = false;
                            for token in rel.split_whitespace() {
                                if token
                                    .eq_ignore_ascii_case("stylesheet")
                                {
                                    is_stylesheet = true;
                                }
                                if token
                                    .eq_ignore_ascii_case("alternate")
                                {
                                    is_alternate = true;
                                }
                            }
                            if is_stylesheet && !is_alternate {
                                let href = elem.get_attr("href").map(String::from);
                                self.stylesheets.push(StylesheetRef {
                                    href,
                                    content: String::new(),
                                });
                            }
                        }
                        "style" => {
                            self.stylesheets.push(StylesheetRef {
                                href: None,
                                content: String::new(),
                            });
                        }
                        _ => {}
                    }

                    // Void and self-closing elements attach
                    // directly; without this <meta> stayed on the
                    // stack and swallowed following siblings.
                    if VOID_ELEMENTS.contains(&tag.as_str()) || *self_closing {
                        if let Some(parent) = self.stack.last_mut() {
                            parent.children.push(Node::Element(elem));
                        } else {
                            self.orphans.push(Node::Element(elem));
                        }
                    } else if self.stack.len() >= MAX_DOM_DEPTH
                        && tag != "script"
                        && tag != "style"
                    {
                        // Depth cap: flatten the excess element
                        // (drop it, keep its children/text in
                        // the deepest kept ancestor, swallow
                        // its end tag via `suppressed`).
                        // script/style are exempt by one level:
                        // their content is a single raw-text
                        // node, and flattening them would lose
                        // capture; they cannot nest elements.
                        self.suppressed.push(elem_tag);
                    } else {
                        self.stack.push(elem);
                    }
                }
                Token::EndTag(tag) => {
                    if VOID_ELEMENTS.contains(&tag.as_str()) {
                        continue;
                    }
                    self.close_to(tag);
                }
                Token::Text(text) => {
                    if let Some(parent) = self.stack.last_mut() {
                        // Merge with a preceding text sibling so
                        // childNodes is not fragmented.
                        match parent.children.last_mut() {
                            Some(Node::Text(prev)) => prev.push_str(text),
                            _ => parent.children.push(Node::Text(text.clone())),
                        }
                    } else if !text.trim().is_empty() {
                        self.orphans.push(Node::Text(text.clone()));
                    }
                }
                Token::Comment(c) => {
                    // Comments are DOM nodes (childNodes,
                    // innerHTML); layout/render skip them.
                    if let Some(parent) = self.stack.last_mut() {
                        parent.children.push(Node::Comment(c.clone()));
                    } else {
                        self.orphans.push(Node::Comment(c.clone()));
                    }
                }
                Token::ProcessingInstruction(target, data) => {
                    let mut elem = Element::new("#pi");
                    set_attr(&mut elem, "target", target);
                    if !data.is_empty() {
                        elem.children.push(Node::Text(data.clone()));
                    }
                    if let Some(parent) = self.stack.last_mut() {
                        parent.children.push(Node::Element(elem));
                    } else {
                        self.orphans.push(Node::Element(elem));
                    }
                }

                Token::EOF => break,
            }
        }

        // Fold every unclosed element into its parent (or
        // the orphan list / root slot at the top level),
        // capturing script/style text on the way -- including
        // a sole unclosed top-level <script>/<style>, whose
        // content used to be lost from the script/stylesheet
        // lists, and a leftover element after </html>, which
        // used to be dropped entirely.
        while let Some(elem) = self.stack.pop() {
            if elem.tag == "script" || elem.tag == "style" {
                self.capture_raw(&elem);
            }
            self.attach(elem);
        }
        let mut root = self
            .root
            .take()
            .unwrap_or_else(|| Element::new("html"));

        // Normalise to html > head + body (HTML tree
        // construction): head-content elements (title/meta/
        // link/base/style) that appear before any body content
        // belong in an implicit head, everything else in the
        // body. Without this, a page omitting <head>/<body>
        // rendered shifted by a line versus the same page with
        // them explicit (the dominant WPT reftest failure:
        // 0% pass on explicit-vs-implied structure pairs).
        normalize_head_body(&mut root, &mut self.orphans);

        Ok(Document {
            doctype,
            root,
            scripts: self.scripts,
            stylesheets: self.stylesheets,
            fetched_images: Vec::new(),
        })
    }
}


/// SVG/MathML tag-name case adjustments (WHATWG foreign
/// content): the tokenizer lowercases, so known camelCase
/// names are restored when the element is in foreign
/// content. Unknown names stay lowercased.
fn adjust_foreign_tag(tag: &str) -> String {
    let adjusted = match tag {
        "altglyph" => "altGlyph",
        "altglyphdef" => "altGlyphDef",
        "altglyphitem" => "altGlyphItem",
        "animatecolor" => "animateColor",
        "animatemotion" => "animateMotion",
        "animatetransform" => "animateTransform",
        "clippath" => "clipPath",
        "feblend" => "feBlend",
        "fecolormatrix" => "feColorMatrix",
        "fecomponenttransfer" => "feComponentTransfer",
        "fecomposite" => "feComposite",
        "feconvolvematrix" => "feConvolveMatrix",
        "fediffuselighting" => "feDiffuseLighting",
        "fedisplacementmap" => "feDisplacementMap",
        "fedistantlight" => "feDistantLight",
        "fedropshadow" => "feDropShadow",
        "feflood" => "feFlood",
        "fefunca" => "feFuncA",
        "fefuncb" => "feFuncB",
        "fefuncg" => "feFuncG",
        "fefuncr" => "feFuncR",
        "fegaussianblur" => "feGaussianBlur",
        "feimage" => "feImage",
        "femerge" => "feMerge",
        "femergenode" => "feMergeNode",
        "femorphology" => "feMorphology",
        "feoffset" => "feOffset",
        "fepointlight" => "fePointLight",
        "fespecularlighting" => "feSpecularLighting",
        "fespotlight" => "feSpotLight",
        "fetile" => "feTile",
        "feturbulence" => "feTurbulence",
        "foreignobject" => "foreignObject",
        "glyphref" => "glyphRef",
        "lineargradient" => "linearGradient",
        "radialgradient" => "radialGradient",
        "textpath" => "textPath",
        "definitionurl" => "definitionURL",
        _ => tag,
    };
    String::from(adjusted)
}

/// SVG/MathML attribute-name case adjustments (viewBox &c.).
fn adjust_foreign_attr(name: &str) -> String {
    let adjusted = match name {
        "attributename" => "attributeName",
        "attributetype" => "attributeType",
        "basefrequency" => "baseFrequency",
        "baseprofile" => "baseProfile",
        "calcmode" => "calcMode",
        "clippathunits" => "clipPathUnits",
        "contentscripttype" => "contentScriptType",
        "contentstyletype" => "contentStyleType",
        "diffuseconstant" => "diffuseConstant",
        "edgemode" => "edgeMode",
        "externalresourcesrequired" => "externalResourcesRequired",
        "filterunits" => "filterUnits",
        "glyphref" => "glyphRef",
        "gradienttransform" => "gradientTransform",
        "gradientunits" => "gradientUnits",
        "kernelmatrix" => "kernelMatrix",
        "kernelunitlength" => "kernelUnitLength",
        "keypoints" => "keyPoints",
        "keysplines" => "keySplines",
        "keytimes" => "keyTimes",
        "lengthadjust" => "lengthAdjust",
        "limitingconeangle" => "limitingConeAngle",
        "markerheight" => "markerHeight",
        "markerunits" => "markerUnits",
        "markerwidth" => "markerWidth",
        "maskcontentunits" => "maskContentUnits",
        "maskunits" => "maskUnits",
        "numoctaves" => "numOctaves",
        "pathlength" => "pathLength",
        "patterncontentunits" => "patternContentUnits",
        "patterntransform" => "patternTransform",
        "patternunits" => "patternUnits",
        "pointsatx" => "pointsAtX",
        "pointsaty" => "pointsAtY",
        "pointsatz" => "pointsAtZ",
        "preservealpha" => "preserveAlpha",
        "preserveaspectratio" => "preserveAspectRatio",
        "primitiveunits" => "primitiveUnits",
        "refx" => "refX",
        "refy" => "refY",
        "repeatcount" => "repeatCount",
        "repeatdur" => "repeatDur",
        "requiredextensions" => "requiredExtensions",
        "requiredfeatures" => "requiredFeatures",
        "specularconstant" => "specularConstant",
        "specularexponent" => "specularExponent",
        "spreadmethod" => "spreadMethod",
        "startoffset" => "startOffset",
        "stddeviation" => "stdDeviation",
        "stitchtiles" => "stitchTiles",
        "surfacescale" => "surfaceScale",
        "systemlanguage" => "systemLanguage",
        "tablevalues" => "tableValues",
        "targetx" => "targetX",
        "targety" => "targetY",
        "textlength" => "textLength",
        "viewbox" => "viewBox",
        "viewtarget" => "viewTarget",
        "xchannelselector" => "xChannelSelector",
        "ychannelselector" => "yChannelSelector",
        "zoomandpan" => "zoomAndPan",
        "definitionurl" => "definitionURL",
        _ => name,
    };
    String::from(adjusted)
}

/// Move stray children of <html> and orphaned top-level nodes
/// into an implicit <head>/<body> pair, in document order.
fn normalize_head_body(root: &mut Element, orphans: &mut Vec<Node>) {
    const HEAD_CONTENT: &[&str] =
        &["title", "meta", "link", "base", "style", "noscript", "script", "template"];
    let mut head: Option<Element> = None;
    let mut body: Option<Element> = None;
    let mut stray: Vec<Node> = Vec::new();
    for child in root.children.drain(..) {
        match child {
            Node::Element(e) if e.tag == "head" && head.is_none() => {
                head = Some(e);
            }
            Node::Element(e) if e.tag == "body" && body.is_none() => {
                body = Some(e);
            }
            other => stray.push(other),
        }
    }
    // Orphans are top-level nodes outside <html>; they came
    // before/after it in the source. Leading head content
    // still belongs in the head. A top-level <head>/<body> with
    // no <html> wrapper is the real head/body, not content to
    // nest inside an implicit one (nesting doubled the body
    // margin: implicit body > explicit body, 16px instead of 8).
    let mut all_stray = core::mem::take(orphans);
    all_stray.append(&mut stray);
    let mut body_started = body
        .as_ref()
        .map(|b| !b.children.is_empty())
        .unwrap_or(false);
    for node in all_stray {
        match node {
            Node::Element(e) if e.tag == "head" => {
                match &mut head {
                    None => head = Some(e),
                    Some(existing) => {
                        for attr in e.attributes {
                            if existing.get_attr(&attr.0).is_none() {
                                existing.attributes.push(attr);
                            }
                        }
                        existing.children.extend(e.children);
                    }
                }
            }
            Node::Element(e) if e.tag == "body" => {
                body_started = true;
                match &mut body {
                    None => body = Some(e),
                    Some(existing) => {
                        // Second <body>: attributes merge onto the
                        // first, children flow into it.
                        for attr in e.attributes {
                            if existing.get_attr(&attr.0).is_none() {
                                existing.attributes.push(attr);
                            }
                        }
                        existing.children.extend(e.children);
                    }
                }
            }
            node => {
                let is_head_content = matches!(&node,
                    Node::Element(e) if HEAD_CONTENT.contains(&e.tag.as_str()));
                let is_blank_text = matches!(&node,
                    Node::Text(t) if t.trim().is_empty());
                // Comments do not start the body: head content
                // after a comment still belongs in the head.
                if matches!(node, Node::Comment(_)) && !body_started {
                    head.get_or_insert_with(|| Element::new("head"))
                        .children
                        .push(node);
                    continue;
                }
                if !body_started && is_head_content {
                    head.get_or_insert_with(|| Element::new("head"))
                        .children
                        .push(node);
                } else if !body_started
                    && is_blank_text
                    && head.as_ref().map(|h| h.children.is_empty()).unwrap_or(true)
                {
                    // Whitespace before any content: dropped, as in
                    // explicit-structure documents it lands in head.
                    continue;
                } else {
                    body_started = true;
                    body.get_or_insert_with(|| Element::new("body"))
                        .children
                        .push(node);
                }
            }
        }
    }
    root.children
        .push(Node::Element(head.unwrap_or_else(|| Element::new("head"))));
    root.children
        .push(Node::Element(body.unwrap_or_else(|| Element::new("body"))));
}

/// Parse HTML document
pub fn parse(input: &[u8]) -> Result<Document, BrowserError> {
    // A UTF-8 BOM is an encoding signature, not content.
    let input = input.strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(input);
    let mut tokenizer = Tokenizer::new(input);
    let tokens = tokenizer.tokenize();
    
    let builder = DomBuilder::new();
    builder.build(&tokens)
}

/// Initialize HTML parser
pub fn init() {
    println!("[html] HTML parser initialized");
}

/// Create a simple test document
pub fn create_test_document() -> Document {
    let mut html = Element::new("html");
    let mut head = Element::new("head");
    let mut body = Element::new("body");
    
    // Add title
    let mut title = Element::new("title");
    title.children.push(Node::Text(String::from("LenaOS Browser")));
    head.children.push(Node::Element(title));
    
    // Add heading
    let mut h1 = Element::new("h1");
    h1.children.push(Node::Text(String::from("Welcome to LenaOS!")));
    body.children.push(Node::Element(h1));
    
    // Add paragraph
    let mut p = Element::new("p");
    p.children.push(Node::Text(String::from("This is a test page.")));
    body.children.push(Node::Element(p));
    
    html.children.push(Node::Element(head));
    html.children.push(Node::Element(body));
    
    Document {
        doctype: Some(String::from("html")),
        root: html,
        scripts: Vec::new(),
        stylesheets: Vec::new(),
        fetched_images: Vec::new(),
    }
}

/// ---- DOM helpers for the JavaScript engine (TK-22) ----
///
/// Elements are addressed by *path*: slash-separated indices into
/// `children` from the document root — `""` is the root `<html>`
/// element, `"0/2"` is the third child of the first child, and so
/// on. Paths are resolved fresh on every access.
/// Navigate from an element by a relative path of child indices.
pub fn element_at_in<'a>(elem: &'a Element, rel: &str) -> Option<&'a Element> {
    if rel.is_empty() {
        return Some(elem);
    }
    let mut cur = elem;
    for part in rel.split('/') {
        let i: usize = part.parse().ok()?;
        match cur.children.get(i)? {
            Node::Element(e) => cur = e,
            _ => return None,
        }
    }
    Some(cur)
}

/// Mutable version of `element_at_in`.
pub fn element_at_in_mut<'a>(elem: &'a mut Element, rel: &str) -> Option<&'a mut Element> {
    if rel.is_empty() {
        return Some(elem);
    }
    let mut cur = elem;
    for part in rel.split('/') {
        let i: usize = part.parse().ok()?;
        match cur.children.get_mut(i)? {
            Node::Element(e) => cur = e,
            _ => return None,
        }
    }
    Some(cur)
}

/// The element at an absolute path from the document root.
pub fn element_at<'a>(doc: &'a Document, path: &str) -> Option<&'a Element> {
    element_at_in(&doc.root, path)
}

/// Mutable version of `element_at`.
pub fn element_at_mut<'a>(doc: &'a mut Document, path: &str) -> Option<&'a mut Element> {
    element_at_in_mut(&mut doc.root, path)
}

/// Set an attribute (replace if present, else append).
pub fn set_attr(elem: &mut Element, name: &str, value: &str) {
    for (k, v) in elem.attributes.iter_mut() {
        if k == name {
            *v = String::from(value);
            return;
        }
    }
    elem.attributes.push((String::from(name), String::from(value)));
}

/// Parent path of a DOM path ("" for a top-level element).
pub fn parent_path(path: &str) -> Option<&str> {
    if path.is_empty() {
        None
    } else {
        Some(path.rsplit_once('/').map(|(p, _)| p).unwrap_or(""))
    }
}

/// If `path` is the first <summary> child of a <details>
/// parent — the only summary that is the disclosure
/// control (HTML spec; later summaries are ordinary
/// content, and layout suppresses them while closed) —
/// return the <details> path. Composer's Export /
/// More-chords menus are this shape.
pub fn details_for_summary(doc: &Document, path: &str) -> Option<String> {
    let elem = element_at(doc, path)?;
    if elem.tag != "summary" {
        return None;
    }
    let parent = parent_path(path)?;
    let details = element_at(doc, parent)?;
    if details.tag != "details" {
        return None;
    }
    // First summary child, by child index (paths index all
    // child nodes, text included).
    let first = details.children.iter().enumerate().find_map(|(i, c)| {
        match c {
            Node::Element(e) if e.tag == "summary" => Some(i),
            _ => None,
        }
    })?;
    let want = if parent.is_empty() {
        alloc::format!("{}", first)
    } else {
        alloc::format!("{}/{}", parent, first)
    };
    if want == path {
        Some(String::from(parent))
    } else {
        None
    }
}

/// Set a <details> element's open state, honouring the
/// exclusive-accordion `name` group: opening one named
/// details closes every other open details with the same
/// non-empty name in the document. Returns the paths
/// whose state actually changed (the target first), so
/// callers can fire `toggle` on each. No change = empty.
pub fn set_details_open(
    doc: &mut Document,
    path: &str,
    open: bool,
) -> Vec<String> {
    let mut changed: Vec<String> = Vec::new();
    let name = match element_at(doc, path) {
        Some(e) if e.tag == "details" => {
            if e.get_attr("open").is_some() == open {
                return changed;
            }
            e.get_attr("name").map(String::from)
        }
        _ => return changed,
    };
    if let Some(e) = element_at_mut(doc, path) {
        if open {
            set_attr(e, "open", "");
        } else {
            e.attributes.retain(|(k, _)| k != "open");
        }
    }
    changed.push(String::from(path));
    if open {
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            // Collect same-name open details paths first;
            // mutating while walking would invalidate them.
            let mut others: Vec<String> = Vec::new();
            fn walk(
                e: &Element,
                path: &str,
                name: &str,
                self_path: &str,
                out: &mut Vec<String>,
            ) {
                if e.tag == "details"
                    && path != self_path
                    && e.get_attr("name") == Some(name)
                    && e.get_attr("open").is_some()
                {
                    out.push(String::from(path));
                }
                for (i, c) in e.children.iter().enumerate() {
                    if let Node::Element(ce) = c {
                        let cp = if path.is_empty() {
                            alloc::format!("{}", i)
                        } else {
                            alloc::format!("{}/{}", path, i)
                        };
                        walk(ce, &cp, name, self_path, out);
                    }
                }
            }
            walk(&doc.root, "", &name, path, &mut others);
            for other in others {
                if let Some(e) = element_at_mut(doc, &other) {
                    e.attributes.retain(|(k, _)| k != "open");
                    changed.push(other);
                }
            }
        }
    }
    changed
}

/// All text under an element, recursively.
pub fn text_content(elem: &Element) -> String {
    // Iterative pre-order walk: depth is parser-capped, but
    // a crafted tree must not overflow the stack either.
    let mut out = String::new();
    let mut stack: Vec<&Node> = Vec::new();
    for child in elem.children.iter().rev() {
        stack.push(child);
    }
    while let Some(node) = stack.pop() {
        match node {
            Node::Text(t) => out.push_str(t),
            // #-tagged pseudo-elements (PI, doctype, comment
            // holders) do not contribute to textContent.
            Node::Element(e) if !e.tag.starts_with('#') => {
                for child in e.children.iter().rev() {
                    stack.push(child);
                }
            }
            Node::Comment(_) => {}
            Node::Element(_) => {}
        }
    }
    out
}

/// Replace an element's children with a single text node.
pub fn set_text_content(elem: &mut Element, text: &str) {
    elem.children = if text.is_empty() {
        Vec::new()
    } else {
        alloc::vec![Node::Text(String::from(text))]
    };
}

/// A tag name safe to emit: parsed names already are, but a
/// crafted Element (JS createElement / direct construction)
/// must not be able to inject markup through its name, e.g.
/// tag "p><script>..." serializes as one inert element name.
fn sanitize_tag_name(tag: &str) -> String {
    let mut out = String::new();
    for c in tag.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.') {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        return String::from("div");
    }
    if !out
        .chars()
        .next()
        .map(|c| c.is_ascii_alphabetic())
        .unwrap_or(false)
    {
        return alloc::format!("x-{}", out);
    }
    out
}

/// An attribute name safe to emit, or None to drop the
/// attribute (empty name). Quotes, spaces, '=' and angle
/// brackets in a crafted name become '-', so it cannot break
/// out of the tag or forge further attributes.
fn sanitize_attr_name(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | ':' | '.' | '@')
        {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    Some(out)
}

/// Comment data safe to emit: no "--" (which would close or
/// corrupt the comment), no leading '>' / "->", no trailing
/// '-', NUL becomes U+FFFD.
fn sanitize_comment(data: &str) -> String {
    let mut out = data.replace('\0', "\u{fffd}");
    while out.contains("--") {
        out = out.replace("--", "- -");
    }
    if out.starts_with('>') || out.starts_with("->") {
        out = alloc::format!(" {}", out);
    }
    if out.ends_with('-') {
        out.push(' ');
    }
    out
}

enum SerializeStep<'a> {
    Element(&'a Element),
    Node(&'a Node),
    Close(String),
}

fn serialize_steps(mut stack: Vec<SerializeStep>) -> String {
    const VOID: &[&str] = &[
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "source", "track", "wbr",
    ];
    let mut out = String::new();
    while let Some(step) = stack.pop() {
        match step {
            SerializeStep::Close(tag) => {
                out.push_str("</");
                out.push_str(&tag);
                out.push('>');
            }
            SerializeStep::Node(Node::Text(t)) => {
                out.push_str(&escape_text(t));
            }
            SerializeStep::Node(Node::Comment(c)) => {
                out.push_str("<!--");
                out.push_str(&sanitize_comment(c));
                out.push_str("-->");
            }
            SerializeStep::Node(Node::Element(e)) => {
                stack.push(SerializeStep::Element(e));
            }
            SerializeStep::Element(elem) => {
                if elem.tag == "#pi" {
                    let raw_target = elem.get_attr("target").unwrap_or("");
                    let target = sanitize_tag_name(
                        if raw_target.is_empty() { "pi" } else { raw_target },
                    );
                    let mut data =
                        text_content(elem).replace('\0', "\u{fffd}");
                    while data.contains("?>") {
                        data = data.replace("?>", "? >");
                    }
                    if data.is_empty() {
                        out.push_str(&alloc::format!("<?{}?>", target));
                    } else {
                        out.push_str(&alloc::format!("<?{} {}?>", target, data));
                    }
                    continue;
                }
                if elem.tag == "#comment" {
                    out.push_str("<!--");
                    out.push_str(&sanitize_comment(&text_content(elem)));
                    out.push_str("-->");
                    continue;
                }
                if elem.tag == "#text" {
                    out.push_str(&escape_text(&text_content(elem)));
                    continue;
                }
                let tag = sanitize_tag_name(&elem.tag);
                out.push('<');
                out.push_str(&tag);
                for (k, v) in &elem.attributes {
                    if let Some(name) = sanitize_attr_name(k) {
                        out.push(' ');
                        out.push_str(&name);
                        out.push_str("=\"");
                        out.push_str(&escape_attr(v));
                        out.push('"');
                    }
                }
                out.push('>');
                let is_void = VOID
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(&elem.tag));
                if !is_void {
                    stack.push(SerializeStep::Close(tag));
                }
                for child in elem.children.iter().rev() {
                    stack.push(SerializeStep::Node(child));
                }
            }
        }
    }
    out
}

/// Serialize an element (with its children) to HTML.
/// Iterative, and crafted tag/attribute/comment/PI names or
/// data are sanitised so serialization cannot inject markup.
pub fn serialize_element(elem: &Element) -> String {
    serialize_steps(alloc::vec![SerializeStep::Element(elem)])
}

/// Serialize an element's children to HTML.
pub fn serialize_children(elem: &Element) -> String {
    let mut stack: Vec<SerializeStep> = Vec::new();
    for child in elem.children.iter().rev() {
        stack.push(SerializeStep::Node(child));
    }
    serialize_steps(stack)
}

fn escape_text(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\0' => out.push_str("\u{fffd}"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn escape_attr(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\0' => out.push_str("\u{fffd}"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// Parse an HTML fragment (for `innerHTML = ...`) into nodes, by
/// parsing it wrapped in `<html><body>...</body></html>` and taking
/// the body's children.
pub fn parse_fragment(html: &str) -> Vec<Node> {
    let wrapped = alloc::format!("<html><body>{}</body></html>", html);
    match parse(wrapped.as_bytes()) {
        Ok(mut doc) => {
            for child in doc.root.children.drain(..) {
                if let Node::Element(e) = child {
                    if e.tag == "body" {
                        return e.children;
                    }
                }
            }
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
}

/// Child path: parent path + node index within the parent.
fn child_path_str(parent: &str, index: usize) -> String {
    if parent.is_empty() {
        alloc::format!("{}", index)
    } else {
        alloc::format!("{}/{}", parent, index)
    }
}

/// ---- Selectors ----
///
/// Supported: comma lists; descendant / child (`>`) / adjacent
/// (`+`) / general sibling (`~`) combinators; tag, `*`, `#id`,
/// `.class`; attribute `[a]`, `[a=v]`, `[a*=v]`, `[a^=v]`,
/// `[a$=v]`, `[a~=v]`, `[a|=v]` (quoted or bare values, optional
/// `i` flag); `:scope`, `:root`, `:checked`, `:disabled`,
/// `:enabled`, `:first-child`, `:last-child`, `:only-child`,
/// `:nth-child(an+b|odd|even|n)`, `:nth-last-child(...)`,
/// `:first-of-type`, `:last-of-type`, `:only-of-type`,
/// `:nth-of-type(...)`, `:empty`, `:not(...)`, `:is(...)` /
/// `:matches(...)` / `:where(...)`, `:has(...)` (descendant or
/// `>`-relative). Pseudo-elements (`::before` etc.) match their
/// element. Unknown pseudo-classes match nothing.

#[derive(Clone, Copy, PartialEq)]
enum Combinator {
    Descendant,
    Child,
    Adjacent,
    Sibling,
}

#[derive(Clone)]
struct AttrSel {
    name: String,
    op: Option<String>,
    value: String,
    insensitive: bool,
}

#[derive(Clone)]
enum Pseudo {
    Scope,
    Root,
    Checked,
    Disabled,
    Enabled,
    FirstChild,
    LastChild,
    OnlyChild,
    NthChild(i64, i64, bool), // a, b, from_end
    FirstOfType,
    LastOfType,
    OnlyOfType,
    NthOfType(i64, i64, bool),
    Empty,
    Not(Vec<Complex>),
    Is(Vec<Complex>),
    // (mode, complex) per relative selector: 0 descendant,
    // 1 child, 2 adjacent sibling, 3 general sibling.
    Has(Vec<(u8, Complex)>),
    Never,
}

#[derive(Clone)]
struct Compound {
    tag: Option<String>,
    ids: Vec<String>,
    classes: Vec<String>,
    attrs: Vec<AttrSel>,
    pseudos: Vec<Pseudo>,
    /// Syntactically invalid compound (empty #/./:, bad
    /// attribute selector, stray characters, invalid nested
    /// selector, ...). Invalid selectors match nothing --
    /// including inside :not(), where a merely never-matching
    /// inner selector would invert to matching everything.
    invalid: bool,
}

impl Compound {
    fn invalid() -> Self {
        Compound {
            tag: None,
            ids: Vec::new(),
            classes: Vec::new(),
            attrs: Vec::new(),
            pseudos: alloc::vec![Pseudo::Never],
            invalid: true,
        }
    }
}

#[derive(Clone)]
struct Complex {
    /// (combinator linking this compound to the previous one,
    /// compound); the first entry's combinator is ignored.
    parts: Vec<(Combinator, Compound)>,
    /// Leading/trailing/doubled combinator, empty selector,
    /// unbalanced brackets/quotes, too many parts, or an
    /// invalid compound. Matches nothing.
    invalid: bool,
}

impl Complex {
    fn is_valid(&self) -> bool {
        !self.invalid
            && !self.parts.is_empty()
            && self.parts.iter().all(|(_, c)| !c.invalid)
    }
}

/// Split on `sep` at bracket/paren depth 0, respecting quotes.
fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            // Escape inside or outside quotes: the next char
            // (e.g. an escaped quote) is data, not syntax.
            cur.push(c);
            escaped = true;
            continue;
        }
        match quote {
            Some(q) => {
                cur.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                }
                '[' | '(' => {
                    depth = depth.saturating_add(1);
                    cur.push(c);
                }
                ']' | ')' => {
                    depth = depth.saturating_sub(1);
                    cur.push(c);
                }
                c if c == sep && depth == 0 => {
                    out.push(cur.trim().to_string());
                    cur = String::new();
                }
                _ => cur.push(c),
            },
        }
    }
    // Empty pieces are kept: "", "p," and "p,,div" are
    // invalid selector lists, not shorter valid ones.
    out.push(cur.trim().to_string());
    out
}

/// Parse a signed decimal integer, saturating at the i64
/// ends instead of failing: ":nth-child(99999999999999999999n)"
/// is a huge coefficient, not 0. None if not a plain integer.
fn parse_i64_saturating(s: &str) -> Option<i64> {
    let (sign, digits) = match s.strip_prefix('-') {
        Some(rest) => (-1i128, rest),
        None => (1i128, s.strip_prefix('+').unwrap_or(s)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: i128 = 0;
    for b in digits.bytes() {
        v = v * 10 + (b - b'0') as i128;
        if v > (i64::MAX as i128) + 1 {
            v = (i64::MAX as i128) + 1;
            break;
        }
    }
    let v = sign * v;
    if v > i64::MAX as i128 {
        Some(i64::MAX)
    } else if v < i64::MIN as i128 {
        Some(i64::MIN)
    } else {
        Some(v as i64)
    }
}

/// Parse an :nth-*() argument. None (invalid selector) for
/// anything that is not odd/even, an integer, or an+b --
/// garbage used to degrade to (0, 0) / b=0 and match.
fn parse_nth(arg: &str) -> Option<(i64, i64)> {
    let a = arg
        .trim()
        .to_ascii_lowercase()
        .replace(' ', "")
        .replace('\t', "");
    match a.as_str() {
        "odd" => return Some((2, 1)),
        "even" => return Some((2, 0)),
        _ => {}
    }
    if let Some(npos) = a.find('n') {
        let (coef, rest) = a.split_at(npos);
        let coef = match coef {
            "" | "+" => 1,
            "-" => -1,
            c => parse_i64_saturating(c)?,
        };
        let b = if rest.len() > 1 {
            // rest is "n+3" / "n-3"; a bare sign is invalid.
            parse_i64_saturating(&rest[1..])?
        } else {
            0
        };
        Some((coef, b))
    } else {
        Some((0, parse_i64_saturating(&a)?))
    }
}

fn nth_matches(a: i64, b: i64, pos1: i64) -> bool {
    // pos1 is 1-based; exists n >= 0 with a*n + b == pos1.
    // i128 arithmetic: b at the i64 ends (saturated parse)
    // must not overflow pos1 - b.
    if a == 0 {
        return pos1 == b;
    }
    let d = pos1 as i128 - b as i128;
    let a = a as i128;
    d % a == 0 && d / a >= 0
}


/// Consume a CSS escape at chars[*i] == '\\' (hex escape with
/// optional whitespace terminator, or literal character).
/// NUL/surrogates/out-of-range become U+FFFD.
fn read_css_escape(chars: &[char], i: &mut usize) -> Option<char> {
    *i += 1;
    let c = *chars.get(*i)?;
    if matches!(c, '\n' | '\r' | '\u{000C}') {
        return None;
    }
    if c.is_ascii_hexdigit() {
        let mut value: u32 = 0;
        let mut digits = 0;
        while digits < 6 {
            match chars.get(*i) {
                Some(d) if d.is_ascii_hexdigit() => {
                    value = value * 16 + d.to_digit(16).unwrap_or(0);
                    *i += 1;
                    digits += 1;
                }
                _ => break,
            }
        }
        match chars.get(*i) {
            Some('\r') => {
                *i += 1;
                if chars.get(*i) == Some(&'\n') {
                    *i += 1;
                }
            }
            Some(' ') | Some('\t') | Some('\n') | Some('\u{000C}') => {
                *i += 1;
            }
            _ => {}
        }
        if value == 0 || value > 0x10FFFF || (0xD800..0xE000).contains(&value) {
            Some('\u{FFFD}')
        } else {
            char::from_u32(value).or(Some('\u{FFFD}'))
        }
    } else {
        *i += 1;
        Some(c)
    }
}

fn unescape_css(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            if let Some(ch) = read_css_escape(&chars, &mut i) {
                out.push(ch);
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn parse_attr_sel(inner: &str) -> Option<AttrSel> {
    let inner = inner.trim();
    // Find the operator.
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':' | b'.'))
    {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let name = inner[..i].to_ascii_lowercase();
    let rest = inner[i..].trim();
    if rest.is_empty() {
        return Some(AttrSel { name, op: None, value: String::new(), insensitive: false });
    }
    let (op, after) = if let Some(r) = rest.strip_prefix("*=") {
        ("*=", r)
    } else if let Some(r) = rest.strip_prefix("^=") {
        ("^=", r)
    } else if let Some(r) = rest.strip_prefix("$=") {
        ("$=", r)
    } else if let Some(r) = rest.strip_prefix("~=") {
        ("~=", r)
    } else if let Some(r) = rest.strip_prefix("|=") {
        ("|=", r)
    } else if let Some(r) = rest.strip_prefix('=') {
        ("=", r)
    } else {
        return None;
    };
    let after = after.trim();
    let (value, insensitive) = if after.starts_with('"') || after.starts_with('\'') {
        let q = after.as_bytes()[0];
        // Find the closing quote, honouring backslash escapes.
        // No closing quote is an invalid selector (None) --
        // it used to slice past the end and panic.
        let bytes = after.as_bytes();
        let mut end: Option<usize> = None;
        let mut j = 1usize;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j] == q {
                end = Some(j);
                break;
            }
            j += 1;
        }
        let end = end?;
        let v = String::from(&after[1..end]);
        // Only an i/s modifier may follow the value.
        let tail = after[end + 1..].trim().to_ascii_lowercase();
        let ins = match tail.as_str() {
            "" | "s" => false,
            "i" => true,
            _ => return None,
        };
        (v, ins)
    } else {
        let mut parts = after.split_whitespace();
        let v = parts.next().unwrap_or("");
        if v.is_empty()
            || v.chars()
                .any(|c| matches!(c, '"' | '\'' | '[' | ']' | '(' | ')'))
        {
            return None;
        }
        let ins = match parts.next() {
            None => false,
            Some(t) if t.eq_ignore_ascii_case("i") => true,
            Some(t) if t.eq_ignore_ascii_case("s") => false,
            Some(_) => return None,
        };
        if parts.next().is_some() {
            return None;
        }
        (String::from(v), ins)
    };
    Some(AttrSel { name, op: Some(String::from(op)), value: unescape_css(&value), insensitive })
}

fn parse_compound(s: &str, depth: usize) -> Compound {
    if depth > MAX_SELECTOR_DEPTH {
        return Compound::invalid();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    let mut tag = String::new();
    while i < chars.len()
        && (chars[i].is_ascii_alphanumeric()
            || matches!(chars[i], '-' | '_' | '*' | '\\')
            || (chars[i] as u32) >= 0x80)
    {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match read_css_escape(&chars, &mut i) {
                Some(ch) => tag.push(ch),
                None => break,
            }
        } else {
            tag.push(chars[i]);
            i += 1;
        }
    }
    let mut comp = Compound {
        // "*p" and friends are invalid, not a tag name.
        invalid: tag.contains('*') && tag != "*",
        tag: if tag.is_empty() { None } else { Some(tag.to_ascii_lowercase()) },
        ids: Vec::new(),
        classes: Vec::new(),
        attrs: Vec::new(),
        pseudos: Vec::new(),
    };
    let mut saw_any = comp.tag.is_some();
    let read_name = |chars: &Vec<char>, i: &mut usize| -> String {
        let mut name = String::new();
        while *i < chars.len() {
            let c = chars[*i];
            if c == '\\' {
                if *i + 1 >= chars.len() {
                    // Escape at EOF: U+FFFD (CSS Syntax).
                    name.push('\u{FFFD}');
                    *i += 1;
                } else {
                    match read_css_escape(chars, i) {
                        Some(ch) => name.push(ch),
                        None => break,
                    }
                }
            } else if c == '\0' {
                name.push('\u{FFFD}');
                *i += 1;
            } else if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') || (c as u32) >= 0x80 {
                name.push(c);
                *i += 1;
            } else {
                break;
            }
        }
        name
    };
    while i < chars.len() {
        match chars[i] {
            '#' => {
                i += 1;
                let name = read_name(&chars, &mut i);
                if name.is_empty() {
                    comp.invalid = true;
                }
                comp.ids.push(name);
                saw_any = true;
            }
            '.' => {
                i += 1;
                let name = read_name(&chars, &mut i);
                if name.is_empty() {
                    comp.invalid = true;
                }
                comp.classes.push(name);
                saw_any = true;
            }
            '[' => {
                // Find matching ']' respecting quotes/escapes.
                let mut j = i + 1;
                let mut quote: Option<char> = None;
                while j < chars.len() {
                    match quote {
                        Some(q) => {
                            if chars[j] == '\\' {
                                j += 1; // skip escaped char below
                            } else if chars[j] == q {
                                quote = None;
                            }
                        }
                        None => match chars[j] {
                            '"' | '\'' => quote = Some(chars[j]),
                            ']' => break,
                            _ => {}
                        },
                    }
                    j += 1;
                }
                if j >= chars.len() {
                    comp.invalid = true; // unterminated '['
                }
                let inner: String = chars[i + 1..j.min(chars.len())].iter().collect();
                if let Some(a) = parse_attr_sel(&inner) {
                    comp.attrs.push(a);
                } else {
                    comp.invalid = true;
                    comp.pseudos.push(Pseudo::Never);
                }
                saw_any = true;
                i = if j < chars.len() { j + 1 } else { j };
            }
            ':' => {
                i += 1;
                let pseudo_element = if i < chars.len() && chars[i] == ':' {
                    i += 1;
                    true
                } else {
                    false
                };
                let name = read_name(&chars, &mut i).to_ascii_lowercase();
                let mut arg: Option<String> = None;
                if i < chars.len() && chars[i] == '(' {
                    let mut depth_paren = 0i32;
                    let start = i + 1;
                    let mut j = i;
                    let mut quote: Option<char> = None;
                    while j < chars.len() {
                        match quote {
                            Some(q) => {
                                if chars[j] == '\\' {
                                    j += 1;
                                } else if chars[j] == q {
                                    quote = None;
                                }
                            }
                            None => match chars[j] {
                                '"' | '\'' => quote = Some(chars[j]),
                                '(' => depth_paren += 1,
                                ')' => {
                                    depth_paren -= 1;
                                    if depth_paren == 0 {
                                        break;
                                    }
                                }
                                _ => {}
                            },
                        }
                        j += 1;
                    }
                    if j >= chars.len() {
                        comp.invalid = true; // unterminated '('
                    }
                    arg = Some(chars[start..j.min(chars.len())].iter().collect());
                    i = if j < chars.len() { j + 1 } else { j };
                }
                saw_any = true;
                if name.is_empty() {
                    comp.invalid = true;
                    comp.pseudos.push(Pseudo::Never);
                    continue;
                }
                if pseudo_element {
                    if arg.is_some() {
                        comp.invalid = true;
                        comp.pseudos.push(Pseudo::Never);
                    }
                    // ::before etc. match the element itself.
                    continue;
                }
                let functional = matches!(
                    name.as_str(),
                    "nth-child" | "nth-last-child" | "nth-of-type"
                        | "nth-last-of-type" | "not" | "is" | "matches"
                        | "where" | "has"
                );
                if functional && arg.is_none() {
                    comp.invalid = true;
                    comp.pseudos.push(Pseudo::Never);
                    continue;
                }
                if !functional && arg.is_some() {
                    comp.invalid = true;
                    comp.pseudos.push(Pseudo::Never);
                    continue;
                }
                let arg = arg.unwrap_or_default();
                // A nested selector list is usable only if
                // every complex in it is valid; otherwise the
                // whole compound is invalid (so :not() of a
                // bad selector matches nothing, not all).
                let nested = |list: Vec<Complex>| -> Option<Vec<Complex>> {
                    if !list.is_empty()
                        && list.iter().all(|cx| cx.is_valid())
                    {
                        Some(list)
                    } else {
                        None
                    }
                };
                let pseudo = match name.as_str() {
                    "scope" => Pseudo::Scope,
                    "root" => Pseudo::Root,
                    "checked" => Pseudo::Checked,
                    "disabled" => Pseudo::Disabled,
                    "enabled" => Pseudo::Enabled,
                    "first-child" => Pseudo::FirstChild,
                    "last-child" => Pseudo::LastChild,
                    "only-child" => Pseudo::OnlyChild,
                    "first-of-type" => Pseudo::FirstOfType,
                    "last-of-type" => Pseudo::LastOfType,
                    "only-of-type" => Pseudo::OnlyOfType,
                    "empty" => Pseudo::Empty,
                    "nth-child" | "nth-last-child" | "nth-of-type"
                    | "nth-last-of-type" => {
                        match parse_nth(&arg) {
                            Some((a, b)) => {
                                let from_end = name.contains("last");
                                if name.contains("of-type") {
                                    Pseudo::NthOfType(a, b, from_end)
                                } else {
                                    Pseudo::NthChild(a, b, from_end)
                                }
                            }
                            None => {
                                comp.invalid = true;
                                Pseudo::Never
                            }
                        }
                    }
                    "not" => {
                        match nested(parse_selector_list(&arg, depth + 1)) {
                            Some(list) => Pseudo::Not(list),
                            None => {
                                comp.invalid = true;
                                Pseudo::Never
                            }
                        }
                    }
                    "is" | "matches" | "where" => {
                        match nested(parse_selector_list(&arg, depth + 1)) {
                            Some(list) => Pseudo::Is(list),
                            None => {
                                comp.invalid = true;
                                Pseudo::Never
                            }
                        }
                    }
                    "has" => {
                        match parse_has_list(&arg, depth + 1) {
                            Some(list) => Pseudo::Has(list),
                            None => {
                                comp.invalid = true;
                                Pseudo::Never
                            }
                        }
                    }
                    "link" | "visited" | "any-link" => {
                        Pseudo::Is(parse_selector_list("a[href]", depth))
                    }
                    // Unknown / interactive-state pseudos are
                    // invalid here and match nothing (rather
                    // than everything).
                    _ => {
                        comp.invalid = true;
                        Pseudo::Never
                    }
                };
                comp.pseudos.push(pseudo);
            }
            _ => {
                // Stray characters ("p!", "p|div", a type
                // selector after a pseudo, ...) invalidate
                // the compound instead of being skipped.
                comp.invalid = true;
                i += 1;
            }
        }
    }
    if !saw_any {
        comp.invalid = true;
    }
    comp
}

/// Parse a :has() argument: a list of relative selectors,
/// each optionally led by >, + or ~. None if any piece is
/// empty or invalid.
fn parse_has_list(arg: &str, depth: usize) -> Option<Vec<(u8, Complex)>> {
    if depth > MAX_SELECTOR_DEPTH {
        return None;
    }
    let mut out: Vec<(u8, Complex)> = Vec::new();
    for piece in split_top_level(arg, ',') {
        let piece = piece.trim();
        let (mode, rest) = if let Some(r) = piece.strip_prefix('>') {
            (1u8, r)
        } else if let Some(r) = piece.strip_prefix('+') {
            (2u8, r)
        } else if let Some(r) = piece.strip_prefix('~') {
            (3u8, r)
        } else {
            (0u8, piece)
        };
        let rest = rest.trim();
        if rest.is_empty() {
            return None;
        }
        let cx = parse_complex(rest, depth);
        if !cx.is_valid() {
            return None;
        }
        out.push((mode, cx));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn parse_complex(s: &str, depth: usize) -> Complex {
    // Tokenize into compounds and combinators at depth 0,
    // validating the shape: a leading, trailing or doubled
    // combinator (">p", "p>", "p>>div", "+p"), an empty
    // selector, or unbalanced brackets/quotes is invalid
    // and matches nothing. State: 0 start, 1 in compound,
    // 2 after whitespace (descendant pending, an explicit
    // combinator may still follow), 3 after an explicit
    // combinator (a compound must follow).
    let chars: Vec<char> = s.chars().collect();
    let mut parts: Vec<(Combinator, Compound)> = Vec::new();
    let mut cur = String::new();
    let mut pending = Combinator::Descendant;
    let mut bracket_depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut state = 0u8;
    let mut invalid = depth > MAX_SELECTOR_DEPTH;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if escaped {
            cur.push(c);
            escaped = false;
            state = 1;
            i += 1;
            continue;
        }
        match quote {
            Some(q) => {
                cur.push(c);
                if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
                state = 1;
            }
            None => match c {
                '\\' => {
                    // Copy the whole escape verbatim so its
                    // whitespace terminator does not split the
                    // compound.
                    cur.push(c);
                    i += 1;
                    let mut digits = 0;
                    while i < chars.len() && digits < 6 && chars[i].is_ascii_hexdigit() {
                        cur.push(chars[i]);
                        i += 1;
                        digits += 1;
                    }
                    if digits > 0 {
                        if i < chars.len()
                            && matches!(chars[i], ' ' | '\t' | '\n' | '\r' | '\u{000C}')
                        {
                            let ws = chars[i];
                            cur.push(ws);
                            i += 1;
                            if ws == '\r' && i < chars.len() && chars[i] == '\n' {
                                cur.push('\n');
                                i += 1;
                            }
                        }
                    } else if i < chars.len() {
                        cur.push(chars[i]);
                        i += 1;
                    }
                    state = 1;
                    continue;
                }
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                    state = 1;
                }
                '[' | '(' => {
                    bracket_depth = bracket_depth.saturating_add(1);
                    cur.push(c);
                    state = 1;
                }
                ']' | ')' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    if bracket_depth < 0 {
                        invalid = true;
                    }
                    cur.push(c);
                    state = 1;
                }
                '>' | '+' | '~' if bracket_depth == 0 => {
                    if state == 0 || state == 3 {
                        invalid = true;
                    }
                    let t = cur
                        .trim_matches(|ch| {
                            matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{000C}')
                        })
                        .to_string();
                    if !t.is_empty() {
                        parts.push((pending, parse_compound(&t, depth)));
                    }
                    cur.clear();
                    pending = match c {
                        '>' => Combinator::Child,
                        '+' => Combinator::Adjacent,
                        _ => Combinator::Sibling,
                    };
                    state = 3;
                }
                c if matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{000C}')
                    && bracket_depth == 0 =>
                {
                    if state == 1 {
                        let t = cur
                            .trim_matches(|ch| {
                                matches!(
                                    ch,
                                    ' ' | '\t' | '\n' | '\r' | '\u{000C}'
                                )
                            })
                            .to_string();
                        if !t.is_empty() {
                            parts.push((
                                pending,
                                parse_compound(&t, depth),
                            ));
                        }
                        cur.clear();
                        pending = Combinator::Descendant;
                        state = 2;
                    }
                }
                _ => {
                    cur.push(c);
                    state = 1;
                }
            },
        }
        if parts.len() > MAX_SELECTOR_PARTS {
            invalid = true;
            break;
        }
        i += 1;
    }
    if state == 0 || state == 3 {
        invalid = true;
    }
    if bracket_depth != 0 || quote.is_some() {
        invalid = true;
    }
    let t = cur
        .trim_matches(|ch| matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{000C}'))
        .to_string();
    if !t.is_empty() {
        parts.push((pending, parse_compound(&t, depth)));
    }
    if parts.is_empty() || parts.len() > MAX_SELECTOR_PARTS {
        invalid = true;
    }
    if parts.iter().any(|(_, c)| c.invalid) {
        invalid = true;
    }
    Complex { parts, invalid }
}

fn parse_selector_list(s: &str, depth: usize) -> Vec<Complex> {
    if depth > MAX_SELECTOR_DEPTH {
        return alloc::vec![Complex {
            parts: Vec::new(),
            invalid: true,
        }];
    }
    let mut list: Vec<Complex> = split_top_level(s, ',')
        .iter()
        .map(|p| parse_complex(p, depth))
        .collect();
    // One invalid member invalidates the whole list, as
    // querySelector throws for "span, >p" rather than
    // returning the spans. This engine has no error channel,
    // so the list matches nothing.
    if list.iter().any(|cx| !cx.is_valid()) {
        for cx in list.iter_mut() {
            cx.invalid = true;
        }
    }
    list
}

/// One element in a matching chain: the element, its parent
/// (None at the scope/root), and its index within the parent's
/// children (node index, for sibling combinators).
#[derive(Clone, Copy)]
struct Frame<'a> {
    elem: &'a Element,
    parent: Option<&'a Element>,
    index: usize,
    is_scope: bool,
}

fn element_siblings<'a>(frame: &Frame<'a>) -> Vec<&'a Element> {
    match frame.parent {
        Some(p) => p
            .children
            .iter()
            .filter_map(|n| match n {
                Node::Element(e) => Some(e),
                _ => None,
            })
            .collect(),
        None => vec![frame.elem],
    }
}

fn matches_compound(frame: &Frame, ancestors: &[Frame], c: &Compound) -> bool {
    if c.invalid {
        return false;
    }
    let elem = frame.elem;
    if let Some(t) = &c.tag {
        // Tag compare is case-insensitive so a selector for
        // foreignObject (lowercased by the compound parser)
        // still matches the case-adjusted element.
        if t != "*" && !elem.tag.eq_ignore_ascii_case(t) {
            return false;
        }
    }
    for id in &c.ids {
        if elem.get_attr("id") != Some(id.as_str()) {
            return false;
        }
    }
    if !c.classes.is_empty() {
        let have: Vec<&str> = elem.get_attr("class").unwrap_or("").split_whitespace().collect();
        for want in &c.classes {
            if !have.contains(&want.as_str()) {
                return false;
            }
        }
    }
    for a in &c.attrs {
        // Attribute-name compare is case-insensitive so
        // [viewbox] matches the adjusted viewBox attribute.
        let raw = elem
            .attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&a.name))
            .map(|(_, v)| v.as_str());
        let Some(raw) = raw else {
            return false;
        };
        if let Some(op) = &a.op {
            let (have, want) = if a.insensitive {
                (raw.to_ascii_lowercase(), a.value.to_ascii_lowercase())
            } else {
                (String::from(raw), a.value.clone())
            };
            let ok = match op.as_str() {
                "=" => have == want,
                "*=" => !want.is_empty() && have.contains(&want),
                "^=" => !want.is_empty() && have.starts_with(&want),
                "$=" => !want.is_empty() && have.ends_with(&want),
                "~=" => have.split_whitespace().any(|w| w == want),
                "|=" => have == want || have.starts_with(&alloc::format!("{}-", want)),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }
    for p in &c.pseudos {
        if !matches_pseudo(frame, ancestors, p) {
            return false;
        }
    }
    true
}

/// HTML "disabled" concept: own disabled attribute on a
/// disableable element, an option in a disabled optgroup, or
/// a form control descended from a disabled fieldset without
/// being inside that fieldset's first legend element child.
fn is_disabled(elem: &Element, ancestors: &[Frame]) -> bool {
    match elem.tag.as_str() {
        "button" | "input" | "select" | "textarea" | "fieldset"
        | "optgroup" => {
            if elem.get_attr("disabled").is_some() {
                return true;
            }
        }
        "option" => {
            if elem.get_attr("disabled").is_some() {
                return true;
            }
            if let Some(parent) = ancestors.last() {
                if parent.elem.tag == "optgroup"
                    && parent.elem.get_attr("disabled").is_some()
                {
                    return true;
                }
            }
            return false;
        }
        _ => return false,
    }
    if elem.tag == "fieldset" || elem.tag == "optgroup" {
        return false;
    }
    for (i, anc) in ancestors.iter().enumerate() {
        if anc.elem.tag == "fieldset"
            && anc.elem.get_attr("disabled").is_some()
        {
            // Child of the fieldset on the path to elem.
            let child = if i + 1 < ancestors.len() {
                ancestors[i + 1].elem
            } else {
                elem
            };
            let first_legend = anc.elem.children.iter().find_map(|n| {
                match n {
                    Node::Element(e) if e.tag == "legend" => Some(e),
                    _ => None,
                }
            });
            let in_first_legend = first_legend
                .map(|l| core::ptr::eq(l, child))
                .unwrap_or(false);
            if !in_first_legend {
                return true;
            }
        }
    }
    false
}

fn matches_pseudo(frame: &Frame, ancestors: &[Frame], p: &Pseudo) -> bool {
    let elem = frame.elem;
    match p {
        Pseudo::Never => false,
        Pseudo::Scope => frame.is_scope,
        Pseudo::Root => frame.parent.is_none() && elem.tag == "html",
        Pseudo::Checked => {
            elem.get_attr("checked").is_some()
                || elem.get_attr("selected").is_some()
                || elem.get_attr("__checked").is_some()
        }
        Pseudo::Disabled => is_disabled(elem, ancestors),
        Pseudo::Enabled => {
            // Hyperlinks are :enabled; form controls are
            // :enabled when not disabled.
            (matches!(elem.tag.as_str(), "a" | "area" | "link")
                && elem.get_attr("href").is_some())
                || (matches!(elem.tag.as_str(),
                        "button" | "input" | "select" | "textarea"
                        | "optgroup" | "option" | "fieldset")
                    && !is_disabled(elem, ancestors))
        }
        Pseudo::Empty => elem.children.iter().all(|n| match n {
            Node::Text(t) => t.is_empty(),
            Node::Element(_) => false,
            Node::Comment(_) => true,
        }),
        Pseudo::FirstChild | Pseudo::LastChild | Pseudo::OnlyChild
        | Pseudo::NthChild(..) => {
            let sibs = element_siblings(frame);
            let pos = (sibs
                .iter()
                .position(|e| core::ptr::eq(*e, elem))
                .unwrap_or(0)
                .min((i64::MAX - 1) as usize)
                as i64)
                + 1;
            let total = sibs.len().min(i64::MAX as usize) as i64;
            match p {
                Pseudo::FirstChild => pos == 1,
                Pseudo::LastChild => pos == total,
                Pseudo::OnlyChild => total == 1,
                Pseudo::NthChild(a, b, from_end) => {
                    nth_matches(*a, *b, if *from_end { total - pos + 1 } else { pos })
                }
                _ => unreachable!(),
            }
        }
        Pseudo::FirstOfType | Pseudo::LastOfType | Pseudo::OnlyOfType
        | Pseudo::NthOfType(..) => {
            let sibs: Vec<&Element> = element_siblings(frame)
                .into_iter()
                .filter(|e| e.tag == elem.tag)
                .collect();
            let pos = (sibs
                .iter()
                .position(|e| core::ptr::eq(*e, elem))
                .unwrap_or(0)
                .min((i64::MAX - 1) as usize)
                as i64)
                + 1;
            let total = sibs.len().min(i64::MAX as usize) as i64;
            match p {
                Pseudo::FirstOfType => pos == 1,
                Pseudo::LastOfType => pos == total,
                Pseudo::OnlyOfType => total == 1,
                Pseudo::NthOfType(a, b, from_end) => {
                    nth_matches(*a, *b, if *from_end { total - pos + 1 } else { pos })
                }
                _ => unreachable!(),
            }
        }
        Pseudo::Not(list) => !list.iter().any(|cx| matches_complex(frame, ancestors, cx)),
        Pseudo::Is(list) => list.iter().any(|cx| matches_complex(frame, ancestors, cx)),
        Pseudo::Has(list) => list.iter().any(|(mode, cx)| {
            match mode {
                // Adjacent / general sibling relative selectors.
                2 | 3 => {
                    let Some(parent) = frame.parent else {
                        return false;
                    };
                    let mut seen_self = false;
                    for (i, child) in parent.children.iter().enumerate() {
                        if i == frame.index {
                            seen_self = true;
                            continue;
                        }
                        if !seen_self {
                            continue;
                        }
                        if let Node::Element(e) = child {
                            let sib = Frame {
                                elem: e,
                                parent: Some(parent),
                                index: i,
                                is_scope: false,
                            };
                            if matches_complex(&sib, ancestors, cx) {
                                return true;
                            }
                            if *mode == 2 {
                                return false;
                            }
                        }
                    }
                    false
                }
                // Descendant (0) or child (1): search below
                // this element, with it as :scope ancestor so
                // multi-compound selectors can anchor on it.
                _ => {
                    fn search<'a>(
                        elem: &'a Element,
                        cx: &Complex,
                        child_only: bool,
                        depth: usize,
                        ancestors: &mut Vec<Frame<'a>>,
                    ) -> bool {
                        for (i, child) in elem.children.iter().enumerate() {
                            if let Node::Element(e) = child {
                                let frame = Frame {
                                    elem: e,
                                    parent: Some(elem),
                                    index: i,
                                    is_scope: false,
                                };
                                if matches_complex(&frame, ancestors, cx) {
                                    return true;
                                }
                                if !child_only && depth < 64 {
                                    ancestors.push(frame);
                                    let found = search(
                                        e,
                                        cx,
                                        child_only,
                                        depth + 1,
                                        ancestors,
                                    );
                                    ancestors.pop();
                                    if found {
                                        return true;
                                    }
                                }
                            }
                        }
                        false
                    }
                    let scope = Frame {
                        elem,
                        parent: frame.parent,
                        index: frame.index,
                        is_scope: true,
                    };
                    let mut chain: Vec<Frame> = alloc::vec![scope];
                    search(elem, cx, *mode == 1, 0, &mut chain)
                }
            }
        }),
    }
}

/// Does `frame` (with `ancestors`, outermost first, not including
/// frame itself) match a complex selector? Sibling combinators
/// look at preceding element siblings of the relevant frame;
/// their own ancestors are the same chain (an approximation that
/// is exact for the common cases).
fn matches_complex(frame: &Frame, ancestors: &[Frame], cx: &Complex) -> bool {
    if cx.invalid || cx.parts.is_empty() {
        return false;
    }
    match_part(frame, ancestors, cx, cx.parts.len() - 1)
}

fn match_part(frame: &Frame, ancestors: &[Frame], cx: &Complex, part: usize) -> bool {
    if !matches_compound(frame, ancestors, &cx.parts[part].1) {
        return false;
    }
    if part == 0 {
        return true;
    }
    match cx.parts[part].0 {
        Combinator::Child => match ancestors.last() {
            Some(parent) => match_part(parent, &ancestors[..ancestors.len() - 1], cx, part - 1),
            None => false,
        },
        Combinator::Descendant => {
            for i in (0..ancestors.len()).rev() {
                if match_part(&ancestors[i], &ancestors[..i], cx, part - 1) {
                    return true;
                }
            }
            false
        }
        Combinator::Adjacent | Combinator::Sibling => {
            let Some(parent) = frame.parent else {
                return false;
            };
            // Preceding element siblings, nearest first.
            let mut prev: Vec<Frame> = Vec::new();
            for (i, child) in parent.children.iter().enumerate() {
                if i >= frame.index {
                    break;
                }
                if let Node::Element(e) = child {
                    prev.push(Frame { elem: e, parent: Some(parent), index: i, is_scope: false });
                }
            }
            if cx.parts[part].0 == Combinator::Adjacent {
                match prev.last() {
                    Some(sib) => match_part(sib, ancestors, cx, part - 1),
                    None => false,
                }
            } else {
                prev.iter().rev().any(|sib| match_part(sib, ancestors, cx, part - 1))
            }
        }
    }
}

fn matches_any(frame: &Frame, ancestors: &[Frame], list: &[Complex]) -> bool {
    list.iter().any(|cx| matches_complex(frame, ancestors, cx))
}

/// Walk descendants of `elem`, visiting (element, path, frame,
/// ancestors). The scope element itself is ancestors[0] for its
/// children (so `:scope > .x` works) but is not visited.
enum WalkStep<'a> {
    Enter(&'a Element, String, Frame<'a>),
    Exit,
}

fn walk_descendants<'a>(
    elem: &'a Element,
    base: &str,
    ancestors: &mut Vec<Frame<'a>>,
    visit: &mut dyn FnMut(&'a Element, String, &Frame<'a>, &[Frame<'a>]),
) {
    // Iterative pre-order walk (explicit stack with exit
    // markers maintaining `ancestors`): tree depth, parser-
    // capped or crafted, must not overflow the call stack.
    let mut stack: Vec<WalkStep> = Vec::new();
    for (i, child) in elem.children.iter().enumerate().rev() {
        if let Node::Element(e) = child {
            let p = child_path_str(base, i);
            let frame = Frame { elem: e, parent: Some(elem), index: i, is_scope: false };
            stack.push(WalkStep::Enter(e, p, frame));
        }
    }
    while let Some(step) = stack.pop() {
        match step {
            WalkStep::Exit => {
                ancestors.pop();
            }
            WalkStep::Enter(e, p, frame) => {
                visit(e, p.clone(), &frame, ancestors);
                ancestors.push(frame);
                stack.push(WalkStep::Exit);
                for (i, child) in e.children.iter().enumerate().rev() {
                    if let Node::Element(child_elem) = child {
                        let child_path = child_path_str(&p, i);
                        let child_frame = Frame {
                            elem: child_elem,
                            parent: Some(e),
                            index: i,
                            is_scope: false,
                        };
                        stack.push(WalkStep::Enter(
                            child_elem,
                            child_path,
                            child_frame,
                        ));
                    }
                }
            }
        }
    }
}

/// All descendants of `elem` matching `selector`, in document
/// order. Paths are relative to `base` (the scope element's own
/// path). The scope element is `:scope`; compounds cannot match
/// ancestors above the scope (a real browser evaluates against
/// the whole document, then filters — noted approximation).
pub fn query_all_from(elem: &Element, base: &str, selector: &str) -> Vec<String> {
    let list = parse_selector_list(selector, 0);
    let mut out = Vec::new();
    let mut ancestors: Vec<Frame> = vec![Frame {
        elem,
        parent: None,
        index: 0,
        is_scope: true,
    }];
    walk_descendants(elem, base, &mut ancestors, &mut |_e, p, frame, anc| {
        if matches_any(frame, anc, &list) {
            out.push(p);
        }
    });
    out
}

/// Does the element at `path` in `doc` match `selector`
/// (`element.matches(...)`)? Ancestors are the real chain from
/// the root, so descendant/child combinators work.
pub fn matches_path(doc: &Document, path: &str, selector: &str) -> bool {
    let list = parse_selector_list(selector, 0);
    // Build the frame chain root -> ... -> target.
    let mut frames: Vec<Frame> = Vec::new();
    let mut cur = &doc.root;
    frames.push(Frame { elem: cur, parent: None, index: 0, is_scope: false });
    if !path.is_empty() {
        for part in path.split('/') {
            let Ok(i) = part.parse::<usize>() else { return false };
            match cur.children.get(i) {
                Some(Node::Element(e)) => {
                    frames.push(Frame { elem: e, parent: Some(cur), index: i, is_scope: false });
                    cur = e;
                }
                _ => return false,
            }
        }
    }
    let (target, ancestors) = frames.split_last().unwrap();
    // :scope in matches() is the element itself.
    let target = Frame { elem: target.elem, parent: target.parent, index: target.index, is_scope: true };
    matches_any(&target, ancestors, &list)
}

/// Nearest ancestor-or-self of the element at `path` matching
/// `selector` (`element.closest(...)`), as a path.
pub fn closest_path(doc: &Document, path: &str, selector: &str) -> Option<String> {
    let mut cur = String::from(path);
    loop {
        if matches_path(doc, &cur, selector) {
            return Some(cur);
        }
        if cur.is_empty() {
            return None;
        }
        cur = match cur.rfind('/') {
            Some(i) => String::from(&cur[..i]),
            None => String::new(),
        };
    }
}

/// All descendants of `elem` with the given tag (`*` matches all).
pub fn get_by_tag_from(elem: &Element, base: &str, tag: &str) -> Vec<String> {
    let tag = tag.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut ancestors: Vec<Frame> = Vec::new();
    walk_descendants(elem, base, &mut ancestors, &mut |e, p, _f, _a| {
        if tag == "*" || e.tag.eq_ignore_ascii_case(&tag) {
            out.push(p);
        }
    });
    out
}

/// All descendants of `elem` with the given class.
pub fn get_by_class_from(elem: &Element, base: &str, class: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut ancestors: Vec<Frame> = Vec::new();
    walk_descendants(elem, base, &mut ancestors, &mut |e, p, _f, _a| {
        let have: Vec<&str> = e.get_attr("class").unwrap_or("").split_whitespace().collect();
        if have.contains(&class) {
            out.push(p);
        }
    });
    out
}

/// First descendant of `elem` with the given id.
pub fn find_by_id_from(elem: &Element, base: &str, id: &str) -> Option<String> {
    // Iterative pre-order search.
    let mut stack: Vec<(&Element, String)> = Vec::new();
    for (i, child) in elem.children.iter().enumerate().rev() {
        if let Node::Element(e) = child {
            stack.push((e, child_path_str(base, i)));
        }
    }
    while let Some((e, p)) = stack.pop() {
        if e.get_attr("id") == Some(id) {
            return Some(p);
        }
        for (i, child) in e.children.iter().enumerate().rev() {
            if let Node::Element(child_elem) = child {
                stack.push((child_elem, child_path_str(&p, i)));
            }
        }
    }
    None
}

/// First descendant of `elem` with the given tag
/// (case-insensitive, like get_by_tag: "DIV" and
/// "foreignObject" both find their element).
pub fn find_first_tag_from(elem: &Element, base: &str, tag: &str) -> Option<String> {
    let mut stack: Vec<(&Element, String)> = Vec::new();
    for (i, child) in elem.children.iter().enumerate().rev() {
        if let Node::Element(e) = child {
            stack.push((e, child_path_str(base, i)));
        }
    }
    while let Some((e, p)) = stack.pop() {
        if e.tag.eq_ignore_ascii_case(tag) {
            return Some(p);
        }
        for (i, child) in e.children.iter().enumerate().rev() {
            if let Node::Element(child_elem) = child {
                stack.push((child_elem, child_path_str(&p, i)));
            }
        }
    }
    None
}

/// Document-wide versions (base path `""`, i.e. the root). The
/// root element itself is a candidate for query/tag/class/id
/// searches (`document.querySelector('html')` finds it), unlike
/// the element-scoped versions which exclude the scope.
pub fn query_all(doc: &Document, selector: &str) -> Vec<String> {
    let mut out = Vec::new();
    if matches_path(doc, "", selector) {
        out.push(String::new());
    }
    out.extend(query_all_from(&doc.root, "", selector));
    out
}

pub fn get_by_tag(doc: &Document, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    if tag == "*" || doc.root.tag.eq_ignore_ascii_case(tag) {
        out.push(String::new());
    }
    out.extend(get_by_tag_from(&doc.root, "", tag));
    out
}

pub fn get_by_class(doc: &Document, class: &str) -> Vec<String> {
    let mut out = Vec::new();
    let have: Vec<&str> = doc.root.get_attr("class").unwrap_or("").split_whitespace().collect();
    if have.contains(&class) {
        out.push(String::new());
    }
    out.extend(get_by_class_from(&doc.root, "", class));
    out
}

pub fn find_by_id(doc: &Document, id: &str) -> Option<String> {
    if doc.root.get_attr("id") == Some(id) {
        return Some(String::new());
    }
    find_by_id_from(&doc.root, "", id)
}

pub fn find_first_tag(doc: &Document, tag: &str) -> Option<String> {
    if doc.root.tag.eq_ignore_ascii_case(tag) {
        return Some(String::new());
    }
    find_first_tag_from(&doc.root, "", tag)
}

/// Deep/shallow clone of an element (`cloneNode`). A shallow
/// clone drops children (CharacterData clones keep their
/// data); computed styles and the decoded image are carried
/// over, fetched iframe content is not. Deep cloning is
/// iterative (post-order with an explicit stack) so a deep
/// tree cannot overflow the call stack.
pub fn clone_element(elem: &Element, deep: bool) -> Element {
    fn shallow(elem: &Element, children: Vec<Node>) -> Element {
        Element {
            tag: elem.tag.clone(),
            attributes: elem.attributes.clone(),
            children,
            computed_styles: elem.computed_styles.clone(),
            image: elem.image.clone(),
            image_src: elem.image_src.clone(),
            namespace: elem.namespace.clone(),
            namespace_null: elem.namespace_null,
            prefix: elem.prefix.clone(),
            attr_namespaces: elem.attr_namespaces.clone(),
            iframe_content: None,
        }
    }
    if !deep && !matches!(elem.tag.as_str(), "#text" | "#comment" | "#pi") {
        return shallow(elem, Vec::new());
    }
    // Post-order: (element, children_done). Finished clones
    // accumulate in `results` in document order.
    let mut stack: Vec<(&Element, bool)> = alloc::vec![(elem, false)];
    let mut results: Vec<Element> = Vec::new();
    while let Some((e, done)) = stack.pop() {
        if !done {
            stack.push((e, true));
            for child in e.children.iter().rev() {
                if let Node::Element(child_elem) = child {
                    stack.push((child_elem, false));
                }
            }
            continue;
        }
        let element_children = e
            .children
            .iter()
            .filter(|c| matches!(c, Node::Element(_)))
            .count();
        let split = results.len().saturating_sub(element_children);
        let cloned_children: Vec<Element> = results.drain(split..).collect();
        let mut cloned_iter = cloned_children.into_iter();
        let mut children: Vec<Node> = Vec::new();
        for child in &e.children {
            match child {
                Node::Element(_) => {
                    if let Some(cloned) = cloned_iter.next() {
                        children.push(Node::Element(cloned));
                    }
                }
                Node::Text(t) => children.push(Node::Text(t.clone())),
                Node::Comment(c) => {
                    children.push(Node::Comment(c.clone()))
                }
            }
        }
        results.push(shallow(e, children));
    }
    results.pop().unwrap_or_else(|| shallow(elem, Vec::new()))
}
