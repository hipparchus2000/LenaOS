// Round 35 host regression test for
// kernel/src/common/browser/html.rs (GUID
// 641bb45d-3f5d-5b0c-9f07-ba859d4ccd15).
//
// Standalone: stubs the two host edges (BrowserError, Image)
// and crate::println, then includes the real source.
//   ~/.cargo/bin/rustc --edition 2021 -O \
//     tests/rattle_round35_html_host_test.rs -o /tmp/r35-host \
//     && timeout 60 /tmp/r35-host
// Also run with debug assertions (overflow checks) at least
// once: drop -O. The nth/entity extremes are chosen to panic
// on arithmetic overflow in a debug build if regressed.

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {
        std::println!($($t)*)
    };
}

pub mod browser {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BrowserError {
        ParseError = 3,
    }
    pub mod image {
        pub struct Image {
            pub width: u32,
            pub height: u32,
            pub pixels: Vec<u32>,
        }
    }
}

#[path = "../kernel/src/common/browser/html.rs"]
mod html;
use html::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    };
}

fn doc(s: &str) -> Document {
    parse(s.as_bytes()).unwrap()
}
fn head(d: &Document) -> &Element {
    match &d.root.children[0] {
        Node::Element(e) => e,
        _ => panic!("head"),
    }
}
fn body(d: &Document) -> &Element {
    match &d.root.children[1] {
        Node::Element(e) => e,
        _ => panic!("body"),
    }
}
fn body_html(s: &str) -> String {
    serialize_children(body(&doc(s)))
}
fn head_html(s: &str) -> String {
    serialize_children(head(&doc(s)))
}
fn body_text(s: &str) -> String {
    text_content(body(&doc(s)))
}
fn max_depth(e: &Element) -> usize {
    let mut best = 0usize;
    let mut stack: Vec<(&Element, usize)> = vec![(e, 1)];
    while let Some((el, d)) = stack.pop() {
        best = best.max(d);
        for c in &el.children {
            if let Node::Element(ce) = c {
                stack.push((ce, d + 1));
            }
        }
    }
    best
}

fn main() {
    // ---- EOF in start tag: returns, token discarded ----
    for s in [
        "<div", "<div ", "<div a", "<div a=", "<div a=\"x", "<div a='x",
        "<div/", "<div /", "<p>hi<div", "<script", "<div a=b",
    ] {
        let d = doc(s);
        check!("eof-in-tag-returns", d.root.children.len() == 2);
    }
    check!("eof-tag-discarded", body_html("<div") == ""
        && body_html("<p>hi<div") == "<p>hi</p>"
        && doc("<script").scripts.is_empty());
    check!("eof-lone-lt-is-text", body_html("<") == "&lt;"
        && body_text("a<") == "a<");

    // Every prefix of a representative document parses.
    let sample = "<!DOCTYPE html><html><head><title>t &amp; u</title>\
        <style>a>b{}</style></head><body><div class = \"x y\" id=main>\
        <p>one<p>two &copy; &#x1F600;</div><script>if(a<b){s=\"</div>\"}\
        </script><!-- c --><svg viewBox=\"0 0 1 1\"><foreignObject>\
        <p>hi</p></foreignObject></svg></body></html>";
    let mut prefixes_ok = true;
    for i in 0..=sample.len() {
        if parse(&sample.as_bytes()[..i]).is_err() {
            prefixes_ok = false;
        }
    }
    check!("every-prefix-parses", prefixes_ok);

    // ---- stray '<' is text ----
    check!("stray-lt-space", body_html("a < b>c") == "a &lt; b&gt;c");
    check!("stray-lt-digit", body_html("a <3> b") == "a &lt;3&gt; b");
    check!("stray-lt-punct", body_text("x <- y <_z>") == "x <- y <_z>");
    check!("real-tag-still-tag", body_html("a <b>c</b>") == "a <b>c</b>");

    // ---- attributes: whitespace, duplicates, nameless ----
    check!("attr-ws-around-eq",
        body_html("<p class = \"x\">y") == "<p class=\"x\">y</p>"
        && body_html("<p class= \"x\">y") == "<p class=\"x\">y</p>"
        && body_html("<p class =x>y") == "<p class=\"x\">y</p>"
        && body_html("<p class\t=\n\"x\">y") == "<p class=\"x\">y</p>");
    check!("attr-boolean-then-attr",
        body_html("<input checked disabled>") == "<input checked=\"\" disabled=\"\">"
        && body_html("<p hidden class=x>y") == "<p hidden=\"\" class=\"x\">y</p>");
    check!("attr-duplicate-dropped",
        body_html("<p id=a id=b class=x class=y>z")
            == "<p id=\"a\" class=\"x\">z</p>"
        && find_by_id(&doc("<p id=a id=b>x"), "b").is_none());
    check!("attr-nameless-dropped",
        body_html("<p =x>y") == "<p>y</p>"
        && body_html("<p =\"x\" id=a>y") == "<p id=\"a\">y</p>");
    check!("attr-dot-at-names",
        body_html("<p data.x=1 @click=go>y")
            == "<p data.x=\"1\" @click=\"go\">y</p>");
    check!("tag-underscore-colon",
        body_html("<my_el>x</my_el>") == "<my_el>x</my_el>"
        && body_html("<svg:rect>x</svg:rect>") == "<svg:rect>x</svg:rect>");
    check!("stray-slash-not-selfclosing",
        body_html("<div / >x") == "<div>x</div>"
        && body_html("<div /x>after") == "<div x=\"\">after</div>"
        && body_html("<div/>after") == "<div></div>after");

    // ---- entities: NUL / surrogate / out-of-range -> FFFD ----
    check!("entity-nul-fffd", decode_entities("a&#0;b") == "a\u{fffd}b"
        && decode_entities("&#x0;") == "\u{fffd}");
    check!("entity-surrogate-fffd",
        decode_entities("&#xD800;") == "\u{fffd}"
        && decode_entities("&#xDFFF;") == "\u{fffd}"
        && decode_entities("&#55296;") == "\u{fffd}");
    check!("entity-out-of-range-fffd",
        decode_entities("&#x110000;") == "\u{fffd}"
        && decode_entities("&#99999999;") == "\u{fffd}"
        && decode_entities("&#xFFFFFFFFFFFFFFFF;") == "\u{fffd}");
    check!("entity-boundaries",
        decode_entities("&#xD7FF;") == "\u{d7ff}"
        && decode_entities("&#xE000;") == "\u{e000}"
        && decode_entities("&#x10FFFF;") == "\u{10ffff}"
        && decode_entities("&#00000000065;") == "A"
        && decode_entities("&#x00000041;") == "A");
    check!("entity-malformed-literal",
        decode_entities("&#;") == "&#;"
        && decode_entities("&#x;") == "&#x;"
        && decode_entities("&#xZZ;") == "&#xZZ;"
        && decode_entities("&nosuch;") == "&nosuch;");
    check!("literal-nul-fffd", body_text("<p>a\0b</p>") == "a\u{fffd}b"
        && body_html("<p title=\"a\0b\">x</p>")
            .contains("a\u{fffd}b"));

    // ---- raw text delimiter + capture ----
    check!("scriptx-is-raw-text",
        doc("<div><script>code</scriptx>after</script>tail</div>")
            .scripts[0]
            .content
            == b"code</scriptx>after".to_vec()
        && body_html("<div><script>code</scriptx>after</script>tail</div>")
            == "<div><script>code&lt;/scriptx&gt;after</script>tail</div>");
    check!("raw-end-delimiters",
        doc("<script>a</script >").scripts[0].content == b"a".to_vec()
        && doc("<script>a</script/>").scripts[0].content == b"a".to_vec()
        && doc("<script>a</SCRIPT\n>").scripts[0].content == b"a".to_vec()
        && doc("<style>a</stylex>b</style>").stylesheets[0].content
            == "a</stylex>b");
    check!("unclosed-script-captured",
        doc("<script>code").scripts[0].content == b"code".to_vec()
        && doc("<body><script>code").scripts[0].content
            == b"code".to_vec()
        && doc("<div><script>code").scripts[0].content
            == b"code".to_vec());
    check!("unclosed-style-captured",
        doc("<style>css").stylesheets[0].content == "css"
        && doc("<div><style>css").stylesheets[0].content == "css");
    check!("ancestor-close-capture",
        // </div> is raw script text, so this is EOF capture of
        // the whole raw run; the DOM/script list must agree.
        doc("<div><script>code</div>").scripts[0].content
            == b"code</div>".to_vec());
    check!("leftover-after-html-kept",
        body_html("<html><body>X</body></html><div>Y")
            .contains("Y"));

    // ---- foreignObject / viewBox case ----
    check!("foreignobject-case-and-namespace", {
        let d = doc("<svg viewBox=\"0 0 9 9\"><foreignObject><div>x</div>\
                     </foreignObject></svg>");
        let svg = match &body(&d).children[0] {
            Node::Element(e) => e,
            _ => panic!(),
        };
        let fo = match &svg.children[0] {
            Node::Element(e) => e,
            _ => panic!(),
        };
        svg.get_attr("viewBox") == Some("0 0 9 9")
            && fo.tag == "foreignObject"
            && fo.namespace.as_deref()
                == Some("http://www.w3.org/2000/svg")
            && match &fo.children[0] {
                Node::Element(e) => e.namespace.is_none(),
                _ => false,
            }
            && serialize_children(body(&d)).contains("viewBox=")
            && serialize_children(body(&d)).contains("<foreignObject>")
    });
    check!("foreignobject-outside-svg-lower",
        body_html("<foreignObject>x</foreignObject>")
            == "<foreignobject>x</foreignobject>");
    check!("svg-attr-case-list",
        body_html("<svg preserveAspectRatio=\"none\" refX=\"1\"></svg>")
            .contains("preserveAspectRatio=")
        && body_html("<svg><linearGradient gradientUnits=\"userSpaceOnUse\">\
                      </linearGradient></svg>")
            .contains("<linearGradient"));
    check!("selector-foreign-case", {
        let d = doc("<svg viewBox=\"0 0 1 1\"><foreignObject></foreignObject></svg>");
        query_all(&d, "foreignObject").len() == 1
            && query_all(&d, "[viewBox]").len() == 1
            && query_all(&d, "[viewbox]").len() == 1
            && find_first_tag(&d, "foreignObject").is_some()
            && find_first_tag(&d, "DIV").is_none()
            && find_first_tag(&doc("<div>x</div>"), "DIV").is_some()
    });

    // ---- rel / type case ----
    check!("rel-case-and-tokens",
        doc("<link rel=Stylesheet href=a.css>").stylesheets.len() == 1
        && doc("<link rel=\" STYLESHEET \" href=a.css>")
            .stylesheets
            .len()
            == 1
        && doc("<link rel=\"alternate stylesheet\" href=a.css>")
            .stylesheets
            .is_empty()
        && doc("<link rel=\"stylesheet alternate\" href=a.css>")
            .stylesheets
            .is_empty());
    check!("type-module-case",
        doc("<script type=Module>x</script>").scripts[0].is_module
        && doc("<script type=\" MODULE \">x</script>").scripts[0]
            .is_module
        && !doc("<script type=text/javascript>x</script>").scripts[0]
            .is_module);

    // ---- depth cap: 511 / 512 / 513 / 1000 / 5000 ----
    for (n, want_divs) in [(511usize, 511usize), (512, 512), (513, 512),
                           (1000, 512), (5000, 512)] {
        let s = "<div>".repeat(n) + "x" + &"</div>".repeat(n);
        let d = doc(&s);
        // html + head + body + kept divs; text survives flattening.
        check!("depth-cap-count",
            d.element_count() == 3 + want_divs
                && text_content(body(&d)) == "x"
                && max_depth(&d.root) <= 515);
    }
    check!("depth-cap-siblings-after", {
        let s = "<div>".repeat(600) + "x" + &"</div>".repeat(600)
            + "<p>after</p>";
        body_text(&s) == "xafter"
            && query_all(&doc(&s), "p").len() == 1
    });
    check!("depth-cap-mixed-tags", {
        // Excess </span> must not close a kept ancestor.
        let s = "<section>".to_string()
            + &"<div>".repeat(600)
            + "<span>x</span>"
            + &"</div>".repeat(600)
            + "</section><p>y</p>";
        let d = doc(&s);
        text_content(body(&d)) == "xy" && max_depth(&d.root) <= 515
    });
    check!("depth-cap-script-exempt-captured", {
        let s = "<div>".repeat(600) + "<script>deep</script>"
            + &"</div>".repeat(600);
        doc(&s).scripts[0].content == b"deep".to_vec()
    });
    check!("sel-escaped-quote-attr", {
        let d2 = doc("<p title=\"a&quot;b\">x</p>");
        query_all(&d2, "[title=\"a\\\"b\"]").len() == 1
    });
    check!("crafted-deep-helpers-iterative", {
        let mut root = Element::new("div");
        root.children.push(Node::Text("leaf".into()));
        for _ in 0..10_000 {
            let mut parent = Element::new("div");
            parent.children.push(Node::Element(root));
            root = parent;
        }
        let ok = root.count_descendants() == 10_001
            && text_content(&root) == "leaf"
            && serialize_element(&root).len() > 100_000
            && clone_element(&root, true).count_descendants() == 10_001;
        // Derived Drop still recurses on a crafted tree this
        // deep; parsed trees are capped at 512. Forget rather
        // than overflow the test process on drop.
        std::mem::forget(root);
        ok
    });

    // ---- serialize crafted injection ----
    check!("serialize-tag-injection", {
        let mut e = Element::new("p><script>alert(1)</script");
        set_text_content(&mut e, "x");
        let s = serialize_element(&e);
        !s.contains("<script>") && s.starts_with("<p--script")
    });
    check!("serialize-attr-name-injection", {
        let mut e = Element::new("p");
        e.attributes.push(("x\" onclick=\"evil".into(), "1".into()));
        e.attributes.push(("".into(), "dropped".into()));
        e.attributes.push(("a=b".into(), "2".into()));
        let s = serialize_element(&e);
        !s.contains("onclick=\"evil\"") && !s.contains("dropped")
            && s.contains("x--onclick--evil=\"1\"")
    });
    check!("serialize-comment-injection", {
        let mut e = Element::new("div");
        e.children.push(Node::Comment("--><script>x</script><!--".into()));
        e.children.push(Node::Comment(">lead".into()));
        e.children.push(Node::Comment("trail-".into()));
        let s = serialize_element(&e);
        !s.contains("--><script>") && s.matches("<!--").count() == 3
            && s.matches("-->").count() == 3
    });
    check!("serialize-pi-injection", {
        let mut e = Element::new("#pi");
        set_attr(&mut e, "target", "x?> <script");
        e.children.push(Node::Text("a?>b".into()));
        let s = serialize_element(&e);
        !s.contains("<script") && s.matches("?>").count() == 1
    });
    check!("serialize-empty-and-digit-tag",
        serialize_element(&Element::new("")) == "<div></div>"
        && serialize_element(&Element::new("3")) == "<x-3></x-3>");

    // ---- selectors: invalid matches nothing ----
    let d = doc("<html><body><div id=main class=\"wrap lead\">\
        <p class=intro>one</p><p data-x=\"hello world\">two</p>\
        <span>three</span><ul><li>a<li class=sel>b<li>c</ul></div>\
        <p id=foot>foot</p></body></html>");
    for sel in [
        "", " ", ",", "p,", ",p", "p,,div", ">p", "p>", "p>>div",
        "p > > div", "+p", "p+", "~p", "p~", "#", ".", "p#", "p.",
        "p:", "p::", ":not()", ":is()", ":where()", ":has()",
        ":has(>)", ":has(+)", ":not", ":nth-child()", ":nth-child(foo)",
        ":nth-child(2x)", ":nth-child(n+)", ":nth-child(2n+foo)",
        ":first-child(1)", "p:hover", ":not(:hover)", ":not(>p)",
        ":not(#)", ":not(p:not())", "[href=\"x]", "[href='x]",
        "[href", "[href=x", "[href=]", "[=x]", "[href=\"x\" junk]",
        "[href=x y z]", "p!", "!", "p|div", "*p", "p..a", "p#a..b",
        ":unknown", "div)", "(div", "[href=\"x\"",
    ] {
        if !query_all(&d, sel).is_empty() {
            std::println!("invalid selector matched: {:?}", sel);
        }
        check!("invalid-selector-empty", query_all(&d, sel).is_empty());
    }
    check!("invalid-in-list-poisons-whole-list",
        query_all(&d, "span, >p").is_empty());
    check!("valid-selectors-still-work",
        query_all(&d, "p").len() == 3
        && query_all(&d, "div > ul > li").len() == 3
        && query_all(&d, "li:not(.sel)").len() == 2
        && query_all(&d, ":is(span, #foot)").len() == 2
        && query_all(&d, "div:has(> ul)").len() == 1
        && query_all(&d, "p + p").len() == 1
        && query_all(&d, "[data-x=\"hello world\" i]").len() == 1
        && query_all(&d, "li:nth-child(2n+1)").len() == 2
        && query_all(&d, "li:nth-child(-n+2)").len() == 2);
    check!("has-sibling-modes", {
        let d2 = doc("<div><p>a</p><span>b</span><em>c</em></div>");
        query_all(&d2, "p:has(+ span)").len() == 1
            && query_all(&d2, "p:has(+ em)").is_empty()
            && query_all(&d2, "p:has(~ em)").len() == 1
            && query_all(&d2, "span:has(~ p)").is_empty()
    });
    check!("selector-unterminated-quote-no-panic",
        query_all(&d, "[href=\"x]").is_empty()
        && query_all(&d, "[data-x=\"hello]").is_empty());

    // ---- nth extremes (overflow) ----
    for sel in [
        "li:nth-child(9223372036854775807)",
        "li:nth-child(-9223372036854775808)",
        "li:nth-child(99999999999999999999999999)",
        "li:nth-child(-99999999999999999999999999)",
        "li:nth-child(9223372036854775807n+1)",
        "li:nth-child(-9223372036854775808n+3)",
        "li:nth-child(99999999999999999999n-99999999999999999999)",
        "li:nth-child(n-9223372036854775808)",
        "li:nth-child(n+9223372036854775807)",
        "li:nth-last-child(-9223372036854775808n+1)",
    ] {
        let _ = query_all(&d, sel); // must not panic / overflow
        check!("nth-extreme-returns", true);
    }
    check!("nth-extreme-semantics",
        query_all(&d, "li:nth-child(99999999999999999999n+1)").len() == 1
        && query_all(&d, "li:nth-child(-99999999999999999999n+3)").len() == 1
        && query_all(&d, "li:nth-child(99999999999999999999)").is_empty()
        && query_all(&d, "li:nth-child(-99999999999999999999)").is_empty());

    // Selector nesting boundary: 63/64 deep works, beyond is
    // invalid (matches nothing) rather than recursing.
    for n in [1usize, 32, 63, 64, 65, 200] {
        let mut sel = String::from("p");
        for _ in 0..n {
            sel = format!(":not({})", sel);
        }
        let got = query_all(&d, &sel).len();
        if n <= 64 {
            check!("selector-nesting-ok", if n % 2 == 0 { got == 3 } else { got > 3 });
        } else {
            check!("selector-nesting-capped", got == 0);
        }
    }
    // Every prefix of a complex selector returns.
    let sel_sample = "div.wrap > p.intro:not(.x, #y):nth-child(2n+1), \
                      [data-x=\"hello world\" i] ~ span:has(> em)";
    let sel_prefixes_ok = true;
    for i in 0..=sel_sample.len() {
        if !sel_sample.is_char_boundary(i) {
            continue;
        }
        let _ = query_all(&d, &sel_sample[..i]);
    }
    check!("selector-prefixes-return", sel_prefixes_ok);

    // ---- seeded extremes: random bytes / selectors ----
    let mut state: u64 = 0x641b_b45d_3f5d_5b0c;
    let mut next = move || {
        // xorshift64*, fixed seed: deterministic corpus.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let alphabet: &[u8] =
        b"<>/=\\\"'&;#-abdivscriptstyle p\x00\xff\xc3\xa9";
    let mut seeded_ok = true;
    for round in 0..300 {
        let len = (next() % 2000) as usize;
        let mut input = Vec::with_capacity(len);
        for _ in 0..len {
            input.push(alphabet[(next() as usize) % alphabet.len()]);
        }
        let parsed = parse(&input).unwrap();
        if parsed.root.children.len() != 2
            || max_depth(&parsed.root) > 515
        {
            seeded_ok = false;
        }
        let _ = serialize_element(&parsed.root);
        let _ = text_content(&parsed.root);
        let _ = parsed.element_count();
        let _ = clone_element(&parsed.root, true).count_descendants();
        // Random selector from selector-ish alphabet.
        let sel_alpha: &[u8] = b"pdivspan#.:>+~,*()[]=\"'nthchild-0123456789 ";
        let slen = (next() % 120) as usize;
        let mut sel = String::new();
        for _ in 0..slen {
            sel.push(sel_alpha[(next() as usize) % sel_alpha.len()] as char);
        }
        let _ = query_all(&parsed, &sel);
        let _ = matches_path(&parsed, "1/0", &sel);
        let _ = closest_path(&parsed, "1/0", &sel);
        if round % 50 == 0 {
            let frag: String = input.iter().map(|b| *b as char).collect();
            let _ = parse_fragment(&frag);
        }
    }
    check!("seeded-extremes", seeded_ok);

    // Regression spot-checks from the pre-round-35 behaviour.
    check!("regression-skeleton",
        body_html("<p>hi") == "<p>hi</p>"
        && head_html("<title>T</title><p>hi") == "<title>T</title>");
    check!("regression-implied",
        body_html("<ul><li>a<li>b</ul>")
            == "<ul><li>a</li><li>b</li></ul>");
    check!("regression-entities",
        decode_entities("&amp;&lt;&copy;&#65;") == "&<\u{a9}A");
    check!("regression-fragment",
        parse_fragment("<p>a</p>text<b>c</b>").len() == 3);
    check!("regression-head-content",
        head_html("<meta charset=utf-8><p>x")
            == "<meta charset=\"utf-8\">");

    std::println!(
        "html host r35: {}/{} passed",
        unsafe { std::ptr::addr_of!(PASS).read() },
        unsafe {
            std::ptr::addr_of!(PASS).read()
                + std::ptr::addr_of!(FAIL).read()
        }
    );
    if unsafe { std::ptr::addr_of!(FAIL).read() } > 0 {
        std::process::exit(1);
    }
}
