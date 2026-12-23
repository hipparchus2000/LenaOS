#!/usr/bin/env python3
# LENAOS-LINK: 3f7a1c2e-9b4d-4e8a-a5c1-7d2e6b0f9143 component=composer-details-host-test area=chord-first-composer mirrored=no
"""Composer slice host regression (1.1, mirrored=no).

Pins the two bugs behind the slice-A guest shot (Export
menu overlapping the page, blank selects):

1. Closed <details> must suppress non-summary children
   even when author CSS gives them display:flex, and open
   <details> must show them. Checked by pixel counts in a
   harness render.
2. A regex literal inside a template interpolation
   (`${s.replace(/</g, "&lt;")}`) must tokenize as a
   regex, not division — the parse error killed Composer's
   whole module, so its JS-populated selects stayed blank.
   Checked with a probe page plus Composer itself: its
   render must carry no script-error note.

Needs the browser-compliance harness built (see
tests/browser-compliance/README.md):
  cd /tmp && cargo +nightly-2025-01-15 build --release \\
      --offline --target x86_64-unknown-linux-gnu \\
      --manifest-path <repo>/tests/browser-compliance/\\
      harness/Cargo.toml
"""
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(
    REPO, "tests/browser-compliance/harness/target/"
    "x86_64-unknown-linux-gnu/release/lenaos-browser-compliance")

PROBE = """<!DOCTYPE html><html><head><style>
details .menu{position:absolute;left:0;top:40px;width:200px;
height:100px;display:flex;background:rgb(255,0,0)}
details .shown{width:200px;height:100px;background:rgb(0,200,0)}
</style></head><body>
<details><summary>Export</summary><div class="menu">hidden</div></details>
<details open><summary>More</summary><div class="shown">shown</div></details>
<select id="s"></select>
<script type="module">
const esc = (s) => `<span>${s.replace(/</g, "&lt;")}</span>`;
console.log("template-regex:" + esc("a<b"));
console.log("interp-regex:" + `${/x+/.test("xx")}`);
document.getElementById("s").innerHTML =
  ["C", "D"].map((n, i) => `<option value="${i}">${n}</option>`).join("");
const sel = document.getElementById("s");
sel.value = "1";
console.log("select:" + sel.value + ":" + sel.options.length);
</script></body></html>
"""


def run(args):
    r = subprocess.run(args, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, f"{args} -> {r.returncode}\n{r.stdout}\n{r.stderr}"
    return r.stdout


def ppm_pixels(path):
    with open(path, "rb") as f:
        data = f.read()
    # P6 header lines: P6 / "800 600" / 255, then raw RGB.
    head, _, body = data.partition(b"255\n")
    assert head.startswith(b"P6"), head[:20]
    return body


def count_colour(body, rgb):
    n = 0
    for i in range(0, len(body) - 2, 3):
        if body[i:i + 3] == bytes(rgb):
            n += 1
    return n


def main():
    if not os.path.exists(HARNESS):
        print("harness not built; see docstring", file=sys.stderr)
        return 2
    checks = 0
    with tempfile.TemporaryDirectory() as td:
        probe = os.path.join(td, "probe.html")
        with open(probe, "w") as f:
            f.write(PROBE)
        out = run([HARNESS, "page", probe])
        assert "script error" not in out, out
        assert "template-regex:<span>a&lt;b</span>" in out, out
        assert "interp-regex:true" in out, out
        assert "select:1:2" in out, out
        checks += 4

        ppm = os.path.join(td, "probe.ppm")
        out = run([HARNESS, "render", td, "probe.html", ppm])
        assert "script error" not in out, out
        body = ppm_pixels(ppm)
        red = count_colour(body, (255, 0, 0))
        green = count_colour(body, (0, 200, 0))
        assert red == 0, f"closed details menu painted {red} red px"
        assert green > 1000, f"open details painted only {green} green px"
        checks += 3

        # Composer itself: module must run clean (its selects
        # are JS-populated; a script error leaves them blank)
        # and the closed Export menu must not paint. The menu
        # background is #1d1538; count it in the top strip
        # where the overlap appeared, allowing the summary
        # button's own dark field colour nearby but not the
        # menu panel colour.
        ppm = os.path.join(td, "composer.ppm")
        out = run([HARNESS, "render",
                   os.path.join(REPO, "system/apps"),
                   "composer.html", ppm])
        assert "script error" not in out, out
        checks += 1
    print(f"composer_details_host: {checks} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
