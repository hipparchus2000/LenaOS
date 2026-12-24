#!/usr/bin/env python3
# LENAOS-LINK: cce51eed-053d-4670-8c1c-7ee3b430a9a5 component=grid-computed-host-test area=css-grid mirrored=no
"""CSS grid computed-style cluster host regression (slice D).

The grid layout remainder (91.5% css-grid) is hard/
tentative/font-metric territory — no sprint sprawl. The
bounded feasible cluster was CSSOM: getComputedStyle
returned "" for gap, grid-column-start/end, place-* and
grid-template (cascade expands some shorthands to
longhands and keeps others as written, so computed style
must synthesize the other half), grid initials were
missing, and CSS.supports denied subgrid although layout
implements it. Pins synthesis both ways, cascade-order
replay for placement, initials, and supports answers.

Needs the browser-compliance harness built (see
tests/composer_details_host.py docstring).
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
.g{display:grid;grid-template-columns:100px 1fr;grid-template-rows:50px;
gap:10px 20px;grid-auto-flow:column dense}
.i{grid-column:1/3;grid-row:span 2;place-self:center end}
.j{grid-area:2/1/4/3}
.k{grid-column-start:2;grid-row-end:5}
.l{place-items:center;place-content:start end}
.m{grid-area:header}
.n{gap:8px}
.o{grid-column:2;grid-column-end:4}
.p{grid-area:1/1/2/2;grid-column-start:3}
.q{grid-template:60px/70px 80px}
</style></head><body>
<div class=g id=g><div class=i id=i></div><div class=j id=j></div>
<div class=k id=k></div><div class=l id=l></div><div class=m id=m></div>
<div class=n id=n></div><div class=o id=o></div><div class=p id=p></div>
<div class=q id=q></div><div id=plain></div></div>
<script>
const cs=(id)=>getComputedStyle(document.getElementById(id));
const g=cs('g'),i=cs('i'),j=cs('j'),k=cs('k'),l=cs('l'),m=cs('m'),
n=cs('n'),o=cs('o'),p=cs('p'),q=cs('q'),plain=cs('plain');
console.log('gap:'+g.gap+'|'+g.rowGap+'|'+g.columnGap);
console.log('template:'+g.gridTemplate);
console.log('flow:'+g.gridAutoFlow);
console.log('i-col:'+i.gridColumn+'|'+i.gridColumnStart+'|'+i.gridColumnEnd);
console.log('i-row:'+i.gridRow+'|'+i.gridRowStart+'|'+i.gridRowEnd);
console.log('i-place:'+i.placeSelf+'|'+i.alignSelf+'|'+i.justifySelf);
console.log('j-area:'+j.gridArea+'|'+j.gridRowStart+'|'+j.gridColumnEnd);
console.log('k:'+k.gridColumn+'|'+k.gridRow);
console.log('l-place:'+l.placeItems+'|'+l.placeContent);
console.log('m-area:'+m.gridArea+'|'+m.gridColumnStart+'|'+m.gridRowEnd);
console.log('n-gap:'+n.gap);
console.log('o-col:'+o.gridColumn+'|'+o.gridColumnStart+'|'+o.gridColumnEnd);
console.log('p:'+p.gridArea+'|'+p.gridColumnStart);
console.log('q-template:'+q.gridTemplate+'|'+q.gridTemplateColumns);
console.log('plain:'+plain.gap+'|'+plain.gridAutoFlow+'|'+
 plain.gridTemplateColumns+'|'+plain.gridColumnStart+'|'+
 plain.alignItems+'|'+plain.alignSelf+'|'+plain.placeSelf);
console.log('supports:'+CSS.supports('display','grid')+':'+
 CSS.supports('grid-template-columns','subgrid')+':'+
 CSS.supports('grid-template-columns','subgrid [a] [b]')+':'+
 CSS.supports('grid-template-columns','masonry')+':'+
 CSS.supports('gap','10px')+':'+
 CSS.supports('place-items','center'));
</script></body></html>
"""

EXPECTED = [
    "gap:10px 20px|10px|20px",
    "template:50px / 100px 1fr",
    "flow:column dense",
    "i-col:1 / 3|1|3",
    "i-row:span 2 / auto|span 2|auto",
    "i-place:center end|center|end",
    "j-area:2 / 1 / 4 / 3|2|3",
    "k:2 / auto|auto / 5",
    "l-place:center|start end",
    "m-area:header / header / header / header|header|header",
    "n-gap:8px",
    "o-col:2 / 4|2|4",
    "p:1 / 3 / 2 / 2|3",
    "q-template:60px / 70px 80px|70px 80px",
    "plain:normal|row|none|auto|normal|auto|auto",
    "supports:true:true:true:false:true:true",
]


def main():
    if not os.path.exists(HARNESS):
        print("harness not built; see docstring", file=sys.stderr)
        return 2
    checks = 0
    with tempfile.TemporaryDirectory() as td:
        probe = os.path.join(td, "probe.html")
        with open(probe, "w") as f:
            f.write(PROBE)
        r = subprocess.run([HARNESS, "page", probe],
                           capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
        out = r.stdout
        assert "script error" not in out, out
        for needle in EXPECTED:
            assert needle in out, f"{needle} missing:\n{out}"
            checks += 1
    print(f"grid_computed_host: {checks} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
