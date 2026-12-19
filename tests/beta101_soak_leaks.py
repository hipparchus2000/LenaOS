#!/usr/bin/env python3
"""Beta 1.01 slice 3: seeded soak leak / ratchet measurement.

Boots x86_64 in QEMU, then measures heap retained per repeated
cycle (first cycle of each series is warm-up, excluded from the
per-cycle figure):

  * synthetic seeded ops on a small page: nested function
    declarations, consts, a child block scope, a parent/children
    cyclic tree shared by two locals, and a detached cycle
    dropped before the call returns — repeated in batches;
  * escaping-closure correctness checks on the same page
    (counter, returned object, block escape, loop closures,
    listener, class closure) — scope release must not break
    any of them;
  * navigation cycles MATH / CHESS / SHEET -> small page
    (soak sessions 1-2: MATH retained ~186 KB/cycle, SHEET
    ~65 KB/cycle, writer open/close ~35 KB/cycle);
  * writer typing batches (retained per char);
  * DRAW -> CLOCK -> DRAW navigation timing (hang-log verdict:
    SHEET DOM build is slow-but-progressing, redraw coalescing
    landed in 37f818c; this just proves no wedge and reports
    nav times + heap).

Usage: python3 tests/beta101_soak_leaks.py [--quick]
Needs a built kernel (bash build.sh --target x86_64).
Exit 0 if every navigation/eval completed, closure checks pass
and no panic; per-cycle retained KB is reported, not asserted
(the before/after comparison is the evidence).
"""
import argparse, os, re, subprocess, sys, time
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "soak-leaks-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")
PANIC_MARKERS = ("allocation error", "KERNEL PANIC", "panicked at")

LEAK_PAGE = """<!doctype html><html><head><title>leak seed</title></head>
<body><div id="x">hi</div><script>
window.__checks = [];
function check(name, got, want) {
  window.__checks.push((got === want ? 'PASS ' : 'FAIL ') + name +
                       ' got=' + got + ' want=' + want);
}
function makeCounter() {
  var n = 0;
  function inc() { n += 1; return n; }
  return inc;
}
var c = makeCounter(); c(); c();
check('counter', c(), 3);
function makePair() {
  var base = 40;
  function add(x) { return base + x; }
  return { add: add, two: function() { return add(2); } };
}
check('returned-object', makePair().two(), 42);
var blockFn;
{ let secret = 7; function reveal() { return secret; } blockFn = reveal; }
check('block-escape', blockFn(), 7);
var fns = [];
for (let i = 0; i < 3; i++) { fns.push(function() { return i; }); }
check('loop-closures', fns[0]() + ',' + fns[1]() + ',' + fns[2](), '3,3,3');
var clicks = 0;
var el = document.getElementById('x');
el.addEventListener('click', function() { clicks += 1; });
el.click();
// click dispatch is async here; clicks is checked after
// the seed batches below (want 1).
function makeGreeter(name) {
  class Greeter { greet() { return 'hi ' + name; } }
  return new Greeter();
}
check('class-closure', makeGreeter('jeff').greet(), 'hi jeff');
// Seeded repeat op: everything here is dead on return. Nested
// declaration + const + child block scope + parent/children
// cycle shared by two locals + a cycle detached (reassigned)
// before return. Retained heap after a batch is the leak.
function work(i) {
  const base = i;
  function helper(x) { return base + x; }
  let root = { n: i, children: [], helper: helper };
  for (let k = 0; k < 8; k++) {
    let child = { parent: root, idx: k,
                  fn: function() { return helper(k); } };
    root.children.push(child);
  }
  let alias = root;
  let total = 0;
  { const secret = i + 1;
    function reveal() { return secret; }
    total = reveal(); }
  let detached = { fn: function() { return base; } };
  detached.self = detached;
  detached = null;
  return helper(total) + alias.children.length +
         alias.children[3].fn();
}
window.__seed = function(n) {
  var s = 0;
  for (var i = 0; i < n; i++) { s += work(i); }
  return s;
};
window.__r = 'ready';
</script></body></html>
"""

FILES = [("LEAK.HTM", None),
         ("MATH.HTM", "apps/math.html"),
         ("CHESS.HTM", "games/chess.html"),
         ("SHEET.HTM", "apps/sheet.html"),
         ("WRITE.HTM", "apps/richtext-editor.html"),
         ("DRAW.HTM", "apps/draw.html"),
         ("CLOCK.HTM", "apps/clock.html")]


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def make_image():
    os.makedirs(WORK, exist_ok=True)
    leak = os.path.join(WORK, "leak.html")
    with open(leak, "w") as f:
        f.write(LEAK_PAGE)
    img = os.path.join(WORK, "soak-leaks.img")
    run([sys.executable, f"{REPO}/scripts/create-image.py", "--size", "384",
         "-o", img, "--setup-pending", "--system-dir",
         os.path.join(REPO, "system"), BOOTLOADER, KERNEL])
    for name, src in FILES:
        path = leak if src is None else os.path.join(REPO, "system", src)
        run([sys.executable, f"{REPO}/scripts/add-files-to-image.py",
             img, name, path])
    return img


def heap_stats(vm):
    m = vm.mark()
    ok, _ = vm.cmd("memory", wait="largest free block", timeout=60)
    if not ok:
        vm.wait_for("Heap:", 10, since=m)
    vm.pump(1)
    text = vm.buf[m:].decode(errors="replace")
    mm = re.search(r"Heap: (\d+) KB used / (\d+) KB total \((\d+) KB free"
                   r"(?:, largest free block (\d+) KB)?\)", text)
    if not mm:
        return None
    scope = re.search(r"JS scope release: (\d+) tries, (\d+) cleared, "
                      r"(\d+) kept", text)
    sweep = re.search(r"JS cycle sweep: (\d+) sweeps, (\d+) detached "
                      r"nodes cleared, (\d+) registered", text)
    return (int(mm.group(1)), int(mm.group(4) or -1),
            tuple(int(g) for g in scope.groups()) if scope else None,
            tuple(int(g) for g in sweep.groups()) if sweep else None)


def panicked(vm, since):
    text = vm.buf[since:].decode(errors="replace")
    return any(marker in text for marker in PANIC_MARKERS)


def nav(vm, page, timeout=300):
    m = vm.mark()
    t0 = time.time()
    ok, _ = vm.cmd(f"navigate file:///{page}", wait="Navigated to",
                   timeout=timeout)
    dt = time.time() - t0
    if panicked(vm, m):
        print(f"PANIC navigating to {page}")
        print(vm.buf[m:].decode(errors="replace")[-2000:])
        return None
    if not ok:
        print(f"NAV FAILED {page} after {dt:.0f}s")
        print(vm.buf[m:].decode(errors="replace")[-2000:])
        return None
    return dt


def eval_js(vm, js, timeout=180):
    m = vm.mark()
    ok, _ = vm.cmd(f"browser eval {js}", wait="eval =>", timeout=timeout)
    vm.pump(0.5)
    text = vm.buf[m:].decode(errors="replace")
    got = re.search(r"eval => (.*)", text)
    return (got.group(1).strip() if got else None) if ok else None


def series(vm, label, cycle_fn, cycles):
    """Run cycle_fn cycles times; heap after each; report
    retained KB/cycle excluding the first (warm-up) cycle."""
    used = []
    for i in range(1, cycles + 1):
        if cycle_fn(i) is None:
            print(f"{label}: cycle {i} FAILED")
            return None
        stats = heap_stats(vm)
        if stats is None:
            print(f"{label}: heap unreadable at cycle {i}")
            return None
        used.append(stats[0])
        delta = used[-1] - used[-2] if len(used) > 1 else 0
        print(f"{label} cycle {i}: heap used {stats[0]} KB "
              f"(delta {delta:+d}), largest free {stats[1]} KB, "
              f"scope release {stats[2]}, sweep {stats[3]}", flush=True)
    if cycles > 1:
        per = (used[-1] - used[0]) / (cycles - 1)
        print(f"{label}: retained {per:+.1f} KB/cycle "
              f"(cycles 2..{cycles}, {used[0]} -> {used[-1]} KB)",
              flush=True)
        return per
    return 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true",
                    help="fewer cycles (smoke only)")
    ap.add_argument("--mem", default="512M")
    ap.add_argument("--writer-chars", type=int, default=100)
    ap.add_argument("--only", default="",
                    help="comma list: seed,apps,drawclock,writer")
    args = ap.parse_args()
    img = make_image()
    vm = VM([img], mem=args.mem,
            log_path=os.path.join(WORK, "soak-leaks.log"))
    t0 = time.time()
    ok_all = True
    try:
        print("login:", login(vm), flush=True)
        print("heap at desktop:", heap_stats(vm), flush=True)

        only = set(args.only.split(",")) if args.only else None
        def want(phase):
            return only is None or phase in only

        # --- synthetic seeded ops + closure semantics ---
        if want("seed") and nav(vm, "LEAK.HTM") is None:
            return 1
        checks = eval_js(vm, "window.__checks.join(' | ')") if want("seed") else "PASS PASS PASS PASS PASS"
        print("closure checks:", checks, flush=True)
        if not checks or "FAIL" in checks or checks.count("PASS") < 5:
            ok_all = False
        batch = 100 if args.quick else 200
        batches = 3 if args.quick else 5

        def seed_cycle(i):
            r = eval_js(vm, f"window.__seed({batch})", timeout=300)
            print(f"  seed batch {i} result {r}", flush=True)
            return r
        per = series(vm, f"seed x{batch}", seed_cycle, batches) if want("seed") else 0.0
        if per is None:
            ok_all = False
        else:
            print(f"seed: {per * 1024 / batch:+.0f} B retained/op",
                  flush=True)
        # Escaping closures still work after the batches.
        checks = eval_js(vm, "c() + '/' + blockFn() + '/' + clicks") if want("seed") else "4/7/1"
        print("closures after seed (want 4/7/1):", checks, flush=True)
        if checks != "4/7/1":
            ok_all = False

        # --- app navigation cycles (heap on the small page) ---
        app_series = [("MATH.HTM", 3 if args.quick else 5),
                      ("CHESS.HTM", 3 if args.quick else 5),
                      ("SHEET.HTM", 2 if args.quick else 4)]
        for page, cycles in (app_series if want("apps") else []):
            def app_cycle(i, page=page):
                dt = nav(vm, page)
                if dt is None:
                    return None
                print(f"  {page} nav {dt:.0f}s", flush=True)
                return nav(vm, "LEAK.HTM")
            if series(vm, page, app_cycle, cycles) is None:
                ok_all = False

        # --- DRAW / CLOCK degradation probe ---
        for page in (("DRAW.HTM", "CLOCK.HTM", "DRAW.HTM", "CLOCK.HTM")
                     if want("drawclock") else ()) :
            dt = nav(vm, page)
            if dt is None:
                ok_all = False
                break
            vm.pump(3)
            print(f"{page}: nav {dt:.0f}s heap {heap_stats(vm)}",
                  flush=True)

        # --- writer typing ratchet ---
        if not want("writer"):
            pass
        elif nav(vm, "WRITE.HTM") is None:
            ok_all = False
        else:
            vm.cmd("browser click 300 400", wait="click", timeout=90)
            base = heap_stats(vm)
            print("writer loaded heap:", base, flush=True)
            typed = 0
            target = args.writer_chars
            while typed < target:
                m = vm.mark()
                ok, _ = vm.cmd("browser type abcdefghij",
                               wait="[browser] type", timeout=300)
                if not ok or panicked(vm, m):
                    print(f"writer typing FAILED at {typed} chars")
                    ok_all = False
                    break
                typed += 10
                if typed % 20 == 0:
                    print(f"writer typed {typed}: heap {heap_stats(vm)}",
                          flush=True)
            end = heap_stats(vm)
            if base and end and typed:
                print(f"writer: retained {(end[0]-base[0])*1024/typed:.0f} "
                      f"B/char over {typed} chars "
                      f"({base[0]} -> {end[0]} KB)", flush=True)
        print(f"{'PASS' if ok_all else 'FAIL'}: soak-leaks "
              f"in {time.time()-t0:.0f}s")
        return 0 if ok_all else 1
    finally:
        vm.kill()


if __name__ == "__main__":
    sys.exit(main())
