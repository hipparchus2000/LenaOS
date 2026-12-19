#!/usr/bin/env python3
"""Beta 1.01 slice 5b: soak session 9 interaction leaks + mouse redraw.

Session 9 (published v1.0-beta) found, per click-visit:
  * BASE click at page (218,697): +848 KB retained at the apps
    index, repeatable every visit (DOM 233 -> 271 in-page);
  * SLIDES click-only leg (4 seeded clicks/visit, seed
    2026121910): +58.5 KB/cycle retained at the index, while
    type/key/scroll/eval/no-action legs were flat.
Slice 3's scope/cycle-sweep leak fix landed after that soak ran,
so this test re-measures both on the current tree: repeated
visits, heap at the apps index after each, slope excluding the
first (warm-up) cycle.

Mouse phase: desktop pointer motion over a page whose mousemove
handler does not mutate the DOM must stay cursor-only (save-under
restore + cursor draw), not a full desktop draw per packet.
Counted via the [frame] timing log (n= per 5 s guest window);
a no-handler static page is the control, and a handler that
mutates must still repaint.

Usage: python3 tests/beta101_soak9_clicks.py [--only base,slides,mouse]
Needs a built kernel (bash build.sh --target x86_64).
Exit 0 if every nav/click completed and no panic; retained
KB/cycle and frame counts are reported (and asserted loosely:
BASE/SLIDES slope < 20 KB/cycle, non-mutating mouse frames <= 2).
"""
import argparse, os, random, re, subprocess, sys, time
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "soak9-clicks-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")
PANIC_MARKERS = ("allocation error", "KERNEL PANIC", "panicked at")
INDEX = "/APPS.HTM"
BASE = "/APPS/BASE.HTM"
SLIDES = "/APPS/SLIDES.HTM"

# Session 9 SLIDES click coordinates, verbatim generation:
# seed 2026121910, rng offset +4242, 60 clicks, 4 per cycle.
_rng = random.Random(2026121910 + 4242)
SLIDES_CLICKS = [(_rng.randint(20, 1000), _rng.randint(20, 740))
                 for _ in range(60)]

MOUSE_PAGE = """<!doctype html><html><head><title>mouse</title></head>
<body><div id="x" style="width:900px;height:600px">hover me</div>
<script>
window.__moves = 0;
document.addEventListener('mousemove', function(e) {
  window.__moves += 1;  // no DOM mutation
});
window.__r = 'ready';
</script></body></html>
"""
STATIC_PAGE = """<!doctype html><html><head><title>static</title></head>
<body><div style="width:900px;height:600px">static</div>
</body></html>
"""
MUTATE_PAGE = """<!doctype html><html><head><title>mutate</title></head>
<body><div id="x" style="width:900px;height:600px">0</div>
<script>
window.__moves = 0;
document.addEventListener('mousemove', function(e) {
  window.__moves += 1;
  document.getElementById('x').textContent = '' + window.__moves;
});
</script></body></html>
"""


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def make_image():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "soak9.img")
    run([sys.executable, f"{REPO}/scripts/create-image.py", "--size", "384",
         "-o", img, "--setup-pending", "--system-dir",
         os.path.join(REPO, "system"), BOOTLOADER, KERNEL])
    for name, page in (("MOUSE.HTM", MOUSE_PAGE),
                       ("STATIC.HTM", STATIC_PAGE),
                       ("MUTATE.HTM", MUTATE_PAGE)):
        path = os.path.join(WORK, name.lower())
        with open(path, "w") as f:
            f.write(page)
        run([sys.executable, f"{REPO}/scripts/add-files-to-image.py",
             img, name, path])
    return img


def heap_used(vm):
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
    sweep = re.search(r"JS cycle sweep: (\d+) sweeps, (\d+) detached "
                      r"nodes cleared, (\d+) registered", text)
    return (int(mm.group(1)), int(mm.group(4) or -1),
            tuple(int(g) for g in sweep.groups()) if sweep else None)


def panicked(vm, since):
    text = vm.buf[since:].decode(errors="replace")
    return any(marker in text for marker in PANIC_MARKERS)


def nav(vm, page, timeout=240):
    m = vm.mark()
    t0 = time.time()
    ok, _ = vm.cmd(f"navigate file://{page}", wait="Navigated to",
                   timeout=timeout)
    dt = time.time() - t0
    if panicked(vm, m) or not ok:
        print(f"NAV FAILED/PANIC {page} after {dt:.0f}s")
        print(vm.buf[m:].decode(errors="replace")[-2000:])
        return None
    vm.pump(2)
    return dt


def click(vm, x, y):
    m = vm.mark()
    ok, _ = vm.cmd(f"browser click {x} {y}", wait="[browser] click",
                   timeout=120)
    vm.pump(1)
    if not ok or panicked(vm, m):
        print(f"CLICK FAILED {x} {y}")
        print(vm.buf[m:].decode(errors="replace")[-1500:])
        return False
    return True


def eval_js(vm, js, timeout=120):
    m = vm.mark()
    ok, _ = vm.cmd(f"browser eval {js}", wait="eval =>", timeout=timeout)
    vm.pump(0.5)
    text = vm.buf[m:].decode(errors="replace")
    got = re.search(r"eval => (.*)", text)
    return (got.group(1).strip() if got else None) if ok else None


def slope(used):
    """Retained KB/cycle excluding first (warm-up) cycle."""
    if len(used) < 2:
        return 0.0
    return (used[-1] - used[0]) / (len(used) - 1)


def base_phase(vm, cycles):
    if nav(vm, INDEX) is None:
        return None
    print("index baseline heap:", heap_used(vm), flush=True)
    used = []
    for i in range(1, cycles + 1):
        if nav(vm, BASE) is None:
            return None
        before = heap_used(vm)
        dom_before = eval_js(vm, "document.querySelectorAll('*').length")
        if not click(vm, 218, 697):
            return None
        after = heap_used(vm)
        dom_after = eval_js(vm, "document.querySelectorAll('*').length")
        if nav(vm, INDEX) is None:
            return None
        idx = heap_used(vm)
        used.append(idx[0])
        print(f"BASE cycle {i}: in-page {before[0]} -> {after[0]} KB "
              f"({after[0]-before[0]:+d}), DOM {dom_before} -> "
              f"{dom_after}, index {idx[0]} KB "
              f"(largest free {idx[1]}, sweep {idx[2]})", flush=True)
    per = slope(used)
    print(f"BASE: retained {per:+.1f} KB/cycle at index "
          f"(cycles 2..{cycles}, {used[0]} -> {used[-1]} KB); "
          f"session 9 on beta: +848 KB/click", flush=True)
    return per


def slides_phase(vm, cycles):
    if nav(vm, INDEX) is None:
        return None
    print("index baseline heap:", heap_used(vm), flush=True)
    used = []
    for i in range(1, cycles + 1):
        if nav(vm, SLIDES) is None:
            return None
        for (x, y) in SLIDES_CLICKS[(i - 1) * 4:i * 4]:
            if not click(vm, x, y):
                return None
        if nav(vm, INDEX) is None:
            return None
        idx = heap_used(vm)
        used.append(idx[0])
        delta = used[-1] - used[-2] if len(used) > 1 else 0
        print(f"SLIDES cycle {i}: index {idx[0]} KB "
              f"(delta {delta:+d}, largest free {idx[1]}, "
              f"sweep {idx[2]})", flush=True)
    per = slope(used)
    print(f"SLIDES: retained {per:+.1f} KB/cycle at index "
          f"(cycles 2..{cycles}, {used[0]} -> {used[-1]} KB); "
          f"session 9 on beta: +58.5 KB/cycle", flush=True)
    return per


def frame_count(vm, since):
    text = vm.buf[since:].decode(errors="replace")
    return sum(int(n) for n in re.findall(r"\[frame\] n=(\d+)", text))


def mouse_phase(vm):
    """Full desktop draws during pointer motion over each page.

    Enters the desktop (browser window open on the page), moves
    the HMP mouse in 15 steps of 20 px across the window, waits
    for the 5 s [frame] log window to flush, counts frames.
    Mouse starts at guest (400,300); steps stay inside the
    browser window (100,50,1000x700) and off the dock.
    """
    results = {}
    # Track guest mouse position across pages (relative HMP).
    pos = [400, 300]

    def move_to(x, y, step_sleep=0.35):
        while pos != [x, y]:
            dx = max(-40, min(40, x - pos[0]))
            dy = max(-40, min(40, y - pos[1]))
            vm.mon(f"mouse_move {dx} {dy}")
            pos[0] += dx
            pos[1] += dy
            time.sleep(step_sleep)
            vm.pump(0.1)

    def enter_desktop():
        vm.send("show\r")
        vm.pump(6)  # initial full draw(s) settle

    def exit_desktop(mark):
        for _ in range(6):
            vm.sendkey("esc")
            vm.pump(2)
            if b"Exited desktop mode" in vm.buf[mark:]:
                return True
        return b"Exited desktop mode" in vm.buf[mark:]

    def press():
        vm.mon("mouse_button 1")
        time.sleep(1.0)
        vm.mon("mouse_button 0")
        time.sleep(0.5)
        vm.pump(2)

    # Open the real DesktopUI browser window once via the dock
    # (serial `launch browser` only makes a DesktopManager
    # window; serial `navigate` alone leaves browser_open
    # false, so pointer motion never reaches the page). The
    # dock click navigates to hello.html; each test page is
    # then loaded over it from the serial shell.
    enter_desktop()
    shot = os.path.join(WORK, "desktop.ppm")
    vm.mon(f"screendump {shot}")
    time.sleep(1)
    with open(shot, "rb") as f:
        header = f.read(64).split()
    screen_w, screen_h = int(header[1]), int(header[2])
    dock_cx = (screen_w - 784) // 2 + 40  # 12 icons, Browser first
    dock_cy = screen_h - 54
    print(f"mouse: screen {screen_w}x{screen_h}, dock browser "
          f"at ({dock_cx},{dock_cy})", flush=True)
    m = vm.mark()
    move_to(dock_cx, dock_cy)
    press()
    vm.pump(5)
    if b"Opening browser window" not in vm.buf[m:]:
        print("mouse: dock click did not open browser window")
        print(vm.buf[m:].decode(errors="replace")[-1500:])
        return None
    if not exit_desktop(m):
        print("mouse: could not exit desktop after dock open")
        return None

    for name, page in (("static", "/STATIC.HTM"),
                       ("mousemove-no-mutation", "/MOUSE.HTM"),
                       ("mousemove-mutating", "/MUTATE.HTM")):
        if nav(vm, page) is None:
            return None
        enter_desktop()
        # Click into the page once: the dock open left the URL
        # bar focused, and handle_mouse_move waits while it is.
        move_to(400, 300)
        press()
        vm.pump(7)  # flush [frame] window from entry/positioning
        m = vm.mark()
        # 15 steps of +20 px, then back: 30 motion packets.
        for i in range(15):
            vm.mon("mouse_move 20 0")
            pos[0] += 20
            time.sleep(0.35)
            vm.pump(0.1)
        for i in range(15):
            vm.mon("mouse_move -20 0")
            pos[0] -= 20
            time.sleep(0.35)
            vm.pump(0.1)
        vm.pump(8)  # let the 5 s guest [frame] window flush
        frames = frame_count(vm, m)
        results[name] = frames
        print(f"mouse {name}: {frames} full desktop frames for "
              f"30 motion packets", flush=True)
        # Exit desktop back to the serial shell.
        if not exit_desktop(m):
            print(f"mouse {name}: could not exit desktop")
            return None
        moves = eval_js(vm, "window.__moves")
        print(f"mouse {name}: page saw __moves={moves}", flush=True)
        if name != "static" and moves in (None, "0", "undefined"):
            print(f"mouse {name}: motion never reached the page")
            return None
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="",
                    help="comma list: base,slides,mouse")
    ap.add_argument("--base-cycles", type=int, default=6)
    ap.add_argument("--slides-cycles", type=int, default=10)
    ap.add_argument("--mem", default="1024M")
    args = ap.parse_args()
    img = make_image()
    vm = VM([img], mem=args.mem,
            log_path=os.path.join(WORK, "soak9.log"))
    t0 = time.time()
    ok_all = True
    try:
        print("login:", login(vm), flush=True)
        print("heap at shell:", heap_used(vm), flush=True)
        only = set(args.only.split(",")) if args.only else None

        def want(phase):
            return only is None or phase in only

        if want("base"):
            per = base_phase(vm, args.base_cycles)
            if per is None or per >= 20:
                ok_all = False
        if want("slides"):
            per = slides_phase(vm, args.slides_cycles)
            if per is None or per >= 20:
                ok_all = False
        if want("mouse"):
            res = mouse_phase(vm)
            if res is None:
                ok_all = False
            else:
                # Non-mutating handler must be ~cursor-only like
                # the static control; mutating must repaint.
                if res["mousemove-no-mutation"] > 2:
                    ok_all = False
                if res["mousemove-mutating"] < 3:
                    ok_all = False
        print(f"{'PASS' if ok_all else 'FAIL'}: soak9-clicks "
              f"in {time.time()-t0:.0f}s")
        return 0 if ok_all else 1
    finally:
        vm.kill()


if __name__ == "__main__":
    sys.exit(main())
