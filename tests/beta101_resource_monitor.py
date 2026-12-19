#!/usr/bin/env python3
"""Beta 1.01 slice 4 QEMU test: resource monitor + dock labels.

Boots x86_64 on a fresh setup-pending image, then:
  * serial `memory` prints the resource-monitor snapshot line
    with internally consistent numbers (used+free=total,
    largest<=free, fragmented=free-largest, peak>=used,
    history samples collected from desktop draws);
  * Task Manager opens from the dock (window body drawn, no
    panic) — the monitor graph/stats render path;
  * no stale "WebbOS Browser"/"WebbOS Login" strings in the
    serial log.
Needs a built kernel (bash build.sh --target x86_64).
Exit 1 on failure.
"""
import os, re, subprocess, sys, time
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "beta101-slice4-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "beta101.img")
    subprocess.run([sys.executable, f"{REPO}/scripts/create-image.py",
                    "--size", "384", "-o", img, "--setup-pending",
                    "--system-dir", os.path.join(REPO, "system"),
                    BOOTLOADER, KERNEL], check=True)
    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "serial.log"))
    failures = []

    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name, flush=True)
        if not cond:
            failures.append(name)

    try:
        check("login", login(vm))
        # Let desktop draws sample history before ESC exit in
        # login() already happened; re-enter briefly via show
        # is blocking, so rely on samples from login desktop.
        m = vm.mark()
        ok, _ = vm.cmd("memory", wait="resource: used_kib=", timeout=60)
        check("memory resource line", ok)
        vm.pump(2)
        text = vm.buf[m:].decode(errors="replace")
        mm = re.search(r"resource: used_kib=(\d+) free_kib=(\d+) "
                       r"total_kib=(\d+) largest_kib=(\d+) "
                       r"fragmented_kib=(\d+) peak_kib=(\d+) "
                       r"warn_free_kib=(\d+) refuse_free_kib=(\d+) "
                       r"pressure=(\w+) emergency=([\w-]+) "
                       r"allocs=(\d+) frees=(\d+) history_samples=(\d+)",
                       text)
        check("resource line parses", mm is not None)
        if mm:
            (used, free, total, largest, frag, peak, warn,
             refuse, pressure, _em, allocs, frees,
             samples) = mm.groups()
            used, free, total, largest, frag, peak = map(
                int, (used, free, total, largest, frag, peak))
            warn, refuse, samples = int(warn), int(refuse), int(samples)
            print(f"used={used}K free={free}K total={total}K "
                  f"largest={largest}K frag={frag}K peak={peak}K "
                  f"warn={warn}K refuse={refuse}K {pressure} "
                  f"samples={samples}", flush=True)
            check("used+free=total", abs(used + free - total) <= 2)
            check("largest<=free", largest <= free)
            check("fragmented=free-largest",
                  abs(frag - (free - largest)) <= 2)
            check("peak>=used", peak >= used)
            check("warn>refuse>0", warn > refuse > 0)
            check("history samples collected", samples >= 1)
            check("churn counters live",
                  int(allocs) > 0 and int(frees) > 0)
        # Task Manager via launch + show, screendump body.
        ok, _ = vm.cmd("launch taskmanager", wait="Launched taskmanager",
                       timeout=60)
        check("launch taskmanager", ok)
        vm.send("show\r")
        check("desktop heartbeat", vm.wait_for("[hb]", 90))
        vm.pump(4)
        shot = os.path.join(WORK, "taskmanager.ppm")
        vm.mon(f"screendump {shot}")
        time.sleep(1)
        data = open(shot, "rb").read()
        parts = data.split(b"\n", 3)
        w = int(parts[1].split()[0])
        raster = parts[3]

        def px(x, y):
            i = (y * w + x) * 3
            return raster[i], raster[i + 1], raster[i + 2]

        # App window at (200,100) 760x560; graph box interior
        # ~(220,240) is pale fill, window body light.
        r, g, b = px(300, 300)
        check("task manager window drawn", r > 180 and g > 180 and b > 180)
        log = vm.buf.decode(errors="replace")
        check("no stale WebbOS Browser title",
              "WebbOS Browser" not in log)
        check("no stale WebbOS Login title", "WebbOS Login" not in log)
        check("no panic", "KERNEL PANIC" not in log
              and "panicked at" not in log)
    finally:
        vm.kill()
    print(f"{'FAIL' if failures else 'PASS'}: {failures or 'all checks'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
