#!/usr/bin/env python3
"""Beta 1.01 hang instrumentation QEMU test (19 Dec 2026).

Seeded repro of the soak session 4/5 intermittent hang
(CLOCK -> SHEET stopped after "[browser] script done", before
load handlers finished, >120 s, no panic) plus a deterministic
JS infinite loop. Asserts the evidence trail exists either way:
nav-start/nav-phase/nav-done (or js-abort) lines with heap
figures, persisted to /HANGLOG.TXT and readable via `hanglog`
and `cat`, and that the shell is responsive after the abort —
i.e. the log distinguishes app/JS stuck from whole-OS wedge
(timer-IRQ STUCK lines + heartbeat age).
"""
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "hang-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "hang.img")
    subprocess.run([sys.executable, f"{REPO}/scripts/create-image.py",
                    "--size", "384", "-o", img, "--setup-pending",
                    "--system-dir", os.path.join(REPO, "system"),
                    BOOTLOADER, KERNEL],
                   check=True, capture_output=True, text=True)
    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "hang.log"))
    checks = []
    try:
        print("login:", login(vm), flush=True)
        # Seeded CLOCK -> SHEET (soak session 5 repro).
        for url in ["file:///APPS/CLOCK.HTM", "file:///APPS/SHEET.HTM",
                    "file:///APPS/DRAW.HTM"]:
            t0 = time.time()
            ok, m = vm.cmd(f"navigate {url}", wait="Navigated to", timeout=600)
            print(url, "ok=", ok, f"wall={time.time()-t0:.1f}s", flush=True)
            checks.append(ok)
        buf = vm.text()
        # No legit navigation may be watchdog-aborted: SHEET
        # init is slow native DOM work, not a spin (see
        # docs/HANGLOG.md); an abort here means the budget
        # broke the app half-built.
        ok = "js-abort" not in buf
        print("no js-abort during navigations:", ok, flush=True)
        checks.append(ok)
        for needle in ["[hang] t_ms=", "nav-start", "nav-phase stage=fetch",
                       "stage=scripts+load", "stage=layout", "stage=render",
                       "nav-done", "js-load-start", "js-load-done",
                       "largest_free_kb="]:
            ok = needle in buf
            print("log has", needle, ok, flush=True)
            checks.append(ok)
        # Deterministic JS hang: infinite loop must abort on the
        # time/step budget with a persisted js-abort line, and
        # the shell must answer afterwards.
        m = vm.mark()
        ok, _ = vm.cmd("browser eval while(true){}", wait="eval =>", timeout=600)
        print("infinite-loop eval returned:", ok, flush=True)
        checks.append(ok)
        seg = vm.buf[m:].decode(errors="replace")
        for needle in ["js-abort", "STUCK phase="]:
            ok = needle in seg
            print("abort seg has", needle, ok, flush=True)
            checks.append(ok)
        ok, _ = vm.cmd("memory", wait="JS scope release", timeout=60)
        print("shell responsive after abort:", ok, flush=True)
        checks.append(ok)
        # Persisted log readable both ways.
        ok, _ = vm.cmd("hanglog", wait="hanglog:", timeout=60)
        checks.append(ok)
        ok, m = vm.cmd("cat /HANGLOG.TXT", wait="nav-done", timeout=60)
        print("cat /HANGLOG.TXT has nav-done:", ok, flush=True)
        checks.append(ok)
    finally:
        vm.kill()
    if all(checks):
        print(f"PASS: hang instrumentation qemu {len(checks)}/{len(checks)}")
        return 0
    print("FAIL: hang instrumentation qemu", checks)
    return 1


if __name__ == "__main__":
    sys.exit(main())
