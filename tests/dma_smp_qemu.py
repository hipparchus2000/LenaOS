#!/usr/bin/env python3
# LENAOS-LINK: a65273a7-6cdd-4194-bfd6-e18b12f25112 component=dma-smp-qemu-test area=dma mirrored=no
"""Slice C QEMU test: per-mapping VT-d second-level leaves +
live DMA fault test, and SMP AP bring-up + GEMV pool dispatch.

Machines: DMA legs on q35 + intel-iommu (VT-d, DMAR) + QEMU
edu DMA test device (1234:11e8, dma_mask widened past its
28-bit default so it can address the 4 GiB+ IOVA window) +
-smp 4. Shell legs on the default (piix) machine + -smp 4:
on q35 the IDE boot disk sits behind ich9-ahci, whose ports
the kernel AHCI driver does not bring up (verified without
intel-iommu too -- pre-existing, not a slice-C regression),
so first-boot setup cannot write /SETUP.TXT there.

Legs (boot log, no shell needed):
  1. [iommu] slice13 leaves: per-driver SL tables programmed
     from the DMA mapping table (non-identity IOVA -> phys).
  2. [iommu] slice13 dma_fault_test PASS: edu DMA inside its
     mapped window succeeds (read + write, pattern verified),
     DMA write to an unmapped identity address faults in VT-d
     (fault record SID/reason/IOVA match, sentinel untouched),
     faults cleared afterwards, translation stays enabled.
  3. [smp] MADT enumerates 4 CPUs, 1 online at boot.

Legs (shell, needs an smp-ap build; skipped with a clear SKIP
line in a default build where bringup reports disabled):
  4. `smp bringup` starts APs (online >= 2).
  5. `smp gemvtest` dispatch bit-identical to single-core,
     rows computed by APs > 0.
  6. `smptest` all pass.

Usage:
  PATH=~/workspace/tools/qemu/bin:$PATH \
    python3 tests/dma_smp_qemu.py [--boot-only]
Exit 0 = PASS (SKIPs reported, not hidden).
"""
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "dma-smp-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM  # noqa: E402
from office_apps_games import login  # noqa: E402

BOOTLOADER = os.path.join(
    REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(
    REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")

FAILURES = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)
    if not ok:
        FAILURES.append(name)


def main():
    boot_only = "--boot-only" in sys.argv
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "dma-smp.img")
    subprocess.run(
        [sys.executable, f"{REPO}/scripts/create-image.py",
         "--size", "384", "-o", img, "--setup-pending",
         "--system-dir", os.path.join(REPO, "system"),
         BOOTLOADER, KERNEL],
        check=True, capture_output=True, text=True)
    extra = [
        "-machine", "q35,kernel-irqchip=split",
        "-device", "intel-iommu,intremap=off,caching-mode=on",
        "-device", "edu,dma_mask=0xffffffffffffffff",
        "-smp", "4",
    ]
    vm = VM([img], mem="1024M",
            log_path=os.path.join(WORK, "dma-smp.log"),
            extra_args=extra)
    try:
        ok = vm.wait_for("[iommu] VT-d slice10", 240)
        check("boot iommu slice10 line", ok)
        vm.pump(5)
        log = vm.text()
        for line in log.splitlines():
            if "[iommu]" in line or "[smp]" in line:
                print("  " + line.strip()[:240], flush=True)
        check("DMAR/VT-d probed", "[iommu] VT-d ver=" in log)
        check("slice11 windows", "VT-d slice11 windows=" in log)
        check("slice12 dma_map", "slice12 dma_map" in log)
        m = re.search(r"slice13 leaves[^\n]*", log)
        check("slice13 per-mapping leaves", bool(m),
              m.group(0) if m else "missing")
        m = re.search(r"slice13 dma_fault_test[^\n]*", log)
        check("slice13 dma fault test PASS",
              bool(m) and " PASS" in m.group(0),
              m.group(0) if m else "missing")
        check("translation kept enabled",
              "permanent=KeepEnabled" in log and "disabled=false" in log)
        check("smp 4 enumerated 1 online at boot",
              "4 CPU(s) enumerated" in log and "1 online" in log)
        if boot_only:
            print("SKIP shell legs (--boot-only)")
            print("FAILURES:", FAILURES if FAILURES else "none")
            sys.exit(1 if FAILURES else 0)
    finally:
        vm.kill()
    # Shell legs: default machine (disk mounts), -smp 4.
    img2 = os.path.join(WORK, "dma-smp-shell.img")
    subprocess.run(
        [sys.executable, f"{REPO}/scripts/create-image.py",
         "--size", "384", "-o", img2, "--setup-pending",
         "--system-dir", os.path.join(REPO, "system"),
         BOOTLOADER, KERNEL],
        check=True, capture_output=True, text=True)
    vm = VM([img2], mem="1024M",
            log_path=os.path.join(WORK, "dma-smp-shell.log"),
            extra_args=["-smp", "4"])
    try:
        ok_login = login(vm)
        print("login:", ok_login, flush=True)
        check("shell login (default machine, -smp 4)", ok_login)
        ok, m0 = vm.cmd("smp bringup", wait="bringup outcome",
                        timeout=120)
        vm.pump(3)
        out = vm.buf[m0:].decode(errors="replace")
        for line in out.splitlines():
            if "[smp]" in line:
                print("  " + line.strip()[:240], flush=True)
        if "DisabledByBuild" in out:
            print("SKIP AP legs: default build (smp-ap off)")
            print("FAILURES:", FAILURES if FAILURES else "none")
            sys.exit(1 if FAILURES else 0)
        check("AP bringup attempted", ok and "Attempted" in out)
        m = re.search(r"(\d+) online total", out)
        check("APs online >=2",
              bool(m) and int(m.group(1)) >= 2,
              m.group(0) if m else "no online total")
        ok, m0 = vm.cmd("smp gemvtest", wait="gemvtest",
                        timeout=180)
        vm.pump(3)
        out = vm.buf[m0:].decode(errors="replace")
        for line in out.splitlines():
            if "gemvtest" in line:
                print("  " + line.strip()[:240], flush=True)
        m = re.search(r"\[smp\] gemvtest[^\n]*", out)
        check("gemv pool bit-identical + AP rows",
              bool(m) and "bit_exact=true" in m.group(0)
              and not re.search(r"\bap_rows=0\b", m.group(0)),
              m.group(0) if m else "missing")
        ok, m0 = vm.cmd("smptest", wait="[smptest]", timeout=120)
        vm.pump(3)
        out = vm.buf[m0:].decode(errors="replace")
        m = re.search(r"\[smptest\] (\d+)/(\d+) passed", out)
        check("smptest all pass",
              bool(m) and m.group(1) == m.group(2),
              m.group(0) if m else "missing")
        ok, m0 = vm.cmd("smp", wait="online", timeout=60)
        vm.pump(2)
        for line in vm.buf[m0:].decode(errors="replace").splitlines():
            if "[smp]" in line:
                print("  " + line.strip()[:240], flush=True)
    finally:
        vm.kill()
    print("FAILURES:", FAILURES if FAILURES else "none")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
