#!/usr/bin/env python3
# LENAOS-LINK: 21edd640-498c-5101-8467-4190ec1e0145 component=entropy-router area=entropy-router mirrored=no
"""Entropy-router guest verification (1.1 test feature,
mirrored=no). Mock endpoint only — no network, mock key.

Legs:
  - serial `ai router status`: disabled by default, no
    key, ask-first privacy
  - `ai router on` refused before URL+key are entered
  - `ai router test`: in-guest policy legs, all pass
  - configure mock://datacentre + mock key + on; status
    shows the key redacted and the key string does not
    appear in the status output
  - `ai asktoy`: entropy-router-mock leg passes (scripted
    high entropy, no local source, mock datacentre,
    provenance datacentre), plain local/remote discussion
    printed with no JSON/key, and the whole suite passes
  - `ai router discussion`: last discussion shown as
    plain User/Local/Remote dialogue, no JSON/key
  - `ai router off` + key clear: back to disabled/no key
  - platformtest regression incl. ai.escalate legs

Usage: python3 tests/entropy_router_qemu.py
Prereq: bash build.sh --target x86_64
"""
import os
import re
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "entropy-router-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(
    REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(
    REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")
MOCK_KEY = "mock-secret-qemu-12345"

checks = []


def check(name, ok):
    checks.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name, flush=True)


def sh(cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def cmd(vm, text, wait, timeout=240):
    ok, _ = vm.cmd(text, wait=wait, timeout=timeout)
    print(f"  {text} -> {ok}", flush=True)
    return ok


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "entropy-router.img")
    sh([sys.executable, f"{REPO}/scripts/create-image.py",
        "--size", "384", "-o", img, "--setup-pending",
        "--system-dir", os.path.join(REPO, "system"),
        BOOTLOADER, KERNEL])

    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "boot.log"))
    try:
        check("login", login(vm))

        ok, m = vm.cmd("ai router status", wait="[router] test feature",
                       timeout=120)
        vm.pump(2)
        tail = vm.buf[m:]
        check("disabled by default",
              ok and b"enabled=off" in tail
              and b"api_key=(not set)" in tail
              and b"privacy=ask" in tail)
        check("status explains enable steps",
              b"disabled by default; enable with" in tail)

        check("on refused without url+key",
              cmd(vm, "ai router on", "not enabled:"))

        ok, m = vm.cmd("ai router test", wait="[routertest]",
                       timeout=120)
        vm.pump(2)
        tail = vm.buf[m:]
        check("policy selftest clean",
              ok and b"FAIL" not in tail and b"passed" in tail)

        check("mock url accepted",
              cmd(vm, "ai router url mock://datacentre",
                  "datacentre host set: datacentre (mock)"))
        check("http remote url refused",
              cmd(vm, "ai router url http://dc.example.com/",
                  "URL refused"))
        # Re-set the mock URL (refused attempt must not have
        # replaced it, but be explicit for the legs below).
        cmd(vm, "ai router url mock://datacentre",
            "datacentre host set: datacentre (mock)")
        check("key accepted redacted",
              cmd(vm, f"ai router key {MOCK_KEY}",
                  "API key set (redacted, RAM-only"))
        check("enable with url+key",
              cmd(vm, "ai router on", "enabled=on"))

        ok, m = vm.cmd("ai router status", wait="[router] test feature",
                       timeout=120)
        vm.pump(2)
        tail = vm.buf[m:]
        check("status key redacted",
              ok and b"api_key=(set, redacted)" in tail
              and MOCK_KEY.encode() not in tail)

        ok, m = vm.cmd("ai asktoy", wait="[ai] asktoy done:",
                       timeout=300)
        vm.pump(2)
        tail = vm.buf[m:].decode(errors="replace")
        check("asktoy router mock leg",
              ok and "entropy-router-mock: PASS" in tail)
        disc = tail.split("Discussion between local and remote AI", 1)[-1]
        disc = disc.split("[ai] asktoy entropy-router-mock:", 1)[0]
        check("asktoy discussion readable no json",
              "User: What is the zqxjkvb blorple coefficient?" in disc
              and "Local model: It is 42." in disc
              and "Local documents: No matching" in disc
              and "Remote model: The blorple coefficient is 7 (mock)." in disc
              and "Consent: you said yes" in disc
              and "{" not in disc and "}" not in disc
              and "rag_context" not in disc
              and "local_draft" not in disc
              and MOCK_KEY not in disc
              and "mock-key-asktoy" not in disc)
        ok, m = vm.cmd("ai router discussion",
                       wait="Discussion between local and remote AI",
                       timeout=120)
        vm.pump(2)
        tail2 = vm.buf[m:].decode(errors="replace")
        check("router discussion command readable no json",
              ok and "User: What is the zqxjkvb blorple coefficient?" in tail2
              and "Remote model: The blorple coefficient is 7 (mock)." in tail2
              and "{" not in tail2 and "}" not in tail2
              and "rag_context" not in tail2
              and MOCK_KEY not in tail2
              and "mock-key-asktoy" not in tail2)
        check("asktoy suite clean",
              re.search(r"\[ai\] asktoy done: (\d+)/\1 PASS", tail)
              is not None)
        am = re.search(r"\[ai\] asktoy done: (\d+)/(\d+) PASS", tail)
        print(f"  asktoy: {am.group(1)}/{am.group(2)}" if am
              else "  asktoy: no summary", flush=True)

        check("disable", cmd(vm, "ai router off", "enabled=off"))
        check("key clear",
              cmd(vm, "ai router key clear", "API key cleared"))
        ok, m = vm.cmd("ai router status", wait="[router] test feature",
                       timeout=120)
        vm.pump(2)
        tail = vm.buf[m:]
        check("back to disabled, no key",
              ok and b"enabled=off" in tail
              and b"api_key=(not set)" in tail)

        ok, m = vm.cmd("platformtest", wait="[platformtest] ",
                       timeout=300)
        deadline = time.time() + 300
        while time.time() < deadline:
            buf = vm.buf[m:].decode(errors="replace")
            if re.search(r"\[platformtest\] \d+ passed, \d+ failed", buf):
                break
            vm.pump(0.5)
        buf = vm.buf[m:].decode(errors="replace")
        check("platformtest 0 failed",
              ok and re.search(
                  r"\[platformtest\] \d+ passed, 0 failed", buf) is not None)
        check("permissiontest ai.escalate legs",
              "[permissiontest] PASS ai.escalate dangerous" in buf
              and "[permissiontest] PASS writer ai.escalate not granted" in buf
              and "[permissiontest] PASS web ai.escalate not granted" in buf)
    finally:
        try:
            vm.proc.terminate()
        except Exception:
            pass

    passed = sum(1 for _, ok in checks if ok)
    print(f"entropy-router qemu: {passed}/{len(checks)} passed")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
