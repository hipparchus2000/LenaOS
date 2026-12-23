#!/usr/bin/env python3
# LENAOS-LINK: e7e49b69-3f18-5e75-8e01-7cef51f5216c component=lenaai-test area=lenaai mirrored=no
"""LenaAI JS bridge guest verification (1.1, mirrored=no).

The test image has no /QWEN.GGUF, so this proves the honest
half of the contract in the guest: permission, caps and
no-model — never a fabricated answer. Real-model generation
rests on the existing ask-session machinery and is owed a
run on a disk with the model present (docs/LENAAI.md).

Legs:
  - serial `ai lenaai status` (model/table absent, caps)
  - serial `ai lenaai test` (in-guest policy legs, all pass)
  - proof page injected as /SHEET.HTM (root copy = first-party
    Spreadsheet principal, pre-granted ai.local): an
    "Explain this formula" UI wired exactly as LenaSheet
    would wire it, plus on-load legs — available() no-model,
    chat rejects no-model / too-long / bad-request,
    window.LenaAI === LenaAI
  - /CLOCK.HTM (first-party Clock, no ai.local grant):
    available/chat not-permitted
  - /EVIL.HTM (sideloaded): not-permitted, and no permission
    prompt is queued for it

Usage: python3 tests/lenaai_qemu.py
"""
import os
import re
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "lenaai-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(
    REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(
    REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")

checks = []


def check(name, ok):
    checks.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name, flush=True)


def sh(cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True)


# Proof page: the LenaSheet "Explain this formula" wiring,
# verbatim shape from docs/LENAAI.md, plus on-load test legs
# that write one summary line into #out for the harness.
PROOF_PAGE = """<!DOCTYPE html>
<html><head><title>LenaAI proof</title></head><body>
<h1>Explain this formula</h1>
<input id="formula" value="=SUM(A1:A3)">
<button id="explain" type="button">Explain</button>
<div id="answer"></div>
<div id="out">running</div>
<script>
async function explainFormula() {
  var formula = document.getElementById('formula').value;
  var box = document.getElementById('answer');
  if (typeof LenaAI === 'undefined' || !LenaAI.available().ok) {
    box.textContent = 'Local AI not available (' +
      (typeof LenaAI === 'undefined' ? 'no bridge'
                                     : LenaAI.available().reason) + ')';
    return;
  }
  try {
    box.textContent = await LenaAI.chat(
      'Explain this spreadsheet formula briefly: ' + formula,
      {maxChars: 800});
  } catch (e) { box.textContent = 'Local AI: ' + e; }
}
document.getElementById('explain').addEventListener('click', explainFormula);
(async function () {
  var r = [];
  r.push('app=' + LenaOS.identity().appId);
  r.push('window=' + (window.LenaAI === LenaAI));
  var a = LenaAI.available();
  r.push('avail=' + (a.ok ? 'ok' : a.reason));
  async function leg(name, p) {
    try { r.push(name + '=resolved:' + (await p)); }
    catch (e) { r.push(name + '=' + e); }
  }
  await leg('chat', LenaAI.chat('Explain =SUM(A1:A3)'));
  await leg('toolong', LenaAI.chat('x'.repeat(4001)));
  await leg('badtype', LenaAI.chat(123));
  await leg('empty', LenaAI.chat(''));
  await leg('maxchars', LenaAI.chat('hi', {maxChars: 0}));
  await leg('badsystem', LenaAI.chat('hi', {system: 's'.repeat(501)}));
  document.getElementById('out').textContent =
    'LENAAI-PROOF ' + r.join(' ');
})();
</script></body></html>
"""

# Same legs, minimal: any principal without ai.local must
# get not-permitted from both calls.
DENIED_PAGE = """<!DOCTYPE html>
<html><head><title>denied</title></head><body>
<div id="out">running</div>
<script>
(async function () {
  var r = [];
  r.push('app=' + LenaOS.identity().appId);
  r.push('tier=' + LenaOS.identity().tier);
  var a = LenaAI.available();
  r.push('avail=' + (a.ok ? 'ok' : a.reason));
  try { r.push('chat=resolved:' + (await LenaAI.chat('hello'))); }
  catch (e) { r.push('chat=' + e); }
  document.getElementById('out').textContent =
    'LENAAI-DENIED ' + r.join(' ');
})();
</script></body></html>
"""


def cmd(vm, text, wait, timeout=240):
    ok, _ = vm.cmd(text, wait=wait, timeout=timeout)
    print(f"  {text} -> {ok}", flush=True)
    return ok


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "lenaai.img")
    sh([sys.executable, f"{REPO}/scripts/create-image.py",
        "--size", "384", "-o", img, "--setup-pending",
        "--system-dir", os.path.join(REPO, "system"),
        BOOTLOADER, KERNEL])
    for name, page in [("SHEET.HTM", PROOF_PAGE),
                       ("CLOCK.HTM", DENIED_PAGE),
                       ("EVIL.HTM", DENIED_PAGE)]:
        src = os.path.join(WORK, name)
        with open(src, "w") as f:
            f.write(page)
        sh([sys.executable, f"{REPO}/scripts/add-files-to-image.py",
            img, name, src])

    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "boot.log"))
    try:
        check("login", login(vm))
        check("lenaai status absent model",
              cmd(vm, "ai lenaai status", "no-model until both files"))
        check("lenaai status caps",
              b"capability ai.local" in vm.buf
              and b"prompt<=4000" in vm.buf
              and b"no-tools" in vm.buf)
        ok, m = vm.cmd("ai lenaai test", wait="[lenaaaitest]",
                       timeout=120)
        vm.pump(2)
        tail = vm.buf[m:]
        check("lenaai policy selftest clean",
              ok and b"FAIL" not in tail and b"passed" in tail)

        # platformtest: permissions selftest incl. ai.local
        # legs, whole suite 0 failed.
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
        check("permissiontest ai.local legs",
              "[permissiontest] PASS writer ai.local pre-granted" in buf
              and "[permissiontest] PASS spreadsheet ai.local pre-granted" in buf
              and "[permissiontest] PASS web ai.local not granted" in buf)
        pm = re.search(r"\[permissiontest\] (\d+) passed, 0 failed", buf)
        print(f"  permissiontest: {pm.group(1) if pm else '?'} passed",
              flush=True)

        check("navigate proof page",
              cmd(vm, "navigate file:///SHEET.HTM", "Navigated to"))
        vm.pump(3)
        check("proof legs",
              cmd(vm, "browser eval document.getElementById('out').textContent",
                  "LENAAI-PROOF", timeout=120))
        for want in [b"app=org.lenaos.spreadsheet",
                     b"window=true",
                     b"avail=no-model",
                     b"chat=no-model",
                     b"toolong=too-long",
                     b"badtype=bad-request",
                     b"empty=bad-request",
                     b"maxchars=bad-request",
                     b"badsystem=too-long"]:
            check(f"proof {want.decode()}", want in vm.buf)
        check("no fabricated answer",
              b"chat=resolved" not in vm.buf)

        check("navigate clock page",
              cmd(vm, "navigate file:///CLOCK.HTM", "Navigated to"))
        vm.pump(3)
        check("clock denied legs",
              cmd(vm, "browser eval document.getElementById('out').textContent",
                  "LENAAI-DENIED", timeout=120))
        check("clock not-permitted",
              b"app=org.lenaos.clock" in vm.buf
              and b"avail=not-permitted" in vm.buf
              and b"chat=not-permitted" in vm.buf)

        check("navigate sideloaded page",
              cmd(vm, "navigate file:///EVIL.HTM", "Navigated to"))
        vm.pump(3)
        check("sideloaded denied legs",
              cmd(vm, "browser eval document.getElementById('out').textContent",
                  "tier=sideloaded", timeout=120))
        # The sideloaded chat must not have queued a prompt.
        ok, m = vm.cmd("permissions prompts",
                       wait="[permissions]", timeout=60)
        vm.pump(2)
        check("no ai prompt queued",
              ok and b"use the local AI model" not in vm.buf[m:])
    finally:
        try:
            vm.proc.terminate()
        except Exception:
            pass

    passed = sum(1 for _, ok in checks if ok)
    print(f"lenaai qemu: {passed}/{len(checks)} passed")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
