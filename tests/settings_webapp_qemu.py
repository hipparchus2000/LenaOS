#!/usr/bin/env python3
# LENAOS-LINK: 7a63c669-fbb3-409e-a8ca-48e2be477535 component=settings-webapp-test area=system-webapps mirrored=no
"""Settings system webapp guest verification (1.1 slice B).

Boot 1 (genuine signed bundle):
  - serial `syswebapp status` reports the verified bundle
  - `syswebapp test` selftest clean
  - navigate to the Settings page: bridge present, reads
    real settings, unknown key refused, write without
    user activation refused (one batched eval)
  - browser screenshot extracted host-side as PNG
  - another app page (Clock) has no bridge
Boot 2 (genuine, fresh image): real click, then writes
  stored + persisted to /settings.cfg (host-extracted),
  fonts rescan action.
Boot 3 (tampered bundle page in the system tree):
  - syswebapp status refuses, bridge absent
Boot 4: a copy of the genuine page at the disk root
  (SETTINGS.HTM) has no bridge (identity is path +
  signed hash).

One Settings-page eval per boot: each `browser eval`
forces a full layout+render of this page and a second
eval on the same page load does not return in usable
time under TCG (layout allocator degradation — the
first eval completes, the second stalls past 4 min;
pre-existing browser perf, not bridge-specific).

Usage: python3 tests/settings_webapp_qemu.py
"""
import os
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "settings-webapp")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login
from fat_extract import extract

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")

checks = []


def check(name, ok):
    checks.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name, flush=True)


def sh(cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def make_image(path, system_dir):
    sh([sys.executable, f"{REPO}/scripts/create-image.py",
        "--size", "384", "-o", path, "--setup-pending",
        "--system-dir", system_dir, BOOTLOADER, KERNEL])


def cmd(vm, text, wait, timeout=600):
    # Serial is lossy while the guest is in a long layout
    # (Settings page relayout after eval): a command sent
    # before the prompt returns can vanish. Resend once —
    # every command used here is idempotent.
    ok, _ = vm.cmd(text, wait=wait, timeout=timeout)
    if not ok:
        print(f"  {text} -> retry (serial loss?)", flush=True)
        vm.pump(2)
        ok, _ = vm.cmd(text, wait=wait, timeout=timeout)
    print(f"  {text} -> {ok}", flush=True)
    return ok


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "settings.img")
    make_image(img, os.path.join(REPO, "system"))

    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "boot1.log"))
    try:
        check("login", login(vm))
        check("syswebapp status verified",
              cmd(vm, "syswebapp status",
                  "org.lenaos.settings 'Settings' v1"))
        ok, _ = vm.cmd("syswebapp test", wait="[syswebapptest]",
                       timeout=120)
        check("syswebapp selftest clean",
              ok and b"FAIL" not in vm.buf[vm.mark() - 2000:])
        check("navigate settings",
              cmd(vm, "navigate file:///APPS/settings.html",
                  "Navigated to"))
        # One batched eval (see docstring). Refusals are
        # caught in-page and returned as the eval value:
        # an uncaught throw also wedges serial
        # `browser eval` (its error path Debug-formats
        # the thrown Error object — pre-existing, not
        # bridge-specific). No semicolons: eval_js
        # treats those as statements, discarding value.
        check("write without activation refused",
              cmd(vm, "browser eval (function(){"
                      "try{lenaosSettings.get('no_such_key')}"
                      "catch(e){a=e.message}"
                      "try{lenaosSettings.set('dock_labels','off')}"
                      "catch(e){b=e.message}"
                      "return typeof lenaosSettings+'|'"
                      "+lenaosSettings.get('locale')+'|'"
                      "+lenaosSettings.get('users_list')+'|'+a+'|'+b})()",
                  "refused by broker", timeout=240))
        check("bridge injected + reads locale + users",
              b"eval => object|en-GB|jefftest|admin|active|"
              in vm.buf)
        check("unknown key refused",
              b"unknown settings key no_such_key|" in vm.buf)
        check("screenshot written",
              cmd(vm, "browser shot /SETTINGS.PPM", "wrote="))
        check("navigate clock", cmd(vm, "navigate file:///APPS/clock.html",
                                    "Navigated to"))
        check("no bridge in Clock",
              cmd(vm, "browser eval typeof lenaosSettings",
                  "eval => undefined", timeout=240))
    finally:
        vm.kill()

    ppm = extract(img, "/SETTINGS.PPM")
    check("screenshot extractable", ppm is not None and len(ppm) > 10000)
    if ppm:
        ppm_path = os.path.join(WORK, "settings.ppm")
        with open(ppm_path, "wb") as f:
            f.write(ppm)
        try:
            from PIL import Image
            im = Image.open(ppm_path)
            im.save(os.path.join(WORK, "settings.png"))
            colours = len(im.convert("RGB").getcolors(1 << 20) or [])
            print(f"  screenshot {im.size} {colours} colours")
            check("screenshot non-blank", colours > 20)
        except Exception as e:
            print(f"  screenshot convert failed: {e}")
            check("screenshot non-blank", False)

    # ---- boot 2: click activation + writes persist ----
    img2 = os.path.join(WORK, "settings-write.img")
    make_image(img2, os.path.join(REPO, "system"))
    vm = VM([img2], mem="1024M", log_path=os.path.join(WORK, "boot2.log"))
    try:
        check("boot2 login", login(vm))
        check("boot2 navigate settings",
              cmd(vm, "navigate file:///APPS/settings.html",
                  "Navigated to"))
        check("click activates",
              cmd(vm, "browser click 120 120", "handled="))
        check("writes after click stored, layout follows, fonts rescan",
              cmd(vm, "browser eval (function(){try{return "
                      "lenaosSettings.set('dock_labels','off')"
                      "+'|'+lenaosSettings.set('locale','de-DE')"
                      "+'|'+lenaosSettings.get('layout')"
                      "+'|'+lenaosSettings.action('fonts_rescan')"
                      "}catch(e){return 'ERR '+e.message}})()",
                  "eval => off|de-DE|DE|", timeout=240))
        check("fonts rescan reported", b"user font(s)" in vm.buf)
    finally:
        vm.kill()
    settings_cfg = extract(img2, "/settings.cfg") or b""
    check("dock_labels persisted host-side",
          b"dock_labels=off" in settings_cfg)
    check("locale persisted host-side", b"locale=de-DE" in settings_cfg)

    # ---- boot 3: tampered bundle page ----
    tampered_system = os.path.join(WORK, "system-tampered")
    if os.path.exists(tampered_system):
        shutil.rmtree(tampered_system)
    shutil.copytree(os.path.join(REPO, "system"), tampered_system)
    with open(os.path.join(tampered_system, "apps", "settings.html"),
              "a") as f:
        f.write("\n<!-- tampered -->\n")
    img3 = os.path.join(WORK, "settings-tampered.img")
    make_image(img3, tampered_system)
    vm = VM([img3], mem="1024M", log_path=os.path.join(WORK, "boot3.log"))
    try:
        check("boot3 login", login(vm))
        check("tampered bundle refused",
              cmd(vm, "syswebapp status", "hash mismatch"))
        check("navigate tampered page",
              cmd(vm, "navigate file:///APPS/settings.html",
                  "Navigated to"))
        check("no bridge for tampered page",
              cmd(vm, "browser eval typeof lenaosSettings",
                  "eval => undefined", timeout=240))
    finally:
        vm.kill()

    # ---- boot 4: genuine page copy at disk root ----
    img4 = os.path.join(WORK, "settings-rootcopy.img")
    make_image(img4, os.path.join(REPO, "system"))
    # Same bytes, wrong place — must not gain the bridge.
    sh([sys.executable, f"{REPO}/scripts/add-files-to-image.py",
        img4, "SETTINGS.HTM",
        os.path.join(REPO, "system", "apps", "settings.html")])
    vm = VM([img4], mem="1024M", log_path=os.path.join(WORK, "boot4.log"))
    try:
        check("boot4 login", login(vm))
        check("navigate root copy",
              cmd(vm, "navigate file:///SETTINGS.HTM", "Navigated to"))
        check("no bridge in root copy",
              cmd(vm, "browser eval typeof lenaosSettings",
                  "eval => undefined", timeout=240))
    finally:
        vm.kill()

    passed = sum(1 for _, ok in checks if ok)
    print(f"{'PASS' if passed == len(checks) else 'FAIL'}: "
          f"settings webapp {passed}/{len(checks)}")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
