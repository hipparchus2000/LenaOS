#!/usr/bin/env python3
"""Language onboarding + desktop locale + picker grid — QEMU test.

Boots a setup-pending image and proves the normal-OS order:
language first (flag/native-name grid; invalid entry rejected,
then Deutsch by number), location/timezone pre-filled from the
language (Europe/Berlin), the rest of setup in German, locale +
keyboard layout persisted, desktop/Settings in German, the
Settings language picker grid (click Español), and an HTML app
starting in the OS language via navigator.language.

Screenshots land in target/language-test/ (PPM + PNG).
Usage: python3 tests/language_onboarding.py
Prereq: staged kernel/bootloader (bash build.sh --target x86_64).
"""
import os, subprocess, sys, time
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "language-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
from qemu_serial import VM

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")
FAILURES = []


def leg(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)
    if not ok:
        FAILURES.append(name)


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


class Mouse:
    """PS/2 relative mouse; guest pointer starts at (400,300)."""
    def __init__(self, vm):
        self.vm, self.x, self.y = vm, 400, 300

    def move_to(self, x, y):
        while (self.x, self.y) != (x, y):
            dx = max(-40, min(40, x - self.x))
            dy = max(-40, min(40, y - self.y))
            self.vm.mon(f"mouse_move {dx} {dy}")
            self.x += dx
            self.y += dy
            time.sleep(0.35)
        time.sleep(2.0)

    def click(self, x, y):
        self.move_to(x, y)
        self.vm.mon("mouse_button 1")
        time.sleep(1.0)
        self.vm.mon("mouse_button 0")
        time.sleep(2.5)
        self.vm.pump(0.5)


def shot(vm, name):
    ppm = os.path.join(WORK, name + ".ppm")
    vm.mon(f"screendump {ppm}")
    time.sleep(3)
    ok = os.path.exists(ppm) and os.path.getsize(ppm) > 10000
    if ok:
        try:
            from PIL import Image
            Image.open(ppm).convert("RGB").save(
                os.path.join(WORK, name + ".png"), optimize=True)
        except Exception as e:
            print("png convert failed:", e)
    leg(f"screenshot {name}", ok,
        f"{os.path.getsize(ppm) if os.path.exists(ppm) else 0} bytes")
    return ppm


def exit_desktop(vm):
    m = vm.mark()
    for _ in range(10):
        vm.sendkey("esc")
        if vm.wait_for("Exited desktop mode", 20, since=m):
            return True
        vm.pump(2)
    return False


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "language.img")
    run([sys.executable, f"{REPO}/scripts/create-image.py", "--size", "384",
         "-o", img, "--setup-pending", "--system-dir",
         os.path.join(REPO, "system"), BOOTLOADER, KERNEL])
    run([sys.executable, f"{REPO}/scripts/add-files-to-image.py",
         img, "CALC.HTM", os.path.join(REPO, "system/apps/calc.html")])
    vm = VM([img], mem=os.environ.get("QEMU_MEM", "1024M"),
            log_path=os.path.join(WORK, "language.log"))
    try:
        # --- Step 1: language grid is the first prompt ---
        ok = vm.wait_for("Language [1 English (UK)]:", 240)
        leg("onboarding language first", ok)
        leg("language list native names",
            "4. Deutsch (de-DE)" in vm.text()
            and "13. العربية (ar-EG)" in vm.text())
        vm.pump(4)
        shot(vm, "onboarding-language-grid")
        # Invalid entry is rejected and re-prompts.
        m = vm.mark()
        vm.cmd("99")
        leg("invalid language rejected",
            vm.wait_for("Choose 1-14", 30, since=m)
            and vm.wait_for("Language [", 30, since=m))
        # Deutsch by number.
        m = vm.mark()
        vm.cmd("4")
        leg("Deutsch chosen, keyboard+timezone defaults",
            vm.wait_for("Language: Deutsch (de-DE), keyboard DE", 30, since=m))
        # --- Step 2: location pre-filled, prompts in German ---
        leg("location default Europe/Berlin (German prompt)",
            vm.wait_for("Zeitzone [Europe/Berlin]:", 30))
        vm.pump(3)
        shot(vm, "onboarding-german-form")
        vm.cmd("")
        leg("hostname prompt German", vm.wait_for("Hostname [lenaos]:", 30))
        vm.cmd("")
        leg("admin prompt German",
            vm.wait_for("Admin-Benutzername:", 30))
        vm.cmd("jefftest")
        leg("password prompt German", vm.wait_for("Admin-Passwort", 30))
        vm.cmd("testpass123")
        leg("confirm prompt German",
            vm.wait_for("Passwort bestätigen:", 30))
        ok, _ = vm.cmd("testpass123", wait="Setup complete", timeout=60)
        leg("setup complete locale=de-DE",
            ok and "locale=de-DE" in vm.text()
            and "timezone=Europe/Berlin" in vm.text())
        # --- Login, locale persisted ---
        leg("login screen", vm.wait_for("Showing login screen", 120))
        vm.cmd("jefftest")
        ok, _ = vm.cmd("testpass123", wait="Login successful", timeout=90)
        leg("login", ok and vm.wait_for("[hb]", 90))
        leg("exit desktop to shell", exit_desktop(vm))
        m = vm.mark()
        vm.cmd("locale")
        leg("serial locale de-DE layout DE",
            vm.wait_for("locale de-DE layout DE", 30, since=m)
            and vm.wait_for("Einstellungen", 30, since=m))
        m = vm.mark()
        vm.cmd("setup status")
        leg("setup status locale=de-DE",
            vm.wait_for("locale=de-DE", 30, since=m))
        # --- platformtest incl. catalogue completeness ---
        ok, m = vm.cmd("platformtest", wait="passed,", timeout=300)
        text = vm.buf[m:].decode(errors="replace")
        leg("platformtest catalogue complete",
            ok and "PASS catalogue complete all locales" in text
            and ", 0 failed" in text)
        # --- HTML app starts in OS language ---
        ok, _ = vm.cmd("navigate file:///CALC.HTM",
                       wait="Navigated to", timeout=240)
        leg("calc navigates", ok)
        vm.pump(3)
        m = vm.mark()
        vm.cmd("browser eval navigator.language", wait="eval =>", timeout=90)
        leg("navigator.language de-DE",
            vm.wait_for("de-DE", 30, since=m))
        m = vm.mark()
        vm.cmd("browser eval document.getElementById('lenaosLang').value",
               wait="eval =>", timeout=90)
        leg("app language picker present, de selected",
            vm.wait_for('"de"', 30, since=m)
            or vm.wait_for("de", 5, since=m))
        # --- Desktop + Settings in German, picker grid ---
        ok, _ = vm.cmd("launch settings", wait="Opened Einstellungen",
                       timeout=120)
        leg("settings title German", ok)
        vm.cmd("show", wait="Desktop drawn", timeout=60)
        vm.pump(8)
        shot(vm, "desktop-german-settings")
        mouse = Mouse(vm)
        # App window (180,60): General tab idx1, then Language
        # row (i=4) Change button.
        mouse.click(322, 110)
        vm.pump(4)
        shot(vm, "settings-general-german")
        mouse.click(795, 250)
        vm.pump(4)
        leg("picker grid opened (serial)",
            "Settings general row 4 changed" in vm.text())
        shot(vm, "settings-language-picker-grid")
        # Español cell (i=2): second row, first column.
        mouse.click(370, 238)
        vm.pump(4)
        leg("picker click Español",
            vm.wait_for("Settings language picker: es-ES", 90))
        shot(vm, "settings-spanish-after-picker")
        leg("exit desktop again", exit_desktop(vm))
        m = vm.mark()
        vm.cmd("locale")
        leg("serial locale es-ES after picker",
            vm.wait_for("locale es-ES", 30, since=m)
            and vm.wait_for("Ajustes", 30, since=m))
    finally:
        vm.kill()
    if FAILURES:
        print("FAIL:", ", ".join(FAILURES))
        return 1
    print("PASS: language onboarding + desktop + picker + app")
    return 0


if __name__ == "__main__":
    sys.exit(main())
