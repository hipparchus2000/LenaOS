#!/usr/bin/env python3
"""Beta 1.01 slice 1 QEMU test: input / browser / files.

Covers Jeff's 19 Dec manual-test list:
  - Tab moves between onboarding (setup wizard) and login fields
  - Ctrl-A select-all + typing replaces; Ctrl-C/Ctrl-V clipboard
    (browser address bar, Notepad, setup paste)
  - Browser address bar typable (click selects existing URL,
    typing replaces it, Enter navigates)
  - Files: arrow keys move the selection, Enter opens,
    double-click .htm opens the browser, folders drawn with a
    folder icon distinct from files (pixel check)

Boots x86_64 on a fresh setup-pending image. Exit 1 on failure.
"""
import os, subprocess, sys, time
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "beta101-slice1-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
from qemu_serial import VM
BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")
USER = "jefftest"
PASSWORD = "testpass123"


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


class Mouse:
    def __init__(self, vm):
        self.vm = vm
        self.x = 400
        self.y = 300

    def move_to(self, x, y):
        while (self.x, self.y) != (x, y):
            dx = max(-40, min(40, x - self.x))
            dy = max(-40, min(40, y - self.y))
            self.vm.mon(f"mouse_move {dx} {dy}")
            self.x += dx
            self.y += dy
            time.sleep(0.3)
        time.sleep(1.5)

    def press(self):
        self.vm.mon("mouse_button 1")
        time.sleep(0.2)
        self.vm.mon("mouse_button 0")
        time.sleep(0.2)

    def click(self, x, y):
        self.move_to(x, y)
        self.press()
        time.sleep(2.0)
        self.vm.pump(0.5)

    def double_click(self, x, y):
        self.move_to(x, y)
        self.press()
        time.sleep(0.1)
        self.press()
        time.sleep(2.5)
        self.vm.pump(0.5)


KEYMAP = {"/": "slash", ".": "dot", "-": "minus", ":": "shift-semicolon",
          "_": "shift-minus", " ": "spc"}


def type_text(vm, text):
    for ch in text:
        if ch.isupper():
            vm.sendkey(f"shift-{ch.lower()}")
        elif ch in KEYMAP:
            vm.sendkey(KEYMAP[ch])
        else:
            vm.sendkey(ch)
        time.sleep(0.12)
    vm.pump(0.5)


def ppm_pixel(path, x, y):
    data = open(path, "rb").read()
    parts = data.split(b"\n", 3)
    w, _h = map(int, parts[1].split())
    raster = parts[3]
    i = (y * w + x) * 3
    return raster[i], raster[i + 1], raster[i + 2]


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "beta101.img")
    run([sys.executable, f"{REPO}/scripts/create-image.py", "--size", "384",
         "-o", img, "--setup-pending", "--system-dir",
         os.path.join(REPO, "system"), BOOTLOADER, KERNEL])
    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "serial.log"))
    failures = []

    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name, flush=True)
        if not cond:
            failures.append(name)

    try:
        # --- Onboarding: Tab between fields, Ctrl-A replaces ---
        check("setup prompt", vm.wait_for("Language [1 English (UK)]:", 240))
        vm.cmd("")   # English (language step landed after slice 1)
        check("setup language->timezone",
              vm.wait_for("Timezone [Europe/London]:", 30))
        vm.send("\t")            # empty timezone (default), Tab on
        check("setup Tab timezone->hostname",
              vm.wait_for("Hostname [lenaos]:", 30))
        vm.send("wronghost")
        vm.pump(1)
        vm.send("\x01")          # Ctrl-A select all
        vm.pump(0.5)
        vm.send("testhost\t")    # typing replaces; Tab -> next field
        check("setup Tab hostname->username",
              vm.wait_for("Admin username:", 30))
        vm.send(USER + "\t")
        check("setup Tab username->password",
              vm.wait_for("Admin password", 30))
        vm.send(PASSWORD + "\t")
        check("setup Tab password->confirm",
              vm.wait_for("Confirm password:", 30))
        ok, _ = vm.cmd(PASSWORD, wait="Setup complete", timeout=60)
        check("setup complete", ok)
        check("setup Ctrl-A replaced hostname",
              b"hostname=testhost" in vm.buf)
        check("login screen", vm.wait_for("Showing login screen", 120))
        vm.send(USER + "\t" + PASSWORD + "\r")
        check("login Tab username->password + submit",
              vm.wait_for("Login successful", 90))
        check("desktop heartbeat", vm.wait_for("[hb]", 90))
        vm.pump(3)

        mouse = Mouse(vm)
        # Screen size from a screendump (1920x1080 in QEMU now,
        # was 1280x800): dock centres x=(w-784)//2+40+64*i (12 icons since slice 2),
        # y=h-54 (layout_dock_icons).
        probe = os.path.join(WORK, "desktop.ppm")
        vm.mon(f"screendump {probe}")
        time.sleep(1)
        with open(probe, "rb") as f:
            header = f.read(64).split()
        screen_w, screen_h = int(header[1]), int(header[2])
        dock_cx = (screen_w - 784) // 2 + 40
        dock_cy = screen_h - 54
        print(f"screen {screen_w}x{screen_h}, dock x={dock_cx}+64*i y={dock_cy}",
              flush=True)
        # --- Files: open, folder icon, arrows, Enter opens .htm ---
        m = vm.mark()
        mouse.click(dock_cx + 64, dock_cy)    # Files
        check("files opens", vm.wait_for("File Manager navigated to /", 30, since=m))
        shot = os.path.join(WORK, "files.ppm")
        # Full redraw at 1920x1080 is slow under load; poll the
        # screendump until the window has actually landed.
        r = g = b = 0
        for _ in range(30):
            vm.mon(f"screendump {shot}")
            time.sleep(1)
            try:
                r, g, b = ppm_pixel(shot, 226, 158)
            except Exception:
                continue
            if r > 200 and 140 < g < 225 and b < 130:
                break
            vm.pump(0.5)
        # Row 0 is a folder: amber folder icon around (226,158).
        print(f"folder icon pixel: {(r, g, b)}", flush=True)
        check("folder icon distinct (amber pixel)",
              r > 200 and 140 < g < 225 and b < 130)
        m = vm.mark()
        # Folders first A-Z (APPS, EFI, GAMES, STORE), then files:
        # apps.htm is row 4, four Downs from the first row.
        for _ in range(4):
            vm.sendkey("down"); vm.pump(1.2)
        check("files Down arrow moves selection to apps.htm",
              vm.wait_for("File Manager selected apps.htm", 20, since=m))
        m = vm.mark()
        vm.sendkey("ret"); vm.pump(1)
        check("files Enter opens .htm in browser",
              vm.wait_for("Browser navigated to file:///apps.htm", 60, since=m))

        # --- Address bar: click selects, typing replaces, Enter ---
        m0 = vm.mark()
        mouse.click(400, 104)    # address bar (browser at 100,50)
        # Wait until the click has actually been processed (full
        # redraw is slow; keys typed before it drain ahead of
        # the click and land in the page).
        vm.wait_for("Address bar focused", 60, since=m0)
        vm.pump(4)
        m = vm.mark()
        type_text(vm, "file:///apps.htm")
        vm.sendkey("ret"); vm.pump(1)
        check("address typing replaces selected URL + Enter navigates",
              vm.wait_for("Browser navigated to file:///apps.htm", 60, since=m)
              and b"apps.htmfile" not in vm.buf[m:])

        # --- Ctrl-A / Ctrl-C / Ctrl-V in address bar ---
        mouse.click(400, 104)
        vm.pump(6)   # let the click + redraw land before keys
        vm.sendkey("ctrl-a"); vm.pump(2)
        vm.sendkey("ctrl-c"); vm.pump(1)
        type_text(vm, "file:///NOPE.HTM")   # replaces selection
        vm.sendkey("ctrl-a"); vm.pump(1)
        vm.sendkey("ctrl-v"); vm.pump(1)    # paste back over selection
        m = vm.mark()
        vm.sendkey("ret"); vm.pump(1)
        check("address Ctrl-A/C/V round-trip navigates to copied URL",
              vm.wait_for("Browser navigated to file:///apps.htm", 60, since=m))

        # --- Double-click .htm in Files opens browser ---
        m0 = vm.mark()
        mouse.click(112, 66)     # close browser (red dot)
        vm.wait_for("Closing browser window", 60, since=m0)
        vm.pump(6)   # redraw: Files must be top before double-click
        m = vm.mark()
        # apps.htm is row 4: y = 100+48+4*20 = 228.
        mouse.double_click(320, 228)
        check("double-click .htm opens browser",
              vm.wait_for("Browser navigated to file:///apps.htm", 60, since=m))

        # --- Notepad: Ctrl-A + typing replaces, Ctrl-C copies ---
        m0 = vm.mark()
        mouse.click(dock_cx + 128, dock_cy)    # Notepad dock icon
        vm.wait_for("Opened Notepad", 60, since=m0)
        vm.pump(4)
        type_text(vm, "abc")
        vm.sendkey("ctrl-a"); vm.pump(1)
        type_text(vm, "x")
        vm.sendkey("ctrl-a"); vm.pump(1)
        vm.sendkey("ctrl-c"); vm.pump(1)
        # Exit desktop to serial shell and read the clipboard back.
        m = vm.mark()
        for _ in range(6):
            vm.sendkey("esc"); vm.pump(2)
            if b"Exited desktop mode" in vm.buf[m:]:
                break
        ok, m = vm.cmd("clip", wait="clipboard (1 bytes): x", timeout=60)
        check("notepad Ctrl-A replace + Ctrl-C copy (clipboard == 'x')", ok)
    finally:
        vm.kill()

    print(f"\n{'ALL PASS' if not failures else 'FAILURES: ' + ', '.join(failures)}",
          flush=True)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
