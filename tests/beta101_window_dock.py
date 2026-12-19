#!/usr/bin/env python3
"""Beta 1.01 slice 2 QEMU test: window/dock/desktop/snipping.

Covers Jeff's polish list + design review P0/P1 for this slice:
  - arrow cursor (not the old square bitmap) — pixel check
  - close/minimise/maximise controls, taskbar restore,
    dock click raise/minimise, Alt-Tab
  - dock Apps/Games launcher panels (each app's icon tile),
    launching Writer and Chess, address bar hidden on app
    pages with an Address bar button to bring it back
  - snipping tool: drag a rectangle, PNG saved to /PICTURES

Boots x86_64 on a fresh setup-pending image. Exit 1 on failure.
"""
import os, subprocess, sys, time
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "beta101-slice2-test")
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
            time.sleep(0.45)  # slower: packets drop under load
        time.sleep(2.5)

    def press(self):
        self.vm.mon("mouse_button 1")
        time.sleep(1.0)  # short presses coalesce under load
        self.vm.mon("mouse_button 0")
        time.sleep(0.2)

    def click(self, x, y):
        self.move_to(x, y)
        self.press()
        time.sleep(7.0)  # full redraw at 1080p under load
        self.vm.pump(0.5)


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
        check("setup prompt", vm.wait_for("Language [1 English (UK)]:", 240))
        vm.cmd("")
        vm.wait_for("Timezone [Europe/London]:", 30)
        vm.cmd("")
        vm.wait_for("Hostname [lenaos]:", 30)
        vm.cmd("")
        vm.wait_for("Admin username:", 30)
        vm.cmd(USER)
        vm.wait_for("Admin password", 30)
        vm.cmd(PASSWORD)
        vm.wait_for("Confirm password:", 30)
        ok, _ = vm.cmd(PASSWORD, wait="Setup complete", timeout=60)
        check("setup complete", ok)
        check("login screen", vm.wait_for("Showing login screen", 120))
        vm.send(USER + "\t" + PASSWORD + "\r")
        check("login", vm.wait_for("Login successful", 90))
        check("desktop heartbeat", vm.wait_for("[hb]", 90))
        vm.pump(3)

        mouse = Mouse(vm)
        probe = os.path.join(WORK, "desktop.ppm")
        vm.mon(f"screendump {probe}")
        time.sleep(1)
        with open(probe, "rb") as f:
            header = f.read(64).split()
        screen_w, screen_h = int(header[1]), int(header[2])
        # 12 dock icons: width 784, centres (w-784)//2+40+64*i.
        dock_cx = (screen_w - 784) // 2 + 40
        dock_cy = screen_h - 54
        print(f"screen {screen_w}x{screen_h}, dock x={dock_cx}+64*i y={dock_cy}",
              flush=True)

        # --- Arrow cursor: tip black, fill white, notch empty ---
        mouse.move_to(900, 300)
        shot = os.path.join(WORK, "cursor.ppm")
        tip = fill = notch = None
        for _ in range(20):
            vm.mon(f"screendump {shot}")
            time.sleep(1)
            tip = ppm_pixel(shot, 900, 300)
            fill = ppm_pixel(shot, 903, 305)
            notch = ppm_pixel(shot, 908, 302)
            if tip == (0, 0, 0) and fill == (255, 255, 255):
                break
            vm.pump(0.5)
        print(f"cursor tip={tip} fill={fill} notch={notch}", flush=True)
        check("arrow cursor tip+fill, not a square",
              tip == (0, 0, 0) and fill == (255, 255, 255)
              and notch != (255, 255, 255))

        # --- Files: minimise -> taskbar restore -> maximise ---
        def files_visible():
            shot = os.path.join(WORK, "fm.ppm")
            vm.mon(f"screendump {shot}")
            time.sleep(1)
            r, g, b = ppm_pixel(shot, 300, 300)
            return r > 200 and g > 200 and b > 200
        m = vm.mark()
        ok = False
        for _ in range(3):
            mouse.click(dock_cx + 64, dock_cy)      # Files
            if vm.wait_for("File Manager navigated to /", 10, since=m) \
                    or files_visible():
                ok = True
                break
        check("files opens", ok)
        vm.pump(3)
        # Minimise: a press can be lost during a full redraw
        # under load; retrying is safe (desktop click if it
        # already minimised).
        m = vm.mark()
        ok = False
        for _ in range(3):
            mouse.click(232, 116)                    # minimise (200+32,100+16)
            if vm.wait_for("Minimised Files", 10, since=m) \
                    or not files_visible():
                ok = True
                break
        check("minimise Files", ok)
        vm.pump(3)
        # Taskbar restore: pixel-verify (Files window body is
        # white at 300,300) before any retry, since a second
        # taskbar click would minimise again.
        m = vm.mark()
        ok = False
        for _ in range(3):
            mouse.click(162, 12)                     # taskbar button
            if vm.wait_for("Taskbar raised Files", 10, since=m) \
                    or files_visible():
                ok = True
                break
        check("taskbar restores Files", ok)
        vm.pump(3)
        # Maximise: serial log is lossy under redraw bursts, so
        # pixel-verify too — title bar must span to x=600,y=40.
        def title_pixel():
            shot = os.path.join(WORK, "max.ppm")
            for _ in range(15):
                vm.mon(f"screendump {shot}")
                time.sleep(1)
                r, g, b = ppm_pixel(shot, 600, 40)
                if r > 180 and g > 180 and b > 180:
                    return True
                vm.pump(0.5)
            return False
        m = vm.mark()
        mouse.click(252, 116)                        # maximise (200+52)
        ok = vm.wait_for("Maximised Files", 20, since=m) or title_pixel()
        check("maximise Files", ok)
        vm.pump(3)
        m = vm.mark()
        mouse.click(52, 40)                          # maximise ctrl, work area
        ok = vm.wait_for("Restored Files", 20, since=m)
        if not ok:
            # Restored: (600,40) is desktop again, not title bar.
            shot = os.path.join(WORK, "max.ppm")
            vm.pump(3)
            vm.mon(f"screendump {shot}")
            time.sleep(1)
            r, g, b = ppm_pixel(shot, 600, 40)
            ok = not (r > 180 and g > 180 and b > 180)
        check("restore Files", ok)
        vm.pump(3)

        # --- Dock click toggles minimise/raise ---
        m = vm.mark()
        mouse.click(dock_cx + 64, dock_cy)           # Files on top -> minimise
        check("dock click minimises running Files",
              vm.wait_for("Minimised Files", 15, since=m)
              or not files_visible())
        vm.pump(3)
        m = vm.mark()
        mouse.click(dock_cx + 64, dock_cy)           # again -> raise
        check("dock click raises minimised Files",
              vm.wait_for("Dock raised filemanager", 15, since=m)
              or files_visible())
        vm.pump(3)

        def panel_open():
            shot = os.path.join(WORK, "panel.ppm")
            vm.mon(f"screendump {shot}")
            time.sleep(1)
            r, g, b = ppm_pixel(shot, (screen_w - 584) // 2 + 12,
                                screen_h - 100 - 400 + 20)
            return r < 60 and g < 80 and b < 110
        # --- Apps launcher -> Writer (app page, no address bar) ---
        m = vm.mark()
        mouse.click(dock_cx + 64 * 9, dock_cy)       # Apps
        check("apps launcher opens (14 items)",
              vm.wait_for("Launcher open: Apps (14 items)", 15, since=m)
              or panel_open())
        vm.pump(3)
        shot = os.path.join(WORK, "launcher-apps.ppm")
        vm.mon(f"screendump {shot}")
        time.sleep(1)
        panel_x = (screen_w - 584) // 2
        panel_y = screen_h - 100 - 400
        m = vm.mark()
        mouse.click(panel_x + 12 + 56, panel_y + 52 + 56)   # Writer tile
        check("launcher opens Writer",
              vm.wait_for(
                  "Browser navigated to file:///APPS/richtext-editor.html",
                  90, since=m))
        vm.pump(4)
        m = vm.mark()
        ok = False
        for _ in range(3):  # retry safe: button gone once shown
            mouse.click(1029, 66)                    # Address bar button
            if vm.wait_for("Address bar shown on app page", 10, since=m):
                ok = True
                break
            # Log line is lossy; the URL field itself is light
            # where the app page header is dark.
            shot = os.path.join(WORK, "addr.ppm")
            vm.mon(f"screendump {shot}")
            time.sleep(1)
            r, g, b = ppm_pixel(shot, 300, 104)
            if r > 180 and g > 180 and b > 180:
                ok = True
                break
        check("address bar button on app page", ok)
        vm.pump(3)

        # --- Games launcher: Esc closes, reopen, Chess ---
        m = vm.mark()
        mouse.click(dock_cx + 64 * 10, dock_cy)      # Games
        check("games launcher opens (15 items)",
              vm.wait_for("Launcher open: Games (15 items)", 15, since=m)
              or panel_open())
        vm.pump(3)
        shot = os.path.join(WORK, "launcher-games.ppm")
        vm.mon(f"screendump {shot}")
        time.sleep(1)
        m = vm.mark()
        vm.sendkey("esc")
        vm.pump(2)
        check("Esc closes launcher",
              vm.wait_for("Launcher closed", 15, since=m)
              or not panel_open())
        vm.pump(3)
        mouse.click(dock_cx + 64 * 10, dock_cy)      # Games again
        vm.pump(3)
        m = vm.mark()
        mouse.click(panel_x + 12 + 56, panel_y + 52 + 56)   # Chess tile
        check("launcher opens Chess",
              vm.wait_for(
                  "Browser navigated to file:///GAMES/chess.html",
                  90, since=m))
        vm.pump(4)

        # --- Minimise browser, Alt-Tab back ---
        m = vm.mark()
        mouse.click(132, 66)                         # browser minimise
        check("minimise browser window",
              vm.wait_for("Minimised", 15, since=m)
              or files_visible())  # Files uncovered = browser gone
        vm.pump(3)
        m = vm.mark()
        vm.sendkey("alt-tab")
        vm.pump(2)
        check("Alt-Tab cycles windows",
              vm.wait_for("Alt-Tab to", 30, since=m))
        vm.pump(3)

        # --- Snipping: drag 300x200, PNG in /PICTURES ---
        m = vm.mark()
        mouse.click(dock_cx + 64 * 11, dock_cy)      # Snip
        armed = vm.wait_for("Snipping: drag a rectangle", 15, since=m)
        vm.pump(3)
        mouse.move_to(300, 200)
        vm.mon("mouse_button 1")
        time.sleep(3)
        vm.pump(0.5)
        mouse.move_to(600, 400)
        m = vm.mark()
        vm.mon("mouse_button 0")
        time.sleep(2)
        saved = vm.wait_for("Snip saved /PICTURES/SNIP001.PNG", 90, since=m)
        check("snipping armed", armed or saved)
        check("snip saved PNG", saved)
        vm.pump(4)
        shot = os.path.join(WORK, "after-snip.ppm")
        vm.mon(f"screendump {shot}")
        time.sleep(1)

        # --- Verify the file from the serial shell ---
        m = vm.mark()
        for _ in range(8):
            vm.sendkey("esc")
            vm.pump(2)
            if b"Exited desktop mode" in vm.buf[m:]:
                break
        ok, _ = vm.cmd("ls /PICTURES", wait="snip001.png", timeout=60)
        check("SNIP001.PNG listed in /PICTURES", ok)
    finally:
        vm.kill()

    print(f"\n{'ALL PASS' if not failures else 'FAILURES: ' + ', '.join(failures)}",
          flush=True)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
