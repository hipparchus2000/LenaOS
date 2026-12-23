#!/usr/bin/env python3
# LENAOS-LINK: c32584a3-dc12-4121-b43a-61c96fed333e component=backup-real-disk-test area=backup mirrored=no
"""Backup restore on a real disk image (1.1 slice B).

The in-memory executor cycle and same-disk QEMU legs
existed; this is the owed real-disk proof:

  boot 1  fresh boot image A + blank data image D:
          seed user files (incl. a long filename), change
          locale, install a store app, backup create to
          /data/BACKUP.BIN (second drive), verify.
  wipe    boot image A is discarded entirely.
  boot 2  brand-new boot image B (different admin user)
          + the same data image D: wrong passphrase and
          bogus category refuse with a sentinel file
          untouched, then restore succeeds; guest cat +
          host-side SHA-256 of extracted files prove the
          bytes, archive hash unchanged.
  boot 3  fresh image C + data image with a bit-flipped
          archive and a truncated archive: both refuse,
          sentinel untouched, nothing restored.

Usage: python3 tests/backup_real_disk.py
(needs the x86_64 build; see build.sh)
"""
import hashlib
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "backup-real-disk")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login
from fat_extract import extract

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")
PASS = "correct-horse-battery"
TODO = "buy-milk-and-eggs"
LFN_PATH = "/HOME/jefftest/Documents/a-long-file-name.txt"
LFN_TEXT = "dear-diary-real-disk"

checks = []


def check(name, ok):
    checks.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name, flush=True)


def sh(cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def make_boot_image(path):
    sh([sys.executable, f"{REPO}/scripts/create-image.py",
        "--size", "384", "-o", path, "--setup-pending",
        "--system-dir", os.path.join(REPO, "system"),
        BOOTLOADER, KERNEL])


def make_data_image(path):
    sh([sys.executable, f"{REPO}/scripts/create-image.py",
        "--size", "64", "-o", path, "--empty"])


def cmd(vm, text, wait, timeout=240):
    # Serial is lossy under guest load; resend once.
    # Every command here is idempotent or refused on
    # repeat (mkdir of an existing dir still leaves the
    # dir in place, which is what the seed needs).
    ok, _ = vm.cmd(text, wait=wait, timeout=timeout)
    if not ok:
        print(f"  {text} -> retry (serial loss?)", flush=True)
        vm.pump(2)
        ok, _ = vm.cmd(text, wait=wait, timeout=timeout)
    print(f"  {text} -> {ok}", flush=True)
    return ok


def main():
    os.makedirs(WORK, exist_ok=True)
    img_a = os.path.join(WORK, "boot-a.img")
    img_b = os.path.join(WORK, "boot-b.img")
    img_c = os.path.join(WORK, "boot-c.img")
    data = os.path.join(WORK, "data.img")
    data_bad = os.path.join(WORK, "data-bad.img")
    make_boot_image(img_a)
    make_data_image(data)

    # ---- boot 1: seed + create on second drive ----
    vm = VM([img_a, data], mem="1024M",
            log_path=os.path.join(WORK, "boot1.log"))
    try:
        check("boot1 login", login(vm))
        check("seed TODO", cmd(vm, f"write /TODO.TXT {TODO}", "Wrote"))
        cmd(vm, "mkdir /HOME/jefftest/Documents", "Created")
        check("seed LFN file",
              cmd(vm, f"write {LFN_PATH} {LFN_TEXT}", "Wrote"))
        check("locale de", cmd(vm, "locale de", "locale de-DE"))
        check("store install",
              cmd(vm, "store install unit-converter",
                  "installed Unit Converter"))
        check("backup create to /data",
              cmd(vm, f"backup create {PASS} --to /data/BACKUP.BIN",
                  "verified by read-back"))
        check("backup verify",
              cmd(vm, f"backup verify {PASS} /data/BACKUP.BIN",
                  "all hashes OK"))
        check("backup list shows LFN file",
              cmd(vm, f"backup list {PASS} /data/BACKUP.BIN",
                  "a-long-file-name.txt"))
    finally:
        vm.kill()

    archive = extract(data, "/BACKUP.BIN")
    check("archive extractable host-side", archive is not None)
    archive_sha = hashlib.sha256(archive or b"").hexdigest()
    print(f"  archive {len(archive or b'')} bytes sha256 {archive_sha}")
    settings_a = extract(img_a, "/settings.cfg") or b""
    check("settings on A has de-DE", b"locale=de-DE" in settings_a)

    # ---- wipe: fresh boot image, different user ----
    make_boot_image(img_b)
    vm = VM([img_b, data], mem="1024M",
            log_path=os.path.join(WORK, "boot2.log"))
    try:
        check("boot2 login (new user)",
              login(vm, user="otheruser", password="other-pass-123"))
        check("sentinel", cmd(vm, "write /TODO.TXT sentinel", "Wrote"))
        check("wrong passphrase refused",
              cmd(vm, "backup restore wrong-passphrase /data/BACKUP.BIN",
                  "restore refused"))
        check("sentinel intact after wrong passphrase",
              cmd(vm, "cat /TODO.TXT", "sentinel"))
        check("bogus category refused",
              cmd(vm, f"backup restore {PASS} /data/BACKUP.BIN --category bogus",
                  "unknown backup category"))
        check("sentinel intact after bogus category",
              cmd(vm, "cat /TODO.TXT", "sentinel"))
        check("restore complete",
              cmd(vm, f"backup restore {PASS} /data/BACKUP.BIN",
                  "restore complete"))
        check("TODO restored in guest", cmd(vm, "cat /TODO.TXT", TODO))
        check("LFN file restored in guest",
              cmd(vm, f"cat {LFN_PATH}", LFN_TEXT))
        check("locale restored in guest",
              cmd(vm, "locale", "locale de-DE"))
        check("store app registry restored",
              cmd(vm, "cat /APPS/ADDED/REG.TXT", "unit-converter"))
    finally:
        vm.kill()

    # Host-side checksum verification of the wiped disk.
    todo_b = extract(img_b, "/TODO.TXT") or b""
    check("host sha256 TODO matches",
          hashlib.sha256(todo_b).hexdigest()
          == hashlib.sha256(TODO.encode()).hexdigest())
    lfn_b = extract(img_b, LFN_PATH) or b""
    check("host sha256 LFN file matches",
          hashlib.sha256(lfn_b).hexdigest()
          == hashlib.sha256(LFN_TEXT.encode()).hexdigest())
    settings_b = extract(img_b, "/settings.cfg") or b""
    check("host settings.cfg identical to pre-wipe",
          settings_b == settings_a)
    archive_after = extract(data, "/BACKUP.BIN") or b""
    check("archive unchanged by restore",
          hashlib.sha256(archive_after).hexdigest() == archive_sha)

    # ---- boot 3: corrupted + truncated archives refuse ----
    make_boot_image(img_c)
    make_data_image(data_bad)
    flipped = bytearray(archive)
    flipped[-20] ^= 0xFF
    truncated = archive[:len(archive) // 2]
    for name, blob in [("BACKUP.BIN", bytes(flipped)),
                       ("BACKUP2.BIN", truncated)]:
        host_file = os.path.join(WORK, name)
        with open(host_file, "wb") as f:
            f.write(blob)
        sh([sys.executable, f"{REPO}/scripts/add-files-to-image.py",
            data_bad, name, host_file])
    vm = VM([img_c, data_bad], mem="1024M",
            log_path=os.path.join(WORK, "boot3.log"))
    try:
        check("boot3 login", login(vm))
        check("sentinel", cmd(vm, "write /TODO.TXT sentinel", "Wrote"))
        check("bit-flipped archive refused",
              cmd(vm, f"backup restore {PASS} /data/BACKUP.BIN",
                  "restore refused"))
        check("truncated archive refused",
              cmd(vm, f"backup restore {PASS} /data/BACKUP2.BIN",
                  "restore refused"))
        check("sentinel intact after corruption legs",
              cmd(vm, "cat /TODO.TXT", "sentinel"))
        ok, _ = vm.cmd(f"cat {LFN_PATH}", wait="no such file", timeout=120)
        check("nothing restored from corrupt archives", ok)
    finally:
        vm.kill()

    passed = sum(1 for _, ok in checks if ok)
    print(f"{'PASS' if passed == len(checks) else 'FAIL'}: "
          f"backup real disk {passed}/{len(checks)}")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
