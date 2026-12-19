#!/usr/bin/env python3
"""Beta 1.01 slice 5a QEMU test: FAT LFN order + agent tools.

Boots x86_64 on a fresh setup-pending image with hand-crafted
FAT32 long-file-name directory entries injected into the root
directory (the kernel's own writes are 8.3-only, so LFNs only
arrive from a host — exactly the case that was broken):

  * `ls /` shows `hello.html` (not `.htmlhello`) and the
    two-entry `a-very-long-file-name.txt` in correct order,
    while a plain 8.3 `HELLO.TXT` still lists as `hello.txt`;
  * `ai asktoy` scripted legs cover the completed tool
    registry: get_time, list_files/read_file confined to
    /HOME, search_knowledge, system_info, write_note consent
    denied (nothing written) and granted (note saved);
  * `ai tooltest` write_note through the default dispatch is
    denied (no consent path = no mutation);
  * online Wikipedia fallback defaults OFF (airgap) and the
    `ai entropy online on/off` toggle persists to
    /settings.cfg as ai_online=on/off.

Needs a built kernel (bash build.sh --target x86_64).
Exit 1 on failure.
"""
import os, re, struct, subprocess, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(REPO, "target", "beta101-slice5a-test")
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from qemu_serial import VM
from office_apps_games import login

BOOTLOADER = os.path.join(REPO, "target/x86_64-unknown-uefi/debug/bootloader.efi")
KERNEL = os.path.join(REPO, "target/x86_64-unknown-none/debug/kernel-staged.elf")


def lfn_checksum(short11):
    s = 0
    for b in short11:
        s = (((s & 1) << 7) | (s >> 1)) + b
        s &= 0xFF
    return s


def lfn_entries(long_name, short11):
    """LFN entries in on-disk order (last chunk first, 0x40 set)."""
    chars = [ord(c) for c in long_name] + [0x0000]
    while len(chars) % 13:
        chars.append(0xFFFF)
    chunks = [chars[i:i + 13] for i in range(0, len(chars), 13)]
    out = []
    for idx in range(len(chunks) - 1, -1, -1):
        chunk = chunks[idx]
        e = bytearray(32)
        e[0] = (idx + 1) | (0x40 if idx == len(chunks) - 1 else 0)
        for j in range(5):
            struct.pack_into("<H", e, 1 + 2 * j, chunk[j])
        e[11] = 0x0F  # ATTR_LFN
        e[12] = 0     # type
        e[13] = lfn_checksum(short11)
        for j in range(6):
            struct.pack_into("<H", e, 14 + 2 * j, chunk[5 + j])
        struct.pack_into("<H", e, 26, 0)  # reserved / first cluster
        for j in range(2):
            struct.pack_into("<H", e, 28 + 2 * j, chunk[11 + j])
        out.append(bytes(e))
    return out


def short_entry(short11):
    e = bytearray(32)
    e[0:11] = short11
    e[11] = 0x20  # archive
    return bytes(e)


def inject_root_entries(img, entries):
    """Insert raw 32-byte entries at the root directory's first
    free slot, following the FAT chain if the first cluster is
    full."""
    with open(img, "r+b") as f:
        boot = f.read(512)
        bps = struct.unpack_from("<H", boot, 11)[0]
        spc = boot[13]
        reserved = struct.unpack_from("<H", boot, 14)[0]
        nfats = boot[16]
        sec_per_fat = struct.unpack_from("<I", boot, 36)[0]
        root_cluster = struct.unpack_from("<I", boot, 44)[0]
        first_data = reserved + nfats * sec_per_fat
        fat_off = reserved * bps

        def cluster_off(c):
            return (first_data + (c - 2) * spc) * bps

        def next_cluster(c):
            f.seek(fat_off + 4 * c)
            return struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF

        need = len(entries)
        cluster = root_cluster
        while cluster < 0x0FFFFFF8:
            off = cluster_off(cluster)
            f.seek(off)
            data = f.read(spc * bps)
            for i in range(0, len(data), 32):
                if data[i] == 0x00:
                    slots = (len(data) - i) // 32
                    if slots < need:
                        raise RuntimeError(
                            f"root cluster has {slots} free slots, need {need}")
                    f.seek(off + i)
                    for e in entries:
                        f.write(e)
                    f.write(b"\x00" * 32)  # terminator stays
                    return
            cluster = next_cluster(cluster)
        raise RuntimeError("no free slot in root directory chain")


def main():
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "beta101.img")
    subprocess.run([sys.executable, f"{REPO}/scripts/create-image.py",
                    "--size", "384", "-o", img, "--setup-pending",
                    "--system-dir", os.path.join(REPO, "system"),
                    BOOTLOADER, KERNEL], check=True)
    entries = []
    entries += lfn_entries("hello.html", b"HELLO   HTM")
    entries.append(short_entry(b"HELLO   HTM"))
    entries += lfn_entries("a-very-long-file-name.txt", b"AVERYL~1TXT")
    entries.append(short_entry(b"AVERYL~1TXT"))
    entries.append(short_entry(b"HELLO   TXT"))
    inject_root_entries(img, entries)

    vm = VM([img], mem="1024M", log_path=os.path.join(WORK, "serial.log"))
    failures = []

    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name, flush=True)
        if not cond:
            failures.append(name)

    def cmd_text(cmd, wait, timeout=120):
        m = vm.mark()
        ok, _ = vm.cmd(cmd, wait=wait, timeout=timeout)
        vm.pump(2)
        return ok, vm.buf[m:].decode(errors="replace")

    try:
        check("login", login(vm))

        ok, text = cmd_text("ls /", "hello", timeout=60)
        check("ls runs", ok)
        check("LFN hello.html in order", "  hello.html" in text)
        check("LFN not segment-reversed", ".htmlhello" not in text)
        check("LFN two-entry name in order",
              "  a-very-long-file-name.txt" in text)
        check("8.3 unchanged", "  hello.txt" in text)

        ok, text = cmd_text("ai asktoy", "asktoy done:", timeout=180)
        mm = re.search(r"asktoy done: (\d+)/(\d+) PASS", text)
        check("asktoy all legs",
              ok and mm and mm.group(1) == mm.group(2),
              )
        print("asktoy:", mm.group(0) if mm else "no summary", flush=True)
        for name in ("tool-get-time", "tool-list-files",
                     "tool-read-confined", "tool-search-knowledge",
                     "tool-system-info", "tool-write-note-denied",
                     "tool-write-note-granted", "tool-registry"):
            check(f"asktoy {name}", f"asktoy {name}: PASS" in text)

        # Default dispatch has no consent path: write_note denied.
        ok, text = cmd_text(
            'ai tooltest <tool_call>{"name": "write_note", '
            '"arguments": {"name": "pwned", "text": "x"}}</tool_call>',
            "tool result:", timeout=60)
        check("tooltest write_note denied by default",
              ok and "error: user declined write_note" in text)
        ok, text = cmd_text("ls /HOME/NOTES", "ASKTOY", timeout=60)
        check("granted note present, denied note absent",
              "asktoy.txt" in text.lower() and "pwned" not in text.lower())

        # Path confinement through the real dispatch.
        ok, text = cmd_text(
            'ai tooltest <tool_call>{"name": "read_file", '
            '"arguments": {"path": "/etc/passwd"}}</tool_call>',
            "tool result:", timeout=60)
        check("read_file escape confined",
              ok and "confined to /HOME" in text)

        # Online fallback: default OFF, toggle persists.
        ok, text = cmd_text("ai entropy", "online fallback:", timeout=60)
        check("online fallback default off",
              ok and "online fallback: false" in text)
        ok, text = cmd_text("ai entropy online on",
                            "online fallback: true", timeout=60)
        check("online fallback on", ok)
        ok, text = cmd_text("cat /settings.cfg", "ai_online=on", timeout=60)
        check("ai_online=on persisted", ok)
        ok, text = cmd_text("ai entropy online off",
                            "online fallback: false", timeout=60)
        check("online fallback off again", ok)
        ok, text = cmd_text("cat /settings.cfg", "ai_online=off", timeout=60)
        check("ai_online=off persisted", ok)

        log = vm.buf.decode(errors="replace")
        check("no panic", "KERNEL PANIC" not in log
              and "panicked at" not in log)
    finally:
        vm.kill()
    print(f"{'FAIL' if failures else 'PASS'}: {failures or 'all checks'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
