#!/usr/bin/env python3
# LENAOS-LINK: 0008591d-6b93-4a53-9eed-1a434be2181c component=fat-extract-test-helper area=testing mirrored=no
"""Host-side FAT32 file extraction for QEMU tests.

Reads a file out of a LenaOS disk image (superfloppy FAT32,
as scripts/create-image.py writes) without mounting it, so
tests can checksum what the guest actually persisted.
LFN entries are honoured; 8.3 names are reconstructed as
NAME.EXT. Matching is case-insensitive, like FAT itself.
"""
import struct


def _bpb(f):
    f.seek(0)
    boot = f.read(512)
    if boot[510:512] != b"\x55\xaa":
        raise ValueError("not a FAT image")
    return {
        "bps": struct.unpack("<H", boot[11:13])[0],
        "spc": boot[13],
        "reserved": struct.unpack("<H", boot[14:16])[0],
        "nfats": boot[16],
        "spf": struct.unpack("<I", boot[36:40])[0],
        "root": struct.unpack("<I", boot[44:48])[0],
    }


def _fat(f, bpb):
    f.seek(bpb["reserved"] * bpb["bps"])
    data = f.read(bpb["spf"] * bpb["bps"])
    return [e & 0x0FFFFFFF for e in struct.unpack("<%dI" % (len(data) // 4), data)]


def _cluster_bytes(f, bpb, cluster):
    first_data = bpb["reserved"] + bpb["nfats"] * bpb["spf"]
    sector = first_data + (cluster - 2) * bpb["spc"]
    f.seek(sector * bpb["bps"])
    return f.read(bpb["spc"] * bpb["bps"])


def _chain(fat, start):
    out, cur = [], start
    while 2 <= cur < 0x0FFFFFF8 and cur < len(fat):
        out.append(cur)
        cur = fat[cur]
    return out


def _entries(f, bpb, fat, start_cluster):
    """(name, attr, cluster, size) for one directory."""
    out = []
    lfn_parts = {}
    for cluster in _chain(fat, start_cluster):
        data = _cluster_bytes(f, bpb, cluster)
        for i in range(0, len(data), 32):
            e = data[i:i + 32]
            if len(e) < 32 or e[0] == 0x00:
                return out
            if e[0] == 0xE5:
                lfn_parts = {}
                continue
            attr = e[11]
            if attr == 0x0F:  # LFN entry
                seq = e[0] & 0x1F
                chars = e[1:11] + e[14:26] + e[28:32]
                text = chars.decode("utf-16-le", errors="replace")
                lfn_parts[seq] = text
                continue
            if attr & 0x08:  # volume label
                lfn_parts = {}
                continue
            if lfn_parts:
                name = "".join(lfn_parts[k] for k in sorted(lfn_parts))
                name = name.split("\x00")[0]
            else:
                stem = e[0:8].decode("latin-1").strip()
                ext = e[8:11].decode("latin-1").strip()
                name = stem + ("." + ext if ext else "")
            lfn_parts = {}
            cluster_no = struct.unpack("<H", e[26:28])[0] | (
                struct.unpack("<H", e[20:22])[0] << 16)
            size = struct.unpack("<I", e[28:32])[0]
            out.append((name, attr, cluster_no, size))
    return out


def extract(image_path, guest_path):
    """Bytes of guest_path in the image, or None."""
    parts = [p for p in guest_path.split("/") if p]
    with open(image_path, "rb") as f:
        bpb = _bpb(f)
        fat = _fat(f, bpb)
        cluster = bpb["root"]
        for depth, part in enumerate(parts):
            found = None
            for name, attr, cno, size in _entries(f, bpb, fat, cluster):
                if name.upper() == part.upper():
                    found = (attr, cno, size)
                    break
            if found is None:
                return None
            attr, cluster, size = found
            if depth == len(parts) - 1:
                if attr & 0x10:
                    return None
                data = b"".join(
                    _cluster_bytes(f, bpb, c) for c in _chain(fat, cluster))
                return data[:size]
            if not (attr & 0x10):
                return None
    return None
