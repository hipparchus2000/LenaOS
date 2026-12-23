#!/usr/bin/env python3
# LENAOS-LINK: 738047fa-b4e0-4ad1-bcb6-ae3301cd6095 component=sign-system-webapp area=system-webapps mirrored=no
"""LenaOS system-webapp bundle signing (1.1 slice B).

System webapps (Settings first) ship as a read-only signed
bundle on the boot disk:

    system/apps/settings.html            entry page
    system/apps/settings.manifest.txt    name/id/version/entry/caps/sha256
    system/apps/settings.manifest.sig    ECDSA P-256 r||s, 128 hex chars

The kernel verifies in platform/system_webapp.rs:

    digest = SHA-256(b"LenaOS system webapp v1\\0" || manifest bytes)
    public key compiled into the kernel
    (SYSTEM_WEBAPP_PUBKEY_HEX, qx||qy as 128 hex chars)
    entry SHA-256 pinned by the manifest

Usage:
    sign-system-webapp.py keygen --priv syswebapp-priv.txt
        (writes the private key to --priv, prints the public
        key hex to paste into SYSTEM_WEBAPP_PUBKEY_HEX, or
        use --update-kernel to patch it in place)
    sign-system-webapp.py sign --priv syswebapp-priv.txt
        (regenerates settings.manifest.txt from the entry
        page hash and signs it; run after ANY edit to
        settings.html, then rebuild the disk image)
    sign-system-webapp.py verify
        (checks manifest signature against the kernel's
        compiled-in public key and the entry hash)

The private key stays off-device and out of the repo, like
the OTA and store keys — and different from both: OS
updates, store curation and system webapps are separate
trust domains. Losing it is recoverable: keygen a new pair,
--update-kernel, re-sign, rebuild (the public key ships in
the kernel, so key rotation is a kernel rebuild by design).
"""
import argparse
import hashlib
import importlib.util
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "ota_tool", os.path.join(ROOT, "scripts", "ota-tool.py"))
ota = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ota)

DOMAIN = b"LenaOS system webapp v1\x00"
ENTRY = os.path.join(ROOT, "system", "apps", "settings.html")
MANIFEST = os.path.join(ROOT, "system", "apps", "settings.manifest.txt")
SIG = os.path.join(ROOT, "system", "apps", "settings.manifest.sig")
KERNEL_RS = os.path.join(
    ROOT, "kernel", "src", "common", "platform", "system_webapp.rs")

MANIFEST_TEMPLATE = """# LenaOS system webapp manifest v1
name=Settings
id=org.lenaos.settings
version={version}
entry=/APPS/settings.html
caps=settings.read,settings.write,notify
sha256={sha256}
"""


def digest(data: bytes) -> bytes:
    return hashlib.sha256(DOMAIN + data).digest()


def kernel_pubkey() -> str:
    text = open(KERNEL_RS).read()
    m = re.search(
        r'SYSTEM_WEBAPP_PUBKEY_HEX: &str =\s*"([0-9a-fA-F\\\s]+)"', text)
    if not m:
        raise SystemExit("SYSTEM_WEBAPP_PUBKEY_HEX not found in kernel")
    return re.sub(r"[^0-9a-fA-F]", "", m.group(1)).lower()


def cmd_keygen(args):
    class A:
        pass
    a = A()
    a.priv = args.priv
    a.pub = args.priv + ".pub"
    ota.cmd_keygen(a)
    pub = open(a.pub).read().strip().lower()
    os.unlink(a.pub)
    print(f"public key: {pub}")
    if args.update_kernel:
        text = open(KERNEL_RS).read()
        new, n = re.subn(
            r'(SYSTEM_WEBAPP_PUBKEY_HEX: &str =\s*")[0-9a-fA-F\\\s]+(")',
            lambda m: m.group(1) + pub[:64] + "\\\n     " + pub[64:] + m.group(2),
            text, count=1)
        if n != 1:
            raise SystemExit("could not patch SYSTEM_WEBAPP_PUBKEY_HEX")
        open(KERNEL_RS, "w").write(new)
        print(f"patched {KERNEL_RS} — rebuild the kernel")
    else:
        print("paste into SYSTEM_WEBAPP_PUBKEY_HEX in "
              "kernel/src/common/platform/system_webapp.rs "
              "(or re-run with --update-kernel)")
    print("keep the private key off-device and out of the repo")
    return 0


def cmd_sign(args):
    priv = ota.read_priv(args.priv)
    entry = open(ENTRY, "rb").read()
    sha = hashlib.sha256(entry).hexdigest()
    manifest = MANIFEST_TEMPLATE.format(
        version=args.version, sha256=sha).encode()
    r, s = ota.sign(priv, digest(manifest))
    open(MANIFEST, "wb").write(manifest)
    open(SIG, "w").write(
        r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + "\n")
    print(f"signed {MANIFEST} (entry sha256 {sha[:12]}…) -> {SIG}")
    return 0


def cmd_verify(args):
    pub_hex = kernel_pubkey()
    if set(pub_hex) == {"0"}:
        print("REJECTED: kernel public key is the all-zero placeholder")
        return 1
    pub = (int(pub_hex[:64], 16), int(pub_hex[64:], 16))
    manifest = open(MANIFEST, "rb").read()
    sig = bytes.fromhex("".join(open(SIG).read().split()))
    if len(sig) != 64:
        print("REJECTED: signature must be 64 bytes r||s hex")
        return 1
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not ota.verify(pub, digest(manifest), r, s):
        print("REJECTED: manifest signature INVALID")
        return 1
    m = re.search(rb"^sha256=([0-9a-f]{64})$", manifest, re.M)
    entry_sha = hashlib.sha256(open(ENTRY, "rb").read()).hexdigest()
    if not m or m.group(1).decode() != entry_sha:
        print("REJECTED: entry hash does not match manifest pin")
        return 1
    print(f"OK: Settings bundle verified (entry sha256 {entry_sha[:12]}…)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("keygen")
    p.add_argument("--priv", required=True)
    p.add_argument("--update-kernel", action="store_true")
    p.set_defaults(fn=cmd_keygen)
    p = sub.add_parser("sign")
    p.add_argument("--priv", required=True)
    p.add_argument("--version", type=int, default=1)
    p.set_defaults(fn=cmd_sign)
    p = sub.add_parser("verify")
    p.set_defaults(fn=cmd_verify)
    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
