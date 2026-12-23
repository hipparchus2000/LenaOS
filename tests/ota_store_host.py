#!/usr/bin/env python3
"""1.1 host tests: signed OTA packages + store catalog signing.

Exercises scripts/ota-tool.py and scripts/store-sign.py (the
host half of the kernel verifiers in kernel/src/common/ota/
and kernel/src/common/platform/appstore.rs) with ephemeral
keys generated in a temp dir. Private keys are never printed
and never leave the temp dir. Kernel-side manifest/state/
install-gate cases run in `ota selftest` / `store selftest`
(also via `platformtest`); QEMU end-to-end is
tests/stage75_install_ota.py.

Cases: good package/catalog verify; tampered payload,
bad signature, wrong key and truncated package/signature
all rejected.
"""
import hashlib
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILURES = []


def run(cmd, expect=0):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != expect:
        raise AssertionError(
            f"{cmd[1]} {cmd[2]}: exit {p.returncode}, expected {expect}\n"
            f"{p.stdout}{p.stderr}")
    return p.stdout + p.stderr


def check(name, fn):
    try:
        fn()
        print(f"PASS {name}")
    except Exception as e:  # noqa: BLE001 - report and continue
        FAILURES.append(name)
        print(f"FAIL {name}: {e}")


def main():
    ota = os.path.join(REPO, "scripts", "ota-tool.py")
    store = os.path.join(REPO, "scripts", "store-sign.py")
    with tempfile.TemporaryDirectory() as td:
        def w(name):
            return os.path.join(td, name)

        # --- OTA package: keygen / pack / verify ---
        run([sys.executable, ota, "keygen",
             "--priv", w("ota-priv.txt"), "--pub", w("OTAKEY.TXT")])
        run([sys.executable, ota, "keygen",
             "--priv", w("other-priv.txt"), "--pub", w("OTHERKEY.TXT")])
        with open(w("kernel.elf"), "wb") as f:
            f.write(b"\x7fELF" + b"\x00" * 1024)
        with open(w("notes.txt"), "wb") as f:
            f.write(b"release notes\n")
        run([sys.executable, ota, "pack", "--priv", w("ota-priv.txt"),
             "--version", "7", "--out", w("UPDATE.PKG"),
             f"/KERNEL.ELF={w('kernel.elf')}",
             f"/NOTES.TXT={w('notes.txt')}"])
        with open(w("UPDATE.PKG"), "rb") as f:
            pkg = bytearray(f.read())

        def verify_pkg(path, pub="OTAKEY.TXT", expect=0):
            return run([sys.executable, ota, "verify",
                        "--pub", w(pub), path], expect=expect)

        check("ota good package verifies",
              lambda: verify_pkg(w("UPDATE.PKG")))

        def tampered():
            bad = bytearray(pkg)
            bad[-70] ^= 0x01  # inside last entry's data
            with open(w("TAMPER.PKG"), "wb") as f:
                f.write(bad)
            verify_pkg(w("TAMPER.PKG"), expect=1)
        check("ota tampered payload rejected", tampered)

        def bad_sig():
            bad = bytearray(pkg)
            bad[-1] ^= 0x01
            with open(w("BADSIG.PKG"), "wb") as f:
                f.write(bad)
            verify_pkg(w("BADSIG.PKG"), expect=1)
        check("ota bad signature rejected", bad_sig)

        check("ota wrong key rejected",
              lambda: verify_pkg(w("UPDATE.PKG"), pub="OTHERKEY.TXT",
                                 expect=1))

        def truncated():
            for cut in (10, 40, len(pkg) - 10):
                with open(w("TRUNC.PKG"), "wb") as f:
                    f.write(pkg[:cut])
                verify_pkg(w("TRUNC.PKG"), expect=1)
        check("ota truncated package rejected", truncated)

        # --- Store catalog: keygen / sign / verify ---
        run([sys.executable, store, "keygen",
             "--priv", w("store-priv.txt"), "--pub", w("STOREKEY.TXT")])
        app = b"<html>demo</html>"
        digest = hashlib.sha256(app).hexdigest()
        catalog = (f"#version=3\n"
                   f"demo|DEMO.HTM|1.0.0|{digest}|storage.private|Demo\n")
        with open(w("CATALOG.TXT"), "w") as f:
            f.write(catalog)
        run([sys.executable, store, "sign", "--priv", w("store-priv.txt"),
             "--catalog", w("CATALOG.TXT"), "--sig", w("CATALOG.SIG")])

        def verify_cat(cat="CATALOG.TXT", sig="CATALOG.SIG",
                       pub="STOREKEY.TXT", expect=0):
            return run([sys.executable, store, "verify", "--pub", w(pub),
                        "--catalog", w(cat), "--sig", w(sig)], expect=expect)

        check("store signed catalog verifies", lambda: verify_cat())

        def cat_tampered():
            with open(w("CATALOG2.TXT"), "w") as f:
                f.write(catalog.replace(digest, "0" * 64))
            verify_cat(cat="CATALOG2.TXT", expect=1)
        check("store tampered catalog rejected", cat_tampered)

        def sig_truncated():
            with open(w("CATALOG.SIG")) as f:
                sig = f.read().strip()
            with open(w("SHORT.SIG"), "w") as f:
                f.write(sig[:64] + "\n")
            verify_cat(sig="SHORT.SIG", expect=1)
        check("store truncated signature rejected", sig_truncated)

        check("store wrong key rejected",
              lambda: verify_cat(pub="OTHERKEY.TXT", expect=1))

        def unversioned_warns():
            with open(w("CATALOG3.TXT"), "w") as f:
                f.write(catalog.split("\n", 1)[1])
            out = run([sys.executable, store, "sign",
                       "--priv", w("store-priv.txt"),
                       "--catalog", w("CATALOG3.TXT"),
                       "--sig", w("CATALOG3.SIG")])
            assert "WARNING" in out and "#version" in out, out
        check("store unversioned catalog warns on sign", unversioned_warns)

    if FAILURES:
        print(f"{len(FAILURES)} FAILED: {', '.join(FAILURES)}")
        return 1
    print("all ota/store host checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
