#!/usr/bin/env python3
"""Host checks for the language catalogue + HTML snippet.

No QEMU: verifies system/i18n/catalogue.txt is complete
(every key x 13 languages, no duplicate keys/English phrases),
the generated kernel table and snippet match the catalogue,
and every vendored HTML app and game carries the current
generated language snippet (apps were 0/16 before Beta 1.01).

Usage: python3 tests/i18n_catalogue_host.py
"""
import json, os, re, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ["en", "es", "de", "fr", "pt", "it", "nl", "pl", "ru",
         "zh", "ja", "ar", "he"]
failures = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}")
    if not ok:
        failures.append(name)


rows = []
for line in open(os.path.join(REPO, "system/i18n/catalogue.txt")):
    line = line.rstrip("\n")
    if not line or line.startswith("#"):
        continue
    rows.append(line.split("|"))
check("catalogue rows well-formed",
      all(len(r) == 14 and all(r) for r in rows), f"{len(rows)} keys")
check("catalogue keys unique", len({r[0] for r in rows}) == len(rows))
check("catalogue English unique", len({r[1] for r in rows}) == len(rows))
for i, lang in enumerate(LANGS):
    filled = sum(1 for r in rows if r[1 + i].strip())
    check(f"catalogue {lang} 100%", filled == len(rows),
          f"{filled}/{len(rows)}")
for key in ("choose_language", "choose_location", "files", "settings",
            "documents", "language_changed"):
    check(f"key {key}", any(r[0] == key for r in rows))

table = open(os.path.join(
    REPO, "kernel/src/common/platform/i18n_table.rs")).read()
check("kernel table has every key",
      all(f'("{r[0]}",' in table for r in rows))
check("kernel table row count",
      table.count('", [') == len(rows),
      f"{table.count(chr(34)+', [')} vs {len(rows)}")

snippet = open(os.path.join(REPO, "system/i18n/lang-snippet.html")).read()
m = re.search(r"var PHRASES=(\{.*?\}), FLAGS=", snippet, re.S)
phrases = json.loads(m.group(1)) if m else {}
check("snippet phrases = catalogue", len(phrases) == len(rows),
      f"{len(phrases)} phrases")
check("snippet Deutsch settings",
      phrases.get("Settings", {}).get("de") == "Einstellungen")
check("snippet RTL dir switch", "'rtl'" in snippet)
check("snippet OS-language priority", "lenaos-lang-os" in snippet)

block = re.compile(r"<!-- LenaOS language support:.*?\n</script>\n?", re.S)
for sub in ("apps", "games"):
    # settings.html: signed Settings system webapp, excluded
    # from the snippet by design (see scripts/gen_i18n.py).
    files = sorted(f for f in os.listdir(os.path.join(REPO, "system", sub))
                   if f.endswith(".html") and f != "settings.html")
    current = 0
    for f in files:
        text = open(os.path.join(REPO, "system", sub, f)).read()
        found = block.search(text)
        if found and found.group(0) == snippet:
            current += 1
        else:
            print(f"  stale/missing snippet: system/{sub}/{f}")
    check(f"snippet current in system/{sub}",
          current == len(files), f"{current}/{len(files)}")

if failures:
    print("FAIL:", ", ".join(failures))
    sys.exit(1)
print(f"PASS: catalogue {len(rows)} keys x {len(LANGS)} languages, "
      "snippet in all apps + games")
