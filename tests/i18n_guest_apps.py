#!/usr/bin/env python3
# LENAOS-LINK: b6c3ecb9-68f6-42c4-b56c-7500b95340f5 component=i18n-guest-apps-test area=i18n mirrored=no
"""Per-app i18n verification for LenaOS guest (vendored) apps.

Jeff, 22 Dec 2026: proper per-app i18n verification should be
built into LenaOS testing, not a one-off. This is that test.

Legs:
1. Static: every vendored system/apps + system/games page
   carries the current generated language snippet, and the
   snippet implements OS-language priority (lenaos-lang-os),
   manual override persistence (lenaos-lang) and RTL switch.
   (Catalogue completeness itself is i18n_catalogue_host.py.)
2. Behavioural (headless Chromium via CDP, skipped with a
   clear SKIP if node/chromium are unavailable): representative
   vendored pages load with a language selector, switch
   en -> de -> fr -> en changing visible text and restoring
   English, persist the manual choice across reload, and a
   page with no manual choice follows navigator.language
   (the LenaOS desktop language bridge).

Usage: python3 tests/i18n_guest_apps.py [--static-only]
Exit 0 = PASS (SKIP of leg 2 is reported, not hidden).
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILURES = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)
    if not ok:
        FAILURES.append(name)


snippet = open(os.path.join(REPO, "system/i18n/lang-snippet.html")).read()
check("snippet OS-language priority", "lenaos-lang-os" in snippet)
check("snippet manual override persisted",
      "localStorage.setItem('lenaos-lang'" in snippet)
check("snippet RTL dir switch", "'rtl'" in snippet)
block = re.compile(r"<!-- LenaOS language support:.*?\n</script>\n?", re.S)
for sub in ("apps", "games"):
    # settings.html: signed Settings system webapp, excluded
    # from the snippet by design (see scripts/gen_i18n.py).
    files = sorted(f for f in os.listdir(os.path.join(REPO, "system", sub))
                   if f.endswith(".html") and f != "settings.html")
    current = sum(1 for f in files
                  if (m := block.search(open(os.path.join(
                      REPO, "system", sub, f)).read()))
                  and m.group(0) == snippet)
    check(f"snippet current in system/{sub}", current == len(files),
          f"{current}/{len(files)}")

if "--static-only" in sys.argv:
    print("SKIP behavioural leg (--static-only)")
elif not shutil.which("node"):
    print("SKIP behavioural leg (no node)")
else:
    chrome = (shutil.which("chromium") or shutil.which("chromium-browser")
              or shutil.which("google-chrome")
              or next(iter(sorted(glob.glob(os.path.expanduser(
                  "~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome")))),
                  None))
    if not chrome:
        print("SKIP behavioural leg (no chromium)")
    else:
        node_js = r"""
import {spawn} from 'child_process';
const [chrome, repo] = process.argv.slice(2);
const pages = ['system/apps/notes.html','system/apps/weather.html',
               'system/games/mahjong.html','system/games/snake.html'];
const proc = spawn(chrome, ['--headless=new','--no-sandbox','--disable-gpu',
  '--remote-debugging-port=19341','--remote-debugging-address=127.0.0.1',
  '--user-data-dir=/tmp/lenaos-i18n-guest-chrome','about:blank'],
  {stdio:'ignore'});
const sleep = ms => new Promise(r => setTimeout(r, ms));
let ws, mid = 0; const pending = new Map();
for (let i = 0; i < 50 && !ws; i++) {
  try {
    const t = await (await fetch('http://127.0.0.1:19341/json')).json();
    const pg = t.find(x => x.type === 'page');
    if (pg) { ws = new WebSocket(pg.webSocketDebuggerUrl);
      await new Promise(r => ws.onopen = r);
      ws.onmessage = e => { const m = JSON.parse(e.data);
        if (m.id && pending.has(m.id)) { pending.get(m.id)(m);
          pending.delete(m.id); } }; }
  } catch (e) {}
  await sleep(200);
}
if (!ws) { console.log('FAIL chromium connect'); process.exit(1); }
const send = (m, p = {}) => new Promise(r => { const id = ++mid;
  pending.set(id, r); ws.send(JSON.stringify({id, method: m, params: p})); });
async function ev(x) { const r = await send('Runtime.evaluate',
  {expression: x, returnByValue: true}); return r.result?.result?.value; }
async function nav(u) { await send('Page.navigate', {url: u});
  for (let i = 0; i < 40; i++) { await sleep(250);
    if (await ev(`document.readyState==='complete' &&
        !!document.getElementById('lenaosLang')`)) break; } }
const SNAP = `(()=>({lang:document.documentElement.lang,
  sel:!!document.getElementById('lenaosLang'),
  stored:localStorage.getItem('lenaos-lang'),
  text:document.body.innerText.slice(0,3000)}))()`;
const SETL = l => `(()=>{const s=document.getElementById('lenaosLang');
  s.value='${l}';s.dispatchEvent(new Event('change',{bubbles:true}));})()`;
let fails = 0;
const leg = (name, ok, detail='') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name} ${detail}`);
  if (!ok) fails++; };
await send('Page.enable');
for (const p of pages) {
  const url = 'file://' + repo + '/' + p;
  await nav(url); await ev(`localStorage.clear()`); await nav(url);
  const en = await ev(SNAP);
  await ev(SETL('de')); await sleep(400); const de = await ev(SNAP);
  await ev(SETL('fr')); await sleep(400);
  await nav(url); const persist = await ev(SNAP);
  await ev(SETL('en')); await sleep(400); const back = await ev(SNAP);
  leg(`${p} selector`, en.sel);
  leg(`${p} de changes text`, de.text !== en.text);
  leg(`${p} fr persists across reload`, persist.stored === 'fr',
      `stored=${persist.stored}`);
  leg(`${p} en restores`, back.lang === 'en' || back.stored === 'en',
      `lang=${back.lang} stored=${back.stored}`);
}
// Desktop-language bridge: no manual choice -> navigator.language.
await send('Page.addScriptToEvaluateOnNewDocument', {source:
  `Object.defineProperty(navigator,'language',{get:()=>'de-DE'});
   Object.defineProperty(navigator,'languages',{get:()=>['de-DE']});`});
await nav('file://' + repo + '/system/apps/notes.html');
await ev(`localStorage.clear()`);
await nav('file://' + repo + '/system/apps/notes.html');
let s = await ev(SNAP);
leg('desktop language followed (de)', s.lang === 'de', `lang=${s.lang}`);
proc.kill();
process.exit(fails ? 1 : 0);
"""
        with tempfile.NamedTemporaryFile(
                "w", suffix=".mjs", delete=False) as f:
            f.write(node_js)
            script = f.name
        try:
            r = subprocess.run(["node", script, chrome, REPO],
                               capture_output=True, text=True, timeout=300)
            print(r.stdout, end="")
            if r.stderr:
                print(r.stderr[-2000:], file=sys.stderr)
            check("behavioural leg", r.returncode == 0,
                  f"exit={r.returncode}")
        finally:
            os.unlink(script)

if FAILURES:
    print("FAIL:", ", ".join(FAILURES))
    sys.exit(1)
print("PASS i18n guest apps")
