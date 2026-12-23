# Settings and scheduled inference jobs

The native **Settings** app (dock icon, or `launch settings` then
`show` on serial) has Jobs and General tabs, plus a Bluetooth tab
(Bundle/video-bt stage: controller state, device list, Scan /
Connect / Test Tone / Play / Pause, honest no-controller state —
see docs/VIDEO-BT.md). Bundle 2 adds wallpaper selection
(Settings → General) and face+PIN unlock enrolment
(docs/BUNDLE2.md).

## Jobs tab — timed inference scripts

Create, edit, enable/disable, run-now and delete scheduled jobs.
Each job is a prompt run against the local model through the same
tool loop as `ai ask`. The only tools that exist are the
allowlisted todo tools (`list_todo`, `add_todo`, `remove_todo`);
there is no actuation tool, and the LLM can only suggest — a
deterministic controller owns anything physical. Caps: 32 jobs,
500-char prompts, 800-char stored results, one job at a time.

Schedule flexibility — every hour, every day, or whatever:

| Spec | Meaning |
|---|---|
| `every 30m` / `every 1h` / `every 2d` | interval (s/m/h/d) |
| `daily 07:30` | every day at a time |
| `weekdays 07:30` | Monday–Friday |
| `weekly mon 07:30` | one weekday |
| `mon,wed,fri 07:30` | arbitrary weekday set |
| `once 2026-12-15 07:30` | one-off date/time |
| `once +2h` | one-off relative to now |

Times are in the system clock (RTC on x86, NTP-synced on Pi; the
setup timezone is recorded but not yet applied to the clock).
Without a wall clock the scheduler waits and the pane says so —
it never guesses. Missed runs while powered off coalesce into
one run at next tick, then the schedule re-anchors.

Jobs persist in `/JOBS.TXT`; every run appends to `/JOBS.LOG`
(last result also shown in the pane). The scheduler ticks from
the desktop loop and the serial/login loop, so jobs fire whether
or not Settings is open, logged in or out.

Model: `/QWEN.GGUF` + `/TOKENS.BIN` by default. If the model file
is absent the run is logged as an error — never a fabricated
answer. Point a job elsewhere with
`jobs setmodel <id> <model.gguf> <tokens.bin>`.

Serial equivalent (same backend): `jobs list`, `jobs add every 1h
:: <prompt>`, `jobs edit <id> <schedule> :: <prompt>`,
`jobs del|enable|disable|run|show <id>`, `jobs log`, `jobs help`.

## General tab

High contrast, text scale, screen reader, reader voice
(formant/Piper), locale, keyboard layout, microphone mute
and wake-word arming (Bundle 1 privacy switch — arming is
a setting only, no detector listens; see docs/BUNDLE1.md
§5) — persisted immediately via the platform settings
file. Plus honest status lines:
display mode, clock, knowledge store presence, model presence,
DHCP state.

Test: `python3 tests/settings_jobs.py` (schedule parsing,
accelerated firing, run-now/edit/delete, Settings screenshot,
persistence across reboot, platformtest regression).

## Settings system webapp (1.1 slice B)

Settings is the first real **system webapp**: a read-only,
signed, bundled page (`/APPS/settings.html` +
`settings.manifest.txt` + `settings.manifest.sig` on the
boot disk, `/APPS` being a protected system path). The
dock Settings icon and the Apps launcher open it; the
native Settings window remains for Jobs, Bluetooth,
wallpaper and face+PIN (Apps launcher: "Jobs & more", or
serial `launch settings`) until those move.

Trust model (`kernel/src/common/platform/system_webapp.rs`):

- The manifest (name/id/version/entry/caps/entry SHA-256)
  is ECDSA P-256 signed; the public key is compiled into
  the kernel, the private key stays off-device and out of
  the repo (`scripts/sign-system-webapp.py` keygen/sign/
  verify — re-sign after any edit to `settings.html`).
- Identity is never the page's say-so: permissions
  resolves `org.lenaos.settings` only when the loaded
  bytes hash to the signed manifest pin at the exact
  bundled path. A copy elsewhere or a tampered page is
  quarantined to the sideloaded tier.
- The JS bridge `lenaosSettings` (`get`/`set`/`action`,
  string values, errors throw) is injected only for that
  principal. Every call goes through the folder-model
  capability broker: reads need `settings.read`; writes
  need `settings.write`, an admin session, and user
  confirmation — a real click/key activation in the page
  within the last 10 s, so load-time or timer writes are
  refused. There is no raw-filesystem or shell intent.
- Keys are a fixed registry over the real backends:
  locale, keyboard layout, contrast theme, text scale,
  screen reader + voice, visual alerts, sticky keys,
  magnifier, slow/dwell keys, dock labels, mic mute,
  wake-word arming, online knowledge, screen-lock
  timeout, the full power policy, fonts list + rescan
  action, users list (read-only names/role/active —
  account changes stay in the native User Manager),
  backup status, power status. Unknown keys and
  out-of-bound values are refused with the reason; a set
  returns the value actually stored after normalisation.
- Serial: `syswebapp status` (bundle verification state),
  `syswebapp test` (registry/manifest selftest).

Honest limits: page labels are English (no i18n snippet —
see docs/I18N-FONTS.md); screen-lock timeout is not yet
persisted across reboots; Paint is still native, the
next system webapp candidate.

Tests: `tests/settings_webapp_qemu.py` (verified bundle,
bridge gating, activation rule, persistence host-checked,
no bridge in other apps/root copies/tampered bundle,
screenshot), host legs in `tests/slice_b_host_test.rs`.
