<!-- LENAOS-LINK: 6a1990f4-4a87-4415-ad54-00082ad5117a component=services-11-doc area=accessibility-printing-sync-power mirrored=no -->
# LenaOS 1.1 services: accessibility, IPP, sync diff, power policy

Built on what already existed (Beta 1.01 accessibility, Stage 75
IPP Print-Job + ACPI S3/S5, encrypted backup with manifest) —
this slice fills the decision/queue/protocol gaps, it does not
replace those systems.

## Accessibility (`platform/accessibility11.rs` + `accessibility.rs`)

- **Announcement queue**: polite (notifications, print/backup
  status) queues and coalesces repeats; assertive (window/menu,
  the classic `announce`) evicts stale polite items and speaks
  now; alert clears everything. Cap 16, text cap 240 chars.
  `a11y queue [clear]`, `a11y announce [polite|alert] <text>`.
  Polite items drain one per 900 ms with the reader on.
- **Contrast themes**: Normal / HighDark (yellow-on-black, the
  old boolean) / HighLight (black-on-white) / Inverted
  (white-on-black), each a full desktop palette; high-contrast
  themes clear WCAG AAA 7:1 in the host test. Settings > General
  cycles; `a11y contrast normal|high-dark|high-light|inverted`;
  persisted as `contrast_theme=` (old `contrast=on` still loads).
- **Magnification**: half steps 1.0x–4.0x (`a11y magnifier 2.5`,
  F7 and Settings cycle), fractional lens rendering, persisted
  as `magnifier_tenths=` (old integer `magnifier=` still loads).

Limits: speech is still the formant/Piper synth; the queue
orders utterances, it does not make synthesis interruptible
mid-word. Magnifier is a corner lens, not full-screen zoom.

## IPP printing (`platform/ipp.rs` + spool in `platform/mod.rs`)

- Typed attribute encode/decode incl. multi-valued attributes
  and nested collections, bounds-checked, unknown tags kept raw.
- Operations: Print-Job (job options: copies, sides, media,
  orientation, quality, colour mode, page ranges), Validate-Job,
  Get-Printer-Attributes, Get-Jobs, Cancel-Job; status-code
  names; HTTP wrapper handles Content-Length and chunked.
- Shell: `print <path> <ip> [port] [--copies N] [--sides KW]
  [--media KW] [--mono]`, `print attrs|jobs <ip>`,
  `print cancel <ip> <job-id>`, `print validate <ip> [format]`;
  spool records the printer-assigned job-id.
- Discovery/negotiation/polling (`platform/ipp_discovery.rs`,
  mirrored=no, `docs/IPP-DISCOVERY.md`): bounded mDNS/DNS-SD
  PTR query for `_ipp._tcp` + `_ipps._tcp` with fail-closed
  response parsing, TTL cache and goodbyes (`print discover`);
  strict printer-URI validation; Get-Printer-Attributes
  capability negotiation before URI prints (substitutions
  reported, requirements enforced); Get-Job-Attributes
  polling with backoff/deadline/attempt caps (`print poll`,
  `--poll`). IP layer gained multicast send (01:00:5e MAC,
  TTL 255 for the mDNS group, never ARP/tunnelled).

Limits: `_ipps` printers are discovered but IPP-over-TLS
transport is not wired yet — refused, never downgraded to
plain `ipp://`. IPv4 mDNS only, no continuous browsing, no
authentication, no driver/PPD model — document must be a
format the printer takes directly (PDF/text), which
negotiation checks first. Not yet verified against a
physical printer; QEMU user-net does not carry LAN
multicast, so discovery there correctly finds nothing.

## File sync / backup diff (`platform/sync_manifest.rs` + `backup.rs`)

- Parses/serialises the existing manifest format
  (`category|path|size|sha256`); malformed lines are errors,
  never silent skips.
- `backup diff [--save]`: added/changed/deleted/renamed-by-hash/
  unchanged vs the saved manifest at `/SYNC/MANIFEST.TXT`, with
  transfer-byte totals. `backup manifest [--save]` lists it.
- `backup sync-plan <remote-manifest>`: three-way
  (base/local/remote) upload/download/delete/conflict plan;
  conflicts are never auto-resolved. Settings > Backup shows
  the last computed diff summary (cached; hashing is not done
  per frame).

Limits: plan/diff only — applying transfers belongs to the
transport (Drive mirror, SMB, USB). Identity is size+SHA-256;
there is no block-level delta transfer.

## Power management (`platform/power_policy.rs` + `platform/mod.rs`)

- Idle timeouts dim → display-off → sleep, separate AC/battery
  profiles, 0 = never, normalised so stages cannot invert.
  Defaults: AC dim 5m/off 10m/sleep never; battery dim 2m/
  off 5m/sleep 15m advisory.
- Battery low (20%) / critical (7%) warnings, edge-triggered
  with +3% recovery hysteresis; critical action warn|sleep|
  shutdown. Inhibit (manual, plus RAII guards around printing
  and backup diff) holds idle sleep but not battery warnings.
- `power policy`, `power set dim|off|sleep <sec> [ac|battery]`,
  `power set low|critical <pct>`, `power set critical-action …`,
  `power set auto-sleep on|off`, `power battery <pct> [ac]`,
  `power inhibit on|off`, `power test`. Persisted in
  `settings.cfg` (`power_*=`). Settings > Advanced shows state.
- Dim/display-off are framebuffer overlays; mouse/key activity
  wakes. Sleep-due announces; S3 itself runs through the shell
  path (`power suspend`) because resume re-init is main-loop
  work. Auto-sleep is opt-in, default off.

Limits: no ACPI battery driver (AML `_BST` not evaluated), so
battery % is an input (`power battery`) until a gauge slice
lands; on mains-only machines battery legs never fire. No
DPMS/backlight control — the panel stays powered under the
blank overlay.

## Tests

- Host: `rustc -O --edition 2021 tests/services11_host_test.rs`
  (288 checks: queue caps/coalescing, theme contrast ratios,
  magnifier parsing/bounds, IPP fixtures incl. collections and
  chunked HTTP, mDNS discovery/URI/negotiation/polling
  boundaries + seeded-random malformed-input fuzz, manifest
  diff/rename/three-way conflicts, power thresholds either
  side of every limit).
- In-guest: the same module selftests run under `platformtest`
  and `a11y test` / `power test`.
- Slice D (22 Dec 2026, `docs/PENTEST-1.1.md`) hardened
  these surfaces: announcement kind/text sanitising and
  caps, braille letter sign, IPP chunked-response overflow
  fix + value cap + Create-Job/Send-Document builders.
