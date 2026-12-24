<!-- LENAOS-LINK: 0eb91c42-bf25-4958-8c19-9cea623f9148 component=wireless-11-doc area=wireless mirrored=no -->
# Wireless 1.1: Atheros AR9271 Wi-Fi + Bluetooth framing

Landed 22 Dec 2026 on branch `1.1` (Jeff authorised the 1.1
suggestions that day). This supersedes the "ath9k Wi-Fi:
assessed, gated, no code" section of `docs/STAGE76-USB.md`
for the protocol layer only — the hardware gate in that
document still stands in full.

## The honest headline

**No radio has been touched.** The AR9271 dongle is in
transit, QEMU has no Atheros or Bluetooth-dongle model in
this VM, and nothing in this slice sends a byte to a
device. What exists is the protocol/codec layer, verified
on the host against hand-built frames and packets:

- `tests/wireless_host_test.rs` — 474 checks: boundary
  cases (limit-1/limit/limit+1), roundtrips, known answers
  (CRC-32 check value, SBC 119-byte joint-stereo frame),
  and 20,000 seeded random inputs through every parser
  proving refusal instead of panic. 802.11 and Bluetooth
  input is untrusted by definition; every length is
  checked before it is believed.

Run it with:

```bash
rustc -O --edition 2021 tests/wireless_host_test.rs -o /tmp/wireless_host_test
/tmp/wireless_host_test
```

## What was added

### `kernel/src/common/net/drivers/ieee80211.rs`

The SoftMAC frame layer any 802.11 radio needs:

- Frame-control parse/encode (all types/subtypes/flags),
  header shapes for management, data (incl. WDS addr4,
  QoS, QoS+HT), and control (ACK/CTS/RTS/…).
- FCS (CRC-32) verification when the caller says one is
  present.
- Management fixed fields: beacon/probe-response,
  assoc/reassoc request+response, auth, deauth/disassoc,
  action.
- Tagged information elements with truncation handling;
  SSID (≤32, octet string), DS channel, supported rates,
  and full RSN parsing (group/pairwise ciphers, AKMs —
  `supports_psk_ccmp()`, `supports_sae()`).
- LLC/SNAP data encapsulation parsing (EAPOL ethertype
  detection for the future WPA supplicant).
- Builders: probe request (wildcard/directed), open-system
  auth, association request with WPA2-PSK/CCMP RSN element,
  deauth, ToDS data frame with SNAP header.
- Channel ↔ frequency for 2.4 GHz and common 5 GHz.

Not here (at that slice): MLME state machine, scan cache,
rate control, A-MPDU aggregation, WPA supplicant, CCMP
decryption. Scan cache/join policy/EAPOL parsing landed
in slice D and the association MLME in slice A (below);
rate control, aggregation and supplicant crypto still sit
above this layer and are only meaningful against a live
radio.

### `kernel/src/common/net/drivers/ar9271.rs`

AR9271/AR7010 (ath9k_htc) identification, probe scaffold,
and firmware-load protocol structures:

- USB ID table with only verified IDs (Linux Wireless
  ath9k_htc device documentation, checked 22 Dec 2026):
  `0cf3:9271` and `0cf3:1006` (AR9271), `0846:9030`
  Netgear WNA1100, `07d1:3a10` D-Link DWA-126,
  `13d3:3327`, `0cf3:7010` / `0cf3:7015` / `0846:9018`
  (AR7010+AR928x), and `0cf3:20ff` (pre-modeswitch).
  Near-miss IDs are **not** claimed: TL-WN722N v2/v3 units
  are Realtek silicon (`2357:010c`) in the same shell.
- Checked USB device/config descriptor parsing: endpoint
  inventory (bulk in/out, interrupt), max-power, with
  zero-length and overrun descriptors refused.
- Firmware image sanity checks (size bounds, blank-image
  refusal) and a deterministic chunk plan with USB setup
  packets. Firmware names: `htc_9271.fw` / `htc_7010.fw`,
  open builds `ath9k_htc/htc_9271-1.4.0.fw` etc. The
  firmware image itself is **not** in the tree — separate
  artefact, own licence, load from boot disk at bring-up.
- HTC framing: frame header encode/decode with aggregation
  (consumed count), target-ready parsing, connect-service
  encode/response parse, setup-complete, and credit
  flow-control accounting (a loaded AR9271 typically
  reports 33 credits).
- A pure probe state machine (identified → modeswitch →
  firmware checked → downloading → awaiting HTC ready →
  connecting services → ready / failed) with invalid
  transitions refused. The future transport code executes
  each state's side effect and feeds outcomes back.

**UNVERIFIED constants** (gathered in one place in the
file, suffixed `_UNVERIFIED`): firmware-download vendor
request numbers, load base address, chunk size, USB
stream-mode tag, HTC service IDs and control-message
layouts. These are from memory of the ath9k_htc design,
not a datasheet in hand. Nothing sends them anywhere yet,
so the risk today is a wrong checklist item, not a wedged
dongle. Each must be confirmed against the
open-ath9k-htc-firmware source or a USB capture of a Linux
host loading the same dongle **before** the first real
download attempt.

### `kernel/src/common/platform/bt_wire.rs`

Bluetooth framing that was missing around the existing
stack (`platform/bluetooth.rs` already had HCI event
semantics, pairing, L2CAP signalling, SDP, AVDTP, AVRCP
and A2DP media *send*; `platform/sbc.rs` the SBC encoder;
none of that is duplicated):

- H4 packet framing for all four types (command, ACL,
  SCO, event) as one checked layer; trailing bytes refused
  as a smuggled second packet.
- ACL → L2CAP fragment reassembly (PB flags), with orphan
  continuation, wrong-handle, oversize and
  length-disagreement refusal, and restart-after-loss.
- HIDP (Bluetooth HID profile — entirely absent before):
  transaction headers, handshake/control codes, keyboard
  and mouse report parsing with/without report-ID byte,
  phantom-state detection, press/release diffing, and
  conversion to the 8-byte boot report the existing USB
  HID parser consumes, so a Bluetooth keyboard reaches the
  same layout/IME input path as a USB one.
- A2DP media *receive* framing: RTP header parse (CSRC,
  extension, padding honoured), SBC payload header
  (fragmentation bits, declared frame count), and
  splitting/validating SBC frames in **all** channel modes
  — joint stereo and dual channel included, which the
  encoder never emits but a receiver must parse — plus
  sequence-gap accounting.

All three modules are `core`-only (no alloc, fixed
buffers), carry LENAOS-LINK GUIDs, and expose a pure
`selftest() -> (pass, fail)` for a future shell command.
Wiring is two `pub mod` lines in `net/drivers/mod.rs` and
one in `platform/mod.rs`; no shell command was added (the
1.1 slices are landing in parallel and `main.rs` is a
merge-conflict magnet — hook the selftests up when the
slices are integrated).

## Proof status

No Rattle component was touched and no proof was re-run:
these are new LenaOS-side files with no Rattle counterpart
yet, so the 124/124 proof census is unchanged and says
nothing about this code. The modules are shaped for a
future Rattle translation (pure functions, fixed buffers,
total parsers), but until that happens the evidence for
this slice is the host test above, not a proof.

## Next steps when the dongle arrives

In order, each logged, none skipped:

1. Plug it into a Linux host first: `lsusb` (confirm the
   VID:PID is in the table — add a row with that evidence
   if it is a new vendor variant), and capture the
   firmware download (usbmon/Wireshark) to verify every
   `_UNVERIFIED` constant against reality.
2. Obtain the open firmware (`htc_9271-1.4.0.fw` from
   open-ath9k-htc-firmware) and place it on the boot disk;
   record its size and checksum in the bring-up log.
3. Wire the probe state machine to the xHCI bulk/control
   transport: claim the device on enumeration by ID table,
   parse its real descriptors, download firmware chunk by
   chunk, wait for HTC ready (expect ~33 credits).
4. Connect WMI control + data services, issue a WMI echo /
   firmware-version query — first proof the target is
   alive and speaking the protocol we think it is.
5. Scan-only receive: beacons/probe responses through
   `ieee80211::parse_frame`, list SSIDs/channels/RSN.
   Only then auth → assoc → EAPOL/WPA2-PSK → DHCP → ping.
6. Bluetooth in parallel, same discipline: physical USB
   dongle, `usb bt` reset + BD_ADDR first, then HIDP
   keyboard against a real keyboard, A2DP receive against
   a real source.

Until step 5 produces a beacon list from real air,
"Wi-Fi works" is not a sayable sentence, and this
document will say so until it is.

Slice D (22 Dec 2026, `docs/PENTEST-1.1.md`) added the
host-side decision layer above these frames: BSS scan
cache with anti-downgrade join policy and EAPOL-Key
parsing in `ieee80211.rs`, Bluetooth SSP pairing policy
in `bt_wire.rs` (HID pairing now requires MITM and fails
closed until a confirmation UI exists), and wired the
wireless selftests into `platformtest`.

## Slice A (23 Dec 2026): pairing prompt + association MLME

Jeff approved anything LenaOS coding without a real-world
dependency that evening; this slice is the two host/QEMU
pieces the documents above left open. Everything is
`mirrored=no` (new GUIDs in the three modules); the Rattle
proof census is unchanged and says nothing about this code.
No radio, dongle or AP was touched: QEMU here has no
Bluetooth or Atheros model, so the evidence is host tests
plus in-guest selftests (`bluetooth test`, `platformtest`
via the module selftests), not interoperability.

### Bluetooth pairing prompt UI logic

`bt_wire::PairingPrompt` is the pure prompt state machine;
`bluetooth.rs` wires it to HCI events and renders it in
the Settings Bluetooth status line / serial:

- HID numeric comparison now prompts instead of failing
  closed: the six digits and device name/address are
  shown, no HCI reply is sent until the user runs
  `bluetooth pair-confirm` / `pair-reject` (serial today;
  the same `pairing_user_*` calls are what Settings
  buttons would invoke — desktop button wiring was out of
  this slice's candidate files), or the 25 s prompt
  expires into an HCI negative reply.
- Passkey entry prompts likewise
  (`bluetooth pair-passkey:NNNNNN`, exactly six digits).
- One prompt at a time (a second device is refused Busy,
  never queued), generation ids so a stale click cannot
  confirm a later prompt, duplicate requests re-show the
  same prompt without extending its deadline, and three
  rejections/timeouts from one address cool it down for
  60 s.
- HID numeric comparison still requires evidence of a
  MITM model: the peer's IO Capability Response is now
  recorded, and unknown/NoInputNoOutput HID remotes are
  refused rather than prompted (a confirmation request
  alone proves nothing — Just Works generates one too).
  Unsolicited requests are refused as before; initiated
  audio Just Works / PIN 0000 behaviour is unchanged.
- `connect` does not block on the prompt (the user cannot
  answer while it blocks the main loop): it returns
  "pairing prompt pending" with ACL and prompt intact,
  `pair-confirm`/`pair-passkey` pump the completion
  events, and connecting again settles on the paired
  handle. Prompt expiry is ticked from pump/snapshot so
  it does not depend on which screen the user is looking
  at.

Still gated: a physical dongle + keyboard to prove the
dialogue over the air, Settings buttons for
confirm/reject/passkey, legacy-PIN entry prompt (speakers
still use 0000), and persistent link-key storage.

### Atheros Wi-Fi association state machine

`ieee80211::Association` is the station MLME above the
frame layer; `ar9271::assoc_plan` / `mgmt_tx_allowed`
are the Atheros preflight in front of it:

- Start pins one scan-cache BSS (BSSID/SSID/channel/
  security) after shared validation
  (`validate_assoc_target`): stale entries, open twins of
  saved networks, PSK/open mismatches, SAE and legacy
  security are refused at start; a second start while
  active is Busy, so the target cannot be swapped
  mid-join. The AR9271 plan additionally requires probe
  Ready and a claimed channel (2.4 GHz 1–13 only; 5 GHz
  is not claimed for AR7010 until the paired AR928x is
  identified on hardware) and gates each management
  frame on HTC credits.
- Auth → assoc with bounded retries/backoff (3 attempts),
  AP-busy (status 17) retry, AID bounds (1–2007), and
  only frames from the pinned BSSID addressed to us move
  the machine. A beacon from the target that stops
  advertising the pinned security fails the join
  (continuous anti-downgrade); deauth/disassoc fails it
  with no automatic reconnect loop.
- WPA2-PSK: association is not connection. EAPOL message
  1 (key-length/ANonce/key-data checked, retransmissions
  bounded) → message 2 action; message 3 (replay must
  strictly increase) → `VerifyEapol3`, and only the
  supplicant's MIC verdict (`eapol3_verified`) installs
  the key and connects. A retransmitted message 3 after
  connection re-sends message 4 without key reinstall
  (KRACK shape). This module holds no PMK/PTK and does
  no crypto.
- Sequence numbers are owned by the machine (wrap
  4095→0); disconnect deauths and returns to Idle;
  optional beacon-loss timeout for callers that stay
  on-channel.

Still gated: the dongle itself (firmware download, WMI
layouts still UNVERIFIED, scan receive), the WPA
supplicant crypto (PBKDF2/PTK/MIC/CCMP), SAE, roaming/
rekey, DHCP on top, and any sentence of the form
"Wi-Fi works".

### Evidence

- `tests/wireless_host_test.rs`: 32,375 checks PASS
  (overflow-checks on), up from 474: limit-1/limit/limit+1
  bounds for prompt value/digits/deadline/cooldown/name,
  SSID/channel/staleness/AID/key-length/replay/credit
  bounds, full prompt and association walks, and 20,000
  seeded random prompt operations + 20,000 seeded random
  association frames/events (invariant: a WPA2 join never
  reaches Connected without a MIC verdict).
- `tests/pentest11_host_test.rs`: 40,164 checks PASS
  (unchanged — slice-D policy legs still hold).
- `cargo check -p kernel --target x86_64-unknown-none`
  passes (full codegen build was OOM-killed under
  parallel slice load in this VM, with no compile
  errors; re-run it on a quiet machine). In-guest
  `bluetooth test`
  gained HID prompt legs (no reply before the user
  decides, confirm/reject/passkey replies, unsolicited
  refusal) and the module selftests gained prompt /
  association / plan walks for `platformtest`. QEMU was
  not run in this VM (no `qemu-system-x86_64` binary);
  run `bluetooth test` + `platformtest` where QEMU
  exists before physical testing.
