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

Not here: MLME state machine, scan cache, rate control,
A-MPDU aggregation, WPA supplicant, CCMP decryption.
Those sit above this layer and are only meaningful
against a live radio.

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
