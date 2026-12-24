<!-- LENAOS-LINK: ad7a2d48-acd1-497d-8db2-54164d4ae1c5 component=ipp-discovery-doc area=printing mirrored=no -->
# IPP discovery, negotiation and job polling

LenaOS-only (`mirrored=no`; the Rattle proof census is
unchanged). Pure logic in
`kernel/src/common/platform/ipp_discovery.rs`, socket/shell
glue in `platform/mod.rs` and `main.rs`, multicast send in
`kernel/src/common/net/ip.rs`. Host-tested in
`tests/services11_host_test.rs`.

Before this slice, printing needed a typed printer IP and
assumed `/ipp/print`, `text/plain` or `application/pdf`,
and printer defaults for everything else. The IPP client
core (`ipp.rs`) already spoke the operations; what was
missing was finding printers, trusting what they advertise
only as far as it validates, checking a job against what a
printer says it can do, and watching a job to completion.

## Discovery (mDNS/DNS-SD, RFC 6762/6763)

`print discover [timeout-ms]` (default 3000, clamped
250–5000) sends a PTR query for `_ipp._tcp.local` and
`_ipps._tcp.local` to 224.0.0.251:5353, twice, with the
unicast-response (QU) bit set. It listens on both the
ephemeral source port (unicast replies) and 5353
(multicast replies) for the window, then closes both
sockets — there is no continuous browsing daemon.

Responses are accepted only from source port 5353 and
parsed fail-closed:

- Packet cap 4096 bytes, 128 records, 16 questions; QR set,
  opcode 0, rcode 0, or the whole packet is refused.
- Name compression pointers must go strictly backwards,
  max 16 jumps, labels ≤ 63 bytes, names ≤ 255, reserved
  label types refused, control characters refused.
- PTR names the instance; SRV (lowest priority, then
  highest weight), TXT and A/AAAA for the SRV target
  complete it. TXT is required (IPP Everywhere puts `rp`
  and `pdl` there); a PTR without SRV/TXT is *incomplete*
  and gets one follow-up SRV+TXT query (cap 8 per window).
- TXT: ≤ 32 entries, keys ≤ 32 printable ASCII, first
  duplicate wins, bare key = boolean true. `rp` is
  validated as a resource path — a hostile `rp`
  (`../../admin`, encoded separators) refuses the printer
  outright rather than falling back to a default queue.
  `pdl` formats are syntax-checked and capped at 16; `ty`
  is sanitised and capped at 128 chars.
- A records that cannot be a printer endpoint
  (unspecified/multicast/broadcast) are ignored; the URI
  then uses the SRV hostname and says it may not resolve.
- The cache holds ≤ 16 printers keyed by (instance,
  service), expires at the minimum record TTL (capped at
  2 hours), and honours TTL-0 goodbyes. The same physical
  printer advertising both `_ipp` and `_ipps` appears
  twice, plain first.

The IP layer learned multicast send for this: group
addresses map to 01:00:5e + low 23 bits, are never
ARP-resolved and never sent through the WireGuard tunnel,
and carry TTL 255 for 224.0.0.251 (RFC 6762 on-link
check) or 1 for any other group.

## Printer URI validation

Every URI — typed or discovered — goes through
`PrinterUri::parse` before it can reach an IPP attribute,
an HTTP request line or a Host header:

- Scheme `ipp`/`ipps` only; no userinfo, fragment or
  query; no controls, spaces or backslashes anywhere.
- Host: strict IPv4 (no leading zeros, no
  unspecified/multicast/broadcast, all-numeric non-IPv4
  refused rather than reinterpreted), LDH hostname labels
  (underscore allowed, not at the edges), or bracketed
  IPv6 (syntactically validated; transport is IPv4-only
  today and says so).
- Port 1–65535, no leading zeros, default 631.
- Path: empty means `/ipp/print`; dot-segments, empty
  segments and percent-encoded separators/controls/dots
  are refused, never normalised. Length caps: URI 1024,
  path 512.

`ipps://` URIs validate and list, but printing to one is
refused with a plain message: IPP-over-TLS transport is
not wired yet, and silently downgrading to plain HTTP
would be a security lie.

## Capability negotiation

Printing to a URI (`print <path> ipp://…`) first runs
Get-Printer-Attributes and negotiates
(`ipp_discovery::negotiate`):

- Refused outright: printer not accepting jobs, printer
  stopped (with `printer-state-reasons`), no Print-Job in
  `operations-supported`, no common IPP version, no common
  document format, or an unsupported *requirement*
  (`--duplex`, colour/media requirements in the API).
- Substituted with a printed note: copies clamped to
  `copies-supported`, unsupported sides/media/orientation/
  quality dropped to printer defaults, colour falling back
  to monochrome on a mono printer, busy printer (job will
  queue), IPP 2.x-only printer (we send 1.1), unreported
  formats (we try the document's format).
- Missing capability attributes mean "printer did not
  say" and never block; only a reported "no" does.

The legacy typed-IP path (`print <path> <ip>`) is
unchanged and does not negotiate.

## Job polling

`print poll <ip|uri> <job-id> [timeout-s]`, or `--poll`
after a print, runs Get-Job-Attributes through a bounded
state machine (`JobPoller`): first poll immediate, backoff
doubling from 1 s to a 15 s cap, ≤ 240 attempts, deadline
clamped to 1–600 s (shell default 120 s). Terminal states
(completed/canceled/aborted) are sticky. Three consecutive
transport/IPP errors fail polling; a job the printer no
longer knows (`client-error-not-found`/`-gone`) is a
polling failure, never a guessed completion — a purged job
is not proof it printed. Wrong-job-id and missing
`job-state` answers count as errors. `job-impressions-
completed` is reported monotonically. The spool entry
tracks the polled state.

## Shell surface

```
print discover [timeout-ms]
print <path> <ip> [port] [--copies N] [--sides KW] [--media KW] [--mono] [--poll]
print <path> <ipp://uri> [flags] [--format MIME] [--duplex] [--poll]
print attrs|jobs <ip|uri> [port]
print cancel <ip|uri> <job-id> [port]
print validate <ip|uri> [format]
print poll <ip|uri> <job-id> [timeout-s]
spool
```

## Limits, honestly

- No IPP-over-TLS transport yet: `_ipps` printers are
  discovered, listed and refused at print time.
- IPv4 mDNS only. AAAA records are recorded, not used;
  no unicast DNS-SD, no wide-area discovery, no
  continuous browsing, no service registration (LenaOS
  does not advertise itself as a printer).
- Discovery needs a LAN that carries multicast and a NIC
  receive path that delivers it (or unicast QU replies).
  QEMU user-net does not carry LAN multicast, so
  `print discover` there correctly finds nothing; the
  protocol logic is host-tested with wire fixtures and
  seeded-random mutation fuzz, and a physical printer on
  a real LAN is still the untested step.
- No authentication, no driver/PPD model: the document
  must be a format the printer takes directly, which
  negotiation now checks before sending.

## Tests

`rustc -O --edition 2021 tests/services11_host_test.rs`
then run it: discovery fixtures with compression pointers,
`_ipps` labelling, incomplete/goodbye/cache-cap/TTL
boundaries (limit−1/limit/limit+1), malformed packets
(self/forward pointers, reserved labels, absurd counts,
hostile `rp`, port 0, multicast A), TXT boundaries, URI
valid/invalid tables and length boundaries, negotiation
refusals/substitutions, polling backoff/deadline/attempt
cap/error budget/sticky terminals, and 2000 seeded-random
iterations of random packets, mutated fixtures, random
URIs and random TXT (parsers never panic; accepted URIs
round-trip through canonical form). The same module
selftest runs in-guest under `platformtest`.
