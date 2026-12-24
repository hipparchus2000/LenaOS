<!-- LENAOS-LINK: 21edd640-498c-5101-8467-4190ec1e0145 component=entropy-router area=entropy-router mirrored=no -->
# Entropy router — ask a datacentre when local AI is guessing (1.1 test feature)

Jeff, 23 Dec 2026: "just add it to 1.1"; corrected
13:55 the same day, not master, 1.1. All new components
are `mirrored=no` (1.1-only, unproved; the 124/124 claim
does not cover them). Merged into master 23 Dec 2026; all development now on master, release/1.02 preserved separately.

## What it is

Local inference first, local RAG first — always. When the
local answer looks like guessing **and/or** the local
retrieval is weak, the router may ask a datacentre **you**
configured, instead of presenting a guess or a bare
"I don't know". It is a test feature for calibrating that
decision, not a cloud product: no LenaOS server, no
bundled endpoint, no bundled key.

Signals combined into one uncertainty score (0–1000,
escalate at ≥350, subject to every gate below):

- Generation (60%): mean token entropy ≥1.0 nats (the
  existing local-lookup threshold), mean top1−top2 margin
  ≤0.15, mean top-token confidence ≤0.55. Non-finite
  entropy fails closed as maximally uncertain.
- RAG (40%): documents missing, relative top1−top2 score
  gap ≤0.08, query coverage ≤0.5, citation support ≤0.5,
  documents stale. Coverage and runner-up gap are now
  measured in `knowledge.rs`; citation support is 1.0 when
  a passage exists (the grounded answer will cite it) else
  0; staleness is always false in v1 because the store
  carries no document dates — unknown, not invented.
- Query-type weighting: factual/coding/math escalate
  readily, creative/chat less. `ai ask` is factual in v1.

Where it sits: the `ai ask` plain-answer decision point,
after the local lookup, before grounded regeneration /
don't-know. A weak passage can therefore escalate instead
of grounding; a confident answer with strong RAG never
does. Tool calls are never routed. **LenaAI apps are not
wired to the router in v1** — `LenaAI.chat` keeps its
"nothing leaves the machine" contract, and the
`ai.escalate` capability is pre-granted to nobody.

## Guardrails

- **Disabled by default.** No escalation without all
  three: explicit toggle on, user-entered URL,
  user-entered API key. `ai router on` refuses to arm a
  half-configured router.
- **API key is RAM-only** (the Drive pre-unlock pattern):
  never written to `/settings.cfg`, never logged, status
  and `Debug` show presence only, payload never contains
  it. Toggle/URL/privacy/mode/budget/max persist in
  `/settings.cfg` (a secret-protected path); after a
  reboot escalation is impossible until the key is
  re-entered. That is deliberate for a test feature.
- **Ask-first by default.** Privacy modes: `local-only`
  (never), `ask` (default; explicit y/yes per escalation
  on the console, timeout denies), `redacted` (crudely
  scrubbed payload, no ask), `auto` (as-is, no ask). Only
  you can pick `redacted`/`auto`. Unattended callers
  (Jobs, programmatic ask) can never satisfy `ask`, so
  they never escalate in the default mode.
- **Caps.** Estimated-cost budget (default 10p, ceiling
  100p, flat 0.2p estimate per escalation — an estimate
  for accounting, not a price) and escalation count
  (default 20, ceiling 1000). Both fail closed to local.
  Counters move only on a successful datacentre answer;
  `ai router reset` zeroes them.
- **URL rules.** https anywhere; http only for localhost
  (local mock server); `mock://datacentre` is the built-in
  no-network test endpoint. No userinfo, no
  whitespace/controls, no fragment, port must be a real
  TCP port, host labels must be well-formed (scheme and
  the localhost name are case-insensitive). Logs show
  host only, never path.
- **Offline fallback.** Unreachable / HTTP error / empty
  reply = the existing local flow (grounded answer or
  honest don't-know) with `local-fallback` provenance.
  Never a fabricated datacentre answer.
- **Provenance.** Every `ai ask` outcome prints
  `provenance local|datacentre|local-fallback`; the
  router log line carries uncertainty, reasons, counters
  and host — never prompt, context, answer or key.
- **Viewable discussion, no JSON shown.** The user can
  view the local/remote discussion as plain dialogue:
  User, Local model, Local documents, Router and Remote
  model turns, with uncertainty/RAG reasons, consent,
  budget/caps, host and provenance in plain language.
  In ask mode the discussion is shown before consent,
  with "Nothing has been sent yet." After an escalation
  or fallback it is printed, and the last discussion is
  kept in RAM only for `ai router discussion`
  (`ai router discussion clear` forgets it; switching
  off or clearing the key also clears it). Endpoint JSON
  remains internal transport only: requests are built
  internally, replies are parsed to text, errors are
  rendered plainly, and raw payloads/replies/errors are
  never printed. The API key and URL path/query are
  never shown; redacted mode shows the redacted text.

## How to enable (serial console)

```text
ai router status
ai router url https://your-endpoint.example/v1/chat
ai router key <your-api-key>
ai router on
ai router status        # key shows "(set, redacted)"
ai router discussion    # last plain local/remote discussion
```

Enter the key somewhere private: the router never echoes
or logs it, but your terminal itself may echo typed input.
Optional: `ai router privacy ask|redacted|auto|local-only`,
`ai router mode whole|continuation|verifier`,
`ai router budget <pence>`, `ai router max <n>`,
`ai router off`, `ai router key clear`, `ai router reset`.

Mock test with no network and no real key:

```text
ai router url mock://datacentre
ai router key mock-key
ai router on
ai ask /QWEN.GGUF /TOKENS.BIN <a question local RAG cannot answer>
# plain discussion + consent prompt (ask mode), then a
# clearly-labelled mock answer and the full discussion;
# provenance datacentre in the done line
ai router discussion
ai router off
```

## Endpoint contract

Internal transport only — this JSON is never shown to
the user. `POST <your URL>`, `Authorization: Bearer
<key>`, `Content-Type: application/json`, no cookies:

```json
{"mode":"whole","prompt":"...","rag_context":"..."}
{"mode":"continuation","prompt":"...","rag_context":"...","local_draft":"..."}
{"mode":"verifier","prompt":"...","rag_context":"...","local_answer":"..."}
```

Reply: OpenAI-style `choices[0].message.content` (string
or first text part of a content array), or a plain
`{"answer":"..."}` (also `text`/`response`). An error
body (`{"error":...}` with no choices) is never mined
for an answer, and only the first 64 KiB of a reply is
scanned. Prompt/context/draft are char-capped
(4000/1200/2000); the reply is capped at 2000 chars and
terminal control characters are stripped before display,
so a reply cannot drive the serial console. In
`redacted` mode, email-like tokens, long digit runs,
spaced UK phone numbers (07123 456789) and joined or
spaced UK postcodes (SY231BH / SY23 1BH) are scrubbed
first — prototype-grade redaction, not a privacy
guarantee (names are not caught).

## Honest limits

- No real-datacentre evidence yet: tests use the mock
  endpoint/transport only, no external calls in tests or
  by default. First real run is Jeff's, with his URL/key.
- Confidence is mean top-token probability, not calibrated;
  thresholds are prototype starting points to tune from
  `ai ask` entropy logs, per model.
- Cost is a flat estimate; the router cannot know your
  endpoint's pricing. The budget cap bounds the estimate,
  not a bill.
- No Settings-webapp field in v1: that page is
  signed-bundle verified and cannot be re-signed
  on-device. Serial `ai router` is the surface, like
  `drive setup`.
- One escalation decision per `ai ask` turn; the grounded
  regeneration is not re-routed. LenaAI/Jobs escalation
  and per-app grants are future work behind `ai.escalate`.

## Tests

- `tests/entropy_router_host_test.rs` — standalone host
  test of the pure policy: disabled/no-URL/no-key/no-toggle
  gates, ask gate, budget/rate boundaries
  (limit−1/limit/limit+1), threshold boundaries per signal,
  weak-RAG and high-entropy escalation, confident-local,
  key redaction, offline/empty fallback, URL/key rules,
  payload modes + redaction, response parsing, seeded
  random vs an independent scoring model, readable
  discussion with no JSON braces/payload keys/key,
  consent preview, redacted discussion, offline plain
  discussion.
- `tests/entropy_router_calibration_host_test.rs` —
  threshold sweeps (synthetic basis, or logged-signals
  CSV), cost/quality/escalation trade-off, readable
  discussion check. See calibration section below.
- `ai router test` — in-guest policy legs (mock only).
- `ai asktoy` gains an `entropy-router-mock` leg: scripted
  high-entropy generation, no local source, mock router
  with consent → datacentre provenance, readable
  discussion printed/recorded, no JSON/key in it.
- `tests/entropy_router_shim_host.py` — shim contract
  against an in-process mock upstream: modes, auth,
  malformed-payload 400s, upstream bad-shape 502s,
  signal bounds, non-localhost upstream/bind refused.
- `tests/entropy_router_qemu.py` — guest: status shows
  disabled + no key, selftest passes, mock configure +
  enable, key absent from serial output, asktoy router
  leg + plain discussion, `ai router discussion` shows
  it with no JSON/key, disable again.
- Permissions selftest: `ai.escalate` dangerous,
  pre-granted to nobody.

1.1 is unproved; re-proof is not in the pipeline
(Jeff, 23 Dec 2026) — do not queue it.

## Threshold calibration (23 Dec 2026)

`tests/entropy_router_calibration_host_test.rs` sweeps the
combined score threshold and each per-signal threshold
against the real policy code, reporting escalation rate,
wrong-answer catch rate, false-escalation rate, final
accuracy (upper bound: escalated wrong assumed fixed by
the remote model) and estimated cost at the flat
0.2p/escalation. With no argument the basis is synthetic
seeded cases (4,000; 64.5% local-correct) — shape of the
trade-off only, not real-model evidence. Feed logged
`ai ask` signals as CSV (format in the file header) to
calibrate for a real model.

Synthetic headline: shipped threshold 350 escalates
36.3%, catches 91.5% of wrong local answers, falsely
escalates 5.9% of correct ones, estimated 72.6p/1000
queries. The score is coarse (binary signals), so
neighbouring thresholds move in steps: 300 catches
93.7% at 39.0% escalation; 400 catches 88.3% at 34.4%.
350 sits near that knee on synthetic data — a reason to
keep it as the starting point, not proof it is right for
the on-device model. Per-signal, entropy and margin move
the trade-off most; RAG gap barely moves it.

## Second LLM as stand-in datacentre (23 Dec 2026)

`scripts/entropy-router-llama-shim.py` translates the
router contract to llama.cpp's `/v1/chat/completions` on
localhost, test keys only, so a second local LLM can play
the datacentre with no external call and no real key.
The shim refuses a non-localhost upstream as well as a
non-localhost bind (it receives the prompt), validates
the payload contract strictly (400, never coercion), and
answers 502 rather than an empty 200 when the upstream
returns no text.
First run: llama.cpp b13105 + SmolLM2-135M-Instruct
Q8_0 (145 MB, Apache-2.0 base model) on 127.0.0.1.
It answered a known factual question correctly with
high confidence, and — the useful warning — invented a
confident answer to a nonsense question and agreed with
a wrong local sum in verifier mode, also confidently.
Remote confidence/entropy from a small model is not
evidence of correctness; the router's decision stays
based on local signals, and a real datacentre's quality
is still unmeasured. The shim reports remote
confidence/margin/top-k-truncated entropy from logprobs
as diagnostics; RAG signals there are unavailable and
labelled so. Stop the test processes when done; nothing
persists and the router stays disabled by default.
