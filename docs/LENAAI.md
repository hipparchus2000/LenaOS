<!-- LENAOS-LINK: 9805a85e-b9ac-585d-a467-a4b3573a2878 component=lenaai-bridge area=lenaai mirrored=no -->
# LenaAI — one-line local AI for Lena apps (1.1)

Jeff sequence 23 Dec 2026 (piranha done, LenaAI next,
Composer after), from `lenaai-js-bridge-spec.md`. All new
components are `mirrored=no` (1.1-only, unproved; the
124/124 claim does not cover them). Merged into master 23 Dec 2026; all development now on master, release/1.02 preserved separately.

## The API (v1, deliberately tiny)

```js
LenaAI.available()
// -> {ok:true, model:"/QWEN.GGUF"}
// -> {ok:false, reason:"no-model"}        (or "not-permitted")

const reply = await LenaAI.chat("Summarise this in two sentences: " + text);
const reply2 = await LenaAI.chat(prompt, {maxChars: 800, system: "Answer briefly."});
```

String in, string out. No model bundled in the app, nothing
leaves the machine, works airgapped. `chat` always returns a
Promise; failures reject with a plain reason string, so
`catch (e) { if (e === "no-model") ... }` works. Reasons:
`no-model`, `busy`, `too-long`, `not-permitted`, `cancelled`
(reserved — v1 is synchronous, nothing to cancel yet), plus
honest extensions `rate-limited`, `bad-request` (non-string
prompt, bad options), `empty-result` (model produced no
text — never resolved as a fake empty answer) and
`inference-failed`. Never a fabricated answer: absent
model/table is `no-model`, exactly as Jobs log an error.

Options are a plain object with data properties:
`maxChars` (number ≥ 1, clamped to the 2,000 cap) and
`system` (string ≤ 500 chars; blank = default). Unknown
keys are ignored. Streaming, model choice and tool calls
are not v1.

## Guardrails

- **Capability permission per app** (`ai.local`, manifests
  declare `ai`): through the existing broker. First-party
  Writer and Spreadsheet are pre-granted by declaration —
  they are the proof apps (summarise selection, explain
  formula). No other first-party app is granted. Store apps
  must declare `ai` and be granted by the user just in time
  (prompt modal / Settings / `permissions` serial; grant
  modes once/while/always/deny, revocable). An ungranted
  store call queues the prompt and rejects `not-permitted`;
  the app retries after the user decides. Web and
  sideloaded pages never get it in v1 — no prompt, always
  `not-permitted` — so a web page cannot burn the CPU or
  prompt its way into the model.
- **Caps (Jobs-style):** prompt ≤ 4,000 chars, system ≤ 500,
  result ≤ 2,000 (chars = Unicode scalars, kernel-counted).
  Jobs use 500/800 for unattended timed runs; interactive
  summarising needs more. One inference at a time (`busy`,
  including while a scheduled job runs), per-app rate limit
  10 inferences started per sliding 60 s (`rate-limited`;
  refused calls consume no quota).
- **No tools in v1.** The backend is a plain chat turn
  (`ai::ask::chat_once`), *not* the `ai ask` tool loop:
  no tools system prompt, no todo snapshot in the prompt,
  no dispatch, no knowledge lookup. Prompt/system text is
  encoded as ordinary words, so `<tool_call>` in app text
  is inert. The LLM actuates nothing; the deterministic
  controller rule is untouched.
- **Privacy:** serial log lines carry app id and char/token
  counts only, never prompt or result content. One app
  cannot read another app's prompts; there is no shared
  conversation state — each call is one independent turn
  (system prefix + prompt), nothing is remembered between
  calls.
- **Model:** Jobs defaults `/QWEN.GGUF` + `/TOKENS.BIN`.
  No per-app model choice in v1.

## How it works

`LenaAI` is installed in every JS context (discoverability)
and `window.LenaAI === LenaAI`; every call re-checks the
page's current principal, since that can change after
construction. Policy (caps, validation, gate, rate limiter,
error reasons) is the pure module
`kernel/src/common/ai/lenaai.rs`, host-tested standalone.
The backend reuses the resident ask session infrastructure
(model RAM cache, tokenizer, KV prefix) with a plain-chat
session kind: caller system text as prefix, 2,048-token
context (summarising 4,000 chars is ~1,000 tokens before
generation). A prompt whose tokens + generation budget do
not fit the context is `too-long` even inside the char cap
— dense scripts tokenise far above English prose, and the
char cap alone would lie. Generation is greedy, budgeted
from `maxChars` (≤ 384 tokens), result trimmed and capped.

One resident session at a time: alternating LenaAI chat
with `ai ask`/Jobs (or changing the system text between
calls) rebuilds the session — model reload + prefix
prefill. Keep the system text constant to reuse it.

## Honest limits

- **Synchronous v1:** inference runs inside the native
  call on the main loop, like Jobs and `ai ask`. The
  promise is already settled when it returns; the desktop
  is busy for the generation (seconds on Pi-class hardware,
  longer streamed from disk). The API shape is the async
  one, so moving inference off the UI loop later does not
  break apps. `cancelled` is reserved for that.
- **No real-model guest evidence yet:** the QEMU test image
  has no `/QWEN.GGUF`, so guest legs prove permission,
  caps and `no-model` honesty, not generation quality or
  speed. First real-model run is on Jeff's Pi 5 / a disk
  with the model present. Generation correctness rests on
  the existing ask-session machinery (same prefill/generate
  path, plain prefix).
- **Proof app wiring is not in the vendored office HTML.**
  `system/apps/richtext-editor.html` and `sheet.html` are
  vendored from the apps repo (sync overwrites them) and
  the preserved dirty LenaOffice patch touches both files;
  editing them here would break that patch's clean apply.
  Writer/Spreadsheet already hold the `ai.local` grant, and
  the QEMU test injects a small proof page under the
  Spreadsheet principal exercising the exact call. The
  apps-repo wiring, when the owner lands it, is a few
  lines, e.g. LenaWord summarise selection:

  ```js
  async function summariseSelection() {
    const text = String(window.getSelection() || "");
    if (!text.trim()) { setStatus("Select some text first"); return; }
    if (typeof LenaAI === "undefined" || !LenaAI.available().ok) {
      setStatus("Local AI not available (" +
        (typeof LenaAI === "undefined" ? "no bridge"
                                       : LenaAI.available().reason) + ")");
      return;
    }
    try {
      const out = await LenaAI.chat(
        "Summarise this in two sentences:\n" + text.slice(0, 3800),
        {maxChars: 800});
      setStatus(out);
    } catch (e) { setStatus("Local AI: " + e); }
  }
  ```

  LenaSheet explain formula is the same shape with
  `"Explain this spreadsheet formula briefly: " + formula`.
  Both degrade honestly outside LenaOS (no bridge) and
  with no model (`no-model`), and neither blocks the app.

## Tests

- `tests/lenaai_host_test.rs` — standalone host test of
  the pure policy (boundary method: limit−1/limit/limit+1
  per cap, seeded random vs independent models, type
  extremes, gate, rate window/app-flood, availability
  order, exact reason strings).
- `tests/rattle_round33_aiask_host_test.rs` — real
  `ask.rs` over scripted transformer/tokenizer stubs gains
  plain-chat legs: no-model, scripted string-out, session
  reuse/rebuild on system change, `<tool_call>` prompt
  inert (no dispatch, no special token), context
  `too-long`, `empty-result`, `maxChars` cap (20/20 with
  the pre-existing ask legs).
- `ai lenaai status|test` — serial diagnostics + in-guest
  policy legs.
- `tests/lenaai_qemu.py` — guest: status/selftest,
  proof page under the Spreadsheet principal
  (`available` → `no-model`, chat rejects `no-model`,
  too-long/bad-request rejections, `window.LenaAI`),
  Clock principal and a sideloaded page both
  `not-permitted` with no prompt queued.
- Permissions selftest (`platformtest`) gains `ai.local`
  legs: normalisation, Writer/Spreadsheet granted,
  Slides/Clock/web not (guest: permissiontest 65 passed,
  platformtest 0 failed; `tests/lenaai_qemu.py` 24/24).

Re-proof owed with the rest of 1.1.
