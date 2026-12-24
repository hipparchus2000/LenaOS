<!-- LENAOS-LINK: d63501d9-e6ba-4e31-bb24-bbba83a0cc7f component=composer-entropy-css-slice-d area=composer-entropy-css mirrored=no -->
# Slice D — Composer click, entropy endpoint contract, CSS grid remainder

Branch `slice-composer-entropy-css` from master `501c5f6`.
Host/QEMU only; no bt/wifi/ipp/dma/smp/backup touched.
New components `mirrored=no`; no test weakened.

## Audit findings

- Composer `<details>/<summary>`: closed-details layout
  suppression and the guest pointer toggle already
  existed. Missing: JS `summary.click()`/`dispatchEvent`
  activation on the native path (host harness has no
  shell, so the click was untestable and a no-op there),
  first-summary-only enforcement (a second summary
  toggled), exclusive `name` accordion, `toggle` on
  `open` property/setAttribute, summary focusability +
  Enter/Space, summary tabIndex, and any a11y stop
  (closed-details content was still emitted as stops).
- Entropy router: policy/gates were already strong.
  Contract holes: error reply bodies could be mined for
  an "answer" field, reply scan unbounded, garbage
  ports/fragments/host labels passed URL validation,
  remote text could carry terminal escapes to the serial
  console, spaced phone/postcode escaped redaction, and
  the llama shim crashed or coerced on malformed
  payloads, accepted a non-localhost upstream (prompt
  exfiltration shape), read the upstream body unbounded,
  and returned empty-text 200s.
- CSS grid: layout probes (place-*, grid/grid-template
  shorthands, order, dense, negative lines, margin auto,
  gap %, RTL, areas, named lines, subgrid, abspos item,
  span+gap, minmax(0,1fr)) all render correctly; the
  recorded remainder is collapsed-auto-fit placement,
  baseline matrices, tentative and font-metric cases —
  sprint sprawl. The bounded feasible cluster was CSSOM:
  `getComputedStyle` returned "" for gap,
  grid-column-start/end, place-* and grid-template, grid
  initials were missing, and `CSS.supports` denied
  subgrid although layout implements it.

## Changes

- `html.rs`: shared `details_for_summary` (first summary
  only) and `set_details_open` (exclusive `name` group,
  returns changed paths for `toggle`).
- `js.rs`: summary click activation in
  `dispatch_event_init` (interactive content inside a
  summary claims the click first; preventDefault blocks
  the toggle), `toggle` on open property /
  set/removeAttribute, summary tabIndex 0, grid
  computed-style synthesis (gap, placement
  longhands/shorthands with cascade-order replay,
  place-*, grid-template) and grid initials.
- `browser/mod.rs` (guest shell): first-summary-only
  pointer toggle via the shared helper, summary
  focusable, Enter/Space activation, a11y disclosure
  stop with expanded/collapsed state, closed-details
  content suppressed from a11y stops.
- `entropy_router.rs`: URL authority hardening (port,
  fragment, host labels, bracket IPv6, case-insensitive
  scheme/localhost), zero-cost config refused,
  error-body rejection + choices-first parsing +
  content-array text + 64 KiB scan bound, terminal
  control stripping, spaced phone/postcode redaction.
  In-guest selftest legs added for each.
- `entropy-router-llama-shim.py`: strict payload
  validation (400, no coercion), constant-time key
  compare, content-type/length gates, upstream shape /
  empty / oversize 502s, health without upstream leak,
  logprob clamping, non-localhost upstream refused.
- `css.rs`: `CSS.supports` accepts subgrid track lists.
- `docs/ENTROPY-ROUTER.md`: contract text updated.

## Tests

- `tests/composer_details_host.py` — extended: summary
  activation contract probe + Composer's own Export /
  More-chords summaries clicked in a copy of
  composer.html. 22 checks passed.
- `tests/grid_computed_host.py` — new. 16 checks passed.
- `tests/entropy_router_host_test.rs` — extended
  boundary/contract checks. 1150 checks passed.
- `tests/entropy_router_shim_host.py` — new, mock
  upstream only. 48 checks passed.
- `tests/entropy_router_calibration_host_test.rs` —
  36 checks passed (synthetic basis, unchanged).
- Kernel check (`cargo check -p kernel --target
  x86_64-unknown-none -Z build-std=... --offline`):
  passes.
- QEMU: not run this slice (host harness covers the
  click activation path; guest pointer/keyboard/a11y
  paths are compile-checked only and want a QEMU
  Composer click pass before release).

## Honest limits

- `toggle` fires synchronously (spec queues it);
  re-entrancy is depth-guarded.
- Detached-tree summary clicks do not toggle.
- Grid-template computed with areas returns the areas
  form as written, not a reconstructed pairing.
- Redaction remains prototype-grade (names not caught).
