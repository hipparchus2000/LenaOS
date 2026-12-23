#!/usr/bin/env python3
# LENAOS-LINK: 9cf26df7-805e-4a1d-baa6-91a986449a6d component=entropy-router-llama-shim area=entropy-router mirrored=no
"""Localhost stand-in datacentre for entropy-router tests.

1.1 test feature only (mirrored=no). The router's endpoint
contract is POST {mode, prompt, rag_context[, local_draft|
local_answer]} with a Bearer key, replying OpenAI-style
choices[0].message.content. A real datacentre would speak
that directly; llama.cpp's server speaks
/v1/chat/completions instead, so this shim translates
between the two on 127.0.0.1:

  LenaOS router --(test key)--> shim --(test key)--> llama-server
                     127.0.0.1:18082        127.0.0.1:18081

No real external call, no real key: both keys are test
values supplied by the operator, checked but never logged.
The shim also asks llama-server for top-5 logprobs and
reports mean top-token confidence, top1-top2 margin and
top-k-truncated entropy of the *remote* generation in an
extra `lenaos_signals` field. Those are diagnostics for
calibration (how sure was the stand-in?), not router
inputs — the router decides from local signals before any
escalation. Truncated entropy renormalises over the top
5 only, so it understates true entropy; it is labelled
as such wherever printed. RAG signals are not measurable
here (the shim has no document store) and are reported
unavailable, never invented.

Usage:
  LLAMA_TEST_KEY=test-key llama-server -m model.gguf \
      --host 127.0.0.1 --port 18081 --api-key test-key
  python3 scripts/entropy-router-llama-shim.py \
      --port 18082 --upstream http://127.0.0.1:18081 \
      --key test-key --upstream-key test-key

Then in LenaOS (serial): ai router url
http://127.0.0.1:18082/v1/chat  (http is allowed by the
router only for localhost), ai router key test-key,
ai router on. Stop with Ctrl-C / kill; nothing persists.
"""

import argparse
import json
import math
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024


def signals_from_logprobs(choice):
    """Mean confidence/margin/truncated-entropy from the
    OpenAI-style logprobs block, or None if absent."""
    content = ((choice.get("logprobs") or {}).get("content")) or []
    confs, margins, entropies = [], [], []
    for tok in content:
        tops = tok.get("top_logprobs") or []
        probs = []
        for t in tops:
            lp = t.get("logprob")
            if isinstance(lp, (int, float)) and math.isfinite(lp):
                probs.append(math.exp(max(lp, -50.0)))
        if not probs:
            lp = tok.get("logprob")
            if isinstance(lp, (int, float)) and math.isfinite(lp):
                probs = [math.exp(max(lp, -50.0))]
        if not probs:
            continue
        probs.sort(reverse=True)
        confs.append(min(probs[0], 1.0))
        margins.append(probs[0] - (probs[1] if len(probs) > 1 else 0.0))
        total = sum(probs)
        if total > 0:
            entropies.append(
                -sum((p / total) * math.log(p / total) for p in probs if p > 0)
            )
    if not confs:
        return None
    mean = lambda xs: sum(xs) / len(xs) if xs else None
    return {
        "tokens": len(confs),
        "mean_confidence": mean(confs),
        "mean_margin": mean(margins),
        "mean_entropy_topk_truncated_nats": mean(entropies),
        "rag": "unavailable (shim has no document store)",
    }


def build_messages(payload):
    mode = payload.get("mode", "whole")
    prompt = str(payload.get("prompt", ""))[:4000]
    context = str(payload.get("rag_context", ""))[:1200]
    parts = []
    if context.strip():
        parts.append("Local document excerpt:\n" + context)
    if mode == "continuation" and payload.get("local_draft"):
        parts.append(
            "A local model drafted this answer; continue or "
            "fix it:\n" + str(payload["local_draft"])[:2000]
        )
    elif mode == "verifier" and payload.get("local_answer"):
        parts.append(
            "A local model answered this; check it and give "
            "the corrected answer:\n"
            + str(payload["local_answer"])[:2000]
        )
    parts.append("Question: " + prompt)
    return [
        {
            "role": "system",
            "content": "Answer briefly and plainly. If you do "
            "not know, say so.",
        },
        {"role": "user", "content": "\n\n".join(parts)},
    ]


def make_handler(upstream, key, upstream_key, model):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            # Counts only: never prompt, answer or key.
            sys.stderr.write("[shim] %s\n" % (fmt % args))

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"status": "ok", "upstream": upstream})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            auth = self.headers.get("Authorization", "")
            if key and auth != "Bearer " + key:
                self._send(401, {"error": "bad test key"})
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                self._send(413, {"error": "body size"})
                return
            try:
                payload = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError):
                self._send(400, {"error": "bad json"})
                return
            req_body = json.dumps(
                {
                    "model": model,
                    "messages": build_messages(payload),
                    "temperature": 0.2,
                    "max_tokens": 160,
                    "repeat_penalty": 1.1,
                    "logprobs": True,
                    "top_logprobs": 5,
                }
            ).encode()
            req = urllib.request.Request(
                upstream.rstrip("/") + "/v1/chat/completions",
                data=req_body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + upstream_key,
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    upstream_obj = json.loads(resp.read())
            except (urllib.error.URLError, ValueError, TimeoutError) as e:
                # Plain error; the router treats any failure
                # as honest local fallback.
                self._send(502, {"error": "upstream unavailable: %s"
                                 % type(e).__name__})
                return
            choices = upstream_obj.get("choices") or []
            if not choices:
                self._send(502, {"error": "upstream returned no choices"})
                return
            choice = choices[0]
            text = ((choice.get("message") or {}).get("content") or "")
            self._send(
                200,
                {
                    "choices": [
                        {"message": {"role": "assistant",
                                     "content": text}}
                    ],
                    "lenaos_signals": signals_from_logprobs(choice),
                    "lenaos_stand_in": "llama.cpp on localhost, "
                    "not a real datacentre",
                },
            )

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18082)
    ap.add_argument("--upstream", default="http://127.0.0.1:18081")
    ap.add_argument("--key", default="test-key",
                    help="test key the router must present")
    ap.add_argument("--upstream-key", default="test-key")
    ap.add_argument("--model", default="local-stand-in")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("refusing non-localhost bind: test shim only")
    server = ThreadingHTTPServer(
        (args.host, args.port),
        make_handler(args.upstream, args.key,
                     args.upstream_key, args.model),
    )
    print("shim on http://%s:%d -> %s (test key required, "
          "Ctrl-C to stop)" % (args.host, args.port, args.upstream),
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
