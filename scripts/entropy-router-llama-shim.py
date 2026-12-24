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
import hmac
import json
import math
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MAX_BODY = 64 * 1024
MAX_UPSTREAM_BODY = 256 * 1024
MODES = ("whole", "continuation", "verifier")


def signals_from_logprobs(choice):
    """Mean confidence/margin/truncated-entropy from the
    OpenAI-style logprobs block, or None if absent."""
    if not isinstance(choice, dict):
        return None
    logprobs = choice.get("logprobs")
    content = (logprobs.get("content") if isinstance(logprobs, dict)
               else None) or []
    if not isinstance(content, list):
        return None
    confs, margins, entropies = [], [], []
    for tok in content:
        if not isinstance(tok, dict):
            continue
        tops = tok.get("top_logprobs") or []
        if not isinstance(tops, list):
            tops = []
        probs = []
        for t in tops:
            if not isinstance(t, dict):
                continue
            lp = t.get("logprob")
            # bool is an int subclass; a logprob is > 0
            # never — clamp both ends so confidence and
            # margin stay in [0, 1].
            if (isinstance(lp, (int, float))
                    and not isinstance(lp, bool)
                    and math.isfinite(lp)):
                probs.append(math.exp(min(max(lp, -50.0), 0.0)))
        if not probs:
            lp = tok.get("logprob")
            if (isinstance(lp, (int, float))
                    and not isinstance(lp, bool)
                    and math.isfinite(lp)):
                probs = [math.exp(min(max(lp, -50.0), 0.0))]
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


def validate_payload(payload):
    """Endpoint-contract validation. Returns an error
    string, or None when the payload is contract-shaped:
    a JSON object, known mode, string fields only. A
    malformed payload is a 400, never a crash and never
    silently coerced (a dict prompt repr'd into the
    question would leak structure to the upstream)."""
    if not isinstance(payload, dict):
        return "payload must be a JSON object"
    mode = payload.get("mode", "whole")
    if mode not in MODES:
        return "unknown mode"
    for field in ("prompt", "rag_context",
                  "local_draft", "local_answer"):
        if field in payload and not isinstance(payload[field], str):
            return field + " must be a string"
    if not str(payload.get("prompt", "")).strip():
        return "prompt required"
    return None


def build_messages(payload):
    mode = payload.get("mode", "whole")
    prompt = payload.get("prompt", "")[:4000]
    context = payload.get("rag_context", "")[:1200]
    parts = []
    if context.strip():
        parts.append("Local document excerpt:\n" + context)
    if mode == "continuation" and payload.get("local_draft"):
        parts.append(
            "A local model drafted this answer; continue or "
            "fix it:\n" + payload["local_draft"][:2000]
        )
    elif mode == "verifier" and payload.get("local_answer"):
        parts.append(
            "A local model answered this; check it and give "
            "the corrected answer:\n"
            + payload["local_answer"][:2000]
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
                # No upstream address: health is unauthenticated.
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            auth = self.headers.get("Authorization", "")
            if key and not hmac.compare_digest(auth, "Bearer " + key):
                self._send(401, {"error": "bad test key"})
                return
            ctype = (self.headers.get("Content-Type") or "")
            if ctype and not ctype.lower().startswith("application/json"):
                self._send(415, {"error": "content type must be json"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._send(400, {"error": "bad content length"})
                return
            if length <= 0 or length > MAX_BODY:
                self._send(413, {"error": "body size"})
                return
            try:
                payload = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError):
                self._send(400, {"error": "bad json"})
                return
            problem = validate_payload(payload)
            if problem:
                self._send(400, {"error": problem})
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
                    raw = resp.read(MAX_UPSTREAM_BODY + 1)
                    if len(raw) > MAX_UPSTREAM_BODY:
                        raise ValueError("upstream body too large")
                    upstream_obj = json.loads(raw)
            except (urllib.error.URLError, ValueError, TimeoutError) as e:
                # Plain error; the router treats any failure
                # as honest local fallback.
                self._send(502, {"error": "upstream unavailable: %s"
                                 % type(e).__name__})
                return
            if not isinstance(upstream_obj, dict):
                self._send(502, {"error": "upstream returned bad shape"})
                return
            choices = upstream_obj.get("choices") or []
            if not isinstance(choices, list) or not choices:
                self._send(502, {"error": "upstream returned no choices"})
                return
            choice = choices[0]
            if not isinstance(choice, dict):
                self._send(502, {"error": "upstream returned bad shape"})
                return
            message = choice.get("message")
            text = (message.get("content")
                    if isinstance(message, dict) else None)
            if not isinstance(text, str) or not text.strip():
                # Empty is a failure, not an answer: the
                # router falls back locally on 502 exactly
                # as it would on an empty 200, but the
                # contract stays honest.
                self._send(502, {"error": "upstream returned no text"})
                return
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
    up = urlparse(args.upstream)
    if (up.scheme != "http"
            or up.hostname not in ("127.0.0.1", "localhost", "::1")):
        # The shim receives the prompt; a non-localhost
        # upstream would turn the test stand-in into a
        # real external send. Refuse, like the bind.
        sys.exit("refusing non-localhost upstream: test shim only")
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
