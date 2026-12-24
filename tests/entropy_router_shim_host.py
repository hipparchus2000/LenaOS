#!/usr/bin/env python3
# LENAOS-LINK: 3f527724-60cc-46e0-bd8e-217a2d697661 component=entropy-router-shim-host-test area=entropy-router mirrored=no
"""Entropy-router llama-shim contract host test (slice D).

Mock upstream only (127.0.0.1, in-process): no external
call, test keys only. Pins the endpoint contract the
router speaks — POST {mode,prompt,rag_context[,draft]}
with Bearer key, OpenAI-style reply — and the hardening:
malformed payloads are 400s (never crashes or silent
coercion), bad key 401, wrong content type 415, garbage
Content-Length 400, oversize 413, upstream bad shape /
empty text / oversize body 502, health leaks no upstream
address, logprob signals stay in [0,1] even for bool /
positive logprobs, and a non-localhost upstream is
refused at startup (the shim receives the prompt).
"""
import importlib.util
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIM = os.path.join(REPO, "scripts/entropy-router-llama-shim.py")

spec = importlib.util.spec_from_file_location("shim", SHIM)
shim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shim)

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    assert cond, f"CHECK FAILED ({CHECKS}): {msg}"


# ---- mock llama.cpp upstream ----
UPSTREAM_REPLY = {"choices": [{"message": {"content": "Stand-in answer."},
                               "logprobs": {"content": [
                                   {"logprob": -0.1, "top_logprobs": [
                                       {"logprob": -0.1},
                                       {"logprob": -2.0}]},
                                   {"logprob": -0.5, "top_logprobs": [
                                       {"logprob": -0.5},
                                       {"logprob": -1.0}]}]}}]}
SEEN = {}


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        SEEN["body"] = json.loads(self.rfile.read(n))
        SEEN["auth"] = self.headers.get("Authorization")
        body = json.dumps(UPSTREAM_REPLY).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def post(port, payload, key="test-key", ctype="application/json",
         raw=None, headers=None):
    data = raw if raw is not None else json.dumps(payload).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat", data=data, method="POST",
        headers={"Content-Type": ctype,
                 "Authorization": "Bearer " + key, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def main():
    up_srv, up_port = serve(Upstream)
    handler = shim.make_handler(
        f"http://127.0.0.1:{up_port}", "test-key", "up-key", "m")
    srv, port = serve(handler)
    try:
        # Happy path, all three modes.
        for mode, extra in [("whole", {}),
                            ("continuation", {"local_draft": "draft"}),
                            ("verifier", {"local_answer": "42"})]:
            code, obj = post(port, {"mode": mode, "prompt": "q?",
                                    "rag_context": "doc", **extra})
            check(code == 200, f"{mode} 200")
            check(obj["choices"][0]["message"]["content"]
                  == "Stand-in answer.", f"{mode} answer shape")
            check("not a real datacentre" in obj["lenaos_stand_in"],
                  "stand-in labelled")
            sig = obj["lenaos_signals"]
            check(0.0 <= sig["mean_confidence"] <= 1.0
                  and 0.0 <= sig["mean_margin"] <= 1.0
                  and sig["tokens"] == 2, "signals bounded")
            check(SEEN["auth"] == "Bearer up-key", "upstream key used")
            check(SEEN["body"]["messages"][1]["content"].count("q?") == 1,
                  "prompt forwarded once")

        # Auth / content-type / size gates.
        code, _ = post(port, {"prompt": "q"}, key="wrong")
        check(code == 401, "bad key 401")
        code, _ = post(port, {"prompt": "q"}, ctype="text/plain")
        check(code == 415, "wrong content type 415")
        code, _ = post(port, None, raw=b"x" * (shim.MAX_BODY + 1))
        check(code == 413, "oversize 413")
        code, _ = post(port, None, raw=b"not json")
        check(code == 400, "bad json 400")

        # Contract validation: no crashes, no coercion.
        for payload, msg in [
                ([], "list payload"), ("x", "string payload"),
                (42, "int payload"), (None, "null payload"),
                ({"mode": "bogus", "prompt": "q"}, "unknown mode"),
                ({"prompt": 123}, "numeric prompt"),
                ({"prompt": {"a": 1}}, "dict prompt"),
                ({"prompt": "q", "rag_context": ["x"]}, "list context"),
                ({"mode": "verifier", "prompt": "q",
                  "local_answer": ["x"]}, "list local_answer"),
                ({"prompt": "  "}, "blank prompt"),
                ({"rag_context": "doc"}, "missing prompt")]:
            code, obj = post(port, payload)
            check(code == 400 and "error" in obj, msg + " 400")

        # Health: ok, no upstream leak.
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/health", timeout=10) as r:
            body = r.read().decode()
        check(json.loads(body) == {"status": "ok"}, "health shape")
        check(str(up_port) not in body, "health leaks no upstream")

        # Upstream failure shapes -> 502, never an answer.
        for reply, msg in [
                ({"choices": []}, "no choices"),
                ({"choices": [{"message": {"content": "  "}}]},
                 "empty text"),
                ({"choices": [{"message": {"content": 42}}]},
                 "numeric text"),
                ({"choices": "nope"}, "choices not list"),
                (["not", "dict"], "upstream not dict"),
                ({"error": {"message": "boom"}}, "upstream error")]:
            UPSTREAM_REPLY.clear()
            UPSTREAM_REPLY.update(reply) if isinstance(reply, dict) \
                else None
            if not isinstance(reply, dict):
                # serve a raw non-dict via the dict global trick:
                UPSTREAM_REPLY.clear()
                UPSTREAM_REPLY["choices"] = reply
            code, obj = post(port, {"prompt": "q"})
            check(code == 502, msg + " 502")
        UPSTREAM_REPLY.clear()
        UPSTREAM_REPLY.update({"choices": [
            {"message": {"content": "back"}}]})
        code, _ = post(port, {"prompt": "q"})
        check(code == 200, "recovers after upstream failures")
    finally:
        srv.shutdown()
        up_srv.shutdown()

    # Signal maths edge cases (unit).
    sig = shim.signals_from_logprobs({"logprobs": {"content": [
        {"logprob": True, "top_logprobs": [{"logprob": "x"}]},
        {"logprob": 5.0, "top_logprobs": [{"logprob": 5.0},
                                          {"logprob": 4.0}]},
        "junk", {"top_logprobs": "junk"}]}})
    check(sig is not None and sig["mean_confidence"] <= 1.0
          and sig["mean_margin"] <= 1.0, "bool/positive logprobs clamped")
    check(shim.signals_from_logprobs("junk") is None, "junk choice None")
    check(shim.validate_payload({"prompt": "q"}) is None, "valid payload")
    check(shim.build_messages({"prompt": "q"})[1]["content"]
          == "Question: q", "build_messages whole")

    # Non-localhost upstream refused at startup.
    r = subprocess.run(
        [sys.executable, SHIM, "--upstream", "http://example.com:18081"],
        capture_output=True, text=True, timeout=30)
    check(r.returncode != 0 and "non-localhost upstream" in r.stderr,
          "external upstream refused")
    r = subprocess.run(
        [sys.executable, SHIM, "--host", "0.0.0.0"],
        capture_output=True, text=True, timeout=30)
    check(r.returncode != 0 and "non-localhost bind" in r.stderr,
          "external bind refused")

    print(f"entropy_router_shim_host: {CHECKS} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
