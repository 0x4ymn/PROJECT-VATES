#!/usr/bin/env python3
"""
Lock on the control comparison — the five-times-caught blanket-status pattern.

Unit-tests the verdict logic, then drives the real sender end-to-end against a
local server that reproduces the exact shapes seen in the engagement.

    python3 tests/test_control.py
"""
import os, sys, json, tempfile, pathlib, threading, subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import control as C  # noqa: E402

FAIL = []


def check(label, got, want):
    if got != want:
        FAIL.append(label); print(f"  FAIL  {label}: got {got!r}, want {want!r}")
    else:
        print(f"  ok    {label}")


print("\n[verdict logic]")


def V(rs, rb, cs, cb, rh=None, ch=None):
    return C.compare({"status": rs, "body": rb, "headers": rh or {}},
                     {"status": cs, "body": cb, "headers": ch or {}})["verdict"]


check("different status discriminates", V(200, "x", 404, "y"), "DISCRIMINATES")
check("different body discriminates",   V(200, "alice", 200, "nobody"), "DISCRIMINATES")
check("byte-identical does not",        V(403, "no", 403, "no"), "IDENTICAL")

# Source-map case: two 403s differing only in a CDN edge-node name.
fastly_a = "Error 403\nX-Served-By: cache-abc1234567-ABC\nForbidden"
fastly_b = "Error 403\nX-Served-By: cache-abc1234599-ABC\nForbidden"
check("CDN edge node is volatile",
      V(403, fastly_a, 403, fastly_b), "IDENTICAL (volatile)")

# SPA catch-all: 200 + identical length to an invented route.
check("SPA catch-all is not an oracle",
      V(200, "<html>app</html>", 200, "<html>app</html>"), "IDENTICAL")

# A request id differing must not read as signal.
check("request id is volatile",
      V(403, 'id "a1b2c3d4e5f6a7b8"', 403, 'id "ffffffffffffffff"'),
      "IDENTICAL (volatile)")

print("\n[a bot wall is not a signal]")
# Two DataDome interstitials: same meaning, different nonce every time. Before
# this check they compared as DISCRIMINATES, which invented signal out of a wall.
dd_a = ('<html><head><title>example.com</title></head><body>'
        '<p id="cmsg">Please enable JS and disable any ad blocker</p>'
        '<script>var dd={\'cid\':\'AAAA1111\',\'host\':\'geo.captcha-delivery.com\'}</script>')
dd_b = ('<html><head><title>example.com</title></head><body>'
        '<p id="cmsg">Please enable JS and disable any ad blocker</p>'
        '<script>var dd={\'cid\':\'BBBB2222\',\'host\':\'geo.captcha-delivery.com\'}</script>')
check("DataDome challenge reports no signal",
      V(403, dd_a, 403, dd_b), "CHALLENGED (no signal)")
check("a challenge on EITHER side is enough",
      V(403, dd_a, 404, "ordinary not found"), "CHALLENGED (no signal)")
check("ordinary responses still discriminate",
      V(200, "alice", 404, "nope"), "DISCRIMINATES")

print("\n[derive refuses a meaningless control]")
try:
    C.derive("https://x.test/a/REAL", "REAL=FAKE"); check("valid sub works", True, True)
except ValueError:
    check("valid sub works", False, True)
check("derived url", C.derive("https://x.test/a/REAL", "REAL=FAKE"),
      "https://x.test/a/FAKE")
for bad, why in (("nosep", "missing ="), ("NOTTHERE=x", "not in url")):
    try:
        C.derive("https://x.test/a/REAL", bad); check(f"refuses {why}", False, True)
    except ValueError:
        check(f"refuses {why}", True, True)

# --------------------------------------------------------------- end to end
print("\n[end to end through the real sender]")

BODY_SAME = b"<html><body>app shell</body></html>"


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        # /real and /bogus answer identically: the SPA catch-all shape.
        if self.path.startswith("/spa"):
            self.send_response(200); self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(BODY_SAME)))
            self.end_headers(); self.wfile.write(BODY_SAME); return
        # /own answers differently from /other: a real oracle.
        b = (b"owner: alice" if "alice" in self.path else b"not found")
        self.send_response(200 if b"owner" in b else 404)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def log_message(self, *a):
        pass


srv = HTTPServer(("127.0.0.1", 0), H)
port = srv.server_port
threading.Thread(target=srv.serve_forever, daemon=True).start()

HOME = tempfile.mkdtemp(prefix="vates-test-")
(pathlib.Path(HOME) / "scope").mkdir(parents=True)
(pathlib.Path(HOME) / "state").mkdir(parents=True)
(pathlib.Path(HOME) / "scope" / "lt.json").write_text(json.dumps(
    {"target": "lt", "hosts": ["127.0.0.1"]}))
(pathlib.Path(HOME) / "state" / "current-target").write_text("lt")
EVLOG = pathlib.Path(HOME) / "ws" / "lt" / "evidence" / "requests.jsonl"
env = dict(os.environ, VATES_HOME=HOME, VATES_WORKSPACE=str(pathlib.Path(HOME) / "ws"))


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "tools" / "req.py"), *args],
                          capture_output=True, text=True, env=env, timeout=90)


r = run(f"http://127.0.0.1:{port}/spa/real", "--pace", "0",
        "--control", f"http://127.0.0.1:{port}/spa/zzz-not-a-route-4ymn",
        "--tag", "t-spa")
out = r.stdout + r.stderr
check("spa case runs", r.returncode, 0)
check("spa case verdict IDENTICAL", "CONTROL VERDICT: IDENTICAL" in out, True)
check("spa case says not an oracle", "NOT an oracle" in out, True)

r = run(f"http://127.0.0.1:{port}/o/alice", "--pace", "0",
        "--control-sub", "alice=nobody", "--tag", "t-real")
out = r.stdout + r.stderr
check("oracle case runs", r.returncode, 0)
check("oracle case DISCRIMINATES", "CONTROL VERDICT: DISCRIMINATES" in out, True)

print("\n[both requests and the verdict are on the evidence record]")
lines = [json.loads(x) for x in
         EVLOG.read_text().splitlines() if x.strip()] \
    if EVLOG.is_file() else []
tags = [x.get("tag") for x in lines]
check("real request logged",    "t-spa" in tags, True)
check("control request logged", "t-spa:control" in tags, True)
check("verdict logged",         "t-spa:verdict" in tags, True)

print("\n[a refusal is still logged, and nothing is sent]")
r = run("https://not-in-scope.test/x", "--pace", "0", "--tag", "t-refused")
check("refusal exits non-zero", r.returncode != 0, True)
lines = [json.loads(x) for x in
         EVLOG.read_text().splitlines() if x.strip()]
ref = [x for x in lines if x.get("tag") == "t-refused"]
check("refusal on the record", len(ref), 1)
check("refusal says sent=False", ref and ref[0].get("sent"), False)
check("refusal says refused",    ref and ref[0].get("refused"), True)

srv.shutdown()
print()
if FAIL:
    print(f"{len(FAIL)} FAILED"); sys.exit(1)
print("all control tests passed")
