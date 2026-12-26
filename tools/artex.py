#!/usr/bin/env python3
"""artex — mirror VATES traffic into a local ARTEX instance.

ARTEX (github.com/BaaRai/ARTEX, AGPL-3.0) is a self-hosted offensive-security
platform that keeps every finding bound to the HTTP traffic proving it. VATES
does not bundle it -- see the note at the bottom of this file -- but it talks to
it, so the dashboard holds the receipts for everything VATES sends.

    vates artex status          is it up, am I configured, how many unsent
    vates artex push            ship evidence/requests.jsonl to ARTEX
    vates artex push --all      re-ship everything, ignoring the watermark

CONFIGURATION
    url    $ARTEX_URL   or config.json artex.url    (default http://127.0.0.1:8787)
    token  $ARTEX_TOKEN or $VATES_HOME/artex.token  or config.json artex.token

The token is read, never printed and never written into the repository. If it is
missing, every command here says so and does nothing -- recording is an
optional convenience, so a missing token is never an error that stops a hunt.

WHY PUSH, AND NOT A LIVE HOOK IN THE SENDER
A probe must not depend on the recorder. If ARTEX is down, restarting, or slow,
`vates req` still has to go out at the paced interval and still has to log to
disk. The file on disk is the system of record; ARTEX is a view of it. Pushing
is therefore a separate, resumable step with a watermark, and `--live` on the
sender is best-effort: it never blocks, never retries and never fails a probe.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
BATCH = 50


def _config() -> dict:
    p = VATES_HOME / "config.json"
    if p.is_file():
        try:
            return json.loads(p.read_text()).get("artex", {}) or {}
        except Exception:
            return {}
    return {}


def base_url() -> str:
    return (os.environ.get("ARTEX_URL")
            or _config().get("url")
            or "http://127.0.0.1:8787").rstrip("/")


def token() -> str | None:
    t = os.environ.get("ARTEX_TOKEN")
    if t:
        return t.strip()
    f = VATES_HOME / "artex.token"
    if f.is_file():
        return f.read_text().strip() or None
    return (_config().get("token") or "").strip() or None


def _call(method: str, path: str, payload=None, timeout=10):
    req = urllib.request.Request(base_url() + path, method=method)
    tok = token()
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, data, timeout=timeout) as r:
        body = r.read().decode("utf-8", "replace")
    try:
        return r.status, json.loads(body)
    except Exception:
        return r.status, body


# ---------------------------------------------------------------- evidence log
def _log_path() -> Path:
    ws = Path(os.environ.get("VATES_WORKSPACE", str(Path.home() / "vates-workspace")))
    cur = VATES_HOME / "current-target"
    target = cur.read_text().strip() if cur.is_file() else ""
    if not target:
        return Path()
    return ws / target / "evidence" / "requests.jsonl"


def _watermark() -> Path:
    return VATES_HOME / "artex.watermark"


def _exchange(rec: dict) -> dict | None:
    """One VATES log line -> one ARTEX exchange."""
    if not rec.get("url") or not rec.get("method"):
        return None
    return {
        "method": rec["method"],
        "url": rec["url"],
        "status": int(rec.get("status") or 0),
        "requestHeaders": rec.get("req_headers") or {},
        "requestBody": rec.get("body") or "",
        "responseHeaders": rec.get("resp_headers") or {},
        "responseBody": rec.get("resp_body") or "",
    }


# ---------------------------------------------------------------- commands
def cmd_status(a) -> int:
    print(f"url    {base_url()}")
    print(f"token  {'configured' if token() else 'NOT SET — vates artex will not push'}")
    try:
        code, body = _call("GET", "/api/health", timeout=4)
        print(f"health {code}  {body if isinstance(body, str) else json.dumps(body)[:120]}")
    except urllib.error.HTTPError as e:
        print(f"health {e.code} — reachable; {'token rejected' if e.code in (401, 403) else e.reason}")
    except Exception as e:
        print(f"health unreachable — {type(e).__name__}: {e}")
        print("       start ARTEX, or unset it; VATES does not need it to hunt.")
        return 1

    p = _log_path()
    if not p or not p.is_file():
        print("log    no evidence log for the current target yet")
        return 0
    total = sum(1 for _ in p.open())
    sent = int(_watermark().read_text()) if _watermark().is_file() else 0
    print(f"log    {p}")
    print(f"       {total} logged, {max(0, total - sent)} not yet pushed")
    return 0


def cmd_push(a) -> int:
    if not token():
        print("no ARTEX token configured — nothing pushed.")
        print(f"  put one in $ARTEX_TOKEN or {VATES_HOME}/artex.token")
        return 1
    p = _log_path()
    if not p or not p.is_file():
        print("no evidence log for the current target — nothing to push.")
        return 0

    lines = p.read_text().splitlines()
    start = 0 if a.all else (int(_watermark().read_text()) if _watermark().is_file() else 0)
    pending = lines[start:]
    if not pending:
        print("up to date — nothing to push.")
        return 0

    exchanges = []
    for ln in pending:
        if not ln.strip():
            continue
        try:
            rec = json.loads(ln)
        except Exception:
            continue
        if a.tag and rec.get("tag") != a.tag:
            continue
        ex = _exchange(rec)
        if ex:
            exchanges.append(ex)

    if not exchanges:
        print("nothing matched — nothing pushed.")
        return 0

    ingested = failed = 0
    for i in range(0, len(exchanges), BATCH):
        chunk = exchanges[i:i + BATCH]
        try:
            code, body = _call("POST", "/api/traffic/ingest", {"exchanges": chunk}, timeout=30)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                sys.exit("ARTEX rejected the token (401/403) — nothing further pushed.")
            sys.exit(f"ARTEX returned {e.code} {e.reason} — nothing further pushed.")
        except Exception as e:
            sys.exit(f"ARTEX unreachable ({type(e).__name__}) — nothing further pushed.")
        if isinstance(body, dict):
            ingested += int(body.get("ingested", 0))
            failed += int(body.get("failed", 0))
        print(f"  batch {i//BATCH + 1}: {code}  {json.dumps(body)[:100] if isinstance(body, dict) else body[:100]}")

    if not a.all and not a.tag:
        _watermark().parent.mkdir(parents=True, exist_ok=True)
        _watermark().write_text(str(len(lines)))
    print(f"\ningested {ingested}, failed {failed}, of {len(exchanges)} exchanges")
    return 0


def send_live(rec: dict) -> None:
    """Best-effort mirror of one exchange. Never raises, never blocks a probe."""
    try:
        if not token():
            return
        ex = _exchange(rec)
        if ex:
            _call("POST", "/api/traffic/ingest", {"exchanges": [ex]}, timeout=2)
    except Exception:
        pass


def main() -> int:
    p = argparse.ArgumentParser(prog="vates artex", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("status"); st.set_defaults(fn=cmd_status)
    pu = sub.add_parser("push")
    pu.add_argument("--all", action="store_true", help="re-ship everything, ignore the watermark")
    pu.add_argument("--tag", default="", help="only exchanges carrying this --tag")
    pu.set_defaults(fn=cmd_push)
    a = p.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
