#!/usr/bin/env python3
"""
cdp — drive a real logged-in browser profile over the Chrome DevTools Protocol.

WHY A BROWSER AT ALL
Scripted clients cannot do authenticated work against a modern edge. Akamai and
friends reset cookie-bearing scripted requests, so an "authenticated" null from
a script is an instrument fault, not a result. Authenticated probes belong in a
live tab, issued as fetch() from the page's own origin, with the session the
browser already holds.

WHAT THIS GIVES YOU
  eval(profile, expr)          run JS in a live tab, return its value
  nav(profile, url)            navigate and capture the MAIN response headers
                               (fetch() cannot read cross-origin response
                               headers; navigation can)
  health(profile)              harness self-test — see below

THE SELF-TEST IS NOT OPTIONAL
Three failure modes cost real hunting time before this check existed:
  1. A profile comes up wedged in readyState "loading"; every in-tab fetch
     aborts at the timeout and looks like the target refusing you.
  2. The tab sits on chrome-error://chromewebdata with an opaque (null) origin,
     because the last navigation 404'd. document.cookie then throws
     SecurityError and every probe is meaningless.
  3. The URL you believe you are on is not the URL the document is on.
`health()` separates harness from target before you believe any negative.
Run it at the start of every session and after any navigation failure.

A WARNING THIS MODULE ENCODES
Never identify a response by hashing a truncated copy of it. A previous tool
hashed the first 1500 bytes and used that as an identity oracle; two different
accounts produced a byte-identical hash because the per-user fields sat past the
cut. Read the field you actually care about, in-page, by name.

CONFIG — $VATES_HOME/config.json
    "browser": { "profiles": { "A": 9222, "B": 9223 } }
Two profiles is the useful minimum: access-control work needs an attacker
account and a victim account, and a control that proves the primitive works.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pace import pace                      # noqa: E402
from scope import check, ScopeRefusal      # noqa: E402

try:
    import websocket  # websocket-client
except ImportError:
    sys.exit("websocket-client is required: pip install websocket-client")

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
NAV_PACE = float(os.environ.get("VATES_NAV_PACE", "12.0"))


def _config() -> dict:
    f = VATES_HOME / "config.json"
    return json.loads(f.read_text()) if f.is_file() else {}


def port_for(profile: str) -> int:
    profiles = (_config().get("browser") or {}).get("profiles") or {}
    if profile not in profiles:
        raise SystemExit(
            f"unknown browser profile '{profile}'. "
            f"Known: {', '.join(profiles) or '(none configured)'}. "
            f"Set them in {VATES_HOME}/config.json under browser.profiles")
    return int(profiles[profile])


def _tabs(port: int) -> list[dict]:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=10) as r:
        return json.load(r)


def _page_tab(port: int, want: str | None = None) -> dict:
    pages = [t for t in _tabs(port) if t.get("type") == "page"]
    if want:
        for t in pages:
            if want in t.get("url", ""):
                return t
    if not pages:
        raise SystemExit(f"no page tab on CDP port {port} — is the profile running?")
    return pages[0]


def _evaluate(ws, expr: str, timeout: float = 60.0):
    ws.send(json.dumps({"id": 9, "method": "Runtime.evaluate",
                        "params": {"expression": expr, "returnByValue": True,
                                   "awaitPromise": True}}))
    t0 = time.time()
    while time.time() - t0 < timeout:
        m = json.loads(ws.recv())
        if m.get("id") == 9:
            res = m.get("result", {})
            if "exceptionDetails" in res:
                return {"__exception": str(res["exceptionDetails"])[:800]}
            return res.get("result", {}).get("value")
    return {"__timeout": timeout}


def _connect(port: int, want: str | None = None):
    tab = _page_tab(port, want)
    return websocket.create_connection(tab["webSocketDebuggerUrl"],
                                       timeout=90, suppress_origin=True)


def eval_js(profile: str, expr: str, url: str | None = None,
            settle: float = 6.0, want: str | None = None):
    """Evaluate JS in a live tab. If url is given, navigate there first (scoped+paced)."""
    port = port_for(profile)
    ws = _connect(port, want)
    try:
        ws.send(json.dumps({"id": 2, "method": "Page.enable"}))
        if url:
            check(url)                     # refuses out-of-scope before any traffic
            pace(NAV_PACE)
            ws.send(json.dumps({"id": 3, "method": "Page.navigate",
                                "params": {"url": url}}))
            t0 = time.time()
            while time.time() - t0 < 45:
                try:
                    m = json.loads(ws.recv())
                except Exception:
                    break
                if m.get("method") == "Page.loadEventFired":
                    break
            time.sleep(settle)
        return _evaluate(ws, expr)
    finally:
        ws.close()


def health(profile: str) -> dict:
    """Harness self-test. No network. Call this before believing any negative."""
    probe = ("JSON.stringify({readyState:document.readyState,"
             "url:location.href.slice(0,120),origin:location.origin,"
             "title:document.title.slice(0,60),"
             "cookieLen:(()=>{try{return document.cookie.length}"
             "catch(e){return 'DENIED:'+e.name}})()})")
    raw = eval_js(profile, probe)
    try:
        st = json.loads(raw) if isinstance(raw, str) else {"raw": raw}
    except Exception:
        return {"profile": profile, "ok": False, "why": "probe did not return JSON",
                "raw": str(raw)[:300]}

    problems = []
    if st.get("origin") in (None, "null"):
        problems.append("opaque origin — the tab is on an error page, not the target. "
                        "Re-navigate; the last URL probably 404'd.")
    if st.get("readyState") != "complete":
        problems.append(f"readyState={st.get('readyState')} — profile may be wedged; "
                        "reload the tab before probing.")
    if str(st.get("cookieLen", "")).startswith("DENIED"):
        problems.append("document.cookie unreadable — opaque/sandboxed document.")
    st.update({"profile": profile, "ok": not problems, "problems": problems})
    return st


def _main() -> None:
    import argparse
    p = argparse.ArgumentParser(prog="cdp.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("health", help="harness self-test (run this first)")
    h.add_argument("profile")

    e = sub.add_parser("eval", help="evaluate JS in a live tab")
    e.add_argument("profile")
    e.add_argument("expr")
    e.add_argument("--url", help="navigate here first (scope-checked, paced)")
    e.add_argument("--want", help="pick the tab whose URL contains this")
    e.add_argument("--settle", type=float, default=6.0)

    a = p.parse_args()
    try:
        if a.cmd == "health":
            out = health(a.profile)
            print(json.dumps(out, indent=2))
            sys.exit(0 if out.get("ok") else 1)
        print(json.dumps(eval_js(a.profile, a.expr, a.url, a.settle, a.want),
                         indent=1)[:12000])
    except ScopeRefusal as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    _main()
