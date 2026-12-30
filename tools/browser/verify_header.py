#!/usr/bin/env python3
"""
verify_header — prove the researcher header actually reaches the wire from a
freshly launched browser profile, before that profile touches the target.

WHY THIS EXISTS
The mandated header is supplied by an MV3 extension. launch.sh used to hand the
start URL to Chromium on the command line, so the browser began loading the
target at the same moment it was loading the extension. A static
declarativeNetRequest ruleset usually wins that race — usually is not a word
that belongs anywhere near a header whose absence voids a finding. And the
first page of a session is exactly the page you are least likely to re-check.

So: launch to a blank page, prove the header on a request to THIS MACHINE, and
only then navigate to the target.

HOW IT PROVES IT
A one-shot HTTP server on loopback, a CDP navigation to it, and a read of the
headers the browser really sent. Not a read of the config, not a read of the
rendered extension — the bytes on the wire. The same reason req_dup.py has a
--selftest: an instrument you have not tested is not evidence.

This never touches the target and never takes the global pacing clock: loopback
is this machine, and a self-test must not be rationed by the engagement's rate
limit.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import researcher                          # noqa: E402

try:
    import websocket
except ImportError:
    sys.exit("websocket-client is required: pip install websocket-client")

PATH = "/vates-header-selftest"
_seen: dict = {}


class _H(BaseHTTPRequestHandler):
    def do_GET(self):                       # noqa: N802  (stdlib naming)
        if not _seen:
            _seen.update({k.lower(): v for k, v in self.headers.items()})
        body = b"<!doctype html><title>vates self-test</title>ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):              # keep the console clean
        pass


def _new_tab(port_cdp: int, url: str) -> dict | None:
    """Open a dedicated tab. Chrome 111+ wants PUT on /json/new."""
    req = urllib.request.Request(f"http://127.0.0.1:{port_cdp}/json/new?{url}",
                                 method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)
    except Exception:
        return None


def _navigate(port_cdp: int, url: str, timeout: float = 20.0) -> None:
    """Load `url` in the profile and wait until the server has seen the request.

    A dedicated tab, so we never read a result that belongs to some other
    navigation — the same mistake that once produced a 403 from a stale tab and
    cost an afternoon. If the browser will not give us one, fall back to the
    blank tab a fresh launch always has.
    """
    tab = _new_tab(port_cdp, url)
    own = tab is not None
    if tab is None:
        with urllib.request.urlopen(f"http://127.0.0.1:{port_cdp}/json",
                                    timeout=10) as r:
            pages = [t for t in json.load(r) if t.get("type") == "page"]
        if not pages:
            return
        tab = pages[0]
    ws = websocket.create_connection(tab["webSocketDebuggerUrl"], timeout=timeout,
                                     suppress_origin=True)
    try:
        if not own:
            ws.send(json.dumps({"id": 1, "method": "Page.navigate",
                                "params": {"url": url}}))
        t0 = time.time()
        ws.settimeout(1.0)
        while time.time() - t0 < timeout and not _seen:
            try:
                ws.recv()
            except Exception:
                continue
    finally:
        try:
            ws.close()
        except Exception:
            pass
        if own:
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port_cdp}/json/close/{tab['id']}",
                    timeout=5).close()
            except Exception:
                pass


def verify(cdp_port: int, timeout: float = 20.0) -> dict:
    """Returns {'ok': bool, 'why': str, 'header': ..., 'sent': ...}."""
    try:
        rh, extra = researcher.resolve(strict=True)
    except Exception as exc:
        return {"ok": False, "why": f"no researcher header resolved: {exc}"}

    # Some programmes mandate a marker inside the User-Agent as well as a
    # header -- some programmes want both. The launcher asks for it with
    # --user-agent, but asking is not proving: a flag can be dropped by a
    # stale profile, overridden by a policy, or silently lost if the launcher
    # was bypassed. Read it off the wire like everything else here.
    ua_suffix = ""
    try:
        import scope as _scope                              # noqa: PLC0415
        ua_suffix = str(_scope.load_scope().get("user_agent_suffix") or "").strip()
    except Exception:
        ua_suffix = ""

    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}{PATH}"
        _navigate(cdp_port, url, timeout)
    finally:
        srv.shutdown()

    if not _seen:
        return {"ok": False, "why": "the browser never reached the loopback "
                                    "self-test server — is the profile up?"}
    want_name, want_val = rh["name"], rh["value"]
    got = _seen.get(want_name.lower())
    if got is None:
        return {"ok": False, "header": want_name, "sent": None,
                "why": f"the profile sent NO {want_name} header. The extension "
                       f"is not loaded, or was loaded into an incognito/guest "
                       f"window where MV3 extensions do not run. Do not probe "
                       f"the target with this profile."}
    if got != want_val:
        return {"ok": False, "header": want_name, "sent": got, "want": want_val,
                "why": f"the profile sent {want_name}: {got}, but this target "
                       f"expects {want_val}. Rebuild: vates browser build-ext"}
    missing = [k for k, v in extra if _seen.get(k.lower()) != v]
    if missing:
        return {"ok": False, "header": want_name, "sent": got,
                "why": f"extra mandated headers missing from the wire: {missing}"}
    ua = _seen.get("user-agent", "")
    if ua_suffix and ua_suffix not in ua:
        return {"ok": False, "header": want_name, "sent": got, "user_agent": ua,
                "why": f"this target also mandates the marker {ua_suffix!r} "
                       f"inside the User-Agent, and the UA on the wire does "
                       f"not contain it. The header alone is not enough here: "
                       f"relaunch so the profile starts with --user-agent, or "
                       f"the traffic is unidentified and findings are void."}
    return {"ok": True, "header": want_name, "sent": got,
            "user_agent": ua if ua_suffix else None,
            "why": "header confirmed on the wire before any target traffic"
                   + (f"; User-Agent carries {ua_suffix!r}" if ua_suffix else "")}


def _main() -> None:
    import argparse
    p = argparse.ArgumentParser(prog="verify_header.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("cdp_port", type=int)
    p.add_argument("--timeout", type=float, default=20.0)
    a = p.parse_args()
    out = verify(a.cdp_port, a.timeout)
    print(json.dumps(out, indent=2))
    sys.exit(0 if out.get("ok") else 1)


if __name__ == "__main__":
    _main()
