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
  health(profile)              harness self-test, no network — see below
  fetch(profile, url, ...)     ONE authenticated request from the tab's origin.
                               Scope-checked, paced and logged before it is
                               built. This is the subcommand you want.
  eval(profile, expr)          run arbitrary JS in a live tab. Pass --url to
                               navigate there first (scope-checked, paced).

THE BROWSER LANE IS NOT A SCOPE LOOPHOLE
A tab is a sender like any other, and for a long time this module only checked
the URL passed to --url. An expression could call fetch() at any host on earth,
with the real session cookies attached, and nothing checked it, nothing paced
it and nothing wrote it down. The scripted sender's three guarantees stopped at
the browser's edge, which is the one lane that carries live credentials.

What is enforced now:
  * SCOPE   — every URL literal in the expression is scope-checked BEFORE the
              expression is evaluated. One out-of-scope host refuses the whole
              call and nothing is sent. Relative URLs are resolved against the
              tab's own document first.
  * PACE    — an expression that can issue a request takes the same machine-wide
              flock clock as every other VATES sender. Self-tests that touch no
              network (health) stay free, so the clock measures real traffic.
  * EVIDENCE— every request the tab actually makes during the evaluation is
              captured from the CDP Network domain and appended to the same
              evidence/requests.jsonl the scripted sender writes. The browser
              lane is no longer invisible to the evidence trail.

WHAT THE STATIC CHECK CANNOT DO, STATED PLAINLY
Scanning an expression for URL literals catches the mistake — the wrong host
pasted mid-chain, the sibling domain that is not in the scope file. It does NOT
catch a host assembled at runtime: atob(), string concatenation, a value read
out of the page. That is why the runtime capture exists: anything that slips
past the literal scan still lands in the evidence log and still prints a loud
OUT-OF-SCOPE warning naming the host. The checks are not a sandbox around a
hostile expression; they are a guardrail around a tired hunter and a confident
agent. Do not write expressions that defeat them.

Loopback (127.0.0.1, localhost, ::1) is exempt from the scope check on purpose.
It is this machine, never the target's estate, and PoC servers for redirect and
CSRF work live there.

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
import re
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pace import pace                      # noqa: E402
from scope import check, host_allowed, load_scope, ScopeRefusal   # noqa: E402
import evidence                            # noqa: E402

try:
    import websocket  # websocket-client
except ImportError:
    sys.exit("websocket-client is required: pip install websocket-client")

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
NAV_PACE = float(os.environ.get("VATES_NAV_PACE", "12.0"))

LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"}

# Absolute URLs, and quoted protocol-relative ones. Bare //host is NOT matched
# unquoted, because `// comment` would produce a host out of every JS comment.
_URL_RE = re.compile(r"""(?:https?:)?//[^\s'"`)\\<>]+""")

# Constructs that unambiguously put a request on the wire. Deliberately omits
# `location` and `.href`: health() reads location.href and must stay free of
# the global clock, and a navigation needs a URL literal anyway, which is
# caught by _URL_RE below.
_SENDERS = (
    "fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket(", "EventSource(",
    "import(", "new Image", "new Audio", ".submit()", "importScripts",
)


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


# ---------------------------------------------------------------- scope gate

def is_loopback(host: str | None) -> bool:
    """This machine. Our own PoC servers live here; the target never does."""
    return (host or "").lower().strip("[]") in {h.strip("[]") for h in LOOPBACK}


def check_url(url: str) -> str:
    """scope.check(), plus the loopback exemption this module documents.

    Navigating to our own PoC server, or fetching from it, is not traffic to
    the target's estate and must not need a scope entry. Everything else goes
    through the shared, deterministic check.
    """
    host = urlparse(url).hostname
    if is_loopback(host):
        return host or ""
    return check(url)


def _in_scope(url: str, scope: dict) -> bool:
    host = urlparse(url).hostname
    return is_loopback(host) or host_allowed(host or "", scope)


def urls_in(expr: str, base: str | None = None) -> list[str]:
    """Every URL literal in an expression, relative ones resolved against the tab.

    `base` is the tab's current document URL: `fetch('/api/me')` is a request to
    the tab's own origin, and if the tab is parked somewhere out of scope that
    is where it goes.
    """
    found = []
    for m in _URL_RE.finditer(expr):
        u = m.group(0)
        found.append(u if u.startswith("http") else "https:" + u)
    # relative paths inside quotes: '/api/x', "/api/x", `/api/x`
    if base:
        for m in re.finditer(r"""['"`](/[^\s'"`]*)['"`]""", expr):
            found.append(urljoin(base, m.group(1)))
    return found


def is_networky(expr: str) -> bool:
    """True if this expression can put a byte on the wire."""
    return any(s in expr for s in _SENDERS) or bool(_URL_RE.search(expr))


def gate(expr: str, base: str | None = None) -> list[str]:
    """Scope-check every URL an expression names. Raises before anything runs.

    Returns the list of URLs it cleared, so the caller can log what it approved.
    """
    urls = urls_in(expr, base)
    if not urls:
        return []
    scope = load_scope()
    bad = sorted({u for u in urls if not _in_scope(u, scope)})
    if bad:
        raise ScopeRefusal(
            "SCOPE REFUSAL: the expression names "
            + ", ".join(urlparse(u).hostname or u for u in bad)
            + f", not in scope for '{scope.get('target', '?')}'. "
            "Nothing was evaluated and nothing was sent.")
    return urls


# ------------------------------------------------------- CDP plumbing

def _connect(port: int, want: str | None = None):
    tab = _page_tab(port, want)
    ws = websocket.create_connection(tab["webSocketDebuggerUrl"],
                                     timeout=90, suppress_origin=True)
    return ws, tab


def _drain(ws, sink: list, seconds: float) -> None:
    """Collect trailing Network events after an evaluation returns."""
    ws.settimeout(0.4)
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            _absorb(json.loads(ws.recv()), sink)
        except Exception:
            continue


def _absorb(m: dict, sink: list) -> None:
    meth = m.get("method")
    p = m.get("params", {})
    if meth == "Network.requestWillBeSent":
        r = p.get("request", {})
        sink.append({"id": p.get("requestId"), "method": r.get("method"),
                     "url": r.get("url", "")[:600],
                     "type": p.get("type"), "status": None})
    elif meth == "Network.responseReceived":
        resp = p.get("response", {})
        for rec in sink:
            if rec["id"] == p.get("requestId"):
                rec["status"] = resp.get("status")
                rec["mime"] = resp.get("mimeType")
                break


def _evaluate(ws, expr: str, sink: list, timeout: float = 60.0):
    ws.send(json.dumps({"id": 9, "method": "Runtime.evaluate",
                        "params": {"expression": expr, "returnByValue": True,
                                   "awaitPromise": True}}))
    ws.settimeout(1.0)
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            m = json.loads(ws.recv())
        except Exception:
            continue
        _absorb(m, sink)
        if m.get("id") == 9:
            res = m.get("result", {})
            if "exceptionDetails" in res:
                return {"__exception": str(res["exceptionDetails"])[:800]}
            return res.get("result", {}).get("value")
    return {"__timeout": timeout}


def _report_traffic(sink: list, tag: str, profile: str, expr: str) -> list[dict]:
    """Log what the tab actually sent, and name anything out of scope out loud."""
    if not sink:
        return []
    try:
        scope = load_scope()
    except ScopeRefusal:
        scope = {}
    offscope = []
    for rec in sink:
        ok = _in_scope(rec["url"], scope) if scope else None
        rec["in_scope"] = ok
        if ok is False:
            offscope.append(rec)
    evidence.log({"tool": "cdp", "tag": tag, "profile": profile,
                  "expr": expr, "requests": sink,
                  "offscope": len(offscope)})
    for rec in offscope:
        host = urlparse(rec["url"]).hostname
        print(f"  !! OUT OF SCOPE: the tab sent {rec['method']} to {host} "
              f"({evidence.scrub_text(rec['url'])[:120]}). Logged. Scope was not enforced on it "
              f"because the URL was not a literal in the expression.",
              file=sys.stderr)
    return offscope


# ------------------------------------------------------------ public lanes

def eval_js(profile: str, expr: str, url: str | None = None,
            settle: float = 6.0, want: str | None = None, tag: str = ""):
    """Evaluate JS in a live tab. Scope-gated, paced if it can send, logged."""
    port = port_for(profile)
    ws, tab = _connect(port, want)
    sink: list = []
    try:
        networky = is_networky(expr) or bool(url)
        if networky:
            # The tab's own document is the base for every relative URL in the
            # expression, so the gate needs to know where the tab is parked.
            gate(expr, tab.get("url"))
            ws.send(json.dumps({"id": 1, "method": "Network.enable"}))
        ws.send(json.dumps({"id": 2, "method": "Page.enable"}))
        if url:
            check_url(url)                 # refuses out-of-scope before any traffic
            pace(NAV_PACE)
            ws.send(json.dumps({"id": 3, "method": "Page.navigate",
                                "params": {"url": url}}))
            t0 = time.time()
            ws.settimeout(1.0)
            while time.time() - t0 < 45:
                try:
                    m = json.loads(ws.recv())
                except Exception:
                    continue
                _absorb(m, sink)
                if m.get("method") == "Page.loadEventFired":
                    break
            time.sleep(settle)
        elif networky:
            pace()                         # same global clock as every sender
        out = _evaluate(ws, expr, sink)
        if networky:
            _drain(ws, sink, 1.5)
            _report_traffic(sink, tag, profile, expr)
        return out
    finally:
        try:
            ws.close()
        except Exception:
            pass


def fetch(profile: str, url: str, method: str = "GET", headers=None,
          body: str | None = None, maxbody: int = 4000, tag: str = "",
          want: str | None = None, creds: str = "include"):
    """One authenticated request from the tab's own origin.

    This is the sanctioned browser-lane sender: the URL is scope-checked and
    paced here, and the expression is BUILT rather than typed, so there is no
    gap between what was checked and what runs.
    """
    check_url(url)                         # refuses before anything is built
    hdrs = {}
    for kv in headers or []:
        k, _, v = kv.partition(":")
        hdrs[k.strip()] = v.strip()
    init = {"method": method, "credentials": creds, "redirect": "manual"}
    if hdrs:
        init["headers"] = hdrs
    if body is not None:
        init["body"] = body

    expr = (
        "(async()=>{try{"
        f"const r=await fetch({json.dumps(url)},{json.dumps(init)});"
        "const h={};try{r.headers.forEach((v,k)=>{h[k]=v})}catch(e){}"
        "const b=await r.text();"
        "return JSON.stringify({status:r.status,type:r.type,url:r.url,"
        f"headers:h,len:b.length,body:b.slice(0,{int(maxbody)})}})"
        "}catch(e){return JSON.stringify({error:String(e)})}})()"
    )

    port = port_for(profile)
    ws, _tab = _connect(port, want)
    sink: list = []
    try:
        ws.send(json.dumps({"id": 1, "method": "Network.enable"}))
        pace()
        raw = _evaluate(ws, expr, sink)
        _drain(ws, sink, 1.5)
        _report_traffic(sink, tag or "cdp-fetch", profile, f"fetch {method} {url}")
    finally:
        try:
            ws.close()
        except Exception:
            pass
    try:
        return json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return {"raw": raw}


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

    f = sub.add_parser("fetch", help="one authenticated request from the tab's origin")
    f.add_argument("profile")
    f.add_argument("url")
    f.add_argument("-X", default="GET")
    f.add_argument("-H", action="append", help="'Key: value', repeatable")
    f.add_argument("-d", default=None, help="request body")
    f.add_argument("--maxbody", type=int, default=4000)
    f.add_argument("--tag", default="")
    f.add_argument("--want", help="pick the tab whose URL contains this")
    f.add_argument("--creds", default="include",
                   choices=["include", "same-origin", "omit"],
                   help="cookie policy; 'omit' gives the unauthenticated control")

    e = sub.add_parser("eval", help="evaluate JS in a live tab")
    e.add_argument("profile")
    e.add_argument("expr")
    e.add_argument("--url", help="navigate here first (scope-checked, paced)")
    e.add_argument("--want", help="pick the tab whose URL contains this")
    e.add_argument("--settle", type=float, default=6.0)
    e.add_argument("--tag", default="", help="label stored on the evidence line")

    g = sub.add_parser("gate", help="dry-run the scope gate on an expression")
    g.add_argument("expr")
    g.add_argument("--base", help="pretend the tab is on this URL")

    a = p.parse_args()
    try:
        if a.cmd == "health":
            out = health(a.profile)
            print(json.dumps(out, indent=2))
            sys.exit(0 if out.get("ok") else 1)
        if a.cmd == "gate":
            cleared = gate(a.expr, a.base)
            print(json.dumps({"networky": is_networky(a.expr),
                              "cleared": cleared}, indent=1))
            sys.exit(0)
        if a.cmd == "fetch":
            print(json.dumps(fetch(a.profile, a.url, a.X, a.H, a.d,
                                   a.maxbody, a.tag, a.want, a.creds),
                             indent=1)[:12000])
            sys.exit(0)
        print(json.dumps(eval_js(a.profile, a.expr, a.url, a.settle, a.want, a.tag),
                         indent=1)[:12000])
    except ScopeRefusal as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    _main()
