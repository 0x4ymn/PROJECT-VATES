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
  health(profile)              harness self-test — see below
  health --auth-probe URL      ask the SERVER whether the session is still live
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

import datetime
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

# Absolute URLs, and protocol-relative ones.
#
# The comment that used to sit here claimed bare `//host` was not matched. It
# was — the alternation makes the scheme optional — and on 2026-12-28 that cost
# a real refusal: the expression
#
#     /app\.example\.com\/v2\//.test(u)
#
# contains `//` where the JS regex literal closes, so the matcher produced the
# "URL" `//.test(u`, urlparse() handed back the "hostname" `.test(u`, and the
# gate refused an expression that named no host at all. The operator worked
# around it by rewriting the JS with indexOf. A gate that has to be worked
# around is a gate that will eventually be switched off, so it is fixed here
# rather than documented as a quirk.
#
# The fix is NOT to narrow what is extracted — that would be a loosening, and
# this module's whole job is to be paranoid. It is to insist that what was
# extracted can actually BE a host (see _plausible_host). A string that cannot
# resolve cannot carry a byte to the target's estate, so declining to treat it
# as a URL refuses nothing that was ever reachable.
_URL_RE = re.compile(r"""(?:https?:)?//[^\s'"`)\\<>]+""")

# A hostname, an IPv4 literal, or a bracketed IPv6 one. Anything else that the
# matcher scraped out of an expression is punctuation, not a destination.
_HOSTISH = re.compile(
    r"""^(?:
          (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}   # name.tld
        | (?:\d{1,3}\.){3}\d{1,3}                                 # 1.2.3.4
        | \[[0-9a-f:]+\]                                          # [::1]
        | localhost
        )$""", re.I | re.X)


def _plausible_host(host: str | None) -> bool:
    """Could this string be somewhere a request actually goes?

    Deliberately syntactic: this answers "is this a host", never "is this host
    in scope". Scope is scope.py's decision and stays there.
    """
    h = (host or "").strip().rstrip(".")
    if not h or len(h) > 253:
        return False
    return bool(_HOSTISH.match(h))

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
        u = u if u.startswith("http") else "https:" + u
        # Drop matches that are not addressable. See _plausible_host and the
        # note on _URL_RE: this cannot admit traffic, it only stops the gate
        # refusing expressions that name no destination.
        if _plausible_host(urlparse(u).hostname):
            found.append(u)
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


def _now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _absorb(m: dict, sink: list) -> None:
    """Capture what the tab sent, with enough detail to REPLAY it.

    V16: this used to record only id/method/url/type/status. A PoC that a
    triager cannot reconstruct is not evidence, so the mandated researcher
    header, the response size and both header sets are captured too.
    """
    meth = m.get("method")
    p = m.get("params", {})
    if meth == "Network.requestWillBeSent":
        r = p.get("request", {})
        sink.append({"id": p.get("requestId"), "method": r.get("method"),
                     "url": r.get("url", "")[:600],
                     "type": p.get("type"), "status": None,
                     "req_headers": sorted((r.get("headers") or {}).items()),
                     "post_data": (r.get("postData") or "")[:2000] or None,
                     "resp_headers": None, "len": None})
    elif meth == "Network.responseReceived":
        resp = p.get("response", {})
        for rec in sink:
            if rec["id"] == p.get("requestId"):
                rec["status"] = resp.get("status")
                rec["mime"] = resp.get("mimeType")
                rec["resp_headers"] = {k.lower(): v for k, v
                                       in (resp.get("headers") or {}).items()}
                if resp.get("encodedDataLength"):
                    rec["len"] = int(resp["encodedDataLength"])
                break
    elif meth == "Network.requestWillBeSentExtraInfo":
        # The headers ACTUALLY put on the wire, after extension/declarativeNetRequest
        # rewrites. requestWillBeSent shows the renderer's view, which does NOT
        # include the mandated researcher header the MV3 ruleset injects. Logging
        # the renderer's view would under-report compliance and make the evidence
        # log lie about what was sent.
        for rec in sink:
            if rec["id"] == p.get("requestId"):
                wire = {k: v for k, v in (p.get("headers") or {}).items()}
                if wire:
                    rec["req_headers"] = sorted(wire.items())
                    rec["headers_source"] = "wire"
                break
    elif meth in ("Network.loadingFinished", "Network.dataReceived"):
        for rec in sink:
            if rec["id"] == p.get("requestId"):
                n = p.get("encodedDataLength")
                if n:
                    rec["len"] = int(n)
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
    # V16: one TOP-LEVEL row per request, same shape as a `req` row, so the
    # evidence log can be queried and a PoC rebuilt without unpacking a nested
    # array. The summary row is kept for the expression and scope verdict.
    for rec in sink:
        evidence.log({"tool": "cdp", "tag": tag, "profile": profile,
                      "method": rec.get("method"), "url": rec.get("url"),
                      "status": rec.get("status"), "len": rec.get("len"),
                      "mime": rec.get("mime"),
                      "req_headers": rec.get("req_headers"),
                      "resp_headers": rec.get("resp_headers"),
                      "post_data": rec.get("post_data"),
                      "in_scope": rec.get("in_scope"), "sent": True,
                      "headers_source": rec.get("headers_source", "renderer"),
                      "ts": _now(), "via": "cdp-eval"})
    evidence.log({"tool": "cdp", "tag": tag, "profile": profile,
                  "expr": expr, "requests": sink,
                  "offscope": len(offscope), "ts": _now(),
                  "row_kind": "summary"})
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


# ------------------------------------------------------------ file upload
#
# WHY THIS VERB EXISTS (defect #9)
# --------------------------------
# On 2026-12-28 a bounded, authorised test — upload one image, share it, delete
# the album, see whether the asset is still served — could not be run at all,
# because this rig had no way to put a file into a page. Six approaches were
# tried and all six failed:
#
#   1. no <input type=file> in the DOM          (the app creates it on demand)
#   2. the native picker                         (nothing can drive it)
#   3. a recursive shadow-DOM walk, depth 12     (0 inputs found)
#   4. patching showOpenFilePicker               (never consumed)
#   5. a synthesised DragEvent drop               rejected — isTrusted was false
#   6. the REST API directly                      403; the token may not create assets
#
# The test was recorded as UNTESTED rather than as a null, which was the right
# call and still a lane lost to tooling.
#
# Approaches 1-4 and 6 are app-specific. Approach 5 failed for a reason that is
# general and fixable: a script-made event carries isTrusted=false, and every
# serious upload widget checks it. CDP does not have that problem — Input and
# DOM events arrive through the same path as a real user's, so isTrusted is
# true. That is the whole reason this is a CDP verb and not a bit of JS.
#
# Two paths, because apps are built both ways:
#   --selector  the input already exists   -> DOM.setFileInputFiles on it
#   --click     the input appears on click -> intercept the chooser, dispatch a
#               REAL mouse click through Input, then fill the chooser the app
#               opened. This is the one that answers case 1 above.
#
# Scope: the file is a write to the tab's own origin, so the TAB's URL is what
# gets checked. Uploading is a mutation — only ever to an account you own.


def _call(ws, mid: int, method: str, params: dict, sink: list, timeout: float = 25.0):
    """One CDP command, waiting for its reply. Events seen meanwhile are kept."""
    ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
    ws.settimeout(1.0)
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            m = json.loads(ws.recv())
        except Exception:
            continue
        _absorb(m, sink)
        if m.get("id") == mid:
            if "error" in m:
                raise RuntimeError(f"{method}: {m['error'].get('message', m['error'])}")
            return m.get("result", {})
    raise TimeoutError(f"{method} did not answer within {timeout}s")


def _await_event(ws, method: str, sink: list, timeout: float = 25.0) -> dict:
    ws.settimeout(1.0)
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            m = json.loads(ws.recv())
        except Exception:
            continue
        _absorb(m, sink)
        if m.get("method") == method:
            return m
    raise TimeoutError(f"{method} never fired within {timeout}s")


def _node_for(ws, selector: str, sink: list) -> int:
    doc = _call(ws, 110, "DOM.getDocument", {"depth": -1, "pierce": True}, sink)
    root = (doc.get("root") or {}).get("nodeId")
    if not root:
        raise RuntimeError("DOM.getDocument returned no root")
    hit = _call(ws, 111, "DOM.querySelector",
                {"nodeId": root, "selector": selector}, sink)
    nid = hit.get("nodeId")
    if not nid:
        raise RuntimeError(
            f"no element matches {selector!r}. querySelector does NOT pierce "
            f"shadow roots — if the control is inside one, target the host "
            f"element instead, or use --click on something that is reachable.")
    return nid


def upload(profile: str, file_path: str, selector: str | None = None,
           click: str | None = None, want: str | None = None,
           tag: str = "", settle: float = 4.0) -> dict:
    """Put a real file into a page. Returns what the tab sent as a result."""
    f = Path(file_path).expanduser().resolve()
    if not f.is_file():
        raise SystemExit(f"no such file: {f}")
    if not selector and not click:
        raise SystemExit("upload needs --selector <css> (an existing file input) "
                         "or --click <css> (the control that opens the picker)")

    port = port_for(profile)
    ws, tab = _connect(port, want)
    sink: list = []
    out = {"file": str(f), "bytes": f.stat().st_size, "profile": profile}
    try:
        # The upload goes to wherever the tab is parked. Check that, not the
        # file: a tab sitting out of scope is an out-of-scope write.
        tab_url = tab.get("url") or ""
        out["tab_url"] = tab_url
        check_url(tab_url)

        _call(ws, 101, "Network.enable", {}, sink)
        _call(ws, 102, "Page.enable", {}, sink)
        _call(ws, 103, "DOM.enable", {}, sink)
        _call(ws, 104, "Runtime.enable", {}, sink)
        pace()                                  # a write is traffic like any other

        if selector:
            nid = _node_for(ws, selector, sink)
            _call(ws, 120, "DOM.setFileInputFiles",
                  {"files": [str(f)], "nodeId": nid}, sink)
            out["path_taken"] = f"direct input {selector}"
        else:
            # Intercept the chooser BEFORE the click, or the native dialog opens
            # and nothing can drive it. This is failure mode 2 above.
            _call(ws, 130, "Page.setInterceptFileChooserDialog",
                  {"enabled": True}, sink)
            try:
                nid = _node_for(ws, click, sink)
                box = _call(ws, 131, "DOM.getBoxModel", {"nodeId": nid}, sink)
                quad = (box.get("model") or {}).get("content") or []
                if len(quad) < 8:
                    raise RuntimeError(
                        f"{click!r} has no layout box — it is hidden or "
                        f"zero-sized, so a click cannot land on it.")
                x = (quad[0] + quad[2] + quad[4] + quad[6]) / 4
                y = (quad[1] + quad[3] + quad[5] + quad[7]) / 4
                # Input-domain events carry isTrusted=true. This is the whole
                # point: a dispatchEvent() from JS does not, and that is what
                # failure mode 5 ran into.
                for typ in ("mousePressed", "mouseReleased"):
                    _call(ws, 132 if typ == "mousePressed" else 133,
                          "Input.dispatchMouseEvent",
                          {"type": typ, "x": x, "y": y, "button": "left",
                           "clickCount": 1}, sink)
                ev = _await_event(ws, "Page.fileChooserOpened", sink, timeout=20)
                backend = (ev.get("params") or {}).get("backendNodeId")
                if not backend:
                    raise RuntimeError(
                        "the chooser opened but carried no backendNodeId; "
                        "cannot address the input it belongs to.")
                _call(ws, 134, "DOM.setFileInputFiles",
                      {"files": [str(f)], "backendNodeId": backend}, sink)
                out["path_taken"] = f"intercepted chooser via click {click}"
            finally:
                try:
                    _call(ws, 139, "Page.setInterceptFileChooserDialog",
                          {"enabled": False}, sink, timeout=8)
                except Exception:
                    pass        # leaving interception on would wedge the profile

        # Whatever the app does next — a presign, a PUT, a multipart POST — is
        # traffic, and it is captured and scope-checked like any other.
        _drain(ws, sink, settle)
        out["requests"] = _summarise(sink)
        _report_traffic(sink, tag or "upload", profile,
                        f"upload {f.name} via {out['path_taken']}")
        return out
    finally:
        try:
            ws.close()
        except Exception:
            pass


def _summarise(sink: list) -> list[dict]:
    return [{"method": r.get("method"), "url": (r.get("url") or "")[:160],
             "status": r.get("status")} for r in sink]


def health(profile: str, auth_probe: str | None = None) -> dict:
    """Harness self-test. Call this before believing any negative.

    Without --auth-probe this reads the tab's own state and sends nothing. That
    is not enough to call a profile healthy: a session can expire while the tab
    still renders the authenticated page it loaded before the cookie died, and
    the title, origin and readyState all keep reporting the old truth (V15).
    Pass --auth-probe with a path only a logged-in user may fetch, and health
    asks the server instead of the document.
    """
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
    if auth_probe:
        st["auth_probe"] = auth_probe
        js = (
            "(async()=>{try{"
            "const r=await fetch(" + json.dumps(auth_probe) + ",{credentials:'include'});"
            "const t=await r.text();"
            "return JSON.stringify({status:r.status,redirected:r.redirected,"
            "final:String(r.url).slice(0,200),len:t.length,"
            "login:/(type=[\"']?password|name=[\"']?(password|login)\b|"
            "sign ?in|log ?in to|/customer/account/login)/i.test(t)});"
            "}catch(e){return JSON.stringify({err:String(e).slice(0,200)})}})()"
        )
        try:
            probe_raw = eval_js(profile, js, tag="cdp-health-auth")
            a = json.loads(probe_raw) if isinstance(probe_raw, str) else {}
        except Exception as exc:                       # noqa: BLE001
            a = {"err": str(exc)[:200]}
        st["auth"] = a
        if a.get("err"):
            problems.append(f"auth probe could not run ({a['err']}) — treat this "
                            "profile as unknown, not healthy.")
        elif a.get("redirected"):
            problems.append(
                f"auth probe REDIRECTED to {a.get('final')} — the session is not "
                "live. Every authenticated fetch from this profile is landing on "
                "a login page. Re-authenticate before probing.")
        elif a.get("login"):
            problems.append(
                "auth probe returned a login page with no redirect — the session "
                "is dead and the app answers 200 either way. Re-authenticate.")
        elif a.get("status") and int(a["status"]) >= 400:
            problems.append(f"auth probe returned HTTP {a['status']} — the path may "
                            "be wrong, or access was refused. Not a healthy profile.")
        else:
            st["authed"] = True

    st.update({"profile": profile, "ok": not problems, "problems": problems})
    if auth_probe and not problems:
        st["why"] = "session verified against the server, not the rendered title"
    return st


def _main() -> None:
    import argparse
    p = argparse.ArgumentParser(prog="cdp.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("health", help="harness self-test (run this first)")
    h.add_argument("profile")
    h.add_argument("--auth-probe", metavar="URL", default=None,
                   help="fetch a logged-in-only path and report whether the session "
                        "is actually live. Without it, health can only read the "
                        "document, which keeps reporting a session that has expired.")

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

    u = sub.add_parser("upload", help="put a real file into the page (defect #9)")
    u.add_argument("profile")
    u.add_argument("file")
    u.add_argument("--selector", help="CSS for an EXISTING <input type=file>")
    u.add_argument("--click", help="CSS for the control that OPENS the picker; "
                                   "the chooser is intercepted and filled")
    u.add_argument("--want", help="pick the tab whose URL contains this")
    u.add_argument("--settle", type=float, default=4.0)
    u.add_argument("--tag", default="")

    a = p.parse_args()
    try:
        if a.cmd == "health":
            out = health(a.profile, auth_probe=a.auth_probe)
            print(json.dumps(out, indent=2))
            sys.exit(0 if out.get("ok") else 1)
        if a.cmd == "gate":
            cleared = gate(a.expr, a.base)
            print(json.dumps({"networky": is_networky(a.expr),
                              "cleared": cleared}, indent=1))
            sys.exit(0)
        if a.cmd == "upload":
            print(json.dumps(upload(a.profile, a.file, a.selector, a.click,
                                    a.want, a.tag, a.settle), indent=1)[:12000])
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
