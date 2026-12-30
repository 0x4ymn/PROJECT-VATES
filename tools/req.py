#!/usr/bin/env python3
"""
req — the standard VATES sender. Every live request should go through this.

What it guarantees, so you never have to remember:
  * SCOPE   — tools/scope.py refuses any host the target's scope file omits.
  * PACE    — tools/pace.py's machine-wide flock clock, shared with every
              other script and agent. You cannot out-run your own rate limit.
  * HEADER  — the researcher-identification header many programs mandate
              (e.g. Intigriti's X-Intigriti-Username) is attached to every
              request from config. Forgetting it can void a finding.
  * TLS     — curl_cffi impersonates real Chrome (JA3 + HTTP/2 fingerprint).
              Stock python-requests/httpx TLS is dropped outright by Akamai and
              several other edges. A null result from a fingerprinted client is
              an INSTRUMENT FAULT, not a negative — this avoids that whole class
              of false conclusion.
  * EVIDENCE— every request and response is appended to the engagement's
              evidence/requests.jsonl. If it is not logged, it did not happen.

Coherent Sec-Fetch-* metadata is generated per resource type, because some
origins return 401/503 to an incoherent set and that reads as "service down"
when the service is perfectly healthy.

USAGE
  req.py <url> [-X METHOD] [-H 'K: V']... [-d BODY] [--api] [--origin O]
         [--raw] [--tag LABEL] [--maxbody N]

  --api     XHR/fetch header profile. Use for JSON endpoints: the document
            profile makes many JSON APIs answer 401/503 even when healthy.
  --tag     a label stored on the evidence line, so a lane's requests are
            greppable afterwards.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pace import pace                      # noqa: E402
from scope import check, ScopeRefusal      # noqa: E402
import researcher                          # noqa: E402
import control                             # noqa: E402
import evidence                            # noqa: E402

try:
    from curl_cffi import requests
except ImportError:
    sys.exit("curl_cffi is required: pip install curl_cffi")

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))


def _config() -> dict:
    """Plain global config. The researcher header is NOT resolved here —
    tools/researcher.py is the single place that does it, so the scripted
    sender and the browser extension cannot disagree about who we are."""
    f = VATES_HOME / "config.json"
    return json.loads(f.read_text()) if f.is_file() else {}


# Sec-Fetch-* metadata by resource type.
#
# This was an if/elif ladder covering .js, .css, .json and "everything else".
# Everything else meant `document`/`navigate`, so a source map, an image or a
# font was fetched announcing itself as a top-level navigation — an incoherent
# set that some origins answer 401 or 503 to, which then reads as "the service
# is down" when it is perfectly healthy. That is the exact false-negative class
# this module's docstring promises to prevent, reintroduced by the default
# branch.
#
# A table instead of a ladder: adding a type is adding a row, and the rows that
# were missing (.map above all — this rig fetches a lot of source maps) are now
# present. Longest suffix wins, so .js.map is a map and not a script.
_RESOURCE_PROFILES: dict[str, tuple[str, str, str]] = {
    ".map":   ("empty",  "cors",    "*/*"),
    ".js":    ("script", "no-cors", "*/*"),
    ".mjs":   ("script", "no-cors", "*/*"),
    ".css":   ("style",  "no-cors", "text/css,*/*;q=0.1"),
    ".json":  ("empty",  "cors",    "application/json,text/plain,*/*"),
    ".xml":   ("empty",  "cors",    "application/xml,text/xml,*/*;q=0.9"),
    ".txt":   ("empty",  "cors",    "text/plain,*/*"),
    ".wasm":  ("empty",  "cors",    "application/wasm,*/*"),
    ".png":   ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".jpg":   ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".jpeg":  ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".gif":   ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".webp":  ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".svg":   ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".ico":   ("image",  "no-cors", "image/avif,image/webp,*/*;q=0.8"),
    ".woff2": ("font",   "cors",    "*/*"),
    ".woff":  ("font",   "cors",    "*/*"),
    ".ttf":   ("font",   "cors",    "*/*"),
}
_DOCUMENT_PROFILE = ("document", "navigate",
                     "text/html,application/xhtml+xml,application/xml;q=0.9,"
                     "image/avif,image/webp,*/*;q=0.8")


def _profile_for(path_lower: str) -> tuple[str, str, str]:
    """(Sec-Fetch-Dest, Sec-Fetch-Mode, Accept) for a URL path.

    Longest matching suffix wins; an unknown extension is a document, which is
    what a bare path like /en/portfolio genuinely is.
    """
    for ext in sorted(_RESOURCE_PROFILES, key=len, reverse=True):
        if path_lower.endswith(ext):
            return _RESOURCE_PROFILES[ext]
    return _DOCUMENT_PROFILE


def headers_for(url: str, extra, origin=None, api=False) -> list[tuple[str, str]]:
    """Ordered header list. Ordered, not a dict, so req_dup.py can share it."""
    cfg = _config()
    low = url.split("?")[0].lower()
    root = "/".join(url.split("/")[:3])
    lang = cfg.get("accept_language", "en-US,en;q=0.9")

    if api:
        h = [("Accept", "application/json, text/plain, */*"),
             ("Accept-Language", lang),
             ("Sec-Fetch-Dest", "empty"),
             ("Sec-Fetch-Mode", "cors"),
             ("Sec-Fetch-Site", "cross-site" if origin else "same-origin"),
             ("Referer", root + "/")]
    else:
        dest, mode, acc = _profile_for(low)
        h = [("Accept", acc), ("Accept-Language", lang),
             ("Sec-Fetch-Dest", dest), ("Sec-Fetch-Mode", mode),
             ("Sec-Fetch-Site", "cross-site" if origin else "same-origin")]
        if dest == "document":
            h += [("Upgrade-Insecure-Requests", "1"), ("Sec-Fetch-User", "?1")]
        else:
            h += [("Referer", root + "/")]

    if origin:
        h.append(("Origin", origin))

    # program-mandated researcher identification — from config, never hardcoded
    rh, extra_rh = researcher.resolve()
    if rh:
        h.append((rh["name"], rh["value"]))
    for k, v in extra_rh:
        h.append((k, v))

    # Some programmes mandate a marker inside the User-Agent IN ADDITION to the
    # header — the programme wants `X-Intigriti-Username: {u}` AND a UA ending
    # `<intigriti:{u}>`. Until this existed, req.py set no User-Agent at all and
    # relied on curl_cffi's impersonate="chrome", which supplies a stock Chrome
    # UA with no marker. The header made the traffic look identified while the
    # second mandated identifier was silently absent on every scripted request:
    # a green light over a broken rule, the same shape of bug as the browser
    # launcher had. The browser lane solves this with --user-agent; the scripted
    # lane solves it here, from the same `user_agent_suffix` scope-file key, so
    # the two lanes cannot drift apart.
    try:
        import scope as _scope                               # noqa: PLC0415
        _suffix = str(_scope.load_scope().get("user_agent_suffix") or "").strip()
    except Exception:
        _suffix = ""
    if _suffix and not any(k.lower() == "user-agent" for k, _ in h):
        # Keep it consistent with the impersonated TLS/HTTP2 fingerprint: a UA
        # claiming a browser the fingerprint does not match is its own tell.
        h.append(("User-Agent",
                  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, "
                  "like Gecko) Chrome/148.0.0.0 Safari/537.36 " + _suffix))

    for kv in extra or []:
        k, _, v = kv.partition(":")
        h.append((k.strip(), v.strip()))
    return h


def log(rec: dict) -> None:
    """Append to the engagement log. tools/evidence.py owns the path, so the
    scripted lane and the browser lane cannot write to two different files."""
    evidence.log(rec)


def build_argparser(prog: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog)
    p.add_argument("url")
    p.add_argument("-X", default="GET")
    p.add_argument("-H", action="append")
    p.add_argument("-d", default=None)
    p.add_argument("--origin")
    p.add_argument("--api", action="store_true")
    p.add_argument("--raw", action="store_true")
    p.add_argument("--tag", default="")
    p.add_argument("--maxbody", type=int, default=600)
    p.add_argument("--logbody", type=int, default=4000,
                   help="response bytes kept in the evidence log")
    p.add_argument("--pace", type=float, default=None)
    # The control pass. See tools/control.py for why this is a first-class flag
    # and not something to remember: the same mistake was caught five times by
    # hand in one engagement.
    p.add_argument("--control", metavar="URL",
                   help="send this URL too and report whether the real response "
                        "discriminates anything (scope-checked and logged like "
                        "any other request)")
    p.add_argument("--control-sub", metavar="OLD=NEW",
                   help="derive the control URL by substituting OLD with NEW, "
                        "e.g. --control-sub <real-id>=00000000000000000000000000000000")
    return p


def _emit(rec: dict, tool: str) -> None:
    """The ONE place a request outcome is written down.

    Every path through this module ends here — cleared and sent, refused by the
    gate, or failed in transport. That is structural, not a convention: defect
    #7 was a refusal path that exited through sys.exit() without logging, so the
    evidence file could not tell "the gate held" from "nobody ever tried", and a
    reviewer had only the operator's word for which it was. The fix was not to
    patch that one branch but to remove the possibility of another.
    """
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    rec.setdefault("tool", tool)
    try:
        log(rec)
    except Exception:
        pass            # a logging failure must not decide whether a lane dies
    if os.environ.get("VATES_ARTEX_LIVE") == "1":
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from artex import send_live                    # noqa: PLC0415
            send_live(rec)
        except Exception:
            pass        # best-effort: a recorder outage must never cost a probe


def _fire(a, pairs, tool, url, tag):
    """Gate, pace, send, log — for exactly one request.

    Returns (response, record). Raises ScopeRefusal if the gate held; the
    refusal is logged before it propagates, because a refusal is evidence.
    """
    # Layer 2 first: the operator's never_fire list stops the request before the
    # scope gate is even consulted, and the heuristics print their cautions while
    # there is still time for them to matter.
    try:
        import preflight                                   # noqa: PLC0415
        preflight.enforce(a.X, url, a.d)
    except SystemExit:
        raise
    except Exception:
        pass            # the advisory layer must never be the reason a lane dies

    # Layer 1: the deterministic floor. The method is passed so that a layer-3
    # grant issued for reads cannot be spent on a write.
    try:
        check(url, method=a.X)
    except ScopeRefusal as e:
        _emit({"tag": tag, "method": a.X, "url": url, "status": None,
               "refused": True, "sent": False, "refusal": str(e)}, tool)
        raise

    waited = pace(a.pace)
    t0 = time.time()
    try:
        r = requests.request(a.X, url, headers=pairs, data=a.d,
                             impersonate="chrome", timeout=40, allow_redirects=False)
    except Exception as e:
        # A transport failure is an EVENT, not an absence. Logging it is what
        # separates "the host did not answer" from "this lane was never run" —
        # and a null from a timed-out client is an instrument fault, which is
        # precisely the conclusion this rig exists to stop you drawing.
        _emit({"tag": tag, "method": a.X, "url": url, "status": None,
               "sent": True, "error": f"{type(e).__name__}: {e}"}, tool)
        sys.exit(f"ERROR {type(e).__name__}: {e}")
    dt = int((time.time() - t0) * 1000)

    rec = {"tag": tag, "method": a.X, "url": url, "req_headers": pairs,
           "body": a.d, "status": r.status_code, "ms": dt,
           "resp_headers": dict(r.headers), "len": len(r.content),
           "paced_s": round(waited, 2), "sent": True,
           # kept for the evidence trail and for the ARTEX mirror; capped so a
           # large download cannot bloat the log into uselessness
           "resp_body": r.text[:a.logbody]}
    _emit(rec, tool)
    return r, rec


def _report(a, r, url, dt_tag=""):
    print(f"{a.X} {url}" + (f"   [{dt_tag}]" if dt_tag else ""))
    print(f"  -> {r.status_code}  {len(r.content)}b  "
          f"{r.headers.get('content-type', '')}")
    for k in ("location", "access-control-allow-origin",
              "access-control-allow-credentials", "access-control-allow-methods",
              "cache-control", "age", "x-cache", "vary", "set-cookie",
              "server-timing", "x-amzn-requestid"):
        if k in r.headers:
            print(f"  {k}: {r.headers[k][:160]}")
    if r.content:
        print(f"  body[:{a.maxbody}]: {r.text[:a.maxbody]}".replace("\n", " "))


def send(a, pairs, tool="req"):
    try:
        r, rec = _fire(a, pairs, tool, a.url, a.tag)
    except ScopeRefusal as e:
        sys.exit(str(e))

    if a.raw:
        sys.stdout.write(r.text)
    else:
        _report(a, r, a.url, a.tag)

    # ---- the control pass ---------------------------------------------------
    ctrl_url = getattr(a, "control", None)
    sub = getattr(a, "control_sub", None)
    if sub and not ctrl_url:
        try:
            ctrl_url = control.derive(a.url, sub)
        except ValueError as e:
            sys.exit(f"--control-sub: {e}")
    if not ctrl_url:
        return r

    # The control is a real request: same gate, same clock, same log. A control
    # that skipped any of those would be exactly the untracked traffic this
    # module exists to make impossible.
    ctrl_headers = headers_for(ctrl_url, a.H, a.origin, api=a.api)
    try:
        cr, _ = _fire(a, ctrl_headers, tool, ctrl_url, (a.tag or "") + ":control")
    except ScopeRefusal as e:
        sys.exit(f"control request refused by scope: {e}")

    verdict = control.compare(
        {"status": r.status_code, "body": r.text, "headers": dict(r.headers)},
        {"status": cr.status_code, "body": cr.text, "headers": dict(cr.headers)})
    print(control.render(verdict, a.url, ctrl_url))
    _emit({"tag": (a.tag or "") + ":verdict", "method": a.X, "url": a.url,
           "control_url": ctrl_url, "sent": False,
           "control_verdict": verdict["verdict"], "control_axis": verdict["axis"],
           "control_detail": verdict["detail"]}, tool)
    return r


def main():
    a = build_argparser("req.py").parse_args()
    send(a, headers_for(a.url, a.H, a.origin, api=a.api), tool="req")


if __name__ == "__main__":
    main()
