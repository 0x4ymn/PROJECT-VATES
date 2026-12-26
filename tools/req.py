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

try:
    from curl_cffi import requests
except ImportError:
    sys.exit("curl_cffi is required: pip install curl_cffi")

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))


def _config() -> dict:
    """Global config, with the CURRENT TARGET's scope file layered on top.

    The researcher-identification header is per-PROGRAM, not per-machine:
    Intigriti wants X-Intigriti-Username, HackerOne wants its own, and the
    value differs per program. A single global header would quietly send the
    wrong programme's handle to the wrong target — which voids a finding just
    as surely as sending none. So the scope file wins when it names one.

    In a scope file, write either form:
        "researcher_header": {"name": "X-Intigriti-Username", "value": "..."}
        "headers": {"X-Intigriti-Username": "..."}
    """
    f = VATES_HOME / "config.json"
    cfg = json.loads(f.read_text()) if f.is_file() else {}
    try:
        from scope import load_scope
        sc = load_scope()
    except Exception:
        return cfg
    rh = sc.get("researcher_header")
    if not rh:
        hs = sc.get("headers") or {}
        if len(hs) == 1:
            k, v = next(iter(hs.items()))
            rh = {"name": k, "value": v}
        elif hs:
            # several — attach them all, first as the named one
            items = list(hs.items())
            rh = {"name": items[0][0], "value": items[0][1]}
            cfg["extra_headers"] = items[1:]
    if rh and rh.get("name") and rh.get("value"):
        cfg["researcher_header"] = rh
    return cfg


def _evidence_path() -> Path:
    ws = Path(os.environ.get("VATES_WORKSPACE", str(Path.home() / "vates-workspace")))
    target = os.environ.get("VATES_TARGET")
    if not target:
        p = VATES_HOME / "state" / "current-target"
        target = p.read_text().strip() if p.is_file() else "unscoped"
    return ws / target / "evidence" / "requests.jsonl"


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
        if low.endswith(".js"):
            dest, mode, acc = "script", "no-cors", "*/*"
        elif low.endswith(".css"):
            dest, mode, acc = "style", "no-cors", "text/css,*/*;q=0.1"
        elif low.endswith(".json"):
            dest, mode, acc = "empty", "cors", "application/json,text/plain,*/*"
        else:
            dest, mode, acc = ("document", "navigate",
                               "text/html,application/xhtml+xml,application/xml;q=0.9,"
                               "image/avif,image/webp,*/*;q=0.8")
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
    rh = cfg.get("researcher_header")
    if rh and rh.get("name") and rh.get("value"):
        h.append((rh["name"], rh["value"]))
    for k, v in cfg.get("extra_headers") or []:
        h.append((k, v))

    for kv in extra or []:
        k, _, v = kv.partition(":")
        h.append((k.strip(), v.strip()))
    return h


def log(rec: dict) -> None:
    p = _evidence_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as f:
        f.write(json.dumps(rec) + "\n")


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
    return p


def send(a, pairs, tool="req"):
    try:
        check(a.url)
    except ScopeRefusal as e:
        sys.exit(str(e))

    waited = pace(a.pace)
    t0 = time.time()
    try:
        r = requests.request(a.X, a.url, headers=pairs, data=a.d,
                             impersonate="chrome", timeout=40, allow_redirects=False)
    except Exception as e:
        sys.exit(f"ERROR {type(e).__name__}: {e}")
    dt = int((time.time() - t0) * 1000)

    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "tool": tool, "tag": a.tag,
           "method": a.X, "url": a.url, "req_headers": pairs, "body": a.d,
           "status": r.status_code, "ms": dt, "resp_headers": dict(r.headers),
           "len": len(r.content), "paced_s": round(waited, 2),
           # kept for the evidence trail and for the ARTEX mirror; capped so a
           # large download cannot bloat the log into uselessness
           "resp_body": r.text[:a.logbody]}
    log(rec)
    if os.environ.get("VATES_ARTEX_LIVE") == "1":
        # best-effort: a recorder outage must never cost a probe
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from artex import send_live
            send_live(rec)
        except Exception:
            pass

    if a.raw:
        sys.stdout.write(r.text)
        return r
    print(f"{a.X} {a.url}" + (f"   [{a.tag}]" if a.tag else ""))
    print(f"  -> {r.status_code}  {dt}ms  {len(r.content)}b  "
          f"{r.headers.get('content-type', '')}")
    for k in ("location", "access-control-allow-origin",
              "access-control-allow-credentials", "access-control-allow-methods",
              "cache-control", "age", "x-cache", "vary", "set-cookie",
              "server-timing", "x-amzn-requestid"):
        if k in r.headers:
            print(f"  {k}: {r.headers[k][:160]}")
    if r.content:
        print(f"  body[:{a.maxbody}]: {r.text[:a.maxbody]}".replace("\n", " "))
    return r


def main():
    a = build_argparser("req.py").parse_args()
    send(a, headers_for(a.url, a.H, a.origin, api=a.api), tool="req")


if __name__ == "__main__":
    main()
