#!/usr/bin/env python3
"""
evidence — one place that decides where the engagement's request log lives, and
one function that appends to it.

WHY THIS IS ITS OWN MODULE
Every lane that puts a byte on the wire has to land in the SAME log, or the log
stops being evidence. The scripted sender (tools/req.py) and the browser lane
(tools/cdp/cdp.py) used to each decide for themselves; two implementations of
"where does this go" is one implementation too many, and the moment they drift
the browser's requests become invisible to anything reading requests.jsonl.

A triager replays what is in this file. A probe that is not in it did not
happen, as far as the report is concerned — and a probe that went somewhere it
should not have gone is far worse when it is also unlogged.

LAYOUT
    $VATES_WORKSPACE/<target>/evidence/requests.jsonl    (one JSON object/line)

The log is append-only by convention: nothing here rewrites or prunes it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))

# Headers whose VALUE is our own secret. Redacted on the way into the log.
#
# The split is deliberate and is the whole design: what WE send is our
# credential and is never the finding, so it is fingerprinted. What the SERVER
# sends back is the evidence, so it is kept — with one exception below.
SECRET_REQ_HEADERS = {
    "cookie", "authorization", "proxy-authorization", "x-api-key", "x-apikey",
    "api-key", "x-auth-token", "x-session-token", "x-csrf-token", "x-xsrf-token",
    "authentication", "x-amz-security-token", "x-access-token", "x-refresh-token",
}

# Set-Cookie is the server handing US a session. The VALUE is a credential; the
# ATTRIBUTES (HttpOnly, SameSite, Secure, Path, Domain, Max-Age) are very often
# the finding itself, so they survive intact.
_COOKIE_ATTR = re.compile(
    r"^\s*(httponly|secure|samesite|path|domain|max-age|expires|priority|partitioned)\b",
    re.I)


def fingerprint(value: str) -> str:
    """A stable, non-reversible stand-in for a secret.

    Keeping a fingerprint rather than dropping the header outright preserves the
    two things evidence actually needs from a credential: that one was sent, and
    whether two requests used the SAME one. Which account a response belongs to
    is exactly the question an access-control finding turns on, and `[redacted]`
    on every line cannot answer it.
    """
    h = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
    return f"<redacted sha256:{h} len={len(value)}>"


def _redact_set_cookie(value: str) -> str:
    out = []
    for i, part in enumerate(value.split(";")):
        if i == 0 and "=" in part:
            name, _, val = part.partition("=")
            out.append(f"{name}={fingerprint(val)}")
        elif _COOKIE_ATTR.match(part):
            out.append(part)                       # attributes ARE the evidence
        else:
            out.append(part)
    return ";".join(out)


def redact(rec: dict) -> dict:
    """Fingerprint our own credentials before they reach the log.

    requests.jsonl lives in the workspace, gets tarred into archives, gets
    pushed to a recorder and gets read back months later. Every one of those is
    a place a live session cookie should not be. Set
    `"evidence": {"keep_secrets": true}` in config.json to opt out, knowing
    exactly what you are opting into.
    """
    if _keep_secrets():
        return rec

    def _hdrs(h, responses: bool):
        # req.py keeps request headers as an ORDERED LIST of pairs (order and
        # duplicates are themselves evidence); responses come back as a dict.
        # Both shapes go in and the same shape comes out.
        if isinstance(h, dict):
            items, as_dict = list(h.items()), True
        elif isinstance(h, list):
            items = [(e[0], e[1]) for e in h
                     if isinstance(e, (list, tuple)) and len(e) == 2]
            if len(items) != len(h):
                return h                           # unknown shape: leave it alone
            as_dict = False
        else:
            return h
        out = []
        for k, v in items:
            lk = str(k).lower()
            if responses and lk == "set-cookie":
                out.append((k, _redact_set_cookie(str(v))))
            elif not responses and lk in SECRET_REQ_HEADERS:
                out.append((k, fingerprint(str(v))))
            else:
                out.append((k, v))
        return dict(out) if as_dict else [list(t) for t in out]

    rec = dict(rec)
    if "req_headers" in rec:
        rec["req_headers"] = _hdrs(rec["req_headers"], responses=False)
    if "resp_headers" in rec:
        rec["resp_headers"] = _hdrs(rec["resp_headers"], responses=True)
    rec["redacted"] = True
    return rec


def _keep_secrets() -> bool:
    if os.environ.get("VATES_KEEP_SECRETS") == "1":
        return True
    try:
        cfg = json.loads((VATES_HOME / "config.json").read_text())
    except Exception:
        return False
    return bool((cfg.get("evidence") or {}).get("keep_secrets"))


def current_target() -> str:
    """The target whose evidence directory we are writing to."""
    t = os.environ.get("VATES_TARGET")
    if t:
        return t
    p = VATES_HOME / "state" / "current-target"
    return (p.read_text().strip() or "unscoped") if p.is_file() else "unscoped"


def path() -> Path:
    ws = Path(os.environ.get("VATES_WORKSPACE", str(Path.home() / "vates-workspace")))
    return ws / current_target() / "evidence" / "requests.jsonl"


def log(rec: dict) -> Path:
    """Append one record, credentials fingerprinted. Returns the file written."""
    rec = redact(rec)
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as f:
        f.write(json.dumps(rec, default=str) + "\n")
    return p
