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

# OUR secrets can also ride inside a FREE-TEXT field rather than as a header
# value: an evaluated expression (`vates cdp eval`), a captured redirect URL, a
# request body. The header path above cannot see them — there is no header name
# to key off — so a credential-SHAPED substring is fingerprinted in place while
# the code, path and query keys around it stay as evidence. Over-scrubbing OUR
# OWN input is the safe direction; a token reaching the log is the failure these
# guard against.

# One shared vocabulary of secret-NAMED keys, so the rules below cannot drift. A
# real key may wear a prefix or a suffix (new_password, authToken, X-Api-Key,
# password_confirmation), so _SECRET_KEY allows both around the keyword.
_SECRET_KW = (
    r"(?:bearer|basic|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"auth[_-]?token|csrf[_-]?token|xsrf[_-]?token|session[_-]?token|"
    r"client[_-]?secret|api[_-]?key|apikey|token|secret|password|passwd|pwd|"
    r"authorization|authentication|cookie|session)")
_SECRET_KEY = r"(?<![\w])[\w.\-]{0,24}?" + _SECRET_KW + r"[\w\-]{0,24}?"

# A bare JWT anywhere (three base64url segments).
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
# A secret-named key assigned a QUOTED literal:  token:"…"  'Authorization':'…'
#   password2="…"   and the escaped form  \"password\":\"…\".  The separator is
# = or : ONLY — never a comma, because a comma lets a secret-named VALUE pose as
# the next key and leak the value after it (grant_type/password OAuth bodies).
# Quotes may be ' " or `; the value may contain the other quote. The function-
# call comma form is handled separately by _CALL_SECRET_RE.
_QUOTED_SECRET_RE = re.compile(
    r"(?i)(" + _SECRET_KEY + r"\\?['\"`]?\s*[=:]\s*)\\?(['\"`])"
    r"((?:(?!\\?\2).){4,}?)\\?(\2)")
# The function-call / array form  setItem('access_token','…')  header('X-Api-Key',
# '…')  ['token','…'] : a quoted secret-named key, a comma, then the quoted value.
_CALL_SECRET_RE = re.compile(
    r"(?i)([(,\[]\s*(['\"`])[\w.\-]{0,32}?" + _SECRET_KW +
    r"[\w.\-]{0,32}?\2\s*,\s*)(['\"`])((?:(?!\3).){4,}?)(\3)")
# An unquoted opaque Bearer token (JWTs already handled above).
_BEARER_RE = re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=\-]{12,})")
# A credential carried in a URL query/fragment (OAuth redirect, ?token=…) or a
# urlencoded body (password=…), possibly inside a quote/backtick string literal.
# Anchored to a delimiter, a quote, or the start of the string.
_URL_SECRET_RE = re.compile(
    r"(?i)((?:^|[?&#'\"`])[\w\-]{0,24}?" + _SECRET_KW +
    r"[\w\-]{0,24}?=)([^&#\s'\"`]{6,})")
# A value that is only an auth scheme word (no token) — not a secret.
_SCHEME_ONLY_RE = re.compile(r"(?i)\s*(?:bearer|basic|negotiate|token|session)\s*")

# How much of the evaluated expression to keep in the log. Applied AFTER scrub
# (see log()) so truncation can never cut a token out of a pattern's reach.
EXPR_MAX = 400

# Top-level record fields that are free text rather than structured headers:
# the evaluated expression (cdp) and the request line/body (req.py) are OURS and
# can carry OUR credentials. resp_body is the SERVER's bytes and is NOT listed —
# it is the evidence, kept intact (same split as SECRET_REQ_HEADERS vs replies).
FREE_TEXT_FIELDS = ("expr", "url", "body")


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


def _quoted_secret_sub(m):
    # groups: 1=key+separator, 2=opening quote, 3=value, 4=closing quote
    val = m.group(3)
    if _SCHEME_ONLY_RE.fullmatch(val):
        return m.group(0)               # just "Bearer "/"Basic " — no token here
    return f"{m.group(1)}{m.group(2)}{fingerprint(val)}{m.group(4)}"


def _call_secret_sub(m):
    # groups: 1=prefix(+key+comma), 2=key quote, 3=value quote, 4=value, 5=close
    val = m.group(4)
    if _SCHEME_ONLY_RE.fullmatch(val):
        return m.group(0)
    return f"{m.group(1)}{m.group(3)}{fingerprint(val)}{m.group(5)}"


def scrub_text(s):
    """Fingerprint OUR credentials embedded in a free-text string.

    Headers are redacted structurally by redact(); this covers secrets with no
    header name to key off — a token pasted into an evaluated expression, an
    OAuth token in a captured URL, a password in a request body. Only
    credential-shaped substrings are touched; the surrounding text is evidence
    and survives. Returns non-strings unchanged.
    """
    if not isinstance(s, str) or not s:
        return s
    # Context-specific rules first (quoted literal, function-call, URL/body) so
    # each consumes the whole value — JWT included — in one clean fingerprint;
    # the generic JWT/Bearer sweeps then catch anything bare left over, instead
    # of firing inside a value the specific rules already redacted.
    s = _QUOTED_SECRET_RE.sub(_quoted_secret_sub, s)
    s = _CALL_SECRET_RE.sub(_call_secret_sub, s)
    s = _URL_SECRET_RE.sub(lambda m: f"{m.group(1)}{fingerprint(m.group(2))}", s)
    s = _JWT_RE.sub(lambda m: fingerprint(m.group(0)), s)
    s = _BEARER_RE.sub(lambda m: f"{m.group(1)}{fingerprint(m.group(2))}", s)
    return s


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
    for fld in FREE_TEXT_FIELDS:
        if isinstance(rec.get(fld), str):
            rec[fld] = scrub_text(rec[fld])
    # The browser lane logs the tab's own traffic; a token can ride in one of
    # those URLs (OAuth redirect, ?access_token=…), so scrub them the same way.
    reqs = rec.get("requests")
    if isinstance(reqs, list):
        rec["requests"] = [
            ({**r, "url": scrub_text(r["url"])}
             if isinstance(r, dict) and isinstance(r.get("url"), str) else r)
            for r in reqs]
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
    # Bound the stored expression AFTER redaction, never before: truncating
    # first could slice a token past a pattern's reach (a cut JWT loses its
    # third segment; a cut quoted value loses its closing quote).
    expr = rec.get("expr")
    if isinstance(expr, str) and len(expr) > EXPR_MAX:
        rec["expr"] = expr[:EXPR_MAX] + f"…[+{len(expr) - EXPR_MAX} chars]"
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as f:
        f.write(json.dumps(rec, default=str) + "\n")
    return p
