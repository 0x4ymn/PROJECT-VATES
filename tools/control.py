#!/usr/bin/env python3
"""
control — decide whether a response actually DISCRIMINATES anything.

WHY THIS EXISTS
---------------
The single most repeated analysis mistake of a recent engagement — caught five
separate times by hand, and nearly missed each time — has one shape:

    a 403 (or a 404, or a 200) is read as evidence that a route EXISTS and is
    merely forbidden, when the same host returns a byte-identical response to
    a route that was invented thirty seconds earlier.

It wore five different disguises: source-map paths under two separate build
directories; an API whose 403 was indistinguishable from route-not-found; a
plausible endpoint whose 200 was byte-for-byte the SPA catch-all; and an
id-taking route that answered identically for a real id, a well-formed fake
and a malformed one.

    GET /a/plausible-looking-route     200, 1411 b
    GET /a/zzz-invented-30s-ago        200, 1411 b   <- catch-all, not a hit

Each time the fix was the same: send the SAME request shape at a value that
cannot exist, and compare. Each time it was done by hand, from memory, after
the wrong conclusion had already been written down once.

A rule remembered five times is a rule that belongs in the tool. So:

    vates req <url> --control-sub <real>=<bogus>     derive the control
    vates req <url> --control <url>                  state it outright

and the sender prints a VERDICT rather than two status codes for a human to
compare. The verdict is the product; the bytes are the evidence for it.

THE VOLATILE-DATA PROBLEM
-------------------------
Two responses are rarely byte-identical even when they carry identical
meaning: a request id, a cache node name, a timestamp differ every time. In
one of the five, the real and the invented path returned 403s that differed
ONLY in a CDN cache-node header — which is to say they were the same response,
and reading that difference as signal would have been exactly backwards.

So a comparison is made twice: raw, and with volatile tokens masked. Three
outcomes, and only the first is a finding:

    DISCRIMINATES          different status, or different masked body
    IDENTICAL (volatile)   differs only in request ids / cache nodes / dates
    IDENTICAL              byte-for-byte

Both IDENTICAL verdicts mean the same thing operationally: this response is
not an oracle, and nothing may be concluded from it.
"""
from __future__ import annotations

import hashlib
import re

# Tokens that change between two identical requests. Masked before comparison
# so that "the request id differs" never reads as "the server distinguished
# these two inputs". Each pattern earned its place from a real response.
_VOLATILE = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                r"[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b[0-9a-f]{16,64}\b", re.I), "<hex>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[.\d]*Z?\b"), "<ts>"),
    (re.compile(r"\b\d{10,13}\b"), "<epoch>"),
    # Fastly / Akamai / CloudFront edge-node names, e.g. `cache-abc1234567-ABC`
    (re.compile(r"\bcache-[a-z]{2,4}\d*-?[A-Za-z0-9]*\b"), "<edge>"),
    (re.compile(r"\b[A-Za-z0-9_-]{20,}={0,2}\b"), "<token>"),
]

# Response headers that differ on every request by design.
VOLATILE_HEADERS = {
    "date", "age", "x-cache", "x-cache-hits", "x-served-by", "x-timer",
    "x-request-id", "x-amzn-requestid", "x-amz-request-id", "x-amz-id-2",
    "cf-ray", "server-timing", "set-cookie", "x-envoy-upstream-service-time",
    "x-correlation-id", "request-id", "etag", "last-modified", "expires",
}


def mask(text: str) -> str:
    """Replace volatile tokens with placeholders, for meaning-level comparison."""
    out = text or ""
    for rx, rep in _VOLATILE:
        out = rx.sub(rep, out)
    return out


def sha(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:12]


def stable_headers(headers: dict) -> dict:
    """Headers minus the ones that always differ."""
    return {k.lower(): v for k, v in (headers or {}).items()
            if k.lower() not in VOLATILE_HEADERS}


def first_diff_lines(a: str, b: str, limit: int = 4) -> list[str]:
    """The first few lines that actually differ. Evidence for the verdict.

    When the verdict is IDENTICAL (volatile), these lines are the proof that
    what differed was a cache node and not the server's opinion of the input.
    """
    la, lb = (a or "").splitlines(), (b or "").splitlines()
    out = []
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else "(absent)"
        y = lb[i] if i < len(lb) else "(absent)"
        if x != y:
            out.append(f"    line {i + 1}:")
            out.append(f"      real    {x[:150]}")
            out.append(f"      control {y[:150]}")
            if len(out) >= limit * 3:
                out.append("    ...")
                break
    return out


# Bot-protection interstitials. These carry a fresh nonce per request, so two
# of them differ on every axis while meaning the SAME thing: "we did not reach
# the application". Reporting that as DISCRIMINATES is the exact failure this
# module exists to prevent -- it manufactures signal out of a wall. A control
# that cannot tell "no signal" from "signal" is worse than no control at all.
_CHALLENGE = (
    "geo.captcha-delivery.com", "datadome", "_cf_chl", "cf-challenge",
    "cf_chl_opt", "just a moment", "checking your browser",
    "please enable js", "perimeterx", "px-captcha", "_incapsula_resource",
    "incapsula incident", "access denied | ", "are you a robot",
)


def is_challenge(body: str, headers: dict | None = None) -> str | None:
    """Name the bot wall if this response is one, else None."""
    low = (body or "")[:4000].lower()
    for m in _CHALLENGE:
        if m in low:
            return m
    for k, v in (headers or {}).items():
        if k.lower() in ("set-cookie", "server", "x-datadome") and \
                any(m in str(v).lower() for m in ("datadome", "incap_ses", "__cf_bm")):
            return k.lower()
    return None


def compare(real: dict, ctrl: dict) -> dict:
    """Verdict on whether `real` tells you anything `ctrl` does not.

    Each argument is {"status", "body", "headers"}. Returns a dict carrying
    the verdict, the reason, and the evidence lines.
    """
    rb, cb = real.get("body") or "", ctrl.get("body") or ""
    rs, cs = real.get("status"), ctrl.get("status")
    mr, mc = mask(rb), mask(cb)

    # Before any comparison: did we even reach the application? A bot wall
    # answers every request with a different nonce, so it would otherwise
    # register as a difference that means something. It does not.
    hit = is_challenge(rb, real.get("headers")) or is_challenge(cb, ctrl.get("headers"))
    if hit:
        return {"verdict": "CHALLENGED (no signal)", "axis": "bot-wall",
                "detail": f"bot protection answered ({hit}); the application was "
                          f"never reached, so nothing here discriminates anything",
                "diff": []}

    if rs != cs:
        return {"verdict": "DISCRIMINATES", "axis": "status",
                "detail": f"{rs} vs control {cs}", "diff": []}

    if mr != mc:
        return {"verdict": "DISCRIMINATES", "axis": "body",
                "detail": (f"same status {rs}, bodies differ beyond volatile "
                           f"data ({len(rb)}b vs {len(cb)}b)"),
                "diff": first_diff_lines(rb, cb)}

    hr, hc = stable_headers(real.get("headers")), stable_headers(ctrl.get("headers"))
    if hr != hc:
        keys = sorted(set(hr) ^ set(hc)) or \
            sorted(k for k in hr if hr.get(k) != hc.get(k))
        return {"verdict": "DISCRIMINATES", "axis": "headers",
                "detail": f"same status and body; headers differ: {', '.join(keys[:6])}",
                "diff": []}

    if rb == cb:
        return {"verdict": "IDENTICAL", "axis": "bytes",
                "detail": f"byte-for-byte identical ({len(rb)}b, sha {sha(rb)})",
                "diff": []}

    return {"verdict": "IDENTICAL (volatile)", "axis": "volatile",
            "detail": ("identical once request ids / cache nodes / timestamps "
                       "are masked — the difference is infrastructure, not the server's "
                       "opinion of your input"),
            "diff": first_diff_lines(rb, cb)}


def render(res: dict, real_url: str, ctrl_url: str) -> str:
    """The block printed under a --control run. The verdict is the product."""
    v = res["verdict"]
    lines = ["", "  " + "=" * 66,
             f"  CONTROL VERDICT: {v}",
             f"    real    {real_url[:110]}",
             f"    control {ctrl_url[:110]}",
             f"    {res['detail']}"]
    lines += res.get("diff") or []
    if v.startswith("CHALLENGED"):
        lines += [
            "",
            "    => You never reached the application. A bot wall answers every",
            "       request with a fresh nonce, so these two responses differ for",
            "       a reason that has NOTHING to do with your input. Read nothing",
            "       into them. Re-run through a real browser profile instead.",
        ]
    elif v.startswith("IDENTICAL"):
        lines += [
            "",
            "    => This response is NOT an oracle. It answers the same way to an",
            "       input that cannot exist, so it tells you nothing about the real",
            "       one. Do not record existence, permission or ownership from it.",
        ]
    else:
        lines += [
            "",
            f"    => The response discriminates on {res['axis']}. That is a real",
            "       signal; it is still not impact until you show what it yields.",
        ]
    lines.append("  " + "=" * 66)
    return "\n".join(lines)


def derive(url: str, sub: str) -> str:
    """`--control-sub real=bogus` -> the control URL.

    Substitution is literal and must actually change the URL: a sub that
    matches nothing would send the SAME request twice and compare it to
    itself, which always reads IDENTICAL and would quietly kill every real
    finding it was pointed at. That failure is silent, so it raises.
    """
    old, sep, new = sub.partition("=")
    if not sep:
        raise ValueError("--control-sub needs OLD=NEW (e.g. --control-sub "
                         "OkWnUbdP...=00000000000000000000000000000000)")
    if old not in url:
        raise ValueError(f"--control-sub: {old!r} does not occur in the URL, so "
                         f"the control would be identical to the real request "
                         f"and the comparison would be meaningless.")
    out = url.replace(old, new)
    if out == url:
        raise ValueError("--control-sub produced the same URL; nothing to compare.")
    return out
