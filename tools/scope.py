#!/usr/bin/env python3
"""
scope — a deterministic in-scope check that every VATES sender calls before it
puts a byte on the wire.

The point is that scope is enforced by CODE, not by remembering. An agent that
is confused, mid-chain, or reading an attacker-controlled page cannot talk to a
host the config does not list. Out-of-scope traffic is the fastest way to lose
an engagement, and no finding is worth it.

Scope lives in $VATES_HOME/scope/<target>.json, written by `vates target`:

    {
      "target":  "example-program",
      "hosts":   ["www.example.com", "api.example.com"],
      "wildcards": ["*.staging.example.com"],
      "excluded":  ["payments.example.com"],
      "notes":   "subdomains of www are OUT. GitHub is recon-only."
    }

Rules, in order:
  1. An excluded host is refused, always, even if a wildcard would match it.
  2. An exact host in `hosts` is allowed.
  3. A wildcard `*.d.tld` matches one-or-more labels under d.tld, never d.tld.
  4. Everything else is refused.

Wildcards are deliberately strict: `*.example.com` does NOT match
`example.com`, and never matches `evil-example.com` or `example.com.evil.net`.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
SCOPE_DIR = VATES_HOME / "scope"


class ScopeRefusal(Exception):
    """Raised instead of making a request that scope does not permit."""


def _current_target() -> str | None:
    p = VATES_HOME / "state" / "current-target"
    if p.is_file():
        t = p.read_text().strip()
        return t or None
    return os.environ.get("VATES_TARGET") or None


def load_scope(target: str | None = None) -> dict:
    target = target or _current_target()
    if not target:
        raise ScopeRefusal(
            "no target selected — run `vates target set <name>` first. "
            "VATES will not send a request without a scope file.")
    f = SCOPE_DIR / f"{target}.json"
    if not f.is_file():
        raise ScopeRefusal(f"no scope file for target '{target}' at {f}")
    return json.loads(f.read_text())


def clean_host(host: str | None) -> str | None:
    """Normalise a hostname, or return None if it must not be compared at all.

    A hostname carrying percent-escapes or non-ASCII is refused rather than
    decoded. Whatever we compare is not necessarily what the HTTP client
    resolves: curl will happily unescape `pay%2Eacme.com` into an EXCLUDED host
    after our check has passed it, and an IDN homograph compares unequal to the
    ASCII name it imitates. Refusing is the only answer that cannot be wrong.
    """
    if not host:
        return None
    h = host.strip().lower().rstrip(".")
    if not h or "%" in h or any(ord(c) > 127 for c in h):
        return None
    return h


def _covers(host: str, entry: str) -> bool:
    """True if `entry` names `host` itself or any domain beneath it.

    `*.corp.acme.com` and `corp.acme.com` are treated the same here. For an
    EXCLUSION that breadth is the point: if the apex is out of bounds, so is
    everything under it.
    """
    e = entry.strip().lower().rstrip(".").lstrip("*").lstrip(".")
    if not e:
        return False
    return host == e or host.endswith("." + e)


def host_allowed(host: str, scope: dict) -> bool:
    h = clean_host(host)
    if h is None:
        return False

    # Exclusions are checked FIRST and cover subdomains, so an excluded host
    # cannot be re-admitted by a wildcard that happens to sit above it.
    for e in scope.get("excluded", []):
        if _covers(h, e):
            return False

    # An explicit host grants exactly itself — never its subdomains.
    if h in {x.strip().lower().rstrip(".") for x in scope.get("hosts", [])}:
        return True

    for w in scope.get("wildcards", []):
        w = w.strip().lower().rstrip(".").lstrip("*").lstrip(".")
        if not w:
            continue
        # one or more labels under w, and never w itself
        if h.endswith("." + w) and h != w:
            return True
    return False


def check(url: str, target: str | None = None) -> str:
    """Return the hostname if in scope, else raise ScopeRefusal."""
    host = urlparse(url).hostname
    scope = load_scope(target)
    if clean_host(host) is None:
        raise ScopeRefusal(
            f"SCOPE REFUSAL: refusing hostname {host!r} — it is percent-encoded "
            f"or non-ASCII, and may resolve to a different host than the one "
            f"checked. Nothing was sent.")
    if not host_allowed(host, scope):
        raise ScopeRefusal(
            f"SCOPE REFUSAL: {host} is not in scope for "
            f"'{scope.get('target', '?')}'. Nothing was sent.")
    return host


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: scope.py <url> [target]")
    try:
        print(f"IN SCOPE: {check(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)}")
    except ScopeRefusal as e:
        sys.exit(str(e))
