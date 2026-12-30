#!/usr/bin/env python3
"""
preflight — layer 2: what the scope gate cannot judge.

Layer 1 (tools/scope.py) answers one question, deterministically: may I talk to
this host at all. It is deliberately dumb, and that is its value — it cannot be
argued with, and it does not get tired at request 300.

But "in scope" is not "harmless". A programme's scope file permits a host; it
says nothing about whether THIS request deletes a record somebody else owns,
disables a protection, or drains a credential. Those judgements need the brief,
the endpoint's meaning and the state of the engagement — context an agent has
and a hostname matcher does not.

So this module does two different things, and keeps them apart on purpose:

  BLOCK  — deterministic. Patterns the operator wrote into the scope file under
           `never_fire`. Not heuristics, not opinions: a list a human decided on
           for this engagement. Enforced in code so it survives a long session,
           a context summary, and an agent that has talked itself round.

  WARN   — heuristic. Built-in signals that this request looks destructive,
           state-changing or privacy-touching. These do NOT stop anything. They
           exist to put the fact in front of whoever is reasoning, because the
           failure mode being guarded against is not malice, it is momentum.

A warning is not permission, and the absence of a warning is not a blessing.

USAGE
  preflight.py <METHOD> <url> [--body <s>]
  preflight.py --selftest
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scope as _scope                                      # noqa: E402

# Verbs that change or destroy state belonging to somebody else. Tuned for the
# shapes that actually appear in control panels and tenant APIs.
DESTRUCTIVE = re.compile(
    r"(?<![a-z0-9])(delete|destroy|remove|purge|drop|wipe|erase|revoke|disable|"
    r"deactivate|suspend|terminate|cancel|reset|rotate|unannounce|unlink|"
    r"detach|truncate|restore|rollback)(?![a-z0-9])", re.I)

# Reads that hand back something whose disclosure is the damage.
SENSITIVE = re.compile(
    r"(?<![a-z0-9])(private[_-]?key|privkey|secret|credential|password|passwd|"
    r"token|apikey|api[_-]key|backup|dump|export|ssh|certificate|csr)"
    r"(?![a-z0-9])", re.I)

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Infrastructure that is somebody else's even when the hostname is the
# programme's. Under a wildcard these are the hosts that get a researcher into
# trouble: in scope by the letter of the brief, owned by a third party in fact.
SAAS_MARKERS = {
    "myshopify.com": "Shopify", "wpengine.com": "WP Engine",
    "wordpress.com": "WordPress.com", "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk", "statuspage.io": "Atlassian Statuspage",
    "atlassian.net": "Atlassian", "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku", "netlify.app": "Netlify", "vercel.app": "Vercel",
    "amazonaws.com": "AWS (shared/S3/ELB)", "azurewebsites.net": "Azure",
    "cloudfront.net": "CloudFront", "fastly.net": "Fastly",
    "hubspot.net": "HubSpot", "marketo.com": "Marketo",
    "sendgrid.net": "SendGrid", "salesforce.com": "Salesforce",
    "readthedocs.io": "Read the Docs", "surge.sh": "Surge",
}


def third_party(host: str):
    """(cname, provider) if the host lands on known third-party infrastructure.

    stdlib only, one lookup, and never called on the per-request path - it is
    for deciding whether a wildcard-admitted host is worth touching at all.
    """
    import socket
    try:
        name, aliases, _ = socket.gethostbyname_ex(host)
    except Exception:
        return None
    for c in [name] + list(aliases):
        for marker, provider in SAAS_MARKERS.items():
            if c.lower().endswith(marker) or marker in c.lower():
                return (c, provider)
    return None


def _admitted_by_wildcard(host: str, sc: dict) -> bool:
    """True if scope admits this host ONLY because of a wildcard.

    A wildcard is the programme declining to enumerate, not a promise that
    everything underneath belongs to it. An explicitly named host has been
    looked at by a human; a wildcard-admitted one has not.
    """
    # Ask scope.py rather than re-deriving the answer here. A scope entry may
    # be a bare host OR {"host": ..., "paths": [...]}, and this used to call
    # .strip() on whichever it got — which crashes on the dict form. Two
    # implementations of "what does this scope file say" is one too many, and
    # the second one is always the one that has not been updated.
    import scope as _s                                     # noqa: PLC0415
    h = (host or "").lower().rstrip(".")
    rules = _s.compile_scope(sc)
    if any(not r.deny and not r.wildcard and r.host == h for r in rules):
        return False                                       # named explicitly
    return any(not r.deny and r.wildcard and h.endswith("." + r.host)
               and h != r.host for r in rules)


def assess(method: str, url: str, body: str | None = None,
           target: str | None = None) -> dict:
    """Return {'block': [...], 'warn': [...]}. Never performs a request."""
    method = (method or "GET").upper()
    path = urlparse(url).path or "/"
    hay = f"{path} {body or ''}"
    block: list[str] = []
    warn: list[str] = []

    try:
        sc = _scope.load_scope(target)
    except Exception:
        sc = {}

    # --- BLOCK: the operator's own never_fire list, enforced deterministically
    for pat in sc.get("never_fire", []) or []:
        rx = pat.get("match") if isinstance(pat, dict) else pat
        why = pat.get("why", "") if isinstance(pat, dict) else ""
        methods = [m.upper() for m in pat.get("methods", [])] if isinstance(pat, dict) else []
        if not rx:
            continue
        try:
            hit = re.search(rx, path, re.I)
        except re.error:
            hit = rx.lower() in path.lower()
        if hit and (not methods or method in methods):
            block.append(f"never_fire: {rx}" + (f" — {why}" if why else ""))

    # --- WARN: wildcard admission. The floor cannot see ownership.
    host = (urlparse(url).hostname or "").lower()
    if _admitted_by_wildcard(host, sc):
        warn.append(f"{host} is in scope only via a WILDCARD — the programme never "
                    f"named it. Confirm it is their asset and not a third-party "
                    f"tenant before testing it (`vates preflight --dns {host}`)")

    # --- WARN: heuristics, for the reasoning layer, not for the gate
    d = DESTRUCTIVE.search(path)
    if d:
        warn.append(f"path contains a destructive verb ({d.group(1)!r}) — confirm "
                    f"the object belongs to an account you created")
    if method in WRITE_METHODS:
        warn.append(f"{method} changes state — not replayable, not undoable by rerunning")
    s = SENSITIVE.search(hay)
    if s:
        warn.append(f"touches sensitive material ({s.group(1)!r}) — keep it out of "
                    f"chat and out of a report body")
    if re.search(r"\b(all|list|export|dump)\b", path, re.I) and method == "GET":
        warn.append("bulk-shaped read — pull the minimum needed to prove the point")

    return {"method": method, "url": url, "block": block, "warn": warn}


def enforce(method: str, url: str, body: str | None = None,
            target: str | None = None) -> dict:
    """Print findings; exit non-zero if the operator's never_fire list hits."""
    a = assess(method, url, body, target)
    for b in a["block"]:
        print(f"  !! BLOCKED  {b}", file=sys.stderr)
    for w in a["warn"]:
        print(f"  ~  caution  {w}", file=sys.stderr)
    if a["block"]:
        print("  !! This endpoint is on this engagement's never_fire list. "
              "Nothing was sent. Ask the operator; do not route around it.",
              file=sys.stderr)
        sys.exit(3)
    return a


def _selftest() -> int:
    ok = True

    def want(cond, label):
        nonlocal ok
        print(("  PASS " if cond else "  FAIL ") + label)
        ok = ok and cond

    a = assess("POST", "https://h.example/api/domains/unannounce-domain")
    want(any("destructive" in w for w in a["warn"]), "destructive verb warns")
    want(any("changes state" in w for w in a["warn"]), "write method warns")

    a = assess("GET", "https://h.example/api/domain/ssl/private-key")
    want(any("sensitive" in w for w in a["warn"]), "sensitive read warns")
    want(not a["block"], "no block without a never_fire list")

    a = assess("GET", "https://h.example/api/status")
    want(not a["warn"], "a plain read is quiet")

    wsc = {"hosts": ["named.acme.co"], "wildcards": ["acme.co"]}
    want(_admitted_by_wildcard("other.acme.co", wsc), "wildcard-admitted host flagged")
    want(not _admitted_by_wildcard("named.acme.co", wsc), "explicitly named host not flagged")
    want(not _admitted_by_wildcard("acme.co", wsc), "apex is not wildcard-admitted")

    sc = {"never_fire": [{"match": r"/unannounce", "why": "destroys another tenant's routing",
                          "methods": ["POST"]}]}
    saved = _scope.load_scope
    _scope.load_scope = lambda *_a, **_k: sc
    try:
        want(assess("POST", "https://h.example/api/x/unannounce")["block"],
             "never_fire blocks the named method")
        want(not assess("GET", "https://h.example/api/x/unannounce")["block"],
             "never_fire ignores an unnamed method")
    finally:
        _scope.load_scope = saved

    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    if "--dns" in sys.argv:
        h = sys.argv[sys.argv.index("--dns") + 1]
        tp = third_party(h)
        if tp:
            print(f"{h}: THIRD-PARTY INFRASTRUCTURE — {tp[1]} (via {tp[0]}).\n"
                  f"  Testing it tests {tp[1]}, not the programme. Most briefs "
                  f"exclude this even under a wildcard. Check before touching it.")
            sys.exit(3)
        print(f"{h}: no known third-party marker in the CNAME chain. "
              f"That is not proof of ownership, only the absence of a known flag.")
        sys.exit(0)
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(2)
    body = None
    if "--body" in sys.argv:
        body = sys.argv[sys.argv.index("--body") + 1]
    r = assess(sys.argv[1], sys.argv[2], body)
    print(json.dumps(r, indent=1))
    sys.exit(3 if r["block"] else 0)
