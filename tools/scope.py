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

NON-HOST ASSETS
---------------
Not every programme is a list of hostnames. A mobile or hardware programme
scopes an Android package, an App Store id, or a physical device, and has no
domain at all. Those live in `assets`:

    "assets": [
      {"type": "android", "endpoint": "com.example.app",  "tier": 2},
      {"type": "ios",     "endpoint": "1519034860",       "tier": 2},
      {"type": "device",  "endpoint": "Immobilizer functions", "tier": 1}
    ]

`asset_allowed()` answers for those. It is deliberately SEPARATE from
`host_allowed()` and `check()`, and it can never admit a request: an APK
package name is not somewhere you can send a packet, and a scope entry that
permitted both an app and a host would be the one mistake this module exists
to prevent. The split means a host-less programme now refuses every host AND
correctly recognises its real targets, instead of refusing everything and
looking like an unloaded config.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from dataclasses import dataclass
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


def _scope_name(scope: dict) -> str:
    """The scope's own name.

    Scope files are written with `name`; this module used to read only `target`,
    so every refusal said "not in scope for '?'". A refusal that cannot name the
    target it refused for is exactly the message you need to be loud when you
    have switched programme and the wrong file is loaded.
    """
    return scope.get("target") or scope.get("name") or "?"


# ---- the rule table ----------------------------------------------------------
#
# Scope used to be three independent loops, each with its own branches: one over
# `excluded`, one over `hosts`, one over `wildcards`. Every new KIND of scope
# statement meant another loop, and one kind — a host that is in scope only
# beneath a path prefix — never got written at all. It lived in an operator's
# notes instead of in the gate, and on 2026-12-28 that cost a real overstep: a
# bare root GET to a host whose programme scoped only /docs/c2patool. The notes
# were right and the gate did not know.
#
# So the loops became one table. Every entry compiles to a Rule, and a decision
# is a single deny-first pass over it. Adding a dimension is now adding a FIELD,
# not another branch — which is the only reason path scoping could be added
# here without making the gate harder to reason about.


@dataclass(frozen=True)
class Rule:
    """One compiled scope statement."""
    deny: bool                                  # from `excluded`
    wildcard: bool                              # *.d.tld — strictly beneath
    host: str                                   # normalised, no leading '*.'
    paths: tuple[str, ...] = ()                 # () == the whole host
    src: str = ""                               # as written, for messages


@dataclass
class Verdict:
    """Why the gate said what it said. Carried so refusals can be specific."""
    allowed: bool
    rule: Rule | None = None
    reason: str = ""
    path_scoped: bool = False                   # host ok, this path is not
    allowed_paths: tuple[str, ...] = ()


def _norm_path(p: str | None) -> str:
    """Fold a path for prefix comparison. '' and None both mean the root."""
    s = str(p or "").strip()
    if not s.startswith("/"):
        s = "/" + s
    return s.rstrip("/") or "/"


def _path_covered(path: str | None, prefixes: tuple[str, ...]) -> bool:
    """True if `path` sits at or beneath one of `prefixes`.

    The boundary is a SEGMENT boundary, deliberately: a prefix of
    /docs/c2patool admits /docs/c2patool and /docs/c2patool/cli, and refuses
    /docs/c2patool-internal, which is a different resource that merely starts
    with the same letters.
    """
    if not prefixes:
        return True
    p = _norm_path(path)
    for pre in prefixes:
        if p == pre or p.startswith(pre.rstrip("/") + "/"):
            return True
    return False


def _entry_to_rule(entry, *, deny: bool, wildcard: bool) -> Rule | None:
    """Compile one scope-file entry into a Rule, or None if it says nothing.

    An entry may be written three ways, because scope lists in the wild are
    written all three ways and transcribing between them by hand is where
    mistakes get made:

        "api.example.com"                               the whole host
        "https://example.com/docs/tool"                 a URL -> host + path
        {"host": "example.com", "paths": ["/docs"]}     explicit

    The URL form matters most: a programme's asset list is usually published as
    URLs, and the path in one is part of the statement. Dropping it on import
    is how a path-scoped asset becomes a whole host nobody meant to grant.
    """
    paths: list[str] = []
    if isinstance(entry, dict):
        host = entry.get("host") or entry.get("endpoint") or entry.get("url") or ""
        raw = entry.get("paths") or entry.get("path_prefix") or entry.get("path") or []
        paths = [raw] if isinstance(raw, str) else list(raw)
    elif isinstance(entry, str):
        host = entry
    else:
        return None

    host = str(host).strip()
    if "//" in host or host.startswith("/"):            # a URL, not a bare host
        u = urlparse(host if "//" in host else "https://" + host.lstrip("/"))
        if u.path and u.path not in ("/", ""):
            paths.append(u.path)
        host = u.hostname or ""

    star = host.lstrip().startswith("*")
    h = clean_host(host.lstrip("*").lstrip("."))
    if not h:
        return None
    return Rule(deny=deny, wildcard=(wildcard or star), host=h,
                paths=tuple(_norm_path(x) for x in paths if str(x).strip()),
                src=str(entry))


def compile_scope(scope: dict) -> list[Rule]:
    """Every statement in a scope file, as one flat, ordered rule table."""
    rules: list[Rule] = []
    for key, deny, wild in (("excluded", True, False),
                            ("hosts", False, False),
                            ("wildcards", False, True)):
        for entry in scope.get(key) or []:
            r = _entry_to_rule(entry, deny=deny, wildcard=wild)
            if r is not None:
                rules.append(r)
    return rules


def _matches(rule: Rule, host: str) -> bool:
    """Does this rule speak about this host at all? (Paths are decided later.)

    A DENY covers the named host and everything beneath it, however it was
    written: if an apex is out of bounds, so is its estate.

    An ALLOW is literal. An exact host grants exactly itself and never its
    subdomains; a wildcard grants one-or-more labels beneath and never the
    apex itself. That asymmetry is the whole point of the two keys, and
    flattening it would hand out a wildcard the programme never granted.
    """
    if rule.deny:
        return _covers(host, rule.host)
    if rule.wildcard:
        return host.endswith("." + rule.host) and host != rule.host
    return host == rule.host


def decide(host: str | None, path: str | None, scope: dict) -> Verdict:
    """The single decision point. Deny wins; silence refuses.

    `path=None` asks the weaker question "is any path on this host in scope?",
    which is all a caller that has only a hostname can honestly ask.
    """
    h = clean_host(host)
    if h is None:
        return Verdict(False, reason="hostname is percent-encoded, non-ASCII, or empty")

    rules = compile_scope(scope)

    for r in rules:                                     # deny-wins, always first
        if r.deny and _matches(r, h):
            return Verdict(False, rule=r, reason=f"excluded by '{r.src}'")

    hits = [r for r in rules if not r.deny and _matches(r, h)]
    if not hits:
        return Verdict(False, reason="no rule admits this host")

    if path is None:                                    # host-level question
        return Verdict(True, rule=hits[0], reason="host is in scope")

    for r in hits:
        if _path_covered(path, r.paths):
            return Verdict(True, rule=r, reason="in scope")

    allowed = tuple(sorted({p for r in hits for p in r.paths}))
    return Verdict(False, rule=hits[0], path_scoped=True, allowed_paths=allowed,
                   reason=f"host is in scope only beneath {', '.join(allowed)}")


def host_allowed(host: str, scope: dict) -> bool:
    """Is ANY path on this host in scope? Kept for callers holding only a name.

    A path-scoped host answers True here, which is the honest answer to the
    question asked: something on it is reachable. Callers that hold a full URL
    must ask url_allowed() instead, or they will miss a path refusal.
    """
    return decide(host, None, scope).allowed


def url_allowed(url: str, scope: dict) -> Verdict:
    """The full question, path included. This is what the senders ask."""
    u = urlparse(url)
    return decide(u.hostname, u.path or "/", scope)


# ---- load-time lint (defect B6) ----------------------------------------------
#
# The programme declared express.example.com OUT of scope and new.express.example.com IN.
# Exclusions cover subdomains and are evaluated first, so the ancestor refuses
# the in-scope child — with a message indistinguishable from a genuine
# out-of-scope refusal. Same shape for login.example.com (out) vs
# ims-na1.login.example.com (in). It was caught only because a positive control
# ran before the refusal was believed.
#
# The exclusion-first rule is RIGHT and stays: at equal or greater specificity,
# deny must win, and quietly letting a listed host override a deny is how a gate
# starts admitting things. So the fix is not to change the decision — it is to
# refuse to let the operator discover this combination by having a lane die.
# Say it at load time, name both entries, and let a human decide which the
# programme actually meant.


def lint_scope(scope: dict) -> list[str]:
    """Scope-file combinations that are almost certainly mistakes.

    Advisory only: nothing here changes a decision. A lint that silently
    relaxed the gate would be the bug it is meant to report.
    """
    out = []
    rules = compile_scope(scope)
    denies = [r for r in rules if r.deny]
    allows = [r for r in rules if not r.deny]

    for a in allows:
        for d in denies:
            if a.host == d.host:
                out.append(
                    f"'{a.src}' is listed BOTH as in scope and as excluded. "
                    f"Deny wins, so it is refused. If the programme really "
                    f"scopes it, remove the exclusion — do not rely on order.")
            elif _covers(a.host, d.host):
                kind = "wildcard" if a.wildcard else "host"
                out.append(
                    f"excluded '{d.src}' is an ANCESTOR of in-scope {kind} "
                    f"'{a.src}'. Exclusions cover subdomains and run first, so "
                    f"'{a.host}' is REFUSED despite being listed — and the "
                    f"refusal looks exactly like a genuine out-of-scope one. "
                    f"Check the programme text: if the child really is in "
                    f"scope, the exclusion needs narrowing.")

    seen = {}
    for r in allows:
        if r.host in seen and seen[r.host] != bool(r.paths):
            out.append(
                f"'{r.host}' is listed both whole and path-scoped. The whole-host "
                f"listing is broader and wins, so the path restriction has no "
                f"effect. Remove whichever one the programme did not say.")
        seen[r.host] = bool(r.paths)
    return out


# ---- non-host assets ---------------------------------------------------------
#
# These never grant network access. See the module docstring.

ASSET_TYPES = ("android", "ios", "device", "binary", "hardware", "other")


def normalise_asset(s: str | None) -> str:
    """Fold an asset identifier for comparison: trim, lowercase, drop a dot.

    An Android package and an App Store id are both compared as plain text.
    The trailing-dot strip is only so `com.example.app.` cannot read as a
    different asset from `com.example.app`.
    """
    return (s or "").strip().lower().rstrip(".")


def asset_allowed(identifier: str, scope: dict) -> dict | None:
    """The scope entry naming exactly this non-host asset, or None.

    Matching is EXACT. There is no prefix or suffix rule here on purpose:
    `com.example.app` must not admit `com.example.app.debug`, which is a
    different package with a different signer, and on a device programme a
    near-miss is a different ECU.
    """
    want = normalise_asset(identifier)
    if not want:
        return None
    for a in scope.get("assets", []):
        if not isinstance(a, dict):
            continue
        if normalise_asset(a.get("endpoint")) == want:
            return a
    return None


def describe_asset(a: dict) -> str:
    t = str(a.get("type", "?")).lower()
    tier = a.get("tier")
    return f"{t} asset" + (f", tier {tier}" if tier is not None else "")


# ---- layer 3: human-granted, expiring, single-host exceptions -----------------
#
# Why this exists at all, and why it is deliberately awkward to use.
#
# A scope gate that cannot be opened gets worked around: somebody comments out
# the check, or reaches for curl, and then nothing is logged. So there is one
# way through, and it is narrow, loud, expiring and written down. What it is
# NOT is a mode the agent can turn on for itself: an entry carries the name of
# the human who granted it and the single host and purpose it was granted for.
#
# Rules, all fail-closed:
#   · the host must match EXACTLY. A grant never covers a subdomain. (Suffix
#     matching here would rebuild the wildcard the programme refused to give.)
#   · every required field must be present, or the entry is ignored.
#   · `expires` is a date, and a past date means ignored. Grants rot on purpose.
#   · a host sitting in `excluded` needs `override_excluded: true` spelled out,
#     so overriding a deliberate exclusion can never be an accident.
#   · methods are explicit. A read-only grant cannot be spent on a write.
#   · every use prints a banner and is written to the evidence log.
EXC_REQUIRED = ("host", "purpose", "methods", "granted_by", "expires")


def exceptions_path(target: str | None = None) -> Path:
    target = target or _current_target() or ""
    return SCOPE_DIR / f"{target}.exceptions.json"


def load_exceptions(target: str | None = None) -> list[dict]:
    """Every well-formed, unexpired grant. Malformed entries are dropped loudly."""
    p = exceptions_path(target)
    if not p.is_file():
        return []
    try:
        raw = json.loads(p.read_text())
    except Exception as e:
        print(f"scope: ignoring {p.name} entirely — it does not parse ({e}). "
              f"A grant file that cannot be read grants nothing.", file=sys.stderr)
        return []
    out = []
    today = _dt.date.today()
    for i, e in enumerate(raw.get("exceptions", []) if isinstance(raw, dict) else []):
        if not isinstance(e, dict):
            continue
        missing = [k for k in EXC_REQUIRED if not e.get(k)]
        if missing:
            print(f"scope: exception #{i} ignored — missing {', '.join(missing)}.",
                  file=sys.stderr)
            continue
        try:
            exp = _dt.date.fromisoformat(str(e["expires"]))
        except ValueError:
            print(f"scope: exception #{i} ignored — `expires` is not an ISO date "
                  f"(YYYY-MM-DD).", file=sys.stderr)
            continue
        if exp < today:
            print(f"scope: exception for {e['host']} EXPIRED on {exp}. Ignored. "
                  f"Ask again rather than editing the date.", file=sys.stderr)
            continue
        out.append(e)
    return out


def exception_for(host: str, method: str = "GET",
                  target: str | None = None) -> dict | None:
    """A grant admitting exactly this host for exactly this method, or None."""
    h = clean_host(host)
    if h is None:
        return None
    scope = load_scope(target)
    excluded = any(_covers(h, x) for x in scope.get("excluded", []))
    for e in load_exceptions(target):
        if clean_host(str(e["host"])) != h:         # EXACT host, never a suffix
            continue
        methods = [str(m).upper() for m in (e.get("methods") or [])]
        if method.upper() not in methods:
            print(f"scope: a grant exists for {h} but only for "
                  f"{', '.join(methods) or '(none)'} — {method.upper()} refused.",
                  file=sys.stderr)
            continue
        if excluded and not e.get("override_excluded"):
            print(f"scope: a grant exists for {h}, but {h} is in `excluded` and the "
                  f"grant does not say `override_excluded: true`. Refused.",
                  file=sys.stderr)
            continue
        return e
    return None


def _announce_exception(host: str, method: str, url: str,
                        exc: dict, target: str | None) -> None:
    """Make every use of a grant impossible to miss, and write it down."""
    print("  " + "!" * 68, file=sys.stderr)
    print("  !! OUT-OF-SCOPE HOST ALLOWED BY A HUMAN-GRANTED EXCEPTION", file=sys.stderr)
    print(f"  !!   host    : {host}", file=sys.stderr)
    print(f"  !!   method  : {method.upper()}   url: {url[:100]}", file=sys.stderr)
    print(f"  !!   purpose : {exc.get('purpose')}", file=sys.stderr)
    print(f"  !!   granted : {exc.get('granted_by')}, expires {exc.get('expires')}", file=sys.stderr)
    print("  " + "!" * 68, file=sys.stderr)
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import evidence                                    # noqa: PLC0415
        evidence.log({"tool": "scope", "tag": "SCOPE-EXCEPTION", "method": method.upper(),
                      "url": url, "host": host, "exception": exc})
    except Exception:
        pass        # never let a logging failure decide whether a request happens


def check(url: str, target: str | None = None, method: str = "GET") -> str:
    """Return the hostname if in scope, else raise ScopeRefusal.

    `method` is consulted only by the layer-3 exception path: a grant names a
    host AND a set of methods, so a read-only grant cannot be spent on a write.
    """
    host = urlparse(url).hostname
    scope = load_scope(target)
    if clean_host(host) is None:
        raise ScopeRefusal(
            f"SCOPE REFUSAL: refusing hostname {host!r} — it is percent-encoded "
            f"or non-ASCII, and may resolve to a different host than the one "
            f"checked. Nothing was sent.")

    v = url_allowed(url, scope)
    if v.allowed:
        return host

    # A path refusal is NOT the same event as an out-of-scope host, and saying
    # so is the difference between "you are on the wrong programme" and "you
    # are one directory above where you are allowed to be". The second is an
    # easy mistake to make and an expensive one to make silently.
    if v.path_scoped:
        raise ScopeRefusal(
            f"SCOPE REFUSAL: {host} is in scope for '{_scope_name(scope)}' ONLY "
            f"beneath {', '.join(v.allowed_paths)} — "
            f"{urlparse(url).path or '/'} is outside that. Nothing was sent.")

    # Layer 3: a human-granted, expiring, single-host exception may admit it.
    exc = exception_for(host, method, target)
    if exc is not None:
        _announce_exception(host, method, url, exc, target)
        return host

    # A programme with no hosts at all refuses everything, which looks exactly
    # like an unloaded config. Say which it is, so a correct scope is never
    # mistaken for a broken one.
    hint = ""
    if not scope.get("hosts") and not scope.get("wildcards"):
        n = len([a for a in scope.get("assets", []) if isinstance(a, dict)])
        hint = (f" '{_scope_name(scope)}' lists NO hosts or wildcards"
                + (f", only {n} non-host asset(s) — this is a mobile/hardware "
                   f"programme and no HTTP target is in scope for it."
                   if n else
                   " and no assets either — the scope file is empty, which is "
                   "NOT the same as a programme that scopes no hosts."))
    raise ScopeRefusal(
        f"SCOPE REFUSAL: {host} is not in scope for "
        f"'{_scope_name(scope)}'. Nothing was sent.{hint}")


def _cli(argv: list[str]) -> int:
    """Check one or more assets. Exit 1 if ANY is refused.

    This is the same function every sender calls — deliberately. A pre-flight
    check that consults a different implementation from the one enforcing at
    send time can tell you IN SCOPE and then refuse the request, or worse, the
    other way round.

    Takes URLs or bare hostnames, because a scope list is written in hostnames
    and nobody should have to paste a scheme onto one to check it.

    A bare hostname is checked as a request to its ROOT, which is the honest
    reading: it is what you would send next. So a host that is in scope only
    beneath a path prefix answers REFUSED here, and the refusal names the
    prefix. That is not a bug — it is the whole point of path scoping, and an
    "IN SCOPE" that was about to be followed by a refusal would be worse than
    useless.
    """
    if not argv:
        print("usage: scope.py <url|host> [more...] [--target NAME]", file=sys.stderr)
        return 2
    target = None
    assets = []
    it = iter(argv)
    for arg in it:
        if arg == "--target":
            target = next(it, None)
        else:
            assets.append(arg)
    if not assets:
        print("no assets given", file=sys.stderr)
        return 2

    try:
        scope = load_scope(target)
    except ScopeRefusal as e:
        print(str(e), file=sys.stderr)
        return 2

    n_assets = len([a for a in scope.get("assets", []) if isinstance(a, dict)])
    print(f"scope: {_scope_name(scope)}"
          f"  ({len(scope.get('hosts', []))} hosts, "
          f"{len(scope.get('wildcards', []))} wildcards, "
          f"{len(scope.get('excluded', []))} excluded"
          + (f", {n_assets} non-host assets)" if n_assets else ")"))
    if scope.get("notes"):
        print(f"notes: {scope['notes']}")
    for w in lint_scope(scope):
        print(f"  !! SCOPE FILE LINT: {w}", file=sys.stderr)
    bad = 0
    for a in assets:
        # A bare argument may name a non-host asset. Check that FIRST: an
        # Android package name is shaped exactly like a hostname, so the host
        # path would refuse it and the operator would be told their own
        # in-scope target is out of scope.
        if "//" not in a:
            hit = asset_allowed(a, scope)
            if hit is not None:
                print(f"  IN SCOPE   {a}  ({describe_asset(hit)})")
                print("             NOT A NETWORK TARGET — scope permits research on "
                      "this asset, not requests to it. No host is implied.")
                continue
        url = a if "//" in a else f"https://{a}"
        try:
            host = check(url, target)
            # A granted exception is NOT the same thing as being in scope, and
            # printing the same words for both is how a grant quietly becomes a
            # remembered fact about the scope.
            label = "VIA GRANT " if exception_for(host, "GET", target) and \
                not host_allowed(host, load_scope(target)) else "IN SCOPE  "
            print(f"  {label} {host}")
        except ScopeRefusal as e:
            bad += 1
            print(f"  REFUSED    {a}\n             {e}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
