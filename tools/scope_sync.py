#!/usr/bin/env python3
"""
scope-sync — re-derive a scope file from the programme's own asset list, and
show what changed.

WHY (defect #11)
----------------
Through the 2026-12 December 2026 engagement the scope file was corrected the same way
every time: a defect surfaced, that one host was patched, the file moved on.
Over one engagement that produced

  * six exclusions that no programme text ever contained, invented by an agent
    and then cited back as if they were programme text,
  * a miscount ("44 asset entries" against a real 42) that nobody could catch,
    because nothing compared the file to the source,
  * a path-scoped asset flattened to a bare host, which is what let a bare-root
    GET out of the gate at 00:17:35,
  * four URL assets whose paths were dropped on transcription.

Every one of those is the same failure: the scope file was maintained BY HAND
from memory of an API response, rather than DERIVED from it. A hand-maintained
copy of someone else's list drifts, and scope drift is the one bug class in
this rig that costs the engagement rather than the finding.

So: pull the list, diff it, and show the operator. Nothing is written without
--write, nothing is deleted without being named first, and the operator's own
annotations (notes, _rules, exclusions they added deliberately) survive, because
a sync that silently discarded hard-won notes would be used exactly once.

USAGE
  scope_sync.py <target> --from-json assets.json      diff against a saved payload
  scope_sync.py <target> --api <programId>            fetch, then diff
  scope_sync.py <target> --from-json a.json --write   apply (backup kept)

The --api path reads INTIGRITI_TOKEN from the environment (or
~/.pi/secrets/intigriti.env). The token is never printed and never logged.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
SCOPE_DIR = VATES_HOME / "scope"

# Keys that belong to the OPERATOR, not to the programme. A sync rewrites what
# the programme says and never touches what the hunter learned.
OPERATOR_KEYS = ("notes", "_rules", "user_agent_suffix", "pace", "assets_note")


# ---------------------------------------------------------------- normalising

def _asset_entries(payload) -> list[dict]:
    """Every asset in a programme payload, whatever shape it arrived in.

    Researcher-API responses come back as a bare list, as {"content": [...]},
    or wrapped in {"domains": [...]}. Rather than guess the schema version,
    take the first list of dicts that actually carries endpoints.
    """
    if isinstance(payload, list):
        return [a for a in payload if isinstance(a, dict)]
    if isinstance(payload, dict):
        for key in ("content", "domains", "assets", "items", "data", "results"):
            v = payload.get(key)
            if isinstance(v, list) and any(isinstance(x, dict) for x in v):
                return [a for a in v if isinstance(a, dict)]
        for v in payload.values():
            if isinstance(v, list) and any(isinstance(x, dict) for x in v):
                return [a for a in v if isinstance(a, dict)]
    return []


def _type_of(a: dict) -> str:
    t = a.get("type")
    if isinstance(t, dict):
        return str(t.get("value") or t.get("name") or t.get("id") or "").lower()
    return str(t or "").lower()


def classify(a: dict) -> tuple[str, str, list[str]]:
    """(kind, host-or-id, paths) for one asset entry.

    kind is 'host', 'wildcard' or 'other'. 'other' covers a mobile package, a
    device, a source repo — things that are in scope to RESEARCH and are not
    somewhere a packet goes. Keeping them out of `hosts` is the same rule
    scope.py's asset split exists for.
    """
    raw = str(a.get("endpoint") or a.get("url") or a.get("name") or "").strip()
    if not raw:
        return "other", "", []
    kind_hint = _type_of(a)

    if raw.startswith("*."):
        return "wildcard", raw[2:].lower().rstrip("."), []

    if "//" in raw or raw.startswith("http"):
        u = urlparse(raw if "//" in raw else "https://" + raw)
        host = (u.hostname or "").lower()
        path = u.path or ""
        # A path that is not just "/" IS part of the statement. Dropping it is
        # exactly how a path-scoped asset became a whole host.
        return ("host", host, [path] if path and path != "/" else []) if host \
            else ("other", raw, [])

    # A bare token with no dot is not a hostname — an app id, a package, a
    # device name. Never put one in `hosts`: scope.py would refuse it anyway,
    # and the operator would be told their own in-scope target is out of scope.
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,63}$", raw.lower()):
        return "other", raw, []
    if kind_hint in ("android", "ios", "mobile", "device", "hardware", "binary",
                     "source_code", "other"):
        return "other", raw, []
    return "host", raw.lower().rstrip("."), []


def derive(payload) -> dict:
    """The programme's list, as scope-file sections."""
    hosts, wildcards, others = [], [], []
    for a in _asset_entries(payload):
        kind, val, paths = classify(a)
        if not val:
            continue
        if kind == "wildcard":
            wildcards.append(val)
        elif kind == "host":
            hosts.append({"host": val, "paths": paths} if paths else val)
        else:
            others.append({"type": _type_of(a) or "other", "endpoint": val,
                           **({"tier": a["tier"]} if a.get("tier") is not None else {})})
    return {"hosts": _dedupe(hosts), "wildcards": sorted(set(wildcards)),
            "assets": others}


def _dedupe(entries: list):
    """Collapse duplicates, merging the path lists of a host named twice.

    A host listed once bare and once with a path is in scope WHOLE: the bare
    listing is the broader statement, and silently keeping only the narrow one
    would refuse traffic the programme allows.
    """
    bare, scoped = set(), {}
    for e in entries:
        if isinstance(e, dict):
            scoped.setdefault(e["host"], []).extend(e.get("paths") or [])
        else:
            bare.add(e)
    out = sorted(bare)
    for h, paths in sorted(scoped.items()):
        if h in bare:
            continue                    # the bare listing wins — it is broader
        out.append({"host": h, "paths": sorted(set(paths))})
    return out


# ---------------------------------------------------------------- the diff

def _key(e) -> str:
    return e["host"] if isinstance(e, dict) else str(e)


def diff(local: dict, fresh: dict) -> dict:
    """What the programme says vs what the file says, section by section."""
    out = {}
    for section in ("hosts", "wildcards", "assets"):
        lo = local.get(section) or []
        fr = fresh.get(section) or []
        lk = {(_key(e) if section != "assets" else str(e.get("endpoint"))): e
              for e in lo if e is not None}
        fk = {(_key(e) if section != "assets" else str(e.get("endpoint"))): e
              for e in fr if e is not None}
        added = sorted(set(fk) - set(lk))
        removed = sorted(set(lk) - set(fk))
        changed = sorted(k for k in set(lk) & set(fk) if lk[k] != fk[k])
        out[section] = {"added": [fk[k] for k in added],
                        "removed": [lk[k] for k in removed],
                        "changed": [{"was": lk[k], "now": fk[k]} for k in changed],
                        "n_local": len(lo), "n_remote": len(fr)}
    return out


def render(target: str, d: dict, local: dict) -> str:
    lines = [f"scope-sync: {target}", ""]
    clean = True
    for section, r in d.items():
        lines.append(f"  {section}: {r['n_local']} local, {r['n_remote']} from the programme")
        for e in r["removed"]:
            clean = False
            lines.append(f"    - NOT IN THE PROGRAMME LIST: {json.dumps(e)}")
        for e in r["added"]:
            clean = False
            lines.append(f"    + missing from the file:      {json.dumps(e)}")
        for c in r["changed"]:
            clean = False
            lines.append(f"    ~ differs: was {json.dumps(c['was'])}")
            lines.append(f"              now {json.dumps(c['now'])}")
    if clean:
        lines.append("")
        lines.append("  file matches the programme list exactly.")
    else:
        lines.append("")
        lines.append("  A '-' line is an entry the file claims and the programme's list")
        lines.append("  does not contain. That is the invented-exclusion shape: do not")
        lines.append("  cite one as programme text. Re-read the scope page before you")
        lines.append("  keep it, and if you keep it, say in `notes` WHY it is there.")
    excl = local.get("excluded") or []
    if excl:
        lines += ["", f"  excluded ({len(excl)}) is NOT synced — exclusions are yours to",
                  "  justify. Each should quote the programme text that put it there:"]
        lines += [f"    · {json.dumps(e)}" for e in excl]
    return "\n".join(lines)


# ---------------------------------------------------------------- the API

def _token() -> str:
    tok = os.environ.get("INTIGRITI_TOKEN", "").strip()
    if tok:
        return tok
    env = Path.home() / ".pi" / "secrets" / "intigriti.env"
    if env.is_file():
        for ln in env.read_text().splitlines():
            m = re.match(r"\s*(?:export\s+)?INTIGRITI_TOKEN\s*=\s*(.+)", ln)
            if m and not ln.strip().startswith("#"):
                return m.group(1).strip().strip("'\"")
    raise SystemExit("no INTIGRITI_TOKEN in the environment or "
                     "~/.pi/secrets/intigriti.env")


def fetch_api(program_id: str) -> dict:
    """Pull the programme's asset list. The token is never printed."""
    import urllib.request
    url = ("https://api.intigriti.com/external/researcher/v1/programs/"
           f"{program_id}")
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {_token()}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


# ---------------------------------------------------------------- cli

def main() -> int:
    p = argparse.ArgumentParser(prog="scope_sync.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target")
    p.add_argument("--from-json", help="a saved asset payload to diff against")
    p.add_argument("--api", metavar="PROGRAM_ID", help="fetch the list live")
    p.add_argument("--write", action="store_true",
                   help="apply hosts/wildcards/assets; a timestamped backup is kept")
    a = p.parse_args()

    f = SCOPE_DIR / f"{a.target}.json"
    if not f.is_file():
        return int(bool(print(f"no scope file at {f}", file=sys.stderr))) or 2
    local = json.loads(f.read_text())

    if a.from_json:
        payload = json.loads(Path(a.from_json).read_text())
    elif a.api:
        payload = fetch_api(a.api)
    else:
        print("give --from-json <file> or --api <programId>", file=sys.stderr)
        return 2

    fresh = derive(payload)
    d = diff(local, fresh)
    print(render(a.target, d, local))

    if not a.write:
        dirty = any(r["added"] or r["removed"] or r["changed"] for r in d.values())
        if dirty:
            print("\n  (nothing written — re-run with --write to apply)")
        return 0

    bak = f.with_suffix(f".json.bak.{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(f, bak)
    merged = dict(local)
    merged.update(fresh)                       # programme sections, re-derived
    for k in OPERATOR_KEYS:                    # operator sections, untouched
        if k in local:
            merged[k] = local[k]
    merged.setdefault("target", a.target)
    f.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
    print(f"\n  written. backup: {bak}")
    print("  `excluded` and your notes were NOT touched.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
