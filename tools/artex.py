#!/usr/bin/env python3
"""artex — mirror VATES traffic into a local ARTEX instance.

ARTEX (github.com/BaaRai/ARTEX, AGPL-3.0) is a self-hosted offensive-security
platform that keeps every finding bound to the HTTP traffic proving it. VATES
does not bundle it -- see the note at the bottom of this file -- but it talks to
it, so the dashboard holds the receipts for everything VATES sends.

    vates artex install         fetch ARTEX from upstream, with consent
    vates artex status          is it up, am I configured, how many unsent
    vates artex push            ship evidence/requests.jsonl to ARTEX
    vates artex push --all      re-ship everything, ignoring the watermark

CONFIGURATION
    url    $ARTEX_URL   or config.json artex.url    (default http://127.0.0.1:8787)
    token  $ARTEX_TOKEN or $VATES_HOME/artex.token  or config.json artex.token

The token is read, never printed and never written into the repository. If it is
missing, every command here says so and does nothing -- recording is an
optional convenience, so a missing token is never an error that stops a hunt.

WHY PUSH, AND NOT A LIVE HOOK IN THE SENDER
A probe must not depend on the recorder. If ARTEX is down, restarting, or slow,
`vates req` still has to go out at the paced interval and still has to log to
disk. The file on disk is the system of record; ARTEX is a view of it. Pushing
is therefore a separate, resumable step with a watermark, and `--live` on the
sender is best-effort: it never blocks, never retries and never fails a probe.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
BATCH = 50


def _config() -> dict:
    p = VATES_HOME / "config.json"
    if p.is_file():
        try:
            return json.loads(p.read_text()).get("artex", {}) or {}
        except Exception:
            return {}
    return {}


def base_url() -> str:
    return (os.environ.get("ARTEX_URL")
            or _config().get("url")
            or "http://127.0.0.1:8787").rstrip("/")


def token() -> str | None:
    t = os.environ.get("ARTEX_TOKEN")
    if t:
        return t.strip()
    f = VATES_HOME / "artex.token"
    if f.is_file():
        return f.read_text().strip() or None
    return (_config().get("token") or "").strip() or None


def _call(method: str, path: str, payload=None, timeout=10):
    req = urllib.request.Request(base_url() + path, method=method)
    tok = token()
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, data, timeout=timeout) as r:
        body = r.read().decode("utf-8", "replace")
    try:
        return r.status, json.loads(body)
    except Exception:
        return r.status, body


# ---------------------------------------------------------------- evidence log
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence as _ev                     # noqa: E402


def _target() -> str:
    cur = VATES_HOME / "state" / "current-target"
    return (cur.read_text().strip() if cur.is_file() else "") or ""


def _log_path() -> Path:
    # tools/evidence.py owns this path for every lane. artex used to work it
    # out again here, which is how a recorder ends up reading a file nothing
    # writes to.
    return _ev.path() if _target() else Path()


def _watermark() -> Path:
    """How far we have pushed THIS target's log.

    It used to be one count in one file for the whole machine, while the log it
    counts is per target. Switch programme and the number was simply wrong in
    whichever direction hurt: a high watermark against a short new log pushed
    NOTHING and reported "up to date", so a programme's traffic silently never
    reached the recorder; and coming back the other way it re-shipped hundreds
    of exchanges the recorder already had. Neither failed loudly.
    """
    d = VATES_HOME / "state" / "artex"
    d.mkdir(parents=True, exist_ok=True)
    t = _target() or "unscoped"
    wm = d / f"{t}.watermark"

    # one-time migration: adopt the old machine-wide count for this target
    legacy = VATES_HOME / "artex.watermark"
    if legacy.is_file() and not wm.exists():
        try:
            wm.write_text(legacy.read_text().strip() or "0")
            legacy.rename(legacy.with_suffix(".watermark.migrated"))
            print(f"[artex] migrated the machine-wide watermark to '{t}' "
                  f"(it only ever described one target)")
        except Exception:
            pass
    return wm


def _read_watermark(total: int) -> int:
    """Never trust a watermark longer than the log it indexes.

    A truncated or rotated log with a stale count would skip everything in the
    new file for ever.
    """
    wm = _watermark()
    try:
        n = int(wm.read_text().strip())
    except Exception:
        return 0
    if n > total:
        print(f"[artex] watermark {n} is past the end of a {total}-line log — "
              f"the log was truncated or rotated; pushing it from the start")
        return 0
    return max(0, n)


def _as_map(h) -> dict:
    """ARTEX wants a header MAP. req.py stores request headers as an ordered
    list of pairs, because order and duplicates are themselves evidence, so a
    list was being posted where a map was promised. Duplicates are joined the
    way HTTP itself folds them rather than silently losing all but the last."""
    if isinstance(h, dict):
        return {str(k): str(v) for k, v in h.items()}
    out: dict[str, str] = {}
    for e in h or []:
        if not (isinstance(e, (list, tuple)) and len(e) == 2):
            continue
        k, v = str(e[0]), str(e[1])
        out[k] = f"{out[k]}, {v}" if k in out else v
    return out


def _exchange(rec: dict) -> dict | None:
    """One VATES log line -> one ARTEX exchange."""
    if not rec.get("url") or not rec.get("method"):
        return None
    return {
        "method": rec["method"],
        "url": rec["url"],
        "status": int(rec.get("status") or 0),
        "requestHeaders": _as_map(rec.get("req_headers")),
        "requestBody": rec.get("body") or "",
        "responseHeaders": _as_map(rec.get("resp_headers")),
        "responseBody": rec.get("resp_body") or "",
    }


# ---------------------------------------------------------------- commands
def cmd_status(a) -> int:
    print(f"url    {base_url()}")
    print(f"token  {'configured' if token() else 'NOT SET — vates artex will not push'}")
    try:
        code, body = _call("GET", "/api/health", timeout=4)
        print(f"health {code}  {body if isinstance(body, str) else json.dumps(body)[:120]}")
    except urllib.error.HTTPError as e:
        print(f"health {e.code} — reachable; {'token rejected' if e.code in (401, 403) else e.reason}")
    except Exception as e:
        print(f"health unreachable — {type(e).__name__}: {e}")
        print("       start ARTEX, or unset it; VATES does not need it to hunt.")
        return 1

    p = _log_path()
    if not p or not p.is_file():
        print("log    no evidence log for the current target yet")
        return 0
    total = sum(1 for _ in p.open())
    sent = _read_watermark(total)
    print(f"log    {p}   (target: {_target() or 'none'})")
    print(f"       {total} logged, {max(0, total - sent)} not yet pushed")
    return 0


def cmd_push(a) -> int:
    if not token():
        print("no ARTEX token configured — nothing pushed.")
        print(f"  put one in $ARTEX_TOKEN or {VATES_HOME}/artex.token")
        return 1
    p = _log_path()
    if not p or not p.is_file():
        print("no evidence log for the current target — nothing to push.")
        return 0

    lines = p.read_text().splitlines()
    start = 0 if a.all else _read_watermark(len(lines))
    pending = lines[start:]
    if not pending:
        print("up to date — nothing to push.")
        return 0

    exchanges = []
    for ln in pending:
        if not ln.strip():
            continue
        try:
            rec = json.loads(ln)
        except Exception:
            continue
        if a.tag and rec.get("tag") != a.tag:
            continue
        ex = _exchange(rec)
        if ex:
            exchanges.append(ex)

    if not exchanges:
        print("nothing matched — nothing pushed.")
        return 0

    ingested = failed = 0
    for i in range(0, len(exchanges), BATCH):
        chunk = exchanges[i:i + BATCH]
        try:
            code, body = _call("POST", "/api/traffic/ingest", {"exchanges": chunk}, timeout=30)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                sys.exit("ARTEX rejected the token (401/403) — nothing further pushed.")
            sys.exit(f"ARTEX returned {e.code} {e.reason} — nothing further pushed.")
        except Exception as e:
            sys.exit(f"ARTEX unreachable ({type(e).__name__}) — nothing further pushed.")
        if isinstance(body, dict):
            ingested += int(body.get("ingested", 0))
            failed += int(body.get("failed", 0))
        print(f"  batch {i//BATCH + 1}: {code}  {json.dumps(body)[:100] if isinstance(body, dict) else body[:100]}")

    if not a.all and not a.tag:
        _watermark().write_text(str(len(lines)))
    print(f"\ningested {ingested}, failed {failed}, of {len(exchanges)} exchanges")
    return 0


def send_live(rec: dict) -> None:
    """Best-effort mirror of one exchange. Never raises, never blocks a probe."""
    try:
        if not token():
            return
        ex = _exchange(rec)
        if ex:
            _call("POST", "/api/traffic/ingest", {"exchanges": [ex]}, timeout=2)
    except Exception:
        pass


# ---------------------------------------------------------------- install
# Measured on a clean shallow clone, 2026-12-26. Quote real numbers or none:
# a consent screen that guesses is worse than no consent screen.
CLONE_MB = 55
CLONE_FILES = 2710
UPSTREAM = "https://github.com/BaaRai/ARTEX.git"

CONSENT = f"""
  ARTEX — a separate project, fetched on your say-so
  ───────────────────────────────────────────────────────────────────────
  What it is
    A self-hosted, LLM-driven pentest platform: a planner splits a goal into
    intents, workers run real tools, and findings stay bound to the captured
    request and response that justify them. VATES mirrors its evidence log
    into it, so your traffic and your findings live in one place.

    VATES hunts perfectly well without it. This is optional.

  Whose it is
    Upstream   {UPSTREAM}
    Authors    BaaRai, Autumn-27, pphua, protonmatter (~925 commits)
    Licence    GNU AGPL-3.0  —  NOT this repository's MIT

    This is why VATES does not bundle ARTEX. AGPL is strong copyleft and its
    section 13 extends to network use: if you modify ARTEX and let others
    reach it over a network, you owe them your source. Pulling it to your own
    machine is your decision to make, not ours to make for you by shipping it.

  What it will cost you
    Download   ~{CLONE_MB} MB   (shallow clone, {CLONE_FILES} files, seconds on a normal line)
    After build  substantially more — Go modules, node_modules and Docker
                 images. A fully built, well-used install measured ~1.5 GB.
    Needs      PostgreSQL, and Docker (its installer can set this up)
    Also       exploration needs an LLM key (ANTHROPIC_API_KEY / OPENAI_API_KEY).
               That is a METERED, PAID service. Recording traffic — the part
               VATES uses — does not need it.

  What this command does
    1. clones upstream into the directory below
    2. hands over to ARTEX's own ./install.sh, which does the real work
    It does not modify VATES, and nothing AGPL enters this repository.
  ───────────────────────────────────────────────────────────────────────
"""


def cmd_install(a) -> int:
    dest = Path(a.dir).expanduser().resolve()
    print(CONSENT)
    print(f"  Install to: {dest}\n")

    if dest.exists() and any(dest.iterdir()):
        print(f"  {dest} already exists and is not empty — nothing done.")
        print("  Point --dir somewhere else, or install there yourself.")
        return 1

    if not (a.yes and a.accept_agpl):
        if not sys.stdin.isatty():
            print("  Not a terminal, and --accept-agpl --yes were not both given.")
            print("  Refusing to pull 55 MB and an AGPL dependency unattended.")
            return 1
        print("  Type 'yes' to accept the AGPL terms and fetch it; anything else aborts.")
        try:
            if input("  > ").strip().lower() != "yes":
                print("\n  Aborted. Nothing was downloaded.")
                return 1
        except (EOFError, KeyboardInterrupt):
            print("\n  Aborted. Nothing was downloaded.")
            return 1

    import shutil
    import subprocess
    if not shutil.which("git"):
        sys.exit("  git is not installed.")

    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"\n  cloning {UPSTREAM} (depth 1) …")
    r = subprocess.run(["git", "clone", "--depth", "1", "--single-branch",
                        UPSTREAM, str(dest)])
    if r.returncode != 0:
        sys.exit("  clone failed — nothing installed.")

    size = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file()) // (1024 * 1024)
    print(f"  cloned: {size} MB on disk at {dest}")

    inst = dest / "install.sh"
    if not inst.is_file():
        print("\n  Upstream has no install.sh at the expected path.")
        print(f"  Follow its README: {dest}/README.md")
        return 0

    if a.no_run:
        print("\n  Cloned only, as asked. Run its installer yourself:")
        print(f"    cd {dest} && ./install.sh")
    else:
        print("\n  Handing over to ARTEX's own installer. It will ask its own")
        print("  questions (all-Docker, or a local build) — those are its, not ours.\n")
        subprocess.run(["bash", str(inst)], cwd=str(dest))

    print("\n  When it is up, give VATES its token and check the link:")
    print(f'    printf \'%s\' \'<token>\' > "{VATES_HOME}/artex.token" && chmod 600 "{VATES_HOME}/artex.token"')
    print("    vates artex status")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="vates artex", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    ins = sub.add_parser("install")
    ins.add_argument("--dir", default=str(Path.home() / "ARTEX"))
    ins.add_argument("--accept-agpl", action="store_true",
                     help="state that you accept ARTEX's AGPL-3.0 terms")
    ins.add_argument("--yes", action="store_true", help="skip the prompt (with --accept-agpl)")
    ins.add_argument("--no-run", action="store_true", help="clone only; do not run its installer")
    ins.set_defaults(fn=cmd_install)
    st = sub.add_parser("status"); st.set_defaults(fn=cmd_status)
    pu = sub.add_parser("push")
    pu.add_argument("--all", action="store_true", help="re-ship everything, ignore the watermark")
    pu.add_argument("--tag", default="", help="only exchanges carrying this --tag")
    pu.set_defaults(fn=cmd_push)
    a = p.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
