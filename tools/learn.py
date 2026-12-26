#!/usr/bin/env python3
"""
learn — the compounding loop. Lessons go in, reinforced lessons become
technique entries in the repository, and those get pushed.

    emit  ->  reinforce  ->  promote (scrubbed)  ->  commit  ->  push

Without this, every engagement re-learns the same things and the knowledge dies
with the session. With it, the KB gets better every time you hunt.

SIGNALS — one tagged line each, written as you work:

    INSTINCT: <behaviour worth repeating>  #domain  when <context>
    DEADEND:  <what wasted time, or what this class of program rejects>  #domain
    CHAIN:    <trigger> -> <steps> -> <impact> | negctl=<control> | ref=<id>  #domain
    PITFALL:  <the false positive or the trap>  #domain

`when <context>` matters: it keeps an instinct from firing in situations where
it is wrong. "pull source maps first" is good advice on a Next.js SPA and noise
on a SOAP endpoint.

REINFORCEMENT
An instinct seen once might be luck. Equivalent signals increment a counter, and
promotion happens at `--threshold` (default 2). CHAIN and DEADEND promote
immediately: a chain is only emitted after it is confirmed, and a dead end costs
nothing to record but re-walking it costs a night.

THE SCRUB GATE — why promotion is not automatic
Lessons are learned on live targets, so they arrive full of target hostnames,
ids and sometimes credentials. This repository is public. Promotion therefore
refuses anything that names a host from any scope file you hold, or that matches
a credential pattern, and tells you to generalise it first.

That refusal is the feature. "`/api/v2/orders` on acme.com leaks other users'
orders" is a finding and belongs in your engagement notes. "An ordinal id in a
REST path is owner-scoped on read but not on delete — always test both verbs"
is a technique and belongs here.

USAGE
    vates learn emit "INSTINCT: ... #idor when ids are sequential"
    vates learn list [--pending]
    vates learn promote [--threshold 2] [--dry-run]
    vates learn push ["commit message"]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
ROOT = Path(os.environ.get("VATES_ROOT", str(Path(__file__).resolve().parents[1])))
STORE = VATES_HOME / "data" / "instincts.jsonl"
LEARNED = ROOT / "kb" / "techniques" / "learned.yaml"

KINDS = {"INSTINCT": "instinct", "LESSON": "instinct", "HEURISTIC": "instinct",
         "DEADEND": "deadend", "FALSE-POSITIVE": "pitfall", "PITFALL": "pitfall",
         "CHAIN": "chain"}
IMMEDIATE = {"chain", "deadend"}          # promote on first sighting

SECRET_RX = [
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("AWS key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("bearer", r"(?i)\b(bearer|authorization:)\s+[A-Za-z0-9+/=._-]{20,}"),
    ("cookie", r"(?i)\b(session|sid|token|auth)[-_]?(id)?\s*=\s*[A-Za-z0-9+/=._-]{16,}"),
]


# ---------------------------------------------------------------- parse / store
def parse(line: str) -> dict | None:
    m = re.match(r"\s*([A-Z-]+)\s*:\s*(.+)", line.strip())
    if not m or m.group(1).upper() not in KINDS:
        return None
    kind = KINDS[m.group(1).upper()]
    body = m.group(2).strip()
    domains = re.findall(r"#([a-z0-9-]+)", body)
    ctx = None
    cm = re.search(r"\bwhen\s+(.+?)(?:\s+#|$)", body)
    if cm:
        ctx = cm.group(1).strip()
    text = re.sub(r"\s*#[a-z0-9-]+", "", body).strip()
    # CHAIN carries pipe-delimited metadata: "<chain> | negctl=... | ref=..."
    meta = {}
    if "|" in text:
        head, *rest = text.split("|")
        for part in rest:
            kv = re.match(r"\s*([a-z]+)\s*=\s*(.+)", part.strip())
            if kv:
                meta[kv.group(1)] = kv.group(2).strip()
            else:                       # not metadata, it belongs to the chain
                head += " | " + part.strip()
        text = head.strip()
    toks = _content_words(text)
    return {"kind": kind, "text": text, "domains": domains, "context": ctx,
            "meta": meta, "toks": sorted(toks),
            "id": hashlib.blake2b(f"{kind}:{' '.join(sorted(toks))}".encode(),
                                  digest_size=8).hexdigest()}


STOP = set("""a an the and or but if then than that this these those is are was were be been
being of to in on at by for with from as it its into over under not no never always often
when while any all each every some such other another more most less least very only just
same both either neither can could will would should may might must do does did done use
used using you your we our they their he she them his her""".split())


def _stem(w: str) -> str:
    for suf in ("ingly", "edly", "ing", "ies", "es", "ed", "s"):
        if len(w) > len(suf) + 3 and w.endswith(suf):
            return w[: -len(suf)] + ("y" if suf == "ies" else "")
    return w


def _content_words(text: str) -> set[str]:
    w = re.findall(r"[a-z0-9_-]{3,}", text.lower())
    return {_stem(x) for x in w if x not in STOP}


def _match(rec: dict, store: dict, cutoff: float = 0.55) -> dict | None:
    """Find an existing signal that says the same thing in other words.

    An instinct you re-learn three months later will not come out of your
    fingers in the same sentence. Exact-text identity would file it as new and
    it would never reach the promotion threshold, so reinforcement would only
    ever reward copy-paste. Jaccard overlap on content words catches the
    reword; the kind must still match, so an INSTINCT never merges a DEADEND.
    """
    if rec["id"] in store:
        return store[rec["id"]]
    a = set(rec["toks"])
    best, score = None, 0.0
    for o in store.values():
        if o["kind"] != rec["kind"]:
            continue
        b = set(o.get("toks") or _content_words(o["text"]))
        if not a or not b:
            continue
        j = len(a & b) / len(a | b)
        if j > score:
            best, score = o, j
    if best and score >= cutoff:
        return best
    if best and score >= 0.33:
        # Close, but not close enough to merge on its own. Merging two distinct
        # lessons loses one of them silently, so say so and let the human decide.
        print(f"  note: this resembles an earlier signal ({score:.0%} overlap):")
        print(f"        [{best['id'][:8]}] {best['text'][:66]}")
        print(f"        same lesson? reinforce it with: "
              f"vates learn emit --as {best['id'][:8]} \"...\"")
    return None


def _load() -> dict:
    out: dict[str, dict] = {}
    if STORE.is_file():
        for ln in STORE.read_text().splitlines():
            if ln.strip():
                try:
                    o = json.loads(ln)
                    out[o["id"]] = o
                except Exception:
                    pass
    return out


def _save(d: dict) -> None:
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text("\n".join(json.dumps(v) for v in d.values()) + "\n")


# ---------------------------------------------------------------- scrub gate
def _scope_hosts() -> set[str]:
    """Every host named in every scope file. These must never be promoted."""
    hosts: set[str] = set()
    sd = VATES_HOME / "scope"
    if not sd.is_dir():
        return hosts
    for f in sd.glob("*.json"):
        try:
            s = json.loads(f.read_text())
        except Exception:
            continue
        for k in ("hosts", "wildcards", "excluded"):
            for h in s.get(k, []):
                h = str(h).lstrip("*.").lower()
                if h:
                    hosts.add(h)
                    base = ".".join(h.split(".")[-2:])
                    if base and base.count(".") >= 1:
                        hosts.add(base)
                        hosts.add(base.split(".")[0])      # the bare brand word
    return {h for h in hosts if len(h) > 3}


def scrub_check(text: str, hosts: set[str]) -> list[str]:
    problems = []
    low = text.lower()
    for h in hosts:
        if re.search(rf"\b{re.escape(h)}\b", low):
            problems.append(
                f"names a target from your scope files ('{h}') — generalise it: "
                f"describe the SHAPE of the defect, not where you found it")
    for name, rx in SECRET_RX:
        if re.search(rx, text):
            problems.append(f"looks like a credential ({name}) — remove it")
    if re.search(r"https?://(?!example\.(com|org)|target\.)", text):
        problems.append("contains a live URL — replace it with a generic path")
    return problems


# ---------------------------------------------------------------- commands
def cmd_emit(a) -> int:
    rec = parse(a.signal)
    if not rec:
        sys.exit("not a signal. Expected one of: "
                 + ", ".join(sorted(KINDS)) + ": <text> [#domain] [when <context>]")
    store = _load()
    if getattr(a, "as_id", None):
        hits = [o for o in store.values() if o["id"].startswith(a.as_id)]
        if len(hits) != 1:
            sys.exit(f"--as {a.as_id}: "
                     + ("no such signal" if not hits else "ambiguous id"))
        ex = hits[0]
    else:
        ex = _match(rec, store)
    if ex:
        ex["seen"] += 1
        ex["last"] = time.time()
        if rec["context"] and rec["context"] not in ex.get("contexts", []):
            ex.setdefault("contexts", []).append(rec["context"])
        for d in rec["domains"]:
            if d not in ex["domains"]:
                ex["domains"].append(d)
        print(f"reinforced [{ex['kind']}] seen={ex['seen']}  {ex['text'][:70]}")
        if ex["id"] != rec["id"]:
            print(f"    (merged into an earlier wording of the same lesson)")
    else:
        rec.update({"seen": 1, "first": time.time(), "last": time.time(),
                    "promoted": False,
                    "contexts": [rec["context"]] if rec["context"] else []})
        store[rec["id"]] = rec
        print(f"recorded [{rec['kind']}] seen=1  {rec['text'][:70]}")
    _save(store)
    return 0


def cmd_list(a) -> int:
    store = _load()
    if not store:
        print("nothing recorded yet")
        return 0
    rows = sorted(store.values(), key=lambda r: (-r["seen"], r["kind"]))
    for r in rows:
        if a.pending and r.get("promoted"):
            continue
        mark = "promoted" if r.get("promoted") else f"seen={r['seen']}"
        dom = " ".join("#" + d for d in r["domains"])
        print(f"  [{r['kind']:8}] {mark:10} {r['text'][:72]} {dom}")
    return 0


def _yaml_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _clip(s: str, n: int) -> str:
    if len(s) <= n:
        return s
    return s[:n].rsplit(" ", 1)[0].rstrip(" ,;-—") + "..."


def _meta_block(r: dict) -> str:
    """A chain is only worth keeping with the control that disproved the null."""
    m = r.get("meta") or {}
    out = ""
    if m.get("negctl"):
        out += f"\n      Negative control that held: {_yaml_escape(m['negctl'])}"
    if m.get("ref"):
        out += f"\n      First seen: {_yaml_escape(m['ref'])}"
    return out


def cmd_promote(a) -> int:
    store = _load()
    hosts = _scope_hosts()
    ready, blocked = [], []
    for r in store.values():
        if r.get("promoted"):
            continue
        if r["kind"] not in IMMEDIATE and r["seen"] < a.threshold:
            continue
        problems = scrub_check(r["text"] + " " + " ".join(r.get("contexts") or []), hosts)
        (blocked if problems else ready).append((r, problems))

    for r, problems in blocked:
        print(f"\n  BLOCKED  [{r['kind']}] {r['text'][:70]}")
        for p in problems:
            print(f"           - {p}")

    if not ready:
        print("\nnothing ready to promote"
              + (f" ({len(blocked)} blocked by the scrub gate)" if blocked else ""))
        return 1 if blocked else 0

    lines = []
    if not LEARNED.is_file():
        lines.append(
            "# Learned in the field.\n"
            "#\n"
            "# Written by `vates learn promote` from reinforced signals. Each entry was\n"
            "# emitted during a real engagement and passed the scrub gate: no target\n"
            "# names, no credentials, no live URLs. Edit them freely — this is a normal\n"
            "# technique file and the glob picks it up.\n"
            "\ntechniques:\n")
    for r, _ in ready:
        tid = f"learned-{r['kind']}-{r['id'][:8]}"
        ctx = "; ".join(r.get("contexts") or []) or "general"
        tags = r["domains"] or ["learned"]
        lines.append(f"""
  - id: {tid}
    class: {(r['domains'] or ['general'])[0]}
    title: "{_yaml_escape(_clip(r['text'], 110))}"
    severity: informational
    payout: "n/a"
    tags: [{", ".join(sorted(set(tags + ['learned', r['kind']])))}]
    technique: >
      {_yaml_escape(r['text'])}
    signals: >
      Applies when: {_yaml_escape(ctx)}
    pitfalls: >
      Learned in the field and reinforced {r['seen']}x. Confirm it still holds on
      the stack in front of you before relying on it.{_meta_block(r)}
    refs: [field-learned]
""")
    if a.dry_run:
        print("\n--- would append ---")
        print("".join(lines))
        return 0

    LEARNED.parent.mkdir(parents=True, exist_ok=True)
    with open(LEARNED, "a") as f:
        f.write("".join(lines))
    for r, _ in ready:
        store[r["id"]]["promoted"] = True
    _save(store)
    print(f"\npromoted {len(ready)} entr{'y' if len(ready) == 1 else 'ies'} "
          f"-> {LEARNED.relative_to(ROOT)}")
    print("  next: vates kb ingest --source techniques")
    print("        vates learn push")
    return 0


def cmd_push(a) -> int:
    msg = a.message or "kb: promote field-learned techniques"
    audit = subprocess.run([sys.executable, str(ROOT / "tools" / "doctor.py"),
                            "--audit", "--root", str(ROOT)])
    if audit.returncode != 0:
        sys.exit("\nAudit failed — nothing pushed. Fix the findings above first.")
    for cmd in (["git", "add", "-A"],
                ["git", "commit", "-m", msg],
                ["git", "push"]):
        r = subprocess.run(cmd, cwd=ROOT)
        if r.returncode != 0 and cmd[1] == "commit":
            print("nothing to commit")
            return 0
        if r.returncode != 0:
            sys.exit(f"`{' '.join(cmd)}` failed")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="vates learn", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("emit")
    e.add_argument("signal")
    e.add_argument("--as", dest="as_id", metavar="ID",
                   help="reinforce this existing signal instead of filing a new one")
    e.set_defaults(fn=cmd_emit)
    l = sub.add_parser("list"); l.add_argument("--pending", action="store_true")
    l.set_defaults(fn=cmd_list)
    pr = sub.add_parser("promote")
    pr.add_argument("--threshold", type=int, default=2)
    pr.add_argument("--dry-run", action="store_true")
    pr.set_defaults(fn=cmd_promote)
    pu = sub.add_parser("push"); pu.add_argument("message", nargs="?")
    pu.set_defaults(fn=cmd_push)

    a = p.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
