"""
ingest.py — populate the VATES knowledge base vector store from all knowledge sources.

Sources:
  techniques  : the curated techniques.yaml (what top hackers do, by class)
  memory      : the Memory MCP knowledge graph (memory.jsonl) — every entity
                becomes a searchable chunk, so the graph gets semantic search.
  findings    : past report folders under the hunt dirs (title + description +
                impact + triager verdict) — your own prior work, retrievable.
  model-notes : model-notes.md — techniques/heuristics the model learns and
                wants to reuse in future hunts (append-only via `record`).

Each source is re-ingested idempotently (chunk ids are stable), and a source
can be refreshed independently.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import yaml

from .store import VectorStore

VATES_HOME_DIR = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
REPO_ROOT = Path(__file__).resolve().parents[1]
TECHNIQUES_DIR = REPO_ROOT / "techniques"
MODEL_NOTES = VATES_HOME_DIR / "data" / "model-notes.md"
MEMORY_JSONL = Path(os.environ.get(
    "VATES_MEMORY_FILE", str(VATES_HOME_DIR / "data" / "memory.jsonl")))

# Where to scan for your own past findings. Scoped to the VATES workspace by DEFAULT —
# never the whole home directory, so an ingest cannot sweep up unrelated private files.
# Point it elsewhere with VATES_REPORT_ROOTS (colon-separated).
DEFAULT_REPORT_ROOTS = [
    str(Path(os.environ.get("VATES_WORKSPACE", str(Path.home() / "vates-workspace")))),
]


def _sid(*parts) -> str:
    return hashlib.blake2b("::".join(str(p) for p in parts).encode(), digest_size=12).hexdigest()


# ---- techniques -----------------------------------------------------------
def ingest_techniques(store: VectorStore) -> int:
    # Every *.yaml under techniques/ is a technique source. techniques.yaml is the
    # curated original; additional files (imported corpora) sit beside it.
    files = sorted(TECHNIQUES_DIR.glob("*.yaml")) if TECHNIQUES_DIR.is_dir() else []
    if not files:
        print(f"[ingest] no techniques files in {TECHNIQUES_DIR}")
        return 0
    entries = []
    chains = []
    seen = set()
    for f in files:
        try:
            doc = yaml.safe_load(f.read_text()) or {}
        except Exception as e:
            print(f"[ingest] SKIP {f.name}: {e}")
            continue
        # `chains:` is a second top-level key with its own schema. It is the
        # research that turns a medium into a critical, so it has to be
        # searchable; reading only `techniques:` silently buried it.
        for c in doc.get("chains", []) or []:
            cid = c.get("id")
            if not cid or cid in seen:
                continue
            seen.add(cid)
            chains.append(c)
        for t in doc.get("techniques", []) or []:
            tid = t.get("id")
            if not tid or tid in seen:
                if tid:
                    print(f"[ingest] duplicate technique id skipped: {tid} ({f.name})")
                continue
            seen.add(tid)
            entries.append(t)
    chunks = []
    for t in entries:
        text = (
            f"{t.get('title','')}\nClass: {t.get('class','')}  "
            f"Severity: {t.get('severity','')}  Payout: {t.get('payout','')}\n"
            f"Tags: {', '.join(t.get('tags', []))}\n"
            f"TECHNIQUE: {t.get('technique','').strip()}\n"
            f"SIGNALS: {t.get('signals','').strip()}\n"
            f"PITFALLS: {t.get('pitfalls','').strip()}\n"
            f"REFS: {', '.join(map(str, t.get('refs', [])))}"
        )
        chunks.append({
            "id": _sid("technique", t["id"]),
            "source": "techniques", "kind": "technique",
            "ref": t["id"], "title": t.get("title"),
            "program": None, "text": text,
            "metadata": {"class": t.get("class"), "severity": t.get("severity"),
                          "tags": t.get("tags", []), "payout": t.get("payout")},
        })

    for c in chains:
        pre = c.get("preconditions") or []
        text = (
            f"{c.get('title','')}\nCHAIN  Class: {c.get('class','Chain')}  "
            f"Tier: {c.get('tier','')}  Payout: {c.get('payout_band','')}\n"
            f"TRIGGER: {str(c.get('trigger_signal','')).strip()}\n"
            f"PRECONDITIONS: {'; '.join(map(str, pre))}\n"
            f"GADGET: {str(c.get('gadget_granted','')).strip()}\n"
            f"ESCALATES TO: {str(c.get('escalation_target','')).strip()}\n"
            f"DETECTION: {str(c.get('detection_heuristic','')).strip()}\n"
            f"NEGATIVE CONTROL: {str(c.get('negative_control','')).strip()}\n"
            f"PRECEDENT: {c.get('precedent','')}"
        )
        chunks.append({
            "id": _sid("technique", c["id"]),
            "source": "techniques", "kind": "chain",
            "ref": c["id"], "title": c.get("title"),
            "program": None, "text": text,
            "metadata": {"class": c.get("class", "Chain"), "tier": c.get("tier"),
                         "payout": c.get("payout_band"),
                         "escalation_target": c.get("escalation_target")},
        })

    store.delete_source("techniques")
    return store.upsert(chunks)


# ---- memory graph ---------------------------------------------------------
def ingest_memory(store: VectorStore) -> int:
    if not MEMORY_JSONL.exists():
        print(f"[ingest] no memory graph at {MEMORY_JSONL}")
        return 0
    chunks = []
    for line in MEMORY_JSONL.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if o.get("type") != "entity":
            continue
        name = o.get("name", "")
        obs = o.get("observations", []) or []
        if not obs:
            continue
        program = name.split("|")[0] if "|" in name else None
        text = f"{name} [{o.get('entityType','')}]\n" + "\n".join(f"- {x}" for x in obs)
        chunks.append({
            "id": _sid("memory", name),
            "source": "memory", "kind": o.get("entityType", "entity"),
            "ref": name, "title": name, "program": program,
            "text": text[:8000],
            "metadata": {"entityType": o.get("entityType"), "obs_count": len(obs)},
        })
    store.delete_source("memory")
    return store.upsert(chunks)


# ---- past findings on disk ------------------------------------------------
def _read(p: Path, limit=6000) -> str:
    try:
        return p.read_text(errors="replace")[:limit]
    except Exception:
        return ""


def ingest_findings(store: VectorStore, roots=None) -> int:
    roots = roots or [Path(r) for r in os.environ.get(
        "VATES_REPORT_ROOTS", ":".join(DEFAULT_REPORT_ROOTS)).split(":") if r]
    seen = set()
    chunks = []
    for root in roots:
        root = Path(root)
        if not root.exists():
            continue
        for title in root.glob("**/reports/**/title.txt"):
            d = title.parent
            if d in seen:
                continue
            seen.add(d)
            base = d.name
            if re.search(r"scope|recon-?(load|reload|confirm)|^scope-", base, re.I):
                continue  # skip scope/recon artifacts, keep real findings
            t = _read(title, 300).strip()
            desc = _read(d / "description.md")
            impact = _read(d / "impact.md", 2000)
            resp = _read(d / "response.md", 1500)
            sev = _read(d / "severity.txt", 200).strip()
            weak = _read(d / "weakness.txt", 200).strip()
            if not (t or desc):
                continue
            program = None
            m = re.search(r"/reports/([^/]+)/", str(d))
            if m:
                program = m.group(1)
            text = (f"FINDING: {t}\nProgram: {program}\nSeverity: {sev}\nWeakness: {weak}\n"
                    f"{desc}\nIMPACT: {impact}\nTRIAGE: {resp}")
            chunks.append({
                "id": _sid("finding", str(d)),
                "source": "findings", "kind": "finding",
                "ref": str(d), "title": t, "program": program,
                "text": text[:8000],
                "metadata": {"severity": sev, "weakness": weak, "path": str(d)},
            })
    store.delete_source("findings")
    return store.upsert(chunks)


# ---- model notes ----------------------------------------------------------
def ingest_model_notes(store: VectorStore) -> int:
    if not MODEL_NOTES.exists():
        return 0
    text = MODEL_NOTES.read_text()
    # split on '## ' headings into individual notes
    blocks = re.split(r"\n(?=##\s)", text)
    chunks = []
    for b in blocks:
        b = b.strip()
        if len(b) < 20:
            continue
        title = b.splitlines()[0].lstrip("# ").strip()
        chunks.append({
            "id": _sid("model-note", title, hashlib.blake2b(b.encode(), digest_size=6).hexdigest()),
            "source": "model-notes", "kind": "model-note",
            "ref": str(MODEL_NOTES), "title": title, "program": None,
            "text": b[:6000], "metadata": {},
        })
    store.delete_source("model-notes")
    return store.upsert(chunks)



# ---- markdown corpora (the vendored reference tree) -----------------------
# Two manifests, merged in this order:
#   1. kb/corpus.manifest.json      ships with VATES; roots are repo-relative
#   2. $VATES_HOME/data/corpus.json optional local additions; absolute roots.
#      Use it for anything private that must never enter the repository.
# A local entry with the same name overrides the shipped one.
#   [{"name":"payloadsallthethings","root":"/home/x/kb-src/PayloadsAllTheThings",
#     "tags":["payloads"], "exclude":["_template"]}, ...]
# Each markdown file is split on H1/H2 headings into chunks that keep their
# heading path, so a hit tells you which section of which file it came from.
SHIPPED_MANIFEST = REPO_ROOT / "corpus.manifest.json"
LOCAL_MANIFEST = VATES_HOME_DIR / "data" / "corpus.json"
CORPUS_MAX_CHARS = 2400
CORPUS_MIN_CHARS = 120


def _md_chunks(text: str, max_chars: int = CORPUS_MAX_CHARS):
    """Split markdown on H1/H2 boundaries, then hard-wrap oversized sections."""
    lines = text.splitlines()
    sections, cur, head = [], [], ""
    for ln in lines:
        if re.match(r"^#{1,2} +\S", ln):
            if cur:
                sections.append((head, "\n".join(cur)))
            head, cur = ln.lstrip("# ").strip(), []
        else:
            cur.append(ln)
    if cur or head:
        sections.append((head, "\n".join(cur)))
    out = []
    for h, body in sections:
        body = body.strip()
        if not body:
            continue
        if len(body) <= max_chars:
            out.append((h, body))
            continue
        # oversized: split on H3 first, then on blank-line paragraphs
        parts, buf = [], []
        for ln in body.splitlines():
            if re.match(r"^#{3,} +\S", ln) and buf and sum(len(x) for x in buf) > max_chars // 3:
                parts.append("\n".join(buf)); buf = [ln]
            else:
                buf.append(ln)
        if buf:
            parts.append("\n".join(buf))
        for part in parts:
            while len(part) > max_chars:
                cut = part.rfind("\n\n", 0, max_chars)
                if cut < max_chars // 3:
                    cut = max_chars
                out.append((h, part[:cut].strip()))
                part = part[cut:]
            if part.strip():
                out.append((h, part.strip()))
    return [(h, b) for h, b in out
            if len(b) >= CORPUS_MIN_CHARS and not _is_index_chunk(h, b)]


_INDEX_HEADINGS = {"summary", "table of contents", "contents", "toc", "index",
                   "references", "credits", "license", "contributors", "star history"}


def _is_index_chunk(heading: str, body: str) -> bool:
    """Drop navigation/link-list chunks: they retrieve well and say nothing."""
    if heading.strip().lower() in _INDEX_HEADINGS:
        return True
    lines = [l.strip() for l in body.splitlines() if l.strip()]
    if not lines:
        return True
    linky = sum(1 for l in lines if re.match(r"^[-*+]?\s*\[?.*\]\(http", l) or l.startswith("* ["))
    return linky / len(lines) > 0.7


def _load_manifests() -> list:
    """Shipped manifest first, then local additions; local wins on name clash."""
    entries, seen = [], {}
    for path, key in ((SHIPPED_MANIFEST, "corpus"), (LOCAL_MANIFEST, None)):
        if not path.is_file():
            continue
        try:
            doc = json.loads(path.read_text())
        except Exception as e:
            print(f"[ingest] manifest unreadable ({path}): {e}")
            continue
        items = doc.get(key, []) if (key and isinstance(doc, dict)) else (
            doc if isinstance(doc, list) else doc.get("corpus", []))
        for it in items:
            if not isinstance(it, dict) or not it.get("name"):
                continue
            seen[it["name"]] = it
    entries = list(seen.values())
    return entries


def ingest_corpus(store: VectorStore) -> int:
    manifest = _load_manifests()
    if not manifest:
        print("[ingest] no corpus entries configured")
        return 0
    chunks = []
    for entry in manifest:
        name = entry.get("name") or Path(entry.get("root", "x")).name
        root = Path(entry.get("root", ""))
        if not root.is_absolute():
            root = (REPO_ROOT / root).resolve()   # repo-relative: the vendored tree
        if not root.is_dir():
            print(f"[ingest] corpus '{name}': root missing, skipped ({root})")
            continue
        tags = entry.get("tags", [])
        excl = [e.lower() for e in entry.get("exclude", [])]
        nfiles = 0
        for md in sorted(root.rglob("*.md")):
            rel = str(md.relative_to(root))
            low = rel.lower()
            if "/.git/" in f"/{low}" or any(e in low for e in excl):
                continue
            try:
                text = md.read_text(errors="replace")
            except Exception:
                continue
            if not text.strip():
                continue
            nfiles += 1
            for i, (head, body) in enumerate(_md_chunks(text)):
                title = f"{name}: {rel}" + (f" — {head}" if head else "")
                chunks.append({
                    "id": _sid("corpus", name, rel, i),
                    "source": "corpus", "kind": f"corpus-{name}",
                    "ref": f"{name}/{rel}", "title": title[:300],
                    "program": None,
                    "text": f"{title}\n{body}"[:8000],
                    "metadata": {"repo": name, "file": rel, "heading": head, "tags": tags},
                })
        print(f"[ingest] corpus '{name}': {nfiles} files")
    store.delete_source("corpus")
    return store.upsert(chunks)


def ingest_payloads(store: VectorStore) -> int:
    """Index the payload sets that SHIP with VATES, under source='payload'.

    These lived in kb/payloads/ and were only ever indexed if someone happened
    to run `vates kb payload-add` by hand. A fresh install therefore answered
    `vates kb search --source payload` with nothing at all, while the files sat
    on disk — the worst kind of empty result, because it reads as "VATES has no
    payloads for this" rather than "nobody ran the indexer".

    Provenance comes from the `payload_sets` block of corpus.manifest.json,
    which already carries origin, class and use-case. One place, not two: a
    sidecar that drifts from the manifest is how a GPL-3.0 table ends up
    described as something else.
    """
    root = REPO_ROOT / "payloads"
    declared = {}
    try:
        man = json.loads((REPO_ROOT / "corpus.manifest.json").read_text())
        for e in man.get("payload_sets", []):
            declared[str(e.get("path", "")).strip()] = e
    except Exception:
        pass

    chunks = []
    undeclared = []
    for f in sorted(root.iterdir()) if root.is_dir() else []:
        if f.suffix.lower() not in {".tsv", ".txt", ".lst", ".csv"}:
            continue
        rel = f"payloads/{f.name}"
        meta = declared.get(rel)
        if meta is None:
            undeclared.append(rel)
            meta = {}
        total, head = 0, []
        try:
            with open(f, errors="replace") as fh:
                for i, ln in enumerate(fh):
                    total += 1
                    if i < 60:
                        head.append(ln.rstrip("\n"))
        except Exception:
            continue
        vclass = str(meta.get("vclass", "")).lower()
        title = meta.get("name") or f.stem
        lic = f.with_suffix(".LICENSE")
        text = (f"PAYLOADS: {title}\nClass: {vclass}\n"
                f"Context/tags: {meta.get('tags', '')}\n"
                f"Use-case: {meta.get('use', '')}\nCount: {total}\n"
                f"Path: {f}\nSource: {meta.get('origin', 'bundled with VATES')}\n"
                f"Licence: {lic.name if lic.is_file() else 'see repo LICENSE'}\n"
                f"Sample payloads:\n" + "\n".join(head))
        chunks.append({
            "id": _sid("payload", str(f)), "source": "payload",
            "kind": f"payload-{vclass or 'generic'}", "program": None,
            "ref": str(f), "title": title,
            "text": text[:8000],
            "metadata": {"path": str(f), "count": total, "class": vclass,
                         "tags": meta.get("tags"), "use": meta.get("use"),
                         "origin": meta.get("origin"), "bundled": True},
        })
    for rel in undeclared:
        print(f"[ingest] payloads: {rel} is not declared in corpus.manifest.json "
              f"— indexed without provenance; add a payload_sets entry")
    print(f"[ingest] payloads: {len(chunks)} sets")
    # Only the BUNDLED sets are rebuilt here. A set a hunter added by hand with
    # `vates kb payload-add` points outside this tree and must survive a reindex.
    for c in chunks:
        store.db.execute("DELETE FROM chunks WHERE id=?", (c["id"],))
    return store.upsert(chunks) if chunks else 0


def ingest_all(store: VectorStore | None = None) -> dict:
    store = store or VectorStore()
    res = {
        "techniques": ingest_techniques(store),
        "memory": ingest_memory(store),
        "findings": ingest_findings(store),
        "model-notes": ingest_model_notes(store),
        "corpus": ingest_corpus(store),
        "payloads": ingest_payloads(store),
    }
    return res


if __name__ == "__main__":
    s = VectorStore()
    print(ingest_all(s))
    print(s.stats())
