#!/usr/bin/env python3
"""
Converter: qazbnm456/awesome-web-security  ->  searchable markdown.

The repo keeps its knowledge in data/entries/*.yml as structured bibliography
records, and its README is a pure link list (which the corpus ingester drops as
navigation). This turns each category into prose-ish lines that embed usefully:
"<title> - by <author> - <type>, <difficulty> - <url>".

Usage: awesome_web_security.py <clone-dir> <out-dir>
"""
import sys, pathlib, collections

try:
    import yaml
except ImportError:
    sys.exit("PyYAML required")


def main(clone: str, out: str) -> int:
    src = pathlib.Path(clone) / "data" / "entries"
    dst = pathlib.Path(out)
    if not src.is_dir():
        print(f"[converter] no data/entries in {clone}; nothing to do")
        return 0
    dst.mkdir(parents=True, exist_ok=True)
    nf = ne = 0
    for f in sorted(src.glob("*.yml")):
        doc = yaml.safe_load(f.read_text()) or {}
        entries = [e for e in (doc.get("entries") or []) if isinstance(e, dict)]
        if not entries:
            continue
        cat = f.stem
        lines = [f"# Web security research index: {cat}", "",
                 f"Curated research bibliography for **{cat}**.",
                 "Each line is a canonical paper, talk or write-up: "
                 "title, author, kind, difficulty, URL.", ""]
        by_diff = collections.defaultdict(list)
        for e in entries:
            if e.get("status") not in (None, "active"):
                continue
            a = e.get("author") or {}
            author = a.get("name") if isinstance(a, dict) else str(a)
            by_diff[e.get("difficulty") or "unspecified"].append(
                f"- {e.get('title', '(untitled)')} — by {author or 'unknown'} — "
                f"{e.get('type', 'resource')}, {e.get('difficulty', 'unspecified')} — "
                f"{e.get('url', '')}")
            ne += 1
        for d in ("beginner", "intermediate", "advanced", "unspecified"):
            if by_diff.get(d):
                lines += [f"## {cat} — {d}", ""] + by_diff[d] + [""]
        (dst / f"{cat}.md").write_text("\n".join(lines))
        nf += 1
    print(f"[converter] awesome-web-security: {nf} files, {ne} entries -> {dst}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
