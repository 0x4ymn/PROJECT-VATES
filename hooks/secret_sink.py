#!/usr/bin/env python3
"""
secret_sink — a Claude Code PreToolUse hook that stops credentials being
written into notes, reports, or anything else destined for a repository.

During an engagement you handle real tokens. The moment one is pasted into a
notes file it is one `git add` away from being public, and it will outlive your
memory of having put it there.

This blocks Write/Edit whose content carries something that looks like a live
credential. Redact it, or put it in $VATES_HOME, which is never a git tree.
"""
import json
import re
import sys

PATTERNS = [
    ("private key",   r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("AWS key id",    r"\bAKIA[0-9A-Z]{16}\b"),
    ("GitHub token",  r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ("Slack token",   r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("JWT",           r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Authorization", r"[Aa]uthorization\"?\s*[:=]\s*\"?(Bearer|Basic)\s+[A-Za-z0-9+/=._-]{16,}"),
    ("password=",     r"(?i)\b(password|passwd|secret|api[_-]?key)\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"),
]
# Known-safe documentation placeholders.
SAFE = re.compile(r"AKIAIOSFODNN7EXAMPLE|CHANGE-?ME|YOUR[_-]|<[a-z-]+>|xxx+|\.\.\.", re.I)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0
    ti = payload.get("tool_input") or {}
    blob = "\n".join(str(ti.get(k, "")) for k in
                     ("content", "new_string", "new_str", "replace_all"))
    path = str(ti.get("file_path", ""))
    if not blob.strip():
        return 0

    hits = []
    for name, rx in PATTERNS:
        for m in re.finditer(rx, blob):
            frag = blob[max(0, m.start() - 20):m.end() + 20]
            if SAFE.search(frag):
                continue
            hits.append(name)
            break
    if hits:
        print(f"SECRET SINK: BLOCKED write to {path or '(unknown)'}\n"
              f"  looks like: {', '.join(sorted(set(hits)))}\n"
              f"  Redact it before writing. Real credentials belong in "
              f"$VATES_HOME (never a git tree), not in notes or reports.",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
