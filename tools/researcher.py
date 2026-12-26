#!/usr/bin/env python3
"""
researcher — the ONE place the researcher-identification header is resolved.

Every lane that can put bytes on the wire must agree about this header: the
scripted sender, the browser extension, and anything built on them. They used
to resolve it separately — req.py from the target's scope file, build_ext.py
from config.json — so a browser built while one program was selected kept
sending that program's handle after the target changed. Traffic identified as
the wrong researcher, or as the right researcher on the wrong programme, is
exactly as bad as traffic with no header at all: it voids the finding.

Resolution order, most specific first:

    the target's scope file  ->  $VATES_HOME/config.json

The scope file wins because the header is a property of the PROGRAM, not of
the machine: Intigriti mandates X-Intigriti-Username, HackerOne its own, and
the value differs per engagement.

In a scope file, either form works:
    "researcher_header": {"name": "X-Intigriti-Username", "value": "..."}
    "headers": {"X-Intigriti-Username": "..."}
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))

# Shipped in vates.config.example.json. Sending it to a target identifies you as
# someone who never read their own config, on every request.
PLACEHOLDERS = {"change-me-your-handle", "change-me", "your-handle", "<handle>", ""}


class ResearcherError(Exception):
    """The header cannot be resolved, or resolves to something unsendable."""


def _from_scope() -> tuple[dict | None, list[tuple[str, str]]]:
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from scope import load_scope
        sc = load_scope()
    except Exception:
        return None, []
    rh = sc.get("researcher_header")
    if rh and rh.get("name") and rh.get("value"):
        return dict(rh), []
    hs = sc.get("headers") or {}
    items = [(k, v) for k, v in hs.items() if k and v]
    if not items:
        return None, []
    return {"name": items[0][0], "value": items[0][1]}, items[1:]


def _from_config() -> dict | None:
    try:
        cfg = json.loads((VATES_HOME / "config.json").read_text())
    except Exception:
        return None
    rh = cfg.get("researcher_header") or {}
    if rh.get("name") and rh.get("value"):
        return dict(rh)
    return None


def resolve(strict: bool = False) -> tuple[dict | None, list[tuple[str, str]]]:
    """Return (researcher_header | None, extra_headers).

    With strict=True a missing or placeholder header raises instead of being
    skipped, for callers that must not run without one.
    """
    rh, extra = _from_scope()
    if rh is None:
        rh = _from_config()
    if rh is None:
        if strict:
            raise ResearcherError(
                "no researcher header configured.\n"
                "Set it on the target's scope file as \"headers\": "
                '{"X-Intigriti-Username": "<handle>"}, or globally in '
                "$VATES_HOME/config.json as researcher_header.name/.value.\n"
                "If your program mandates researcher identification, a request "
                "without it can get a finding voided.")
        return None, extra
    if str(rh.get("value", "")).strip().lower() in PLACEHOLDERS:
        raise ResearcherError(
            f"researcher header {rh.get('name')} is still the example "
            f"placeholder {rh.get('value')!r}. Set your real handle before "
            f"sending anything — this would go out on every request.")
    return rh, extra


def source() -> str:
    """Where the header came from, for display."""
    rh, _ = _from_scope()
    return "the target's scope file" if rh else "config.json"


if __name__ == "__main__":
    try:
        rh, extra = resolve(strict=True)
    except ResearcherError as e:
        sys.exit(str(e))
    print(f"{rh['name']}: {rh['value']}   (from {source()})")
    for k, v in extra:
        print(f"{k}: {v}   (additional)")
