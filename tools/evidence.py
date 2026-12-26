#!/usr/bin/env python3
"""
evidence — one place that decides where the engagement's request log lives, and
one function that appends to it.

WHY THIS IS ITS OWN MODULE
Every lane that puts a byte on the wire has to land in the SAME log, or the log
stops being evidence. The scripted sender (tools/req.py) and the browser lane
(tools/cdp/cdp.py) used to each decide for themselves; two implementations of
"where does this go" is one implementation too many, and the moment they drift
the browser's requests become invisible to anything reading requests.jsonl.

A triager replays what is in this file. A probe that is not in it did not
happen, as far as the report is concerned — and a probe that went somewhere it
should not have gone is far worse when it is also unlogged.

LAYOUT
    $VATES_WORKSPACE/<target>/evidence/requests.jsonl    (one JSON object/line)

The log is append-only by convention: nothing here rewrites or prunes it.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))


def current_target() -> str:
    """The target whose evidence directory we are writing to."""
    t = os.environ.get("VATES_TARGET")
    if t:
        return t
    p = VATES_HOME / "state" / "current-target"
    return (p.read_text().strip() or "unscoped") if p.is_file() else "unscoped"


def path() -> Path:
    ws = Path(os.environ.get("VATES_WORKSPACE", str(Path.home() / "vates-workspace")))
    return ws / current_target() / "evidence" / "requests.jsonl"


def log(rec: dict) -> Path:
    """Append one record. Returns the file written, so a caller can show it."""
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as f:
        f.write(json.dumps(rec, default=str) + "\n")
    return p
