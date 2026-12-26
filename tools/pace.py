#!/usr/bin/env python3
"""
pace — ONE global request clock for a whole engagement, shared by every process,
script, terminal and agent on the machine.

WHY THIS EXISTS (a real incident, not a precaution):
Per-script pacing does not bound your request rate. Two scripts, each politely
spaced at 3 s, ran at the same time against one estate. The combined rate tripped
the WAF and blocked the egress IP for over five hours — losing a night's work and
putting the engagement at risk. A wave of parallel agents makes that certain
rather than likely.

HOW: an exclusive flock on one lockfile. A caller takes the lock, sleeps until
the resolved interval has elapsed since the last request made by ANY process, stamps
"now", releases. The lock serialises every live request on the machine.

USAGE
    from pace import pace
    pace()                  # blocks until it is this process's turn
    ...make exactly one request...

    pace(interval=10.0)     # slower lane for a sensitive endpoint

CONFIG
    VATES_PACE        seconds between requests, globally   (default 3.0)
    VATES_PACE_STATE  lockfile path  (default $VATES_HOME/state/.pacer)

Set VATES_PACE from the program's published rate limit, and leave headroom:
a "2 req/s" ceiling does not mean you should sit at 2 req/s.
"""
import json
import os
import sys
import time
import fcntl
from pathlib import Path

_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
STATE = os.environ.get("VATES_PACE_STATE", str(_HOME / "state" / ".pacer"))
DEFAULT_INTERVAL = 3.0


def _as_seconds(raw, where: str) -> float:
    """Parse a pacing value, or raise. An unreadable value is never ignored.

    Silently falling back to the default when a config says 6.0 is how you end
    up believing you are paced at 6s while sending at 3s.
    """
    try:
        v = float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"invalid pacing value {raw!r} from {where} — "
                         f"expected a number of seconds") from None
    if not (v >= 0) or v == float("inf"):
        raise ValueError(f"invalid pacing value {raw!r} from {where} — "
                         f"must be a finite, non-negative number of seconds")
    return v


def interval() -> float:
    """Resolve the pacing interval, most specific source first.

        VATES_PACE  ->  the target's scope file (pace_seconds)
                    ->  config.json (pace.seconds)  ->  DEFAULT_INTERVAL

    The scope file outranks config.json because pacing is a property of the
    PROGRAM, not of the machine: a program with a 2 req/s ceiling must not be
    hit at whatever rate the last program happened to allow.
    """
    env = os.environ.get("VATES_PACE")
    if env is not None:
        return _as_seconds(env, "VATES_PACE")

    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from scope import load_scope
        sc = load_scope()
    except ValueError:
        raise
    except Exception:
        sc = {}
    if sc.get("pace_seconds") is not None:
        return _as_seconds(sc["pace_seconds"], "the target's scope file (pace_seconds)")

    try:
        cfg = json.loads((_HOME / "config.json").read_text())
    except Exception:
        cfg = {}
    block = cfg.get("pace")
    val = block.get("seconds") if isinstance(block, dict) else block
    if val is None:
        val = cfg.get("pace_seconds")
    if val is not None:
        return _as_seconds(val, "config.json (pace.seconds)")

    return DEFAULT_INTERVAL


def pace(interval_: float | None = None) -> float:
    """Block until the global clock allows another request. Returns seconds waited."""
    iv = interval() if interval_ is None else interval_
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    waited = 0.0
    fd = os.open(STATE, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)              # serialise every caller
        try:
            last = float(os.read(fd, 64).decode() or 0)
        except Exception:
            last = 0.0
        gap = time.time() - last
        if gap < iv:
            waited = iv - gap
            time.sleep(waited)
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, str(time.time()).encode())
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    return waited


if __name__ == "__main__":
    iv = interval()
    w = pace()
    print(f"paced: waited {w:.2f}s (interval {iv}s, state {STATE})")
