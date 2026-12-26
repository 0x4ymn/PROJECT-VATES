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
MIN_INTERVAL has elapsed since the last request made by ANY process, stamps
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
import os
import time
import fcntl
from pathlib import Path

_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
STATE = os.environ.get("VATES_PACE_STATE", str(_HOME / "state" / ".pacer"))
MIN_INTERVAL = float(os.environ.get("VATES_PACE", "3.0"))


def pace(interval: float | None = None) -> float:
    """Block until the global clock allows another request. Returns seconds waited."""
    iv = MIN_INTERVAL if interval is None else interval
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
    w = pace()
    print(f"paced: waited {w:.2f}s (interval {MIN_INTERVAL}s, state {STATE})")
