#!/usr/bin/env python3
"""
Lock on the CDP expression gate — defect #8 and the loosening it must not be.

    python3 tests/test_cdp_gate.py
"""
import os, sys, json, tempfile, pathlib

HOME = tempfile.mkdtemp(prefix="vates-test-")
os.environ["VATES_HOME"] = HOME
sp = pathlib.Path(HOME) / "scope"; sp.mkdir(parents=True, exist_ok=True)
(pathlib.Path(HOME) / "state").mkdir(exist_ok=True)
sp.joinpath("t.json").write_text(json.dumps(
    {"target": "t", "hosts": ["app.example.com"], "excluded": ["evil.com"]}))
(pathlib.Path(HOME) / "state" / "current-target").write_text("t")

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools" / "cdp"))
try:
    import cdp as C
except SystemExit as e:
    print(f"SKIP: {e}"); sys.exit(0)

FAIL = []


def check(label, got, want):
    if got != want:
        FAIL.append(label); print(f"  FAIL  {label}: got {got!r}, want {want!r}")
    else:
        print(f"  ok    {label}")


def refuses(expr):
    try:
        C.gate(expr)
        return False
    except Exception:
        return True


print("\n[defect #8 — a JS regex literal is not a hostname]")
# The exact expression that was refused on 2026-12-28.
D8 = r"/app\.example\.com\/v2\//.test(u)"
check("urls_in finds no host in it",  C.urls_in(D8), [])
check("gate does not refuse it",      refuses(D8), False)
check("a bare // comment is clean",   C.urls_in("// just a comment"), [])
check("regex close + call is clean",  C.urls_in("/x\\//.test(y)"), [])

print("\n[and none of that is a loosening]")
check("real absolute URL still seen",
      C.urls_in("fetch('https://evil.com/x')"), ["https://evil.com/x"])
check("excluded host still refused",
      refuses("fetch('https://evil.com/x')"), True)
check("protocol-relative still seen",
      C.urls_in("fetch('//evil.com/x')"), ["https://evil.com/x"])
check("protocol-relative still refused",
      refuses("fetch('//evil.com/x')"), True)
check("unquoted //host still seen",
      C.urls_in("see //evil.com for details"), ["https://evil.com"])
check("in-scope host passes",
      refuses("fetch('https://app.example.com/v2/health')"), False)
check("IP literal still extracted",
      C.urls_in("fetch('https://203.0.113.1/x')"), ["https://203.0.113.1/x"])
check("out-of-scope IP refused",
      refuses("fetch('https://203.0.113.1/x')"), True)
check("loopback still exempt",
      refuses("fetch('http://127.0.0.1:8000/poc')"), False)

print("\n[the sender list is untouched]")
check("fetch( is networky",   C.is_networky("fetch(x)"), True)
check("plain maths is not",   C.is_networky("1+1"), False)

print()
if FAIL:
    print(f"{len(FAIL)} FAILED"); sys.exit(1)
print("all cdp gate tests passed")
