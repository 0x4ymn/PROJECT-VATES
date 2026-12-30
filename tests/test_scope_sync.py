#!/usr/bin/env python3
"""
Lock on defect #11 — scope derived from the programme list, not from memory.

The fixture reproduces the four real 2026-12 defects at once.

    python3 tests/test_scope_sync.py
"""
import os, sys, json, tempfile, pathlib, subprocess

HOME = tempfile.mkdtemp(prefix="vates-test-")
os.environ["VATES_HOME"] = HOME
(pathlib.Path(HOME) / "scope").mkdir(parents=True)
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import scope_sync as SS  # noqa: E402

FAIL = []


def check(label, got, want):
    if got != want:
        FAIL.append(label); print(f"  FAIL  {label}: got {got!r}, want {want!r}")
    else:
        print(f"  ok    {label}")


# The programme's list, in the shape the researcher API returns.
PAYLOAD = {"content": [
    {"endpoint": "contrib.stock.example.com", "type": {"value": "url"}, "tier": 1},
    {"endpoint": "*.app.example.com", "type": {"value": "url"}},
    {"endpoint": "https://opensource.example.org/docs/c2patool",
     "type": {"value": "url"}},
    {"endpoint": "https://www.shop.example.com/products/shop-commerce",
     "type": {"value": "url"}, "description": None},
    {"endpoint": "com.example.mobile", "type": {"value": "android"}, "tier": 2},
]}

print("\n[deriving from the programme list]")
d = SS.derive(PAYLOAD)
check("wildcard kept as a wildcard", d["wildcards"], ["app.example.com"])
check("bare host kept bare", "contrib.stock.example.com" in d["hosts"], True)

scoped = [h for h in d["hosts"] if isinstance(h, dict)]
by_host = {h["host"]: h["paths"] for h in scoped}
check("URL asset keeps its path",
      by_host.get("opensource.example.org"), ["/docs/c2patool"])
check("second URL asset keeps its path",
      by_host.get("www.shop.example.com"), ["/products/shop-commerce"])
check("android package is NOT a host",
      any(SS._key(h) == "com.example.mobile" for h in d["hosts"]), False)
check("android package IS an asset",
      [a["endpoint"] for a in d["assets"]], ["com.example.mobile"])

print("\n[the path scoping the gate now enforces]")
sys.path.insert(0, str(ROOT / "tools"))
import scope as S  # noqa: E402
sc = dict(d, target="x")
check("c2patool path allowed",
      S.url_allowed("https://opensource.example.org/docs/c2patool/cli", sc).allowed, True)
check("bare root REFUSED (the 00:17:35 overstep)",
      S.url_allowed("https://opensource.example.org/", sc).allowed, False)

print("\n[the diff names an invented exclusion and a drifted host]")
local = {"target": "x",
         "hosts": ["contrib.stock.example.com",
                   "opensource.example.org",   # path dropped
                   "ghost.example.com"],                     # never in the list
         "wildcards": ["app.example.com"],
         "assets": [],
         "excluded": ["www.invented.example.com"],                    # invented
         "notes": "hand-written, must survive",
         "_rules": ["rule one"]}
dd = SS.diff(local, d)
rm = [SS._key(e) for e in dd["hosts"]["removed"]]
check("ghost host flagged as not in the list", "ghost.example.com" in rm, True)
ch = [SS._key(c["now"]) for c in dd["hosts"]["changed"]]
check("dropped path flagged as drift",
      "opensource.example.org" in ch, True)
add = [SS._key(e) for e in dd["hosts"]["added"]]
check("missing shop host flagged", "www.shop.example.com" in add, True)

out = SS.render("x", dd, local)
check("render warns about invented exclusions", "invented-exclusion" in out, True)
check("render shows excluded is not synced", "NOT synced" in out, True)

print("\n[--write preserves the operator's own sections]")
sf = pathlib.Path(HOME) / "scope" / "x.json"
sf.write_text(json.dumps(local))
pj = pathlib.Path(HOME) / "p.json"; pj.write_text(json.dumps(PAYLOAD))
r = subprocess.run([sys.executable, str(ROOT / "tools" / "scope_sync.py"), "x",
                    "--from-json", str(pj), "--write"],
                   capture_output=True, text=True, env=dict(os.environ, VATES_HOME=HOME))
check("write runs", r.returncode, 0)
after = json.loads(sf.read_text())
check("notes survived", after.get("notes"), "hand-written, must survive")
check("_rules survived", after.get("_rules"), ["rule one"])
check("excluded survived", after.get("excluded"), ["www.invented.example.com"])
check("ghost host gone", "ghost.example.com" in [SS._key(h) for h in after["hosts"]], False)
check("backup kept", any(p.name.startswith("x.json.bak.")
                         for p in (pathlib.Path(HOME) / "scope").iterdir()), True)

print()
if FAIL:
    print(f"{len(FAIL)} FAILED"); sys.exit(1)
print("all scope_sync tests passed")
