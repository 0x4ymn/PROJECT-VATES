#!/usr/bin/env python3
"""
Behavioural lock on the scope gate.

The gate is the one control that stands between a confused agent and an
out-of-scope packet, so it is the one module where a refactor must prove it
changed NOTHING it did not mean to change. Every rule in scope.py's docstring
is asserted here, plus the two defects that drove the rewrite.

    python3 tests/test_scope.py
"""
import os, sys, json, tempfile, pathlib

HOME = tempfile.mkdtemp(prefix="vates-test-")
os.environ["VATES_HOME"] = HOME
(pathlib.Path(HOME) / "scope").mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import scope as S  # noqa: E402

FAIL = []


def check(label, got, want):
    if got != want:
        FAIL.append(f"{label}: got {got!r}, want {want!r}")
        print(f"  FAIL  {label}: got {got!r}, want {want!r}")
    else:
        print(f"  ok    {label}")


def write(name, doc):
    p = pathlib.Path(HOME) / "scope" / f"{name}.json"
    p.write_text(json.dumps(doc))
    (pathlib.Path(HOME) / "state").mkdir(exist_ok=True)
    (pathlib.Path(HOME) / "state" / "current-target").write_text(name)
    return doc


# ---------------------------------------------------------------- host rules
print("\n[host rules — unchanged semantics]")
sc = write("t1", {"target": "t1",
                  "hosts": ["www.acme.com", "api.acme.com"],
                  "wildcards": ["*.staging.acme.com"],
                  "excluded": ["payments.acme.com"]})

check("exact host allowed",            S.host_allowed("www.acme.com", sc), True)
check("exact host is NOT a wildcard",  S.host_allowed("sub.www.acme.com", sc), False)
check("unlisted host refused",         S.host_allowed("other.acme.com", sc), False)
check("wildcard matches one label",    S.host_allowed("a.staging.acme.com", sc), True)
check("wildcard matches two labels",   S.host_allowed("a.b.staging.acme.com", sc), True)
check("wildcard excludes the apex",    S.host_allowed("staging.acme.com", sc), False)
check("excluded refused",              S.host_allowed("payments.acme.com", sc), False)
check("exclusion covers subdomains",   S.host_allowed("api.payments.acme.com", sc), False)
check("lookalike refused",             S.host_allowed("evil-acme.com", sc), False)
check("suffix-attack refused",         S.host_allowed("acme.com.evil.net", sc), False)
check("case folded",                   S.host_allowed("WWW.ACME.COM", sc), True)
check("trailing dot folded",           S.host_allowed("www.acme.com.", sc), True)
check("percent-encoded refused",       S.host_allowed("pay%2Eacme.com", sc), False)
check("non-ASCII refused",             S.host_allowed("www.acmé.com", sc), False)
check("empty refused",                 S.host_allowed("", sc), False)

print("\n[exclusion beats a wildcard that would admit it]")
sc2 = write("t2", {"target": "t2", "wildcards": ["*.acme.com"],
                   "excluded": ["payments.acme.com"]})
check("wildcard admits a sibling",     S.host_allowed("ok.acme.com", sc2), True)
check("exclusion wins over wildcard",  S.host_allowed("payments.acme.com", sc2), False)
check("...and over its subdomains",    S.host_allowed("a.payments.acme.com", sc2), False)

# ---------------------------------------------------------------- path scoping
print("\n[path scoping — the 00:17:35 overstep]")
sc3 = write("t3", {"target": "t3", "hosts": [
    "api.acme.com",
    {"host": "opensource.acme.org", "paths": ["/docs/c2patool"]},
    "https://portal.acme.org/apps/reader",
]})


def ua(url):
    return S.url_allowed(url, sc3).allowed


check("unscoped host, any path",       ua("https://api.acme.com/anything"), True)
check("scoped host at the prefix",     ua("https://opensource.acme.org/docs/c2patool"), True)
check("scoped host beneath it",        ua("https://opensource.acme.org/docs/c2patool/cli"), True)
check("scoped host at bare root",      ua("https://opensource.acme.org/"), False)
check("scoped host, sibling path",     ua("https://opensource.acme.org/docs/other"), False)
check("prefix is a SEGMENT boundary",  ua("https://opensource.acme.org/docs/c2patool-internal"), False)
check("URL-form entry keeps its path", ua("https://portal.acme.org/apps/reader/x"), True)
check("URL-form entry refuses root",   ua("https://portal.acme.org/"), False)
check("host_allowed stays host-level", S.host_allowed("opensource.acme.org", sc3), True)

print("\n[a path refusal names the path, not just the host]")
try:
    S.check("https://opensource.acme.org/", target="t3")
    check("root GET raises", False, True)
except S.ScopeRefusal as e:
    check("root GET raises", True, True)
    check("message names the prefix", "/docs/c2patool" in str(e), True)
    check("message says nothing sent", "Nothing was sent" in str(e), True)

# ---------------------------------------------------------------- assets
print("\n[non-host assets never admit a request]")
sc4 = write("t4", {"target": "t4", "hosts": [],
                   "assets": [{"type": "android", "endpoint": "com.acme.app", "tier": 2}]})
check("asset recognised",      S.asset_allowed("com.acme.app", sc4) is not None, True)
check("asset is exact only",   S.asset_allowed("com.acme.app.debug", sc4) is None, True)
check("asset grants no host",  S.host_allowed("com.acme.app", sc4), False)

print("\n[B6 — the ancestor-exclusion trap is reported, not silently suffered]")
sc6 = write("t6", {"target": "t6",
                   "hosts": ["new.express.example.com", "ims-na1.login.example.com"],
                   "excluded": ["express.example.com", "login.example.com"]})
warns = S.lint_scope(sc6)
check("the in-scope child IS still refused",
      S.host_allowed("new.express.example.com", sc6), False)
check("...and the lint says why", any("ANCESTOR" in w and
      "new.express.example.com" in w for w in warns), True)
check("both cases reported", len([w for w in warns if "ANCESTOR" in w]), 2)

sc7 = write("t7", {"target": "t7", "hosts": ["a.acme.com"],
                   "excluded": ["a.acme.com"]})
check("listed both ways reported",
      any("BOTH" in w for w in S.lint_scope(sc7)), True)

sc8 = write("t8", {"target": "t8", "hosts": [
    "a.acme.com", {"host": "a.acme.com", "paths": ["/docs"]}]})
check("whole + path-scoped reported",
      any("no effect" in w for w in S.lint_scope(sc8)), True)
check("...and the whole-host listing wins",
      S.url_allowed("https://a.acme.com/anything", sc8).allowed, True)

check("a clean scope lints clean", S.lint_scope(sc), [])

print("\n[empty scope refuses everything]")
sc5 = write("t5", {"target": "t5"})
check("empty refuses",         S.host_allowed("www.acme.com", sc5), False)

# ---------------------------------------------------- other readers of a scope
print("\n[every scope reader understands the dict form]")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import preflight as P  # noqa: E402
import doctor as D  # noqa: E402

sc9 = write("t9", {"target": "t9",
                   "hosts": ["named.acme.com", {"host": "scoped.acme.com",
                                                "paths": ["/docs"]}],
                   "wildcards": ["*.wild.acme.com"]})
# preflight used to call .strip() on the dict and crash outright.
check("preflight: named host is not wildcard-admitted",
      P._admitted_by_wildcard("named.acme.com", sc9), False)
check("preflight: dict-form host is not wildcard-admitted",
      P._admitted_by_wildcard("scoped.acme.com", sc9), False)
check("preflight: wildcard-only host is flagged",
      P._admitted_by_wildcard("x.wild.acme.com", sc9), True)

# the audit must SEE a dict-form host, or it cannot stop you publishing it
hosts, brands = D._scope_hosts()
check("audit sees the dict-form host", "scoped.acme.com" in hosts, True)
check("audit sees the bare-form host", "named.acme.com" in hosts, True)

print()
if FAIL:
    print(f"{len(FAIL)} FAILED")
    sys.exit(1)
print("all scope tests passed")
