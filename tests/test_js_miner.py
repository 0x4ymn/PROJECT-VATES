#!/usr/bin/env python3
"""
Lock on defect #10 — the bundle miner that missed a percent-encoded host.

    python3 tests/test_js_miner.py
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools" / "recon"))
import js_miner as J  # noqa: E402

FAIL = []


def check(label, got, want):
    if got != want:
        FAIL.append(label); print(f"  FAIL  {label}: got {got!r}, want {want!r}")
    else:
        print(f"  ok    {label}")


def found(text, needle):
    _, eps = J.extract({"bundle.js": text})
    return any(needle in e for e in eps)


print("\n[the escaped-literal miss]")
# Shape of a real runtime config that defeated the miner: percent-encoded JSON.
PCT = '''window.__CONFIG__="%7B%22graphql%22%3A%22https%3A%2F%2Fgraph-service.example.net%2Fgraphql%22%7D";'''
check("percent-encoded host found", found(PCT, "graph-service.example.net"), True)

print("\n[the other escaping styles bundlers use]")
check("backslash-solidus found",
      found(r'var u="https:\/\/api.example.com\/v1\/me";', "api.example.com"), True)
check("\\x escapes found",
      found(r'var u="https://api\x2eexample\x2ecom/v1/me";', "api.example.com"), True)
check("\\u escapes found",
      found(r'var u="https://api\u002eexample\u002ecom/v1/me";', "api.example.com"), True)

print("\n[plain literals still found — decoding is additive]")
check("plain absolute url", found('fetch("https://plain.example.com/api/x")',
                                  "plain.example.com"), True)
check("plain relative path", found('fetch("/api/v1/users")', "/api/v1/users"), True)

print("\n[decoded_variants is lossless]")
v = J.decoded_variants('a "https://raw.example.com/x" %2Fdecoded')
check("raw form is first", v[0].startswith('a "https://raw.example.com/x"'), True)
check("more than one form", len(v) > 1, True)

print()
if FAIL:
    print(f"{len(FAIL)} FAILED"); sys.exit(1)
print("all js_miner tests passed")
