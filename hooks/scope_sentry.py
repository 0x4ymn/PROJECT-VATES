#!/usr/bin/env python3
"""
scope_sentry — a Claude Code PreToolUse hook that refuses out-of-scope traffic.

Scope enforced by judgement is scope enforced inconsistently. This makes it
mechanical: before any Bash command runs, the hook extracts every URL and
hostname it can see and checks them against the current target's scope file. If
one is not in scope, the command never runs.

It is deliberately blunt. False positives cost you one `vates target` edit;
a false negative costs you the engagement.

Wire it up in .claude/settings.json:

  { "hooks": { "PreToolUse": [ {
      "matcher": "Bash",
      "hooks": [ { "type": "command",
                   "command": "python3 $VATES_ROOT/hooks/scope_sentry.py" } ] } ] } }

Exit 0 allows, exit 2 blocks and shows stderr to the model.
"""
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    from scope import load_scope, url_allowed, host_allowed, ScopeRefusal
except Exception as e:                                    # never fail open loudly
    print(f"scope_sentry: cannot load scope module ({e})", file=sys.stderr)
    sys.exit(0)

# Hosts that are never a target: package registries, your own tooling, loopback.
NEVER_TARGET = re.compile(
    r"^(localhost|127\.|0\.0\.0\.0|::1|"
    r"(.*\.)?(github|githubusercontent|pypi|npmjs|crates|golang|debian|ubuntu|"
    r"kali|archive|launchpad|cloudflare|letsencrypt)\.(com|org|io|net|dev))",
    re.I)

# Whole URLs, not just hosts. The hook used to keep only the hostname, which
# meant it could not see a path — and a programme that scopes one directory of
# a host is a statement the hook was structurally unable to enforce. It now
# hands the full URL to the same scope.url_allowed() the senders call, so the
# hook and the gate cannot disagree about what is in scope.
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-_]+(?::\d+)?(?:/[^\s'\"`;|&)<>]*)?", re.I)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0
    cmd = (payload.get("tool_input") or {}).get("command", "")
    if not cmd:
        return 0

    urls = []
    for u in URL_RE.findall(cmd):
        host = urlparse(u).hostname or ""
        if host and not NEVER_TARGET.match(host):
            urls.append(u)
    if not urls:
        return 0

    try:
        scope = load_scope()
    except ScopeRefusal as e:
        hosts = sorted({urlparse(u).hostname or u for u in urls})
        print(f"SCOPE SENTRY: {e}\n"
              f"Refusing to send traffic to {', '.join(hosts)} with no scope "
              f"file loaded. Run: vates target set <name>", file=sys.stderr)
        return 2

    off_host, off_path = [], []
    for u in urls:
        v = url_allowed(u, scope)
        if v.allowed:
            continue
        (off_path if v.path_scoped else off_host).append((u, v))

    if off_host or off_path:
        name = scope.get("target") or scope.get("name") or "?"
        print(f"SCOPE SENTRY: BLOCKED for '{name}'.", file=sys.stderr)
        for u, _v in off_host:
            print(f"  host not in scope: {urlparse(u).hostname}", file=sys.stderr)
        # A path refusal is a different mistake from a wrong host, and saying
        # which one it is turns a confusing block into an obvious correction.
        for u, v in off_path:
            print(f"  {urlparse(u).hostname} is in scope ONLY beneath "
                  f"{', '.join(v.allowed_paths)} — {urlparse(u).path or '/'} "
                  f"is outside it.", file=sys.stderr)
        print("If this really is authorised, add it to the scope file "
              "deliberately — do not work around this hook.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
