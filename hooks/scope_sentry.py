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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    from scope import load_scope, host_allowed, ScopeRefusal
except Exception as e:                                    # never fail open loudly
    print(f"scope_sentry: cannot load scope module ({e})", file=sys.stderr)
    sys.exit(0)

# Hosts that are never a target: package registries, your own tooling, loopback.
NEVER_TARGET = re.compile(
    r"^(localhost|127\.|0\.0\.0\.0|::1|"
    r"(.*\.)?(github|githubusercontent|pypi|npmjs|crates|golang|debian|ubuntu|"
    r"kali|archive|launchpad|cloudflare|letsencrypt)\.(com|org|io|net|dev))",
    re.I)

URL_RE = re.compile(r"https?://([A-Za-z0-9.\-_]+(?::\d+)?)", re.I)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0
    cmd = (payload.get("tool_input") or {}).get("command", "")
    if not cmd:
        return 0

    hosts = {h.split(":")[0].lower() for h in URL_RE.findall(cmd)}
    hosts = {h for h in hosts if h and not NEVER_TARGET.match(h)}
    if not hosts:
        return 0

    try:
        scope = load_scope()
    except ScopeRefusal as e:
        print(f"SCOPE SENTRY: {e}\n"
              f"Refusing to send traffic to {', '.join(sorted(hosts))} with no scope "
              f"file loaded. Run: vates target set <name>", file=sys.stderr)
        return 2

    bad = sorted(h for h in hosts if not host_allowed(h, scope))
    if bad:
        print(f"SCOPE SENTRY: BLOCKED. Not in scope for "
              f"'{scope.get('target')}': {', '.join(bad)}\n"
              f"If this host really is authorised, add it to the scope file "
              f"deliberately — do not work around this hook.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
