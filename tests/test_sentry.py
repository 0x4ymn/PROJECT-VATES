#!/usr/bin/env python3
"""Lock on the PreToolUse scope sentry, including the new path awareness."""
import os, sys, json, tempfile, pathlib, subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOME = tempfile.mkdtemp(prefix="vates-test-")
(pathlib.Path(HOME) / "scope").mkdir(parents=True)
(pathlib.Path(HOME) / "state").mkdir(parents=True)
(pathlib.Path(HOME) / "scope" / "s.json").write_text(json.dumps({
    "target": "s",
    "hosts": ["api.acme.com", {"host": "docs.acme.com", "paths": ["/docs/tool"]}],
    "excluded": ["pay.acme.com"]}))
(pathlib.Path(HOME) / "state" / "current-target").write_text("s")
env = dict(os.environ, VATES_HOME=HOME)
FAIL = []


def run(cmd):
    r = subprocess.run([sys.executable, str(ROOT / "hooks" / "scope_sentry.py")],
                       input=json.dumps({"tool_input": {"command": cmd}}),
                       capture_output=True, text=True, env=env, timeout=30)
    return r.returncode, r.stderr


def check(label, got, want):
    if got != want:
        FAIL.append(label); print(f"  FAIL  {label}: got {got!r}, want {want!r}")
    else:
        print(f"  ok    {label}")


print("\n[allows and blocks]")
check("in-scope host allowed",   run("curl https://api.acme.com/v1/me")[0], 0)
check("unlisted host blocked",   run("curl https://evil.com/x")[0], 2)
check("excluded host blocked",   run("curl https://pay.acme.com/x")[0], 2)
check("no url at all allowed",   run("ls -la /tmp")[0], 0)
check("github allowed",          run("git clone https://github.com/a/b")[0], 0)

print("\n[path scoping reaches the hook now]")
check("scoped path allowed",     run("curl https://docs.acme.com/docs/tool/x")[0], 0)
check("bare root blocked",       run("curl https://docs.acme.com/")[0], 2)
rc, err = run("curl https://docs.acme.com/other")
check("sibling path blocked",    rc, 2)
check("message explains the path", "ONLY beneath" in err, True)
check("message names the prefix",  "/docs/tool" in err, True)

print("\n[a host-level block still says so plainly]")
rc, err = run("curl https://evil.com/x")
check("names the host", "host not in scope" in err, True)

print()
if FAIL:
    print(f"{len(FAIL)} FAILED"); sys.exit(1)
print("all sentry tests passed")
