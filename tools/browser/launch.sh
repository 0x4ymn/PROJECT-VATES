#!/usr/bin/env bash
# launch.sh <profile> [start-url]
#
# Start a persistent, CDP-controlled Chromium profile for authenticated testing.
#
# Why a persistent profile and not a fresh one each time: you log in once, by
# hand, and the session survives restarts. Two profiles (A and B) is the useful
# minimum — access-control work needs an attacker account, a victim account, and
# a control proving the primitive works at all.
#
# No proxy by default. Intercepting proxies are useful but fragile; when one dies
# mid-session it hangs every profile attached to it. The researcher header is
# supplied independently by the MV3 extension, so dropping the proxy costs you
# nothing that matters. Set VATES_PROXY=host:port if you want one.
#
# NOT incognito, ever: MV3 extensions do not load there, so the mandated header
# would silently not be sent.
set -euo pipefail

VATES_HOME="${VATES_HOME:-$HOME/.vates}"
CFG="$VATES_HOME/config.json"
PROFILE="${1:-A}"
START_URL="${2:-}"

command -v chromium >/dev/null 2>&1 && BROWSER=chromium || BROWSER=
[ -z "$BROWSER" ] && command -v chromium-browser >/dev/null 2>&1 && BROWSER=chromium-browser
[ -z "$BROWSER" ] && command -v google-chrome >/dev/null 2>&1 && BROWSER=google-chrome
[ -z "$BROWSER" ] && { echo "no chromium/chrome found on PATH" >&2; exit 1; }

[ -f "$CFG" ] || { echo "no config at $CFG — run: vates init" >&2; exit 1; }

PORT="$(python3 -c "
import json,sys
c=json.load(open('$CFG'))
p=(c.get('browser') or {}).get('profiles') or {}
sys.stdout.write(str(p.get('$PROFILE','')))
")"
[ -n "$PORT" ] || { echo "profile '$PROFILE' is not in $CFG (browser.profiles)" >&2; exit 1; }

# exported by bin/vates; derived here too so the script also works run directly
VATES_ROOT="${VATES_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

EXT="$VATES_HOME/browser/ext"
[ -d "$EXT" ] || { echo "researcher-header extension not built — run: vates browser build-ext" >&2; exit 1; }

# An extension built while another programme was selected keeps sending that
# programme's handle. Identifying your traffic as the wrong researcher, or as
# the right one on the wrong programme, voids a finding just as surely as
# sending no header. Rebuild rather than launch a stale one.
if ! python3 "$VATES_ROOT/tools/browser/build_ext.py" --check-stale >/dev/null 2>&1; then
  echo "researcher header changed since the extension was built — rebuilding" >&2
  python3 "$VATES_ROOT/tools/browser/build_ext.py" >&2 || exit 1
fi

DATA_DIR="$VATES_HOME/browser/profile-$PROFILE"
mkdir -p "$DATA_DIR"

LANG_ARG="$(python3 -c "
import json;c=json.load(open('$CFG'));print(c.get('browser',{}).get('lang','en-US'))")"

ARGS=(
  --user-data-dir="$DATA_DIR"
  --remote-debugging-port="$PORT"
  --remote-allow-origins=http://127.0.0.1:"$PORT"
  --load-extension="$EXT"
  --lang="$LANG_ARG"
  --password-store=basic
  --no-first-run
  --no-default-browser-check
  --window-name="VATES-$PROFILE"
)
[ -n "${VATES_PROXY:-}" ] && ARGS+=( --proxy-server="$VATES_PROXY" --ignore-certificate-errors )

# The start URL is deliberately NOT passed on the command line.
#
# Two things were wrong with doing that. Chromium began loading the target in
# the same moment it was loading the extension, so the first request of the
# session could go out without the mandated researcher header — and the first
# page is the one you are least likely to go back and check. And the URL was
# never scope-checked: `vates browser launch A https://anything/` drove a real,
# logged-in profile anywhere at all, which is the one thing scope exists to stop.
#
# Instead: come up blank, prove the header on the wire against this machine,
# then navigate through the scoped, paced, logged CDP lane.

echo "profile $PROFILE  ->  CDP 127.0.0.1:$PORT   data: $DATA_DIR"
"$BROWSER" "${ARGS[@]}" &
BROWSER_PID=$!

# wait for the CDP endpoint rather than sleeping a guessed number of seconds
for _ in $(seq 1 60); do
  curl -fsS --max-time 1 "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1 && break
  kill -0 "$BROWSER_PID" 2>/dev/null || { echo "browser exited during startup" >&2; exit 1; }
  sleep 0.5
done

if ! python3 "$VATES_ROOT/tools/browser/verify_header.py" "$PORT"; then
  echo >&2
  echo "the researcher header is NOT reaching the wire from this profile." >&2
  echo "Do not probe the target with it: unidentified traffic voids findings" >&2
  echo "and breaks the programme's rules. Fix the extension, then relaunch." >&2
  kill "$BROWSER_PID" 2>/dev/null || true
  exit 1
fi

if [ -n "$START_URL" ]; then
  echo "navigating to the start URL through the scoped lane"
  python3 "$VATES_ROOT/tools/cdp/cdp.py" eval "$PROFILE" "location.href" \
    --url "$START_URL" --settle 1 || {
      echo "start URL refused or failed — the profile is up and blank" >&2; }
fi

echo "after login, verify the harness with:  vates cdp health $PROFILE"
wait "$BROWSER_PID"
