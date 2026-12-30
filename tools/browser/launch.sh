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

CFG="$VATES_HOME/config.json"
PROFILE="${1:-A}"
START_URL="${2:-}"

# The rig's own interpreter. This script used to call a bare `python3`, so the
# header verifier ran under a system python with no websocket-client and died on
# import -- which this script then reported as "the researcher header is NOT
# reaching the wire". A missing library presented as a header failure is the
# worst kind of false negative: the obvious next move is to "fix" an extension
# that was never broken, or to switch the check off.
VATES_HOME="${VATES_HOME:-$HOME/.vates}"
PY="${VATES_PYTHON:-$VATES_HOME/.venv/bin/python}"
[ -x "$PY" ] || PY="$(command -v python3)"

command -v chromium >/dev/null 2>&1 && BROWSER=chromium || BROWSER=
[ -z "$BROWSER" ] && command -v chromium-browser >/dev/null 2>&1 && BROWSER=chromium-browser
[ -z "$BROWSER" ] && command -v google-chrome >/dev/null 2>&1 && BROWSER=google-chrome
[ -z "$BROWSER" ] && { echo "no chromium/chrome found on PATH" >&2; exit 1; }

[ -f "$CFG" ] || { echo "no config at $CFG — run: vates init" >&2; exit 1; }

PORT="$("$PY" -c "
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
if ! "$PY" "$VATES_ROOT/tools/browser/build_ext.py" --check-stale >/dev/null 2>&1; then
  echo "researcher header changed since the extension was built — rebuilding" >&2
  "$PY" "$VATES_ROOT/tools/browser/build_ext.py" >&2 || exit 1
fi

DATA_DIR="$VATES_HOME/browser/profile-$PROFILE"
mkdir -p "$DATA_DIR"

LANG_ARG="$("$PY" -c "
import json;c=json.load(open('$CFG'));print(c.get('browser',{}).get('lang','en-US'))")"

# A header is not always the only mandated identifier. Some programmes also
# require a marker inside the User-Agent, and a few require BOTH -- one
# Public mandates `X-Intigriti-Username: {Username}` AND a UA ending
# `<intigriti:{Username}>`. A profile that carries the header but not the
# marker is still unidentified traffic under those rules.
#
# This is a command-line flag and not a declarativeNetRequest rule on purpose.
# An MV3 extension can rewrite the User-Agent header on the wire, but it cannot
# change what navigator.userAgent reports to the page. That mismatch is one of
# the cheapest headless/automation tells there is, and the in-scope hosts here
# sit behind Akamai and DataDome. The flag changes both, so both agree.
UA_SUFFIX="$("$PY" -c "
import sys
sys.path.insert(0, '$VATES_ROOT/tools')
try:
    import scope
    sys.stdout.write(str(scope.load_scope().get('user_agent_suffix') or '').strip())
except Exception:
    pass
" 2>/dev/null)"
if [ -n "$UA_SUFFIX" ]; then
  _major="$("$BROWSER" --version 2>/dev/null | grep -oE '[0-9]+' | head -1)"
  [ -n "$_major" ] || _major=120
  UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${_major}.0.0.0 Safari/537.36 ${UA_SUFFIX}"
fi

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
[ -n "${UA_SUFFIX:-}" ] && ARGS+=( --user-agent="$UA" )
[ -n "${VATES_PROXY:-}" ] && ARGS+=( --proxy-server="$VATES_PROXY" --ignore-certificate-errors )

# WSLg has no /dev/dri to hand through, so Chromium asks for a GPU command
# buffer, fails, and presents a window that is registered with the host (it
# appears in the taskbar) but never paints. The page itself renders fine --
# a CDP screenshot of a "blank" window comes back fully composited -- which is
# why this looks like a dead browser while automation keeps working.
# Force software compositing and the X11 (XWayland) path, which WSLg presents
# more reliably than Chromium's native Wayland backend.
# Set VATES_GPU=1 if you are on a machine where hardware acceleration works.
# NOTE on the device check: WSL does NOT expose /dev/dri. Its GPU arrives through
# /dev/dxg (D3D12 paravirtualisation) with Mesa's d3d12 driver, so testing for
# /dev/dri says nothing at all about whether acceleration works here -- it is
# absent on a perfectly healthy WSL box with a working discrete GPU.
_is_wsl=0
if [ -n "${WSL_DISTRO_NAME:-}" ] || [ -e /mnt/wslg ] || grep -qi microsoft /proc/version 2>/dev/null; then
  _is_wsl=1
fi
_has_gpu=0
if [ -e /dev/dxg ] || [ -d /dev/dri ]; then
  _has_gpu=1
fi

if [ -n "${VATES_NO_GPU:-}" ]; then
  echo "VATES_NO_GPU set — forcing software compositing"
  ARGS+=( --disable-gpu --disable-gpu-compositing --ozone-platform=x11 )
elif [ "$_is_wsl" = 1 ] && [ "$_has_gpu" = 0 ]; then
  echo "WSL with no GPU device (/dev/dxg absent) — using software compositing"
  ARGS+=( --disable-gpu --disable-gpu-compositing --ozone-platform=x11 )
fi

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
[ -n "${UA_SUFFIX:-}" ] && echo "user agent  ->  $UA"
"$BROWSER" "${ARGS[@]}" &
BROWSER_PID=$!

# wait for the CDP endpoint rather than sleeping a guessed number of seconds
for _ in $(seq 1 60); do
  curl -fsS --max-time 1 "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1 && break
  kill -0 "$BROWSER_PID" 2>/dev/null || { echo "browser exited during startup" >&2; exit 1; }
  sleep 0.5
done

if ! "$PY" "$VATES_ROOT/tools/browser/verify_header.py" "$PORT"; then
  echo >&2
  echo "the researcher header is NOT reaching the wire from this profile." >&2
  echo "Do not probe the target with it: unidentified traffic voids findings" >&2
  echo "and breaks the programme's rules. Fix the extension, then relaunch." >&2
  kill "$BROWSER_PID" 2>/dev/null || true
  exit 1
fi

if [ -n "$START_URL" ]; then
  echo "navigating to the start URL through the scoped lane"
  "$PY" "$VATES_ROOT/tools/cdp/cdp.py" eval "$PROFILE" "location.href" \
    --url "$START_URL" --settle 1 || {
      echo "start URL refused or failed — the profile is up and blank" >&2; }
fi

echo "after login, verify the harness with:  vates cdp health $PROFILE"
wait "$BROWSER_PID"
