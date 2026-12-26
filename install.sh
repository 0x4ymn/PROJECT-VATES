#!/usr/bin/env bash
# install.sh — fresh machine to working rig.
#
# Tested on Kali and Debian/Ubuntu. Does not need root unless a package is
# missing. Idempotent: safe to re-run after a git pull.
set -euo pipefail

VATES_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
VATES_HOME="${VATES_HOME:-$HOME/.vates}"
VENV="$VATES_HOME/.venv"

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }

say "VATES root : $VATES_ROOT"
say "VATES home : $VATES_HOME"

# ---------------------------------------------------------------- 1. system deps
need=()
for b in python3 git chromium; do
  command -v "$b" >/dev/null 2>&1 || need+=("$b")
done
command -v chromium >/dev/null 2>&1 || command -v chromium-browser >/dev/null 2>&1 \
  || command -v google-chrome >/dev/null 2>&1 || warn "no chromium/chrome found — browser lanes will not work"
python3 -c 'import venv' 2>/dev/null || need+=("python3-venv")
if [ ${#need[@]} -gt 0 ]; then
  warn "missing: ${need[*]}"
  echo "    sudo apt update && sudo apt install -y ${need[*]}"
  read -r -p "install them now with apt? [y/N] " a
  [[ "$a" =~ ^[Yy]$ ]] && sudo apt update && sudo apt install -y "${need[@]}"
fi

# ---------------------------------------------------------------- 2. layout
mkdir -p "$VATES_HOME"/{data,scope,state,browser,logs}
mkdir -p "${VATES_WORKSPACE:-$HOME/vates-workspace}"

# ---------------------------------------------------------------- 3. python env
if [ ! -x "$VENV/bin/python" ]; then
  say "creating venv at $VENV"
  python3 -m venv "$VENV"
fi
say "installing python dependencies"
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet -r "$VATES_ROOT/kb/requirements.txt"
"$VENV/bin/pip" install --quiet -r "$VATES_ROOT/tools/requirements.txt"

# ---------------------------------------------------------------- 4. config
CFG="$VATES_HOME/config.json"
if [ ! -f "$CFG" ]; then
  say "writing starter config"
  cp "$VATES_ROOT/vates.config.example.json" "$CFG"
  warn "EDIT $CFG before hunting:"
  warn "  researcher_header  — the header your program mandates, and your handle"
  warn "  pace               — from the program's published rate limit, with headroom"
else
  say "config already present, left alone: $CFG"
fi

# ---------------------------------------------------------------- 5. knowledge base
say "indexing the knowledge base (first run downloads a small embedding model)"
PYTHONPATH="$VATES_ROOT/kb" "$VENV/bin/python" -m vates_kb.cli ingest || \
  warn "KB ingest failed — run 'vates kb ingest' once the network is up"

# ---------------------------------------------------------------- 6. browser ext
if python3 -c "
import json,sys
c=json.load(open('$CFG'))
rh=c.get('researcher_header') or {}
sys.exit(0 if rh.get('name') and rh.get('value') and 'CHANGE' not in str(rh.get('value')) else 1)
" 2>/dev/null; then
  VATES_ROOT="$VATES_ROOT" VATES_HOME="$VATES_HOME" "$VENV/bin/python" \
    "$VATES_ROOT/tools/browser/build_ext.py" || true
else
  warn "researcher_header not configured yet — run 'vates browser build-ext' after editing the config"
fi

# ---------------------------------------------------------------- 7. PATH
LINK="$HOME/.local/bin/vates"
mkdir -p "$HOME/.local/bin"
ln -sf "$VATES_ROOT/bin/vates" "$LINK"
say "linked $LINK -> $VATES_ROOT/bin/vates"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) warn "add to your shell rc:  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

# ---------------------------------------------------------------- 8. Claude Code
say "Claude Code integration (optional)"
cat <<EOF

  skills   : ln -s $VATES_ROOT/skills/*   ~/.claude/skills/
  commands : ln -s $VATES_ROOT/commands/* ~/.claude/commands/
  KB as MCP: add to ~/.claude.json  ->  mcpServers:

    "vates-kb": {
      "command": "node",
      "args": ["$VATES_ROOT/mcp/vates-kb-mcp/server.mjs"],
      "env": { "VATES_HOME": "$VATES_HOME", "VATES_REPO": "$VATES_ROOT/kb" }
    }

EOF

say "done."
echo
echo "  next:  vates doctor"
echo "         vates target new <program>   # then fill in the scope"
echo "         vates target set <program>"
echo "         vates kb search \"how do I approach <class>\""
