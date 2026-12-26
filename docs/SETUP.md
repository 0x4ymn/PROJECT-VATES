# Setup — fresh machine to first probe

Target: Kali, Debian or Ubuntu. ~10 minutes, most of it downloads.

## 1. Install

```bash
git clone https://github.com/0x4ymn/PROJECT-VATES.git ~/PROJECT-VATES
cd ~/PROJECT-VATES
./install.sh
```

It creates `~/.vates` (config, scope files, the index, browser profiles), builds
a venv, installs dependencies, indexes the knowledge base, and links
`vates` into `~/.local/bin`.

Re-running it after a `git pull` is safe — your config is never overwritten.

## 2. Configure

Edit `~/.vates/config.json`. Two fields matter before you hunt:

**`researcher_header`** — many programs mandate a header identifying you. A
request without it can get a valid finding voided.

```json
"researcher_header": { "name": "X-Intigriti-Username", "value": "yourhandle" }
```

If no header is required, still set a harmless marker so your traffic is
attributable to you.

**`pace.seconds`** — derive from the program's published rate limit, with
headroom. A "2 req/s" ceiling does not mean sit at 2 req/s. The default of 3
seconds is deliberately slow; it has never been the thing that cost time.

Then build the browser extension, which reads those values:

```bash
vates browser build-ext
```

## 3. Check

```bash
vates doctor
```

Everything should be green before the first request.

## 4. Claude Code integration

```bash
ln -s ~/PROJECT-VATES/skills/*   ~/.claude/skills/
ln -s ~/PROJECT-VATES/commands/* ~/.claude/commands/
```

Knowledge base as an MCP server — add to `~/.claude.json`:

```json
"mcpServers": {
  "vates-kb": {
    "command": "node",
    "args": ["/home/YOU/PROJECT-VATES/mcp/vates-kb-mcp/server.mjs"],
    "env": { "VATES_HOME": "/home/YOU/.vates",
             "VATES_REPO": "/home/YOU/PROJECT-VATES/kb" }
  }
}
```

Guardrail hooks — in your project's `.claude/settings.json`:

```json
{ "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [{ "type": "command",
                    "command": "python3 /home/YOU/PROJECT-VATES/hooks/scope_sentry.py" }] },
      { "matcher": "Write|Edit",
        "hooks": [{ "type": "command",
                    "command": "python3 /home/YOU/PROJECT-VATES/hooks/secret_sink.py" }] }
] } }
```

## 5. First target

```bash
vates target new acme     # opens the scope file in $EDITOR
vates target set acme
```

Fill in `hosts`, `wildcards` and — just as carefully — `excluded`. Paste the
program's own scope wording into `notes` verbatim. Every sender and the scope
hook read this file; if a host is not in it, nothing you run can reach it.

## Updating

```bash
cd ~/PROJECT-VATES && git pull && ./install.sh
vates kb ingest            # after editing anything under kb/
```

## Where things live

| Path | What | In git? |
|---|---|---|
| `~/PROJECT-VATES` | the rig | yes |
| `~/.vates/config.json` | your handle, pacing, profiles | **no** |
| `~/.vates/scope/*.json` | per-target scope | **no** |
| `~/.vates/data/rag.db` | the built index | **no** |
| `~/vates-workspace/<target>/` | notes, evidence, findings | **no** |

Engagement data is outside the repository by design. `vates doctor --audit`
enforces it before a push.
