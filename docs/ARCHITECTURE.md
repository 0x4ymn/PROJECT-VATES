# Architecture

## Layout

```
PROJECT-VATES/
├── bin/vates                 single CLI entrypoint
├── install.sh                fresh machine -> working rig
├── vates.config.example.json
│
├── kb/                       the knowledge base
│   ├── vates_kb/             ingest, embed, store, search
│   ├── techniques/*.yaml     distilled techniques (dir glob: add files freely)
│   ├── corpus/               vendored reference markdown, yours to edit
│   ├── payloads/             payload tables indexed by path + sample
│   ├── converters/           structured upstream data -> searchable markdown
│   └── corpus.manifest.json  what gets indexed; roots are repo-relative
│
├── mcp/vates-kb-mcp/         the KB as an MCP server for Claude Code
│
├── tools/
│   ├── pace.py               machine-wide flock rate limiter
│   ├── scope.py              deterministic in-scope check
│   ├── req.py                the standard sender
│   ├── req_dup.py            duplicate/ordered headers (self-testing)
│   ├── doctor.py             environment check + repository audit
│   ├── cdp/cdp.py            browser driver with a harness self-test
│   ├── browser/              launcher + researcher-header extension template
│   └── recon/                enumeration, ranking, takeover, JS mining
│
├── skills/  commands/        Claude Code skills and slash commands
├── hooks/                    scope sentry, secret sink
├── methodology/              the method, seven pages
├── vendor/                   third-party code, licences intact
└── docs/
```

## Two separations that the design depends on

**Repository vs engagement data.** The tree holds method and tooling. Everything
about a target — scope, notes, evidence, findings, cookies, the built index —
lives in `$VATES_HOME` and `$VATES_WORKSPACE`, outside it. This is not
convention: `.gitignore` covers the patterns, `tools/doctor.py --audit` fails
the push, and `hooks/secret_sink.py` blocks the write that would start it.

**Knowledge sources vs the built index.** `kb/` holds *sources* — YAML and
markdown, diffable, editable, reviewable. `~/.vates/data/rag.db` is a build
artefact, rebuilt by `vates kb ingest`. The database is never committed, so the
repo never carries hunt history, and a KB change shows up as a readable diff.

## How the knowledge base works

Four source types, each a `source` you can filter on:

| source | content | retrieval role |
|---|---|---|
| `techniques` | 46 curated entries: technique, signals, pitfalls, refs | the distilled answer |
| `corpus` | ~1,400 chunks of vendored reference markdown | the raw backup |
| `payload` | payload tables, indexed by path + sample | pointers to bulk data |
| `model-notes` | heuristics recorded during hunts (`vates kb record`) | your own lessons |

Embeddings are `model2vec` static vectors (`potion-base-8M`) — CPU-only, no GPU,
no API key, no telemetry, and fast enough to re-index the whole corpus in
seconds.

Two implementation details worth knowing:

- **Technique files are a directory glob.** Drop a new `.yaml` into
  `kb/techniques/`; entries are merged and de-duplicated on `id`. The curated
  file is never rewritten by an import.
- **Navigation chunks are dropped at ingest.** Tables of contents and link lists
  embed well and say nothing; a chunk whose heading is "Summary"/"References",
  or whose lines are >70% bare markdown links, is discarded. This measurably
  improved result quality.

## Why the senders are built the way they are

Each guarantee below is in the code because judgement failed at it at least
once. The reasoning is in `methodology/02-INSTRUMENTS.md`.

- scope checked before the first byte — by code, not memory
- one flock-based clock shared by every process on the machine
- the researcher header attached from config, never forgotten
- Chrome TLS impersonation, because stock Python TLS is dropped on JA3 and the
  resulting silence reads exactly like a negative
- every request logged, because an unlogged result is not evidence
- authenticated work in a real browser tab, because scripted cookie-bearing
  requests get reset at protected edges
- headers held as an **ordered list**, not a dict, so duplicates are sendable
  at all — and a `--selftest` that proves they reached the wire

## Extending it

- a technique → a new entry in `kb/techniques/*.yaml`
- a reference you want searchable → drop markdown into `kb/corpus/<name>/` and
  add it to `kb/corpus.manifest.json`
- something private that must never ship → `$VATES_HOME/data/corpus.json`, same
  schema, absolute root; it is merged on top and stays out of the repo
- a new sender → import `pace` and `scope` and call both. No exceptions.
