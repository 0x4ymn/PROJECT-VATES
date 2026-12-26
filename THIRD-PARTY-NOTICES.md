# Third-party notices

VATES is MIT (see `LICENSE`). Most of the tree is original work. This file
records the parts that are not, so attribution is explicit rather than implied.

Vendoring rather than submoduling is deliberate: the corpus is meant to be
**edited**. Add your own bypasses to these files and re-index them. That means
the copies here will drift from upstream, which is the point.

---

## Vendored reference corpus — `kb/corpus/`

Each directory carries a `SOURCE.md` with its upstream URL and licence status,
and the upstream licence file where one exists.

| Directory | Upstream | Licence |
|---|---|---|
| `payloadsallthethings/` | swisskyrepo/PayloadsAllTheThings | MIT (included) |
| `bb-tips-tricks/` | cybersecplayground/bugbounty-Tips-and-Tricks | included |
| `bb-notes/` | R-s0n/Bug_Bounty_Notes | **none published upstream** |
| `auth-bypass-headers/` | mchklt/auth-bypass | **none published upstream** |
| `awesome-web-security/` | qazbnm456/awesome-web-security | **none published upstream** |

Only markdown is vendored — no upstream code, images or git history.
For `awesome-web-security`, the markdown is *generated* from upstream's
`data/entries/*.yml` bibliography by `kb/converters/awesome_web_security.py`;
the prose is upstream's, the arrangement is ours.

**On the three with no published licence:** they are included in good faith as
research reference, with attribution and unmodified upstream links. No licence
grant is claimed. If an author objects, delete the directory and remove its
entry from `kb/corpus.manifest.json` — nothing else depends on it.

## Vendored payload data — `kb/payloads/`

| File | Upstream | Licence |
|---|---|---|
| `csp-jsonp-gadgets.tsv` | renniepak/CSPBypass | see `.LICENSE` beside it |

## Vendored code — `vendor/`

| Directory | Upstream | Licence |
|---|---|---|
| `claude-bughunter/` | elementalsouls/Claude-BugHunter (© Sachin Sharma) | MIT for code, CC BY 4.0 for content — both included |

Only `engine/` is vendored, for the `cbh-*` slash commands.

## Skills — `skills/`

121 skills. Provenance, re-measured by SHA-256 of every `SKILL.md` against
`~/.claude/claude-bughunter/skills/` on 2026-12-26:

- **38** exist only here — original work.
- **32** share a name with a Claude-BugHunter skill but differ in content —
  rewritten or substantially modified here.
- **51** are byte-identical to Claude-BugHunter upstream, and are redistributed
  under its MIT / CC BY 4.0 terms with attribution above.

The previous figures here were 40 / 33 / 50, which summed to 123 against a tree
of 121 and understated how much is redistributed verbatim — the one number that
CC BY 4.0 attribution actually turns on. Re-count with a hash diff, not by hand,
before changing them.

Claude-BugHunter's skill *content* is CC BY 4.0, which requires attribution and
an indication of changes. This file is that indication.

## Recon tooling — `tools/recon/`

Adapted from the author's own Mythos toolkit
(github.com/Felix1Catus/mythos-lounge lineage), generalised here: machine paths
removed, workspace-relative, wired into the VATES pacer and scope guard.

## Knowledge base engine — `kb/vates_kb/`

Derived from the author's own `0x4ymn/pi-hunt` RAG, renamed and extended for
VATES: a directory glob for technique files, a chunked `corpus` source with
navigation-chunk filtering, and findings ingestion scoped to a workspace rather
than the whole home directory.

## Embeddings

`model2vec` (MIT) with the `potion-base-8M` static model. CPU-only, no API key,
no telemetry.


## ARTEX — integrated, deliberately NOT vendored

- Upstream: https://github.com/BaaRai/ARTEX (originally Autumn-27/ARTEX)
- Licence: **GNU AGPL-3.0**
- Status in VATES: **not included.** `tools/artex.py` is a client that talks to
  an ARTEX instance you install and run yourself.

Three independent reasons it is not in this tree, any one of which would be
enough:

1. **Licence.** VATES is MIT. AGPL-3.0 is strong copyleft, and §13 extends it to
   network use. Vendoring ARTEX would relicense this entire repository as AGPL
   and oblige anyone who exposes it over a network to publish their source. That
   is a decision for the person installing VATES, not one to make for them by
   copying code in.
2. **Authorship.** ARTEX is not our work. Its history is ~925 commits by BaaRai,
   Autumn-27, pphua and protonmatter. It is not ours to relicense or redistribute
   under our own terms.
3. **Size.** 1.5 GB and 904 files of Go and TypeScript, which is its own project
   with its own build, not a dependency to bundle.

`vates artex install` will fetch it for you after showing the terms and asking
for explicit consent (~55 MB shallow clone, measured; it then runs ARTEX's own
installer, which needs PostgreSQL and optionally Docker). Or do it by hand:

```bash
# follow the upstream install, then:
export ARTEX_URL=http://127.0.0.1:8787
printf '%s' '<your-artex-token>' > "$VATES_HOME/artex.token" && chmod 600 "$VATES_HOME/artex.token"
vates artex status
```
