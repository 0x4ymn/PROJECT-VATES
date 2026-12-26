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

122 skills. Provenance, measured by diff against upstream at import:

- **40** exist only here — original work.
- **33** share a name with a Claude-BugHunter skill but differ in content —
  rewritten or substantially modified here.
- **50** are byte-identical to Claude-BugHunter upstream, and are redistributed
  under its MIT / CC BY 4.0 terms with attribution above.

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
