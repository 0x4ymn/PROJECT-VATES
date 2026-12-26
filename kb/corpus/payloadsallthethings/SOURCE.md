# Vendored: PayloadsAllTheThings

- Upstream: https://github.com/swisskyrepo/PayloadsAllTheThings
- Licence: MIT (see LICENSE in this directory)
- Vendored: markdown only. Images, scripts and `.git` are not copied — the
  prose and payload tables are what VATES indexes and what you will edit.

This copy is **ours to extend**. Add your own findings and bypasses directly to
these files; they are re-indexed by `vates kb ingest --source corpus`.

To pull upstream improvements without losing your edits:
    tools/update-corpus.sh payloadsallthethings   # fetches upstream to a temp dir
                                                  # and shows a diff to merge by hand
