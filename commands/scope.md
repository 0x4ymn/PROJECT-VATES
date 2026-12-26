---
name: scope
description: "Mandatory pre-flight scope check — verify an asset is in scope BEFORE any HTTP touch. Runs tools/scope.py, the same deny-wins, default-deny code every VATES sender enforces with. Usage: /scope <asset> [<asset> ...]"
---

# /scope

The mandatory pre-flight gate. Verify a host or URL is in scope **before** any
active testing. Scope is enforced in **code**, not by judgment.

## It calls the enforcing code, on purpose

```bash
vates scope api.acme.com staging.acme.io admin.acme.com
```

`vates scope` runs `tools/scope.py` — the identical function `vates req`,
`vates req-dup` and `vates cdp` call before they put a byte on the wire. That
is the entire point of this command.

This used to invoke `engine/scope.py`, which is not at that path (it is vendored
under `vendor/claude-bughunter/engine/`) — so the mandatory gate errored out and
was, in practice, never run. It also implemented a **different and looser**
scope model than the senders do, which is worse than not running at all: a
pre-flight check that disagrees with the enforcement can tell you IN SCOPE and
then refuse your request, or clear a host the sender would have stopped.

## The rules it applies

Read from `$VATES_HOME/scope/<target>.json`, in this order:

1. An **excluded** entry is refused, always, and covers everything beneath it.
   An exclusion that did not cover subdomains was how `x.pay.acme.com` passed
   while `pay.acme.com` was excluded.
2. An exact host in `hosts` grants **exactly itself** — never its subdomains.
3. A wildcard `*.d.tld` matches one or more labels under `d.tld`, and **never
   `d.tld` itself**.
4. Everything else is refused.

Wildcards are deliberately strict: `*.example.com` does not match
`example.com`, `evil-example.com`, or `example.com.evil.net`.

A hostname carrying percent-escapes or non-ASCII is refused rather than
decoded, because what we compare is not necessarily what the HTTP client
resolves.

An empty `hosts` list means **everything is refused**. That is the safe default,
not a broken config.

## Filling the scope file

`vates target new <name>` writes the skeleton. Paste the programme's own scope
wording into `notes` verbatim, and record what is OUT as carefully as what is in.

To draft one from a public programme page:

```bash
cbh scope import h1:<handle> -o /tmp/draft-scope.md
```

Then transcribe it into the JSON by hand and check it. The importer's output is
a **draft, not the scope** — path-limited assets, placeholders
(`<your-tenant>.example.com`) and mid-label wildcards do not survive the trip,
and the authority is the programme page.

## Rules

- **Run this before any HTTP touch.** A `REFUSED` result is a hard stop.
- Exit status is 1 if **any** asset was refused, so it gates automation.
- Deny wins. An asset matching both an exclusion and a wildcard is out.
- If the senders and this command ever disagree, that is a bug in VATES, not a
  judgment call — they run the same function.
