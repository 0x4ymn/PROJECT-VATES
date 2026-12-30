# Contributing to VATES

VATES sends real traffic at real targets under real authorisation. A bug here does
not crash a build — it puts an out-of-scope request on the wire with someone's name
attached. Everything below exists for that reason.

## The one rule

**No engagement data in this repository, ever.** No target hostnames, no customer
names, no credentials, no evidence captures, no scope files. The audit enforces it:

    vates doctor --audit

It fails the push if it finds a host from your local scope files, a bare brand word
belonging to one, or an absolute path naming a real user account. If it flags an
ordinary English word that happens to collide with a client's brand, add it to
`.vates-audit-allow.json` **with a reason**. That suppresses the bare word only —
the full host and `brand.<tld>` still fail, which is the point.

If you have already committed engagement data, say so rather than quietly amending.
It needs removing from history, not from the tip.

## Before you open a pull request

    vates test              # 6 suites, 124 assertions, no network
    vates doctor --audit    # publish gate

Both must pass. `vates test` makes no network calls by design — if a change needs
the network to be tested, that is a signal the logic should be split so the decision
is testable offline.

Known gap: the audit currently walks the working tree rather than the publishable
set, so it reports `__pycache__` files it regenerates itself (defect V18 in
`docs/DEFECTS.md`). Until that is fixed, read past those entries to the real hits.

## What a good change looks like

- **One defect, one commit.** The ledger in `docs/DEFECTS.md` is the spine of this
  project. A fix that is not in the ledger did not happen.
- **Say what was wrong, not what you did.** `git log` here reads as an engineering
  record. "Fix scope bug" is useless in six months; "the scope gate read a JS regex
  literal as a hostname" tells the next person what class of error to look for.
- **A guardrail change needs a test that fails without it.** Scope, pacing, the
  researcher header and the evidence log are the four things that keep an operator
  inside their authorisation. Changes there are not taken on reasoning alone.
- **Never widen scope to make something work.** If the gate refuses a host, the
  answer is to fix the scope file or stop — not to loosen the rule.

## Defect numbering

Defects are `V<n>`, assigned in `docs/DEFECTS.md` in the order found. Record the
defect even when you fix it in the same commit: the ledger is how the rig learns,
and a fixed defect that was never written down teaches nobody.

State what the defect actually cost. "Would have published a client hostname" and
"cosmetic" are different entries.

## Commit messages

Plain prose, wrapped at 76 columns, present tense in the subject. No trailers, no
tool attribution, no generated-by lines — the commit log records what changed and
why, and nothing about what wrote it. Co-author trailers are for humans who
co-authored the work.

## Reporting a security problem in VATES itself

Open an issue only if it cannot be abused. If the bug would let the rig send
traffic outside its configured scope, or leak an operator's credentials or evidence,
contact the maintainer directly instead.
