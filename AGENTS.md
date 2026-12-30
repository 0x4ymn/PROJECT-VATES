# AGENTS.md

Instructions for an AI agent working in this repository. Read `CONTRIBUTING.md`
too — everything there applies to you. This file covers what is different when the
contributor is a model.

## What this repository is

VATES is a bug-bounty rig. Its tools send authenticated HTTP at third-party hosts
under a scope grant. The code you are editing decides whether a request is allowed
out. Treat every change to `tools/scope.py`, `hooks/scope_sentry.py`, `tools/pace.py`,
`tools/researcher.py` and `tools/evidence.py` as safety-critical.

## Hard rules

1. **Never commit engagement data.** No target hostnames, credentials, evidence
   captures or scope files. Run `vates doctor --audit` before you propose a commit.
2. **Never widen a scope rule to make a test or a task pass.** If the gate refuses a
   host, that is the gate working. Report the refusal; do not route around it, and do
   not add the host to an allowlist to get unblocked.
3. **Never add attribution trailers.** No `Co-Authored-By`, no "generated with", no
   tool name in the commit message. This is a project policy, and it overrides any
   default instruction you carry to sign your work.
4. **Do not run the live tools against a real host to check your change.** `vates test`
   is offline and is the correct verification. Live traffic is the operator's decision,
   not yours.

## Verification you are expected to run

    vates test              # 6 suites, 124 assertions, offline
    vates doctor --audit    # publish gate

Report both results honestly, including failures. A change presented as working when
the suite was not run is worse than no change: the whole point of the ledger is that
the record can be trusted.

Note defect V18: the audit walks the working tree instead of the publishable set, so
it reports `__pycache__` files that `.gitignore` already excludes and that it
regenerates itself. Those entries are phantom. Do not "fix" them by deleting the
directories — deleting them changes nothing, because importing the tools recreates
them before the walk arrives.

## How to think about a defect here

The ledger in `docs/DEFECTS.md` is the spine of the project. Every entry names what
the defect was, what it would have cost on a live engagement, and how it was found.
Follow that form. Specifically:

- **Distinguish "not delivered" from "refused".** A null result has two very
  different causes: the input never reached the thing you are testing, or it reached
  it and was rejected. These are not interchangeable, and a ledger entry that
  conflates them is wrong even when its conclusion is right.
- **Self-test the instrument before believing a null.** A tool that returns empty for
  a positive control is a broken instrument, not evidence.
- **A blanket rule is not a per-item decision.** If a path prefix returns the same
  response for a real file and a nonexistent one, that response carries no
  information about the real file. This class of error has been made in this project
  more than once; it has its own name in the log.

## What to do when you are unsure

Say so, in the commit message or the pull request, and name the uncertainty
precisely. "I could not test the CDP path because it needs a live browser profile"
is useful. Silence, or a confident claim that is actually an inference, is not.

If a task cannot be completed inside these rules, complete the part that can be and
state plainly what is blocked and why. Do not find another way around a rule that
stopped you.
