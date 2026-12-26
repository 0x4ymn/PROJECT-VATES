# Waves — how to cover a target without sprawling

A wave is a numbered batch of independent **lanes**. One lane, one hypothesis,
one `hunt-*` skill, one verdict. Lanes within a wave do not depend on each
other, so they can run in any order — but they all share one request budget and
one global pacer.

The point of waves is that coverage becomes *legible*. At any moment you can say
which classes are closed on evidence, which are untested, and which were skipped
with a reason. That is also exactly what you need to write an honest report.

## Lane template

    ## WAVE n, lane <letter> — <skill> on <surface>
    HYPOTHESIS : the specific thing you believe is broken
    INSTRUMENT : which sender, self-tested how
    BUDGET     : max requests before the lane must report
    KILL       : what result closes this lane
    RESULT     : FINDING / CLEAN NEGATIVE / PARKED (+ why) / INSTRUMENT FAULT

`PARKED` needs a precondition you do not currently have. `CLEAN NEGATIVE` needs
a control that passed. They are not interchangeable and a report that confuses
them is dishonest.

## Ordering waves

Start with waves that cost **zero** target traffic. They are free, unpaced, and
they tell you where to spend requests later.

**Wave 1 — source-first, no traffic.** Pull the JS bundles, source maps,
`asset-manifest.json`, webpack chunk maps, `__NEXT_DATA__`, OpenAPI specs,
`robots.txt`, `security.txt`. Build the route map, the auth model, the feature
flags, the error vocabulary. Deliverable: a *ranked list of probes*, not probes.

Relevant skills: `hunt-source-leak`, `hunt-spa-api`, `hunt-shadow-api`.

**Wave 2 — fire the top candidates yourself, paced, small budget.** Typically
~40 requests. You are confirming hypotheses from wave 1, not exploring.

**Wave 3+ — one class per lane.** Map `hunt-*` skills onto the surface you
actually found:

| Surface you found              | Lane                                        |
|--------------------------------|---------------------------------------------|
| object ids in URLs or bodies   | `hunt-idor`, two accounts + control          |
| any URL-valued parameter       | `hunt-ssrf` with OOB wired up first          |
| XML / SVG / OOXML accepted     | `hunt-xxe`                                   |
| server-rendered user strings   | `hunt-ssti`                                  |
| a JSON API of any kind         | `hunt-exceptional-conditions`, `hunt-api-misconfig` |
| CDN + origin, HTTP/1.1 upstream| `hunt-cache-poison`, `hunt-http-smuggling`   |
| `Access-Control-*` headers     | `hunt-cors` — read the impact gate first     |
| `addEventListener('message')`  | `hunt-dom`                                   |
| login / SSO / token handling   | `hunt-auth-bypass`, `hunt-jwt-crypto`, `hunt-session` |
| an LLM feature                 | `hunt-llm-ai`                                |

**Final wave — coverage map and closeout.** Produce the table of every class:
run / not applicable (with reason) / blocked (with the blocker). Coverage gaps
stated plainly are a strength in a report; coverage gaps hidden are a liability.

## Rules that bind every wave

- **Scope is checked per wave, from the live program page.** Not from memory,
  not from the API, not from last week's copy.
- **One global pacer.** Lanes share a clock. Per-lane pacing is not pacing —
  see `02-INSTRUMENTS.md`.
- **Own accounts and own data only.** Two accounts you control, A and B. Never a
  real user's record, even when the bug is real.
- **Never delete or modify an object you did not create.**
- **Depth over breadth.** One component understood completely beats ten
  skimmed. The layer oracle you build on a deep lane makes every later lane
  cheaper.
- **Kill criteria are written before the lane runs**, not invented afterwards to
  justify stopping.

## Running lanes in parallel

If you fan lanes out across agents or terminals:

- they **must** share the pacer. Nothing else bounds your real request rate.
- re-derive every claim before it reaches a report. An agent handed your
  hypothesis tends to return it confirmed, and its mistakes come back in exactly
  the same confident register as its findings.
- a blocked action stays blocked. Routing it through another agent, tool, or
  wrapper is not a workaround, it is the same action with worse supervision.
