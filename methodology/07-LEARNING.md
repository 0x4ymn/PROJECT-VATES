# 07 — Learning

Most hunting knowledge dies in the session that produced it. You work out that a
particular stack puts its authorisation check on read and not on write, you use
it, you close the laptop, and six months later you work it out again from
scratch. The rig gets no better. This page is about making the rig get better.

## What is worth keeping

Not findings. A finding belongs in your engagement notes and in the report; it
is about one target at one moment and it ages out the day they ship a patch.

What is worth keeping is the **shape** behind the finding — the thing that will
still be true on a different target in a different year:

| You found | Worth keeping |
|---|---|
| `/api/orders/3912` returns another user's order on acme.com | ordinal ids in a REST path are frequently owner-scoped on GET and unscoped on DELETE — test every verb |
| The WAF ate all nine of your traversal payloads | an identical error body across structurally different payloads is an infrastructure gate, not a filter — stop tuning the payload |
| You chained a header reflection into a cached response | reflected-header → shared-cache → stored XSS, and the control that proves it |

The right-hand column is portable. The left-hand column is not.

## The four signals

Write one tagged line, as it happens, while you still remember why:

```
INSTINCT: <behaviour worth repeating>        #domain  when <context>
DEADEND:  <what wasted your time>            #domain
CHAIN:    <trigger> -> <steps> -> <impact> | negctl=<control> | ref=<id>  #domain
PITFALL:  <the false positive, the trap>     #domain
```

`when <context>` is not decoration. An instinct without a trigger condition
fires everywhere, including where it is wrong — "pull the source maps first" is
good advice on a React SPA and noise against a SOAP endpoint. The context is
what stops a useful heuristic from becoming a superstition.

`negctl=` on a chain is the control that would have failed if the chain were
imaginary. A chain recorded without one is a story.

```
vates learn emit "INSTINCT: ordinal ids are often unscoped on DELETE #idor when the GET is scoped"
```

## Reinforcement, and why promotion is not automatic

One sighting might be a coincidence of that one codebase. Equivalent signals
increment a counter and promotion happens at two. `CHAIN` and `DEADEND` promote
on sight: a chain is only emitted once it is confirmed, and re-walking a dead
end costs a night while recording one costs nothing.

You will not phrase the same lesson the same way twice, so matching is on
meaning, not text. When a new signal is close to an old one but not close
enough to merge, the tool says so and offers an explicit reinforce rather than
merging on a guess — a wrong merge destroys one of the two lessons silently,
which is worse than a duplicate you can see.

```
vates learn list --pending
vates learn promote            # -> kb/techniques/learned.yaml, in the repo
vates kb ingest --source techniques
```

Promoted lessons land in a normal technique file, in the repository, indexed by
the same glob as everything else. From then on they come back in `vates kb
search` alongside the curated material, and the next engagement starts further
along than this one did.

## The scrub gate

This repository is public. Lessons are learned on live targets, so they arrive
full of hostnames, ids and occasionally credentials. Promotion refuses anything
that names a host from any scope file you hold, anything matching a credential
pattern, and any live URL.

That refusal is the point, not an obstacle. Being forced to restate a lesson
without the target in it is the same work as making it portable — if you cannot
say it without naming where you found it, you have not finished extracting it.

An engagement-specific detail that will not generalise is not a failed lesson.
It is a note, and it belongs in your notes.

## Publishing

```
vates learn push "kb: <what you learned>"
```

runs `vates doctor --audit` over the whole tree first and pushes nothing if it
fails. The audit is the last gate before your working knowledge becomes public,
so it is wired in rather than left to discipline.
