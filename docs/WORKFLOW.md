# Workflow — a hunt, start to finish

Follow the loop in `methodology/00-LOOP.md`. This is that loop with the actual
commands attached.

---

## 0. Ground

```bash
vates target set acme
vates target show            # re-read scope AND exclusions
vates doctor
```

Re-pull the program page itself. Exclusion lists change, and platform APIs
frequently do not carry them. Read what is **excluded** as carefully as what is
in scope — it decides which findings are worth building.

Open last session's notes before forming any new plan.

## 1. Wave 1 — source first, zero target traffic

Free, unpaced, and it tells you where to spend requests later.

```bash
vates kb search "pull a route map out of a JS bundle"
```

Collect: bundles, `.js.map`, webpack chunk maps, `__NEXT_DATA__`,
`asset-manifest.json`, OpenAPI specs, `robots.txt`, `security.txt`.

Extract: the route table, the auth model (how does the client decide it is
logged in, and does the server agree?), feature flags, the error vocabulary.

Deliverable: a **ranked list of probes**, not probes.

## 2. Set up the browser

```bash
vates browser launch A       # log in by hand as the attacker account
vates browser launch B       # and as the victim account
vates cdp health A && vates cdp health B
```

Two accounts is the minimum for access-control work: A, B, and a control
proving the primitive works at all. Never incognito — the MV3 extension does
not load there and the mandated header is silently not sent.

## 3. Wave 2 — fire the top candidates, paced

```bash
vates req https://acme.com/api/v1/me --api --tag w2-authz
```

Authenticated probes go through the browser, not a script — scripted
cookie-bearing requests get reset at protected edges and the null looks like a
negative:

```bash
vates cdp eval A "fetch('/api/v1/orders/123',{credentials:'include'})
                   .then(r=>r.status+' '+r.headers.get('content-type'))"
```

Build the layer oracle as you go: record each distinct error body and its exact
length, and which component emits it. Every later probe then tells you how far
your input travelled.

## 4. Wave 3+ — one class per lane

Pick the lane from what wave 1 actually found (table in
`methodology/01-WAVES.md`), and write the lane header **before** you start:

    HYPOTHESIS / INSTRUMENT / BUDGET / KILL

Self-test any instrument you have not used yet this session:

```bash
vates req-dup --selftest     # before any header-pollution lane
```

Two or three structural variants hitting the same gate closes the lane. Record
the kill with its evidence.

## 5. Validate before writing anything

```bash
vates kb search "common triage rejections for <class>"
```

- Did the positive control run **and pass**, this session, this tooling?
- Floor, ceiling, missing link — written down.
- De-duplicate: public tracker, disclosed reports.
- Reproduce cold, from your own write-up only.

Full gate: `methodology/03-FLOOR-CEILING.md`.

## 6. Report

Structure and the rejection list: `methodology/06-REPORTING.md`.

Report the floor. Quote the exclusions adjacent to your finding and argue them
up front. State coverage gaps plainly — a stated gap is a strength, a hidden
one is a liability.

## 7. Close out

Write the coverage table: every class run / not applicable (with reason) /
blocked (with the blocker). Record triage outcomes against each finding,
including the wording. A "duplicate" close tells you the vendor already knows
that component, which re-ranks everything else you hold in that family.

## 7b. Record (optional)

If you run ARTEX, mirror the target's evidence log into it so every finding
stays bound to the exchanges that prove it:

```bash
vates artex status          # up? token configured? how many unsent?
vates artex push            # ship what is new; resumable, watermarked
vates artex push --tag w3-authz --all
```

ARTEX is a separate AGPL-3.0 project. `vates artex install` fetches it from
upstream (~55 MB shallow clone) after showing you its licence terms and asking
for consent, then hands over to its own installer — see `THIRD-PARTY-NOTICES.md`. The file on disk is the system of record and ARTEX is
a view of it, so a recorder outage never costs you a probe. `VATES_ARTEX_LIVE=1`
mirrors each request as it goes out, best-effort: it never blocks and never
fails a probe.

## 8. Learn

Feed what you learned back in — that is the point of the KB being vendored
rather than cloned. Write the signals as they happen, during the hunt, not at
the end when the detail has gone:

```bash
vates learn emit "INSTINCT: ordinal ids are often unscoped on DELETE #idor when the GET is scoped"
vates learn emit "DEADEND: identical 403 bodies across 3 payload shapes = infra gate, stop tuning #waf"
vates learn emit "CHAIN: <trigger> -> <steps> -> <impact> | negctl=<control> | ref=<case> #cache"
```

At close-out, promote what has held up and re-index:

```bash
vates learn list --pending
vates learn promote               # -> kb/techniques/learned.yaml, inside the repo
vates kb ingest --source techniques
vates learn push "kb: what you learned"   # audits, then commits and pushes
```

Promotion refuses any lesson that names a host from your scope files, carries a
credential, or contains a live URL — this repository is public. Restating the
lesson without the target in it is the same work as making it portable.

For a one-off technique write-up that needs no reinforcement:

```bash
vates kb record "Technique title" "What worked, the signal, and the pitfall"
# or edit kb/techniques/*.yaml directly, then:
vates kb ingest --source techniques
```

Why it matters: `methodology/07-LEARNING.md`.
