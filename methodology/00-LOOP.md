# The loop

Five steps. You are always in exactly one of them, and you can always name which.

    GROUND  ->  PROBE  ->  ANALYZE  ->  PERSIST  ->  VALIDATE
      ^                                                 |
      +-------------------------------------------------+

## GROUND — read the state before you touch anything

Open the target's notes and read what is already closed. Most wasted hours are
spent re-deriving something you proved three days ago, or re-walking a lead that
died on the merits.

Ground on disk, not on memory. Memory of a session is lossy and confidently
wrong. The notes are the truth.

Before the first request of a session:
- re-read the program's scope and exclusions **from the live page**, not from a
  cached copy and not from an API. Exclusion lists change, and the API often
  does not carry them.
- confirm your instruments are alive (`vates doctor`, `vates cdp health A`).
- confirm you know which lane you are opening and what would kill it.

## PROBE — one lead, one violating input

A probe answers one question. If you cannot say what a result would mean before
you send it, you are not probing, you are poking.

Send the input that violates the assumption you are testing — wrong type, extra
nesting, duplicate key, unexpected method, unusual encoding. Structural
mutations find bugs; payload sprays find WAFs.

One request at a time, through the pacer. Always.

## ANALYZE — the error class, not the status code

A 400 is not a result. *Which* 400 is the result.

Build a layer oracle early: collect the distinct error bodies and their exact
lengths, and learn which component emits which. Then every later response tells
you how far your input travelled before it was refused. That is worth more than
any single finding, because it turns every subsequent probe into a measurement.

    34 b  "Invalid request body"        -> the edge DTO, never reached the app
    60 b  "No matching cart found"      -> the app's own resolution layer
    86 b  "LineItem error: 'productKey'"-> forwarded verbatim to the upstream SaaS

When you can name the layer, you know whether a filter is an allowlist (fixed
vocabulary, enumerable) or a denylist (unknown keys silently stripped). Those
call for completely different attacks.

## PERSIST — 2–3 structural variants, then kill it

A lead dies when two or three *structurally different* attempts hit the same
gate. Not three payloads — three shapes. If all of them stop at the same place,
that gate is real and the lane is closed.

Write the kill down with its evidence. A confirmed "no" is a result: it stops
you and everyone after you from spending the same hours twice.

What is **not** a kill: a null from an instrument you have not self-tested.
See `02-INSTRUMENTS.md`. "Parked" and "dead" are different words — use the one
you earned.

## VALIDATE — can someone else re-derive this?

Before anything leaves your machine:
- Can a triager with zero context replay it from your write-up alone?
- Did the **control** run, and did it pass? A negative is uninterpretable if the
  positive control also returns nothing.
- Are you reporting the floor you proved, or the ceiling you imagined?

---

## Evidence order

When two sources disagree, the higher one wins. Always.

    1. live capture          what the wire actually did, this session
    2. client-side source    the app's own shipped logic
    3. your own artefacts    your logs and notes from this engagement
    4. vendor documentation
    5. memory
    6. inference

Source-first when source is available: read the bundle, form a hypothesis, then
probe to **confirm** it. Probing to *discover* a hypothesis is how you burn a
rate limit learning what a JS file would have told you for free.

Never claim a finding from source reading alone. Source tells you what should
happen; only the runtime tells you what does. A prototype-pollution gadget that
is unmistakably real in the bundle can be flag-disabled at runtime estate-wide.

## The two questions that end most arguments

1. **Did the control pass?** If the thing that is supposed to work did not work,
   you learned nothing about the thing that is supposed to fail.
2. **What would prove me wrong?** If no observation could, you are not testing a
   hypothesis, you are decorating one.
