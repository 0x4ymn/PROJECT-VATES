# Floor, ceiling, missing link — and the report gate

Every finding gets three lines before anyone decides whether to report it.

    FLOOR        what you have PROVEN, with evidence, right now
    CEILING      the worst realistic outcome if the missing link were supplied
    MISSING LINK exactly what stands between floor and ceiling

**You report the floor.** The ceiling belongs in one sentence of impact
discussion, clearly marked as not demonstrated — or it stays out entirely.

Worked example:

    FLOOR        an arbitrary, non-existent outlet identifier is accepted and
                 marked VALIDATED / VALID, with a normal price. Control: the
                 sibling field `dealerKey` with a bogus value returns 404, so
                 the validator exists and fires — this field is simply exempt.
    CEILING      an order routed to an outlet that does not exist or is not
                 entitled to fulfil it.
    MISSING LINK completing a checkout, which the rules of engagement forbid.

That is a real, honest, reportable finding at the floor. Written at the ceiling
it is an unprovable claim that gets closed as theoretical — and costs you
credibility on the next one.

## The gate — all of these, before anything is submitted

1. **Authorised.** The asset is in scope, by the live scope page, today.
2. **Class is not excluded.** Read the program's exclusion list verbatim and
   quote the ones that are adjacent to your finding.
3. **Replayable cold.** A triager with zero context can reproduce it from your
   write-up alone — no "then do the obvious thing".
4. **Control passed.** The positive control ran and worked in the same session,
   with the same tooling.
5. **Impact is demonstrated, not asserted.** No "could", "may", "an attacker
   with the right conditions".
6. **De-duplicated.** On an open-source target, search the public issue and PR
   tracker first. On any target, search the program's disclosed reports.
7. **Minimum data.** The smallest possible proof. Your own accounts. Redact.

One failed item is not a weaker report, it is a different report — or none.

## Severity

Claim what you proved, and no more. Inflating severity to compensate for a weak
impact section is the single fastest way to lose a triager's trust — and they
remember hunters, not reports.

If the program caps a class, respect the cap in the title and the score. If your
finding genuinely exceeds the cap, say why in one sentence and let them decide.

## Duplicate risk is information

When one finding in a family comes back **duplicate**, every other finding in
that family inherits the risk. The vendor already knows about that component.

Re-rank what is left: the report most likely to survive de-duplication is the
one whose *defect class* differs, not the one whose endpoint differs. An
unsigned token accepted as authentic is a different defect from a loose origin
check, even in the same component — and it will be triaged by different people.

## When a finding is real but has no impact

This happens constantly and it is not a failure. Example: an origin allowlist
built from an unescaped-dot regex, so an attacker-registerable lookalike domain
is accepted with credentials — genuinely misconfigured, confirmed, reproducible.

And still not reportable, because:
- the session cookie was `SameSite=Lax`, so it is not sent on a cross-site
  fetch; the credentialed read buys nothing, and
- the endpoint did not authenticate by cookie anyway — it used a custom header
  that attacker JS cannot obtain.

Record it in full, with the exact reason it fails, and the condition that would
make it real ("if this service ever accepts the cookie directly, or that cookie
moves to `SameSite=None`, re-test"). That note is worth more than a closed
report, and it costs you nothing but honesty.
