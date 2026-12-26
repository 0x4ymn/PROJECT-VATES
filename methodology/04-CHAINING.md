# Chaining — turning a Low into something worth reporting

A chain is only worth building when each link is **proven**, not plausible. A
chain of three maybes is a maybe, reported at high severity, closed as
theoretical.

Ask one question of every low-severity finding: *what does this give me that I
did not have before?* A primitive is worth chaining when it supplies a
capability, not just a symptom.

| Primitive you hold              | Capability it actually grants            |
|---------------------------------|------------------------------------------|
| open redirect on an auth host   | a trusted origin for a token hand-off     |
| XSS anywhere same-site          | same-origin reads: defeats CSRF tokens, SameSite=Strict |
| header injection into Set-Cookie| you can set cookies you could not read    |
| SSRF with response reflected    | an internal HTTP client                   |
| source map / bundle leak        | the route map, auth model and feature flags |
| subdomain takeover              | a same-site position for the whole parent |

## Chains that pay, and the link that usually breaks

**Open redirect -> OAuth token theft.** Breaks at: whether `redirect_uri` is
matched exactly or by prefix, and whether the token arrives in the fragment.
Prove the token actually lands on your host.

**XSS -> CSRF defeat -> account takeover.** Same-origin JS reads the CSRF token
and submits the sensitive action. Breaks at: whether the sensitive action is
reachable same-origin, and whether the XSS is deliverable to another user (a
self-XSS is excluded everywhere).

**Sibling-domain XSS -> SameSite=Strict bypass.** Strict is site-wide, not
origin-wide, so any XSS on a sibling subdomain converts "Strict" into no
protection. Breaks at: whether the sibling is in scope.

**SSRF -> cloud metadata -> credentials.** Breaks at: IMDSv2 (needs a PUT for
the token, so you need method control), and egress filtering. Prove reachability
with the non-secret metadata index; do not pull credential material.

**Cache key confusion -> stored XSS for every visitor.** Breaks at: whether the
response is actually cacheable (`no-store` kills it), and whether you can hit a
key real users will hit *without* harming them. Test on unguessable private keys
only, and frame the impact as integrity, never availability — cache-poisoning
DoS is an explicit exclusion on many programs.

**Header pollution -> validation bypass.** When a request crosses CDN -> gateway
-> app, each layer may resolve a duplicated header differently (first-wins,
last-wins, or joined with ", "). If the layer that *validates* reads a different
instance than the layer that *acts*, the validation is bypassable. You cannot
test this with a dict-based HTTP client — use `vates req-dup`, and self-test it
first.

## Chain hygiene

- Build the chain from the end you can prove, outward.
- Each link gets its own floor/ceiling/missing-link line.
- If a link needs an out-of-scope asset, the chain stops. Touching an
  out-of-scope asset to reach an in-scope one gets reports closed and accounts
  penalised, regardless of the finding's quality.
- If a link needs an action the rules of engagement forbid (checkout, a dealer
  lead, mail to real staff, deleting someone else's object), the chain stops
  there and you report the floor.
