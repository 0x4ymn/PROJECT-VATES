# Target model — <program>

Written before the first probe and revised after every wave. The point is to be
wrong on paper rather than wrong against a live host.

## What it is
Product, who pays for it, what the money/permission boundary is.

## Identities
Every role you can hold, and how you got it. Mark which are real and which you
only assume exist. Two accounts in the same tenant and one in another tenant is
the minimum for access-control work.

## Trust boundaries
Where does the request stop being the user's and start being trusted? Name the
component that enforces it. If you cannot name it, you have not found it yet.

## Surface inventory
Hosts, APIs, versions, auth schemes. Mark tier-1 (in scope, reachable, stateful)
apart from the rest.

## Assumptions to break
The list that matters. Each line: the assumption, the probe that would disprove
it, and the negative control.

## Known gates
WAF, rate limits, geo-blocks, step-up auth. Record the exact body and length of
each refusal — that is your layer oracle.

## Out of scope
Copy it verbatim from the policy. Quote exclusions next to the finding they touch.
