# Security policy

## Reporting a vulnerability in VATES itself

Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository.

Please do not open a public issue for anything exploitable. VATES handles
credentials, scope files and engagement evidence, so a bug here can expose a
researcher's live work.

What is in scope for a report against this repo:

- A way for a VATES tool to send traffic to a host the scope file does not allow
  (`tools/scope.py`, `hooks/scope_sentry.py`).
- A way for engagement data — notes, evidence, tokens, scope hosts — to reach
  the repository or a push (`tools/doctor.py`, `tools/learn.py` scrub gate,
  `hooks/secret_sink.py`).
- Command injection or path traversal in any tool here.
- Anything in the installer that runs untrusted input.

What is not: findings against a *target* you used VATES on. Those belong to that
target's bug bounty programme, not here.

## Using VATES responsibly

VATES is built for authorised testing. The scope guard and rate limiter exist
because the alternatives are a WAF block, a voided finding, or testing something
you were never permitted to touch. Do not remove them to go faster.

You are responsible for having permission for every host you point this at.

## Third-party components

ARTEX is AGPL-3.0 and is **not** bundled — `vates artex install` fetches it from
upstream only after you accept its terms. See `THIRD-PARTY-NOTICES.md`.
