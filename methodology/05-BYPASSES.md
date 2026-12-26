# Bypasses — the shapes that keep working

Structural mutations over payload sprays. A WAF is tuned against payloads; it is
rarely tuned against *shape*.

## The five structural mutations

Try these on any input before reaching for a payload list:

1. **Type** — send a number where a string is expected, an array where a scalar
   is, `null`, a boolean, an object. Type confusion reaches parsers that
   validation never sees.
2. **Nesting** — wrap the value one level deeper, or flatten it. Nested
   validators often check only the top level.
3. **Method** — `GET` for `POST`, plus `PUT`, `PATCH`, `HEAD`, `OPTIONS`, and
   the override headers (`X-HTTP-Method-Override`, `_method`). Authorisation is
   frequently bound to a verb rather than a route.
4. **Encoding** — double URL-encoding, mixed case, unicode equivalents,
   overlong UTF-8, null bytes, trailing whitespace/tab. The classic win is when
   a filter runs *before* a decode step.
5. **Duplication** — the same parameter twice, the same header twice, the same
   JSON key twice. Different layers resolve duplicates differently.

## Reading the filter before attacking it

An allowlist and a denylist want opposite attacks, and they are easy to tell
apart:

- **Allowlist**: unknown values are refused with a specific error
  (`Unknown Condition`, `Field "x" is not permitted`). Enumerate the vocabulary,
  then look for a permitted value with an unintended effect.
- **Denylist**: unknown values are *silently stripped* and the request succeeds.
  Look for the sensitive field they forgot to name.

Learn which, before spending requests.

## Access-control bypasses, in order of yield

    X-Original-URL: /admin        (also X-Rewrite-URL, X-Override-URL)
    method swap                    GET where POST is checked
    Referer: https://target/admin  when the check is a substring test
    /admin/  /./admin  /%2e/admin  /admin..;/  /admin%20  /Admin
    skip a step                    submit the final step of a multi-step flow directly

Tell a WAF 403 from an app 403 first: different body, content-type and header
set. They mean different things, and only one of them is worth attacking.

## Origin-check flaws worth testing every time

    https://target.com            baseline, should pass
    https://targetxcom            unescaped dot in the regex
    https://evil-target.com       unanchored prefix match
    https://target.com.evil.com   unanchored suffix match
    null                          sandboxed iframe / file:// origin
    http://target.com             scheme downgrade
    https://target.com:443        explicit port

Only one of these passing tells you precisely how the allowlist is built.
**But confirm the impact gate before you get excited** — see the CORS entry in
`03-FLOOR-CEILING.md`. A loose origin check with a `SameSite=Lax` cookie, or an
endpoint that authenticates by custom header, is a misconfiguration with no
reachable impact.

## When you are blocked at the edge

Two or three structural variants hitting the *same* infrastructure gate means
the gate is real. Log the kill and move on. Grinding a fourth encoding against
an edge that never forwarded your request to the app is how a night disappears.
