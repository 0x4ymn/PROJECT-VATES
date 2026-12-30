# VATES defect ledger

Every defect found in this rig while it was being used on a live engagement,
what it cost, and where it stands. A hunting tool makes claims about what was
and was not sent; this file is why those claims can be checked.

Two numbering schemes were used in the field — `B1..B7` on the
mobile/hardware benchmark and the the programme hunt, then a bare `#7..#12`
later in the same December 2026 engagement. They collide at 7. Canonical ids below are
`V01..V13`; the field name is given as an alias so older notes still resolve.

| id | alias | area | state |
|----|-------|------|-------|
| V01 | B1 | `tools/scope.py` — host-only scope model | fixed |
| V02 | B2 | `tools/doctor.py` — global-only researcher header | fixed |
| V03 | B3 | `tools/doctor.py` — asset count ignored non-host assets | fixed |
| V04 | B4 | `bin/vates` — latent arbitrary file write | fixed |
| V05 | B5 | `tools/browser/launch.sh` — mandated UA never set | fixed |
| V06 | B6 | ancestor exclusion silently refuses an in-scope host | **fixed 2026-12-28** |
| V07 | B7 | `tools/req.py` — same missing UA in the scripted lane | fixed |
| V08 | #7 | scope refusals never reached the evidence log | fixed |
| V09 | #8 | scope gate read a JS regex literal as a hostname | **fixed 2026-12-28** |
| V10 | #9 | no file-upload verb — a whole lane unrunnable | **fixed 2026-12-28** |
| V11 | #10 | bundle miner blind to escaped/encoded hosts | **fixed 2026-12-28** |
| V12 | #11 | scope file hand-patched, never re-derived | **fixed 2026-12-28** |
| V13 | — | `js_miner` crashed on every CLI run (`NameError`) | **fixed 2026-12-28** |
| V14 | — | `--control` read a bot wall as a signal | fixed |
| V15 | — | `cdp health` reported ok for a logged-out profile | **fixed 2026-12-30** |
| V16 | — | CDP rows reached the evidence log with no url, status or length | fixed |
| V17 | — | evidence log under-reported header compliance | fixed |
| V18 | — | publish audit degraded silently outside a git checkout | **fixed 2026-12-30** |
| V19 | — | the installed build drifts from the repository, silently | open |
| V20 | — | audit read file extensions as top-level domains | **fixed 2026-12-30** |

---

## The ones fixed on 2026-12-28

### V06 / B6 — an ancestor exclusion silently refuses an in-scope host

The programme scoped `new.express.example.com` IN and `express.example.com` OUT. Exclusions
cover subdomains and run first, so the listed child was refused with a message
indistinguishable from a genuine out-of-scope refusal. Same shape for
`ims-na1.login.example.com` against `login.example.com`. It was caught only because a
positive control ran before the refusal was believed.

**Not fixed by changing the decision.** Deny-first at equal or greater
specificity is correct, and letting a listed host quietly override a deny is how
a gate starts admitting things. `scope.lint_scope()` now reports the
combination at load time, names both entries, and leaves the call to a human.
The refusal still happens; it is no longer a mystery.

### V09 / #8 — the scope gate read a JS regex literal as a hostname

`cdp.py`'s URL matcher made the scheme optional, so the `//` that closes a JS
regex literal started a match:

    /app\.example\.com\/v2\//.test(u)    ->  "//.test(u"  ->  host ".test(u"

The gate refused an expression naming no host at all, and the operator rewrote
the JS with `indexOf` to get past it. **A gate that gets worked around is a gate
that will eventually be switched off**, so the comment claiming this could not
happen was replaced with code that makes it true: an extracted candidate must be
able to BE a host. Not a narrowing of what is scanned — a string that cannot
resolve cannot carry a byte, so declining to treat it as a URL refuses nothing
that was ever reachable. `tests/test_cdp_gate.py` asserts both halves: the exact
failing expression passes, and every real URL shape is still caught.

### V10 / #9 — no file-upload verb

A bounded authorised test (upload an image, share it, delete the album, see if
the asset is still served) could not run. Six approaches failed; five were
app-specific, but the sixth was general — a synthesised `DragEvent` is rejected
because `isTrusted` is false. CDP's Input domain does not have that problem.

`vates cdp upload` offers both real paths: `--selector` for an input that
already exists, and `--click` which intercepts the file chooser and dispatches a
genuine trusted mouse click to open it. The tab's own URL is scope-checked,
because an upload is a write to wherever the tab is parked.

### V11 / #10 — the bundle miner was blind to escaped hosts

`js_miner` reported that an SPA called only its own host. The bundle
also drove an Apollo client at `graph-service.example.net`, embedded as
percent-encoded JSON: the regex wanted `https://`, the bytes said `https%3A%2F%2F`.
The miner returned a clean, confident, wrong answer, and "the bundle shows no
other hosts" became a claim in a surface map.

Now every file is scanned in its decoded forms as well as raw (`%XX`, `\xNN`,
`\uNNNN`, `\/`), additively so nothing is lost. **This widens what is found and
does not make it a census** — a host assembled at runtime is invisible to any
static scan. Every host list this tool produces is a floor.

### V12 / #11 — the scope file was hand-patched, never re-derived

One engagement produced six invented exclusions (later cited as if they were
programme text), a miscount nothing could catch, a path-scoped asset flattened
to a bare host, and four URL assets whose paths were dropped. All the same
failure: a hand-maintained copy of someone else's list.

`vates scope sync` derives the file from the programme's asset list and prints
the diff. Operator sections (`notes`, `_rules`, `excluded`) are never
overwritten — a sync that discarded hard-won notes would be used once. `excluded`
is deliberately NOT synced: exclusions are the operator's to justify.

### V13 — `js_miner` crashed on every CLI run

`mine_host(h, gate)` where the name is `roots`. `NameError` before a byte was
fetched, so `vates recon js` has never worked from the command line. Invisible
because the only exercised path was `--selftest`, which calls `extract()`
directly. Found by the linter while fixing V11.

---

## What changed structurally, and why

The repeated shape across V06, V09 and V12 is a gate whose RULES lived in three
places: some in code, some in an operator's notes, some only in a habit. So the
decision core was rebuilt as one table.

* `scope.py` compiles every entry — exclusion, host, wildcard — into one `Rule`
  list evaluated by a single deny-first pass. Three loops with their own
  branches became one. Adding a dimension is now adding a **field**.
* That is what made **path scoping** cheap enough to add. A host can be in scope
  only beneath a prefix, written `{"host": h, "paths": ["/docs/tool"]}` or just
  as the URL the programme published. The prefix matches at a **segment**
  boundary, so `/docs/tool` never admits `/docs/tool-internal`.
* The live `a-programme` scope file now uses it. The bare-root GET to
  `opensource.example.org` that went out at 00:17:35 — outside the
  declared `/docs/c2patool` — **is now refused before it is sent**. That rule had
  been written down correctly and the gate could not see it.
* `hooks/scope_sentry.py` passes whole URLs to the same `url_allowed()` the
  senders call, so the hook and the gate cannot disagree.
* `req.py` has **one** logging funnel. V08 was a path that exited without
  logging; the repair was not to patch that branch but to remove the
  possibility of another. Transport failures are now logged too — a timeout is
  an event, not an absence, and a null from a timed-out client is an instrument
  fault.

## The new verb that is not a defect fix

`vates req --control <url>` / `--control-sub OLD=NEW` sends a control alongside
the real request and prints a **verdict** instead of two status codes.

This exists because one mistake was caught five separate times in a single
engagement, by hand, each time after the wrong conclusion had been written down
once: reading a 403/404/200 as proof a route exists when the same host answers
byte-identically to a route invented thirty seconds earlier. Responses that
differ only in a request id or a Fastly cache node are reported as
`IDENTICAL (volatile)`, because that difference is infrastructure, not the
server's opinion of your input.

A rule remembered five times belongs in the tool.

### V14 — a bot wall was read as a signal

`--control` compared a DataDome challenge against a DataDome challenge and
reported `DISCRIMINATES`, because each challenge carries a fresh `cid`/`hsh`/`e`.
Two refusals to answer are not a difference of opinion about your input.
`is_challenge()` now names the wall and `compare()` short-circuits to
`CHALLENGED (no signal)`, telling the operator to re-run through a real browser
profile. Fixed.

### V15 — `cdp health` reported `ok` for a logged-out profile

Two browser profiles' sessions expired (Magento `PHPSESSID`, `Max-Age=900`).
`vates cdp health` kept returning `ok: true` with a plausible title and origin,
because it was reading a **cached tab title** rather than probing live auth.
Every authenticated fetch was silently 302ing to a login page while the
instrument reported healthy.

This is the precise failure the doctrine's "self-test an instrument before
believing a null" rule exists to prevent, and the instrument was the thing that
lied. A health check that cannot distinguish "logged in" from "logged out" is
not a health check.

`health` now takes `--auth-probe URL`: it fetches a path only a logged-in user
may read, with credentials, and reports `redirected`, the final URL, the HTTP
status and whether the body looks like a login form. A redirect, a login-shaped
body, or a 4xx each become a named problem and `ok: false`. Without the flag the
output now says what it is -- a document read, not a session check -- so a bare
`health` can no longer be mistaken for proof that a session is live. **Fixed.**

### V16 — `cdp` rows in the evidence log carried no url, status or length — FIXED

`_report_traffic` wrote ONE row per evaluation with every request nested inside a
`requests` array, so a row's top-level `url`, `status`, `len` and `method` were all
null. Any work done through `cdp eval` — which is all authenticated work, since that
is where the sessions live — could not be queried from the log, and a PoC built on it
could not be reconstructed by a triager. Found when a subagent's headline route-oracle
result had to be re-derived by hand because the log could not confirm it.

`_absorb` now also records response size (`encodedDataLength`, from
`responseReceived`/`loadingFinished`/`dataReceived`), both header sets and any POST
body, and `_report_traffic` emits one TOP-LEVEL row per request in the same shape as a
`req` row, keeping the per-evaluation summary row alongside it (`row_kind: "summary"`).
Verified live. **Fixed.**

### V17 — the evidence log under-reported header compliance, and would have lied

Fixing V16 immediately exposed a worse defect. The first corrected rows showed the
mandated `X-Intigriti-Username` header ABSENT on in-page fetches while the UA marker
was present — which reads as a programme-compliance failure across every authenticated
lane.

It was the instrument. `Network.requestWillBeSent` reports the RENDERER's view of the
headers, taken before the MV3 declarativeNetRequest ruleset injects the researcher
header. The header was on the wire the whole time. `Network.requestWillBeSentExtraInfo`
carries the actual on-the-wire set; `_absorb` now prefers it and tags the row
`headers_source: "wire"` (falling back to `"renderer"`).

Had V16 been fixed without this, the log would have recorded, in writing, that a
mandated header was missing when it was not — evidence that defames your own
compliance. Verified live: wire headers show `X-Intigriti-Username: 4ymn`. **Fixed.**

### V18 — the publish audit degrades silently outside a git checkout — FIXED

`vates doctor --audit` reported 24 blocking issues, 11 of them `__pycache__`
files: *"an absolute path naming a real user account -- do not push."* Nothing in
them can ever reach the remote; `.gitignore` excludes them and git has never
tracked one.

**The first diagnosis was wrong and is corrected here.** I wrote that the audit
"walks the working tree instead of the publishable set". It does not:
`_git_files()` already asks `git ls-files --cached --others --exclude-standard`,
which honours `.gitignore` correctly. Run inside the repository it returns zero
`__pycache__` entries and the audit is clean of them.

The real cause is the fallback. When `git ls-files` fails, `_git_files()` drops
to `root.rglob("*")` with no ignore handling at all -- and it fails whenever the
audit runs somewhere that is not a git checkout. The installed build at
`~/vates-build/PROJECT-VATES` is exactly that: a copied tree with no `.git`. So
`vates doctor --audit` on the PATH binary took the fallback every time, while the
same audit run from `./bin/vates` inside the repo did not. One command, two
behaviours, no message saying which had happened.

That is the worse half of the defect: the degradation was silent. The operator
sees "AUDIT FAILED -- 24 blocking issues" and has no way to tell that 11 are
artifacts of where the command was run from.

Fixed: the fallback now re-applies the part of `.gitignore` that matters by hand
-- skipping `__pycache__`, `.git`, cache and virtualenv directories, and
compiled artifacts -- so the two paths agree. **Fixed.**

### V19 — the installed build drifts from the repository, silently

`vates` on `PATH` resolves to `~/vates-build/PROJECT-VATES`, a *copy* of the
repository, not a link to it. Nothing keeps the two in step and nothing reports
the gap. At the point V18 was diagnosed the copy was eleven files behind,
including `tools/evidence.py` -- so the rig the operator was actually running
did **not** contain the credential scrub from PR #2, while the repository did.

Two consequences, both worse than the drift itself:

* Every `vates test` run during this session exercised the build, not the edited
  repository. The suite passed 124 assertions and that number was true of code
  that was not the code under review. Verification was measuring the wrong tree.
* A security fix can be merged, pushed and believed to be live while the running
  tool still has the old behaviour.

Mitigation for now: run `./bin/vates` from the checkout when verifying a change,
and re-sync the build before operating. The real fix is for the build to be a
symlink, or for `doctor` to compare the two trees and refuse to report healthy
while they differ. **Open.**

### V20 -- the audit read file extensions as top-level domains

The publish audit flags a scope brand name sitting next to a dot and a short
suffix, on the theory that `brand` + `.` + TLD is a hostname. The suffix test
was "two to six letters", which every common file extension also satisfies. So
`intigriti.env` -- the *filename* of the local credentials file, named in setup
documentation -- was reported as a published hostname, as were `adobe.png` and
`magento.md`.

Two costs. The false hits hid the real ones: the first audit run of the day
returned thirty-one failures, and the genuine host references in the payload
corpus and the skill files had to be picked out of the noise by hand. And a rule
that cries wolf on documentation teaches the operator to wave the audit through,
which is the failure mode the audit exists to prevent.

Fixed by excluding a list of known file extensions from the TLD position, and by
scanning with `finditer` so one non-TLD match no longer decides the line. The
audit now passes with 174 expected matches inside reference material. **Fixed.**

## Still open

* **The KB has no coverage outside web appsec** (V-benchmark note). Mobile and
  automotive queries return web documents at the noise floor.
* **No mobile execution toolchain** in the rig itself.
* **The `pihunt-rag` MCP points at the pre-rename path**, so two divergent KBs
  exist.

## Running the tests

    vates test

Six suites, 116 assertions, no network: the scope rule table, the CDP expression
gate, the control verdict (end to end through the real sender against a local
server), the bundle miner's decoding, scope sync, and the sentry hook.
