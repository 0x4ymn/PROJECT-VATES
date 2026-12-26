# Instruments — suspect the harness before the target

> **Self-test an instrument before you believe a null.**

Most "the target is secure here" conclusions that turn out to be wrong were
never conclusions about the target. They were conclusions about a broken tool,
recorded as evidence, and then trusted for weeks.

Every entry below cost real hours. They are listed so they cost you none.

---

## 1. The pacer is global or it is nothing

Two scripts, each politely spaced at 3 seconds, ran at the same time. Combined
rate tripped the WAF; the egress IP was blocked for **five hours and ten
minutes**. Both scripts were "correctly" rate-limited.

Per-process pacing does not bound your request rate. Only a lock shared by every
process on the machine does. That is `tools/pace.py`, and every VATES sender
calls it. If you add a tool, it calls the pacer too — no exceptions, no "this is
just one request".

## 2. A fingerprinted client gets dropped, and that looks like a negative

Stock `requests` / `httpx` TLS is rejected outright by Akamai and several other
edges on JA3. The script gets a reset or an empty body and reports... nothing.
Which reads exactly like "the endpoint is not vulnerable".

VATES senders use `curl_cffi` with Chrome impersonation for this reason. If you
reach for a different client, prove it gets a 200 on a known-good endpoint
first.

## 3. Scripted clients cannot do authenticated work on a protected edge

Cookie-bearing scripted requests get reset even with a good TLS fingerprint. An
"authenticated" null from a script is an instrument fault.

Authenticated probes run as `fetch()` **inside a live browser tab**, from the
page's own origin, with the session the browser already holds. That is what
`tools/cdp/` is for.

## 4. Never hash a truncated body and call it identity

A capture helper truncated response bodies at 1500 bytes **and computed its
sha256 over the truncated copy**. Two completely different accounts produced a
byte-identical hash, because the per-user fields sat past the cut.

The conclusion drawn was "both profiles are logged out". Both were logged in.

Read the field you care about, by name, in-page. Do not infer identity from a
digest of a prefix.

## 5. Read the field at its real path

Same session, different shape of the same mistake: a flyout endpoint nests its
payload under `data`. Reading `json.loggedinTitle` instead of
`json.data.loggedinTitle` returned `null` for both accounts — which looked like
two logged-out profiles, and nearly triggered a pointless re-login.

Before concluding from an absent field, print the object's keys.

## 6. A tab can be on an error page while the tab list says otherwise

CDP's `/json` listing showed the intended URL. The actual document was
`chrome-error://chromewebdata` with an opaque (`null`) origin, because the last
navigation 404'd. `document.cookie` threw `SecurityError`, and every probe from
that tab was meaningless.

Separately: a profile can come up wedged in `readyState: "loading"`, where every
in-tab fetch aborts at the timeout and looks like the target refusing you.

`vates cdp health <profile>` checks readyState, origin, URL and cookie
readability in one shot, with no network. Run it at session start and after any
navigation failure.

## 7. A dict cannot send duplicate headers

Almost every HTTP client stores headers in a dict, so it physically cannot emit
two fields with the same name. Header-pollution tests run through such a client
do not return "not vulnerable" — they return nothing, having tested nothing.

`tools/req_dup.py` keeps headers as an ordered list. It ships with
`--selftest`, which fires at a local listener, prints the raw bytes and asserts
the duplicates survived. **Run it before believing any null from that tool.**

## 8. `Page.navigate` does not log to your transcript

Script-driven requests get logged; browser-driven navigations do not. If a lane
is browser-driven and you did not capture your own transcript, the evidence for
it does not exist — however well you remember it.

## 9. Distinguish a transient network fault from a result

A `Could not connect`, a DNS failure, or a 404 on a path that used to work is
not a finding and not a block. Stop, health-check both the target and your own
egress, and only then continue. Retrying blindly into a WAF is how a soft
throttle becomes a hard ban.

A URL that 404s today may simply have moved. Check a known-good path on the same
host before concluding anything about the target's state.

---

## The checklist, before you write "clean negative"

- [ ] Did the **positive control** run in this session, with this tool, this
      profile, this header set — and pass?
- [ ] Was the instrument self-tested, or is this its first use?
- [ ] Is the field read at its real path, from an untruncated body?
- [ ] Is the document on the origin I think it is on?
- [ ] Could an edge have dropped this request before the app ever saw it?

If any box is unticked, you have a **parked** lane, not a negative.
