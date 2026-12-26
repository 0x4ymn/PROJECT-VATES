---
name: logic_level_re
description: Read critical code modules to find bugs in how secrets/inputs are USED — not strings that look like secrets. Use after automated sweeps return "clean" or only known findings; this is where P1s actually live: a hard-coded RSA private key signing a request header was found by READING the bundle chunk, not by any grep.
---

# logic_level_re — read the code, find the logic bug

## Trigger
After automated sweeps (secret_sweep, nuclei, grep) return "clean" or only known findings. A clean grep means "no strings that look like secrets" — it says nothing about CODE THAT USES SECRETS WRONGLY. That code is where the P1 is.

## The core distinction
- Automated secret-grep finds: **strings that look like secrets.**
- Logic-level RE finds: **code that uses secrets/inputs wrongly.**
- A hard-coded RSA private key was NOT found by a secret sweep — it was found by *reading* the chunk and understanding that it `JSON.parse`'d a private key and used it to sign a request signature header. The detector was added AFTER the key was already known by reading.

## Methodology
1. **IDENTIFY the critical logic modules** (not all JS — the load-bearing ones):
   - Auth flows: login, token refresh, OAuth, OTP, session validation.
   - Payment: price calculation, validation, submission, webhooks.
   - File handling: upload, download, content-type enforcement.
   - Cross-origin: postMessage, CORS, iframe handling.
   - Crypto: signing, encryption, key management.

2. **READ the source — do not grep.** Pretty-print minified bundles first (`js-beautify`/prettier). For each module:
   - Map the data flow: where does user input ENTER? where does it EXIT?
   - Identify trust boundaries: what does the client trust from the server? what does the server trust from the client?
   - Find the interesting sinks/calls: `crypto.sign()`, `fetch()`, `eval()`, `innerHTML`, `postMessage()`, `localStorage`, `JSON.parse(<literal>)`, hard-coded key material.

3. **ASK THE BREAKING QUESTIONS** at each interesting point:
   - Is this validation client-side only? → server-enforcement bypass.
   - Does this header control routing? → confused deputy / cache poisoning.
   - Is a key used for both signing and verification (or shipped to the client at all)? → key confusion / forgeable control.
   - Does the server trust this client value? → parameter tampering.
   - Is this comparison timing-safe? → timing oracle.
   - Does the error differ per failure mode? → user/account enumeration oracle.

4. **PROVE OR DISPROVE — every "looks wrong" gets a targeted probe:**
   - Craft a minimal repro; don't stop at "looks wrong".
   - Content-differential: with vs without the manipulated input (status + body-SHA + preview).
   - Positive control: confirm the manipulation works on a known-vulnerable path before trusting a negative (see `self_audit` / instrument-validation).

## Anti-patterns prevented
- "secret_sweep returned clean, moving on." → Secrets in code ≠ wrong USE of secrets; the RSA key was missed by not reading the code, not by a regex.
- "I grepped for crypto and found nothing." → grep finds strings; RE finds logic in how strings are used.
- "The client-side code is minified garbage." → Pretty-print it, read the entry points, trace from there.
- Trusting a clean automated result without ever reading the auth/payment/crypto module by hand.

## Why this skill exists (lessons, not case data)
- A full private key can sit hard-coded and `JSON.parse`'d inline in a lazy-loaded
  bundle chunk, signing a request header. It was found by READING the auth module,
  not by any scanner.
- A JWK detector that assumes field order misses a real key whose fields are
  alphabetical (`d` before `kty`). A grep-only posture reports clean and is wrong.
  **Validate a detector against a positive control before trusting any negative.**
- Auth-flow failure modes (captcha that fails open, no brute-force cap) are found by
  understanding the flow, not by running a tool over it.
