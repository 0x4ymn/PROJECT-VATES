---
name: research_consult
description: Before quitting a wall or after a proven floor, search the knowledge base for the wall class, then return to the live target and fire the next probe. Use when the user says "read the library", "consult the KB", "before quitting a wall", or "perfect floor, read the research then go back".
user-invocable: true
---

# research_consult — read the library, then strike

## Trigger
The user says "read the library", "consult the KB", "before quitting a wall", or "perfect floor, read the research then go back". Also fire when you are about to quit a wall or after you prove a floor.

## Procedure
1. Stay on the live target. The consult is not a new job.
2. Search the knowledge base for the wall class. The library is `kb/`, indexed:

   ```bash
   vates kb search "<the wall, in your own words>"
   vates kb search "<class> bypass" --kind technique
   ```

   Classes worth naming in the query, so the right material surfaces:
   - Methodology / how to finish / 2026 frontier
   - ATO / auth bypass / session mint, then auth logic
   - SSRF
   - IDOR / BOLA
   - XSS
   - SQLi / GraphQL / ORM leak
   - RCE / SSTI / Successful Errors
   - HTTP parser / desync / smuggling / cache
   - SAML / SSO / OAuth / OIDC
   - Auth logic (deeper)
   - CVE PoCs
   - Tooling
   - Recon methodology
   - CTF / labs
   - Web3 / blockchain / wallet policy
   - Detection hunting
   - Open redirect
   - Crypto
   - AI / LLM / MCP / agent hijack — ai llm attacks
   - Active Directory
   - File upload
   - JWT / session
   - Race conditions
   - Cloud / CI-CD / Firebase / IMDS — cloud ci cd
   - CMS / WordPress
   - XXE / XML
   - Deserialization
   - Privesc
   - Takeover / DNS
   - Mobile / IoT / hardware
   - RE / malware
   - Supply chain
   - postMessage / client-side

   Nothing useful comes back? The KB is editable and yours to extend — add the
   technique once you have worked it out (`vates learn emit`, then `promote`), so
   the next wall of this shape is cheaper. If you keep a private research library
   of your own, point `$VATES_RESEARCH` at it and read that too.
3. Read enough to extract ONE transferable bypass, encoding, or control-gap. Do not summarize the library.
4. Return to the live target in the same turn. Fire the next probe using that knowledge.
5. Persist one line on the target (what you read, what you will try). Then strike.

## Rules
- Research is fuel for the next probe, not a substitute for probing.
- Do not quit the wall after reading. The read is the input to the retry.
- Do not dump the library. One folder, one new attack.
- Brain still wins: one discrimination, error class, next request. The folder is knowledge for that request.
- Published source on the live target → skill `source_first` (M1–M8) in the same pass.
