# Reporting

The report is the product. Everything before it is just how you earned the right
to write it.

## Structure

Short, in this order, nothing else:

    Title            one line, the defect and where. Mind the platform's limit.
    Summary          2–3 sentences. What is broken, what it lets an attacker do.
    Steps            numbered, literal, copy-pasteable. Exact requests.
    Evidence         the responses that prove each step. Redacted.
    Impact           only what the steps demonstrate.
    Control          what you ran to prove the primitive works, and its result.
    Scope / severity your score and why; quote the exclusions you are adjacent to.
    Remediation      one or two concrete sentences, if you have something real.

No Introduction. No Background. No Conclusion. No OWASP paragraph. A one-line
class explainer is fine when the program's reviewers include non-specialists;
a copy-pasted definition is padding, and triagers read it as noise.

## Things that get a valid finding closed

- **Theoretical impact.** "Could lead to", "may allow", "an attacker with the
  right conditions". If you did not do it, do not write it.
- **Severity inflation.** The claim must match the proof.
- **An unreplayable PoC.** Any step that assumes context the triager lacks.
- **A missing control.** A negative with no passing positive control proves
  nothing, and a reviewer will notice before you do.
- **Hitting an exclusion you did not read.** Quote the adjacent exclusions and
  argue them up front — it shows you read the program and it pre-empts the
  easiest close.
- **Self-XSS, or anything needing implausible user interaction.**
- **Rate-limit and brute-force findings** where the program excludes them.
- **Cache-poisoning framed as denial of service**, where CPDoS is excluded.
  Frame it as integrity — attacker-chosen content served to real visitors — or
  do not send it.

## AI-written reports

Several programs explicitly reject them; several others accept AI assistance
with a human in the loop. **Check the program's AI policy before you start**,
not before you submit.

Where assistance is allowed, the hunter is still the author and must be able to
defend every sentence. Watch for the tells:

- confident claims with no evidence behind them
- symmetrical three-item lists that exist for rhythm, not content
- impact sections that restate the vulnerability class instead of your result
- hedging language used to paper over a gap you should have closed or disclosed

If a gap exists, state it. "I could not test X because Y" is a stronger report
than a sentence engineered to sound like you did.

## Before you send

- [ ] Re-read the live scope and exclusion list, today.
- [ ] De-duplicate: public tracker, disclosed reports, the program's own notes.
- [ ] Reproduce once more, cold, from your own write-up only.
- [ ] Redact: tokens, PII, internal hostnames, your own credentials.
- [ ] Confirm the severity matches the proof, not the ambition.
- [ ] Confirm every image is an attachment if the platform requires it, and that
      the prose stands alone without the images.

## After it closes

Record the outcome against the finding, including the triager's wording when it
is informative. A close for "duplicate" tells you the vendor already knows that
component — which re-ranks everything else you hold in that family. A close for
"out of scope" tells you your scope reading was wrong, and that is worth more
than the report was.
