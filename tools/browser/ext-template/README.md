# Researcher-header extension (template)

`vates browser build-ext` renders this template into
`$VATES_HOME/browser/ext/` with the header name and value from
`$VATES_HOME/config.json` → `researcher_header`.

It uses MV3 `declarativeNetRequest`, which sets the header on **every**
resource type, including those a page-level script cannot touch.

## The trap that voids findings

**MV3 extensions do not run in incognito or guest windows.** A probe run in a
private window therefore sends **no** researcher header. If the program mandates
one, that request is indistinguishable from an unidentified stranger's. Use a
normal profile, always.

Verify, don't assume — a one-line check from the live tab:

    vates cdp eval A "fetch('/',{method:'HEAD'}).then(()=>'sent')"

then confirm the header on the wire via your own logging endpoint, or read it
back from any endpoint that echoes request headers.
