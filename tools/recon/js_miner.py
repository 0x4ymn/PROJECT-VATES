#!/usr/bin/env python3
"""
js_miner.py — fetch a host's JS bundles and mine SECRETS + ENDPOINTS, feed the surface score.

Real keys and undocumented API routes hide in lazy-loaded JS chunks, not the HTML (surface_mine
doctrine). This fetches a live host's root HTML, BFS-fetches same-origin .js (recursing into
fetched JS for lazy chunks, capped), and extracts:
  · secrets  — tiered catalog (HIGH provider keys / MED / LOW), REDACTED in all shared output;
               raw HIGH secrets go to a chmod-600 file only (doctrine: secrets -> 600, never chat)
  · endpoints — /api, /v1, graphql, fetch()/axios/.get() targets, absolute same-host URLs

Writes recon/js/<host>.json (per-host detail) and appends a compact signal line to
STATE/JS_SIGNALS.ndjson, which rank_surface.py folds into each host's bug-likelihood score.

SCOPE-GATED: refuses a host not in STATE/SCOPE.md. Rate-limited, stdlib-only (urllib), read-only GETs.

USAGE
  js_miner.py <prog> --host <host>            # mine one host
  js_miner.py <prog> --from-surface [--top N] # mine the top-N hosts in SURFACE_MAP.md
  js_miner.py --selftest
LOCATION: $VATES_ROOT/tools/recon/js_miner.py   (bundle: shared/js_miner.py)
"""
import sys, os, re, json, time, hashlib, ssl
import urllib.request as UR
import urllib.error as UE
from urllib.parse import urljoin, urlparse

# The rig's own evidence log and researcher-header resolver live one level up.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
try:
    import evidence as _EV
except Exception:
    _EV = None
try:
    import researcher as _RS
except Exception:
    _RS = None

HOME = os.path.expanduser("~")
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/140.0 Safari/537.36")
BBH = os.environ.get("BBH_HEADER", "")   # optional bug-bounty header "Name: value"
CAP_FILES = 40
RATE = 0.2
TIMEOUT = 8

# ---- extraction catalogs ------------------------------------------------------
SECRETS = [
    ("HIGH", "private-key", re.compile(r'-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----')),
    ("HIGH", "aws-akid",    re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
    ("HIGH", "stripe-live",  re.compile(r'\bsk_live_[0-9A-Za-z]{16,}\b')),
    ("HIGH", "slack",        re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,}\b')),
    ("HIGH", "github-pat",   re.compile(r'\bghp_[0-9A-Za-z]{30,}\b')),
    ("HIGH", "google-sa",    re.compile(r'"private_key_id"\s*:\s*"[0-9a-f]{20,}"')),
    ("MED",  "google-api",   re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b')),
    ("MED",  "firebase-db",  re.compile(r'https://[\w.-]+\.firebaseio\.com')),
    ("MED",  "jwt",          re.compile(r'\beyJ[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-]{4,}')),
    ("MED",  "assign-secret", re.compile(r'(?i)(?:api[_-]?key|secret|token|passwd|password|auth)'
                                         r'["\']?\s*[:=]\s*["\']([0-9A-Za-z._\-]{16,})["\']')),
    ("LOW",  "stripe-pub",   re.compile(r'\bpk_live_[0-9A-Za-z]{16,}\b')),
]
EP_PATTERNS = [
    re.compile(r'["\'`](\/(?:api|v\d+|graphql|rest|internal|admin|user|users|account|auth|oauth|'
               r'token|session|upload|file|download|payment|invoice|order|webhook)[\w\/.\-{}:]*)'),
    re.compile(r'(?:fetch|axios|\.(?:get|post|put|patch|delete))\s*\(\s*["\'`]([^"\'`]+)["\'`]'),
    re.compile(r'["\'`](https?:\/\/[\w.\-]+\/[\w\/.\-?=&{}:]+)["\'`]'),
]
SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
JS_REF = re.compile(r'["\'`]([\w./\-]+\.js(?:\?[\w=.&-]*)?)["\'`]')


def sha(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def redact(s):
    s = s.replace("\n", "")
    return (s[:4] + "…" + s[-3:]) if len(s) > 10 else "…"


# ---- scope gate ---------------------------------------------------------------
DOMAIN_RE = re.compile(r'(?<![\w.-])(\*\.)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
                       r'[a-z]{2,24})(?![\w-])', re.I)


def _parse_scope_md(prog):
    """(exact_hosts, wildcard_roots) from STATE/SCOPE.md.

    `*.acme.co` and `mg.acme.co` are NOT the same statement and must not be
    flattened into one set. Flattening them made an explicitly listed host
    silently admit every subdomain beneath it — a wildcard the programme never
    granted — while a real wildcard also swallowed the apex.
    """
    try:
        txt = open(os.path.join(HOME, "targets", prog, "STATE", "SCOPE.md"),
                   encoding="utf-8", errors="replace").read()
    except Exception:
        return set(), set()
    sec, grab = [], False
    for ln in txt.splitlines():
        if ln.strip().startswith("## "):
            grab = "in scope" in ln.lower(); continue
        if grab:
            sec.append(ln)
    exact, wild = set(), set()
    for star, d in DOMAIN_RE.findall("\n".join(sec)):
        d = d.lower().rstrip(".")
        if d in ("example.com", "policy.url"):
            continue
        (wild if star else exact).add(d)
    return exact, wild


def scope_roots(prog):
    """Compatibility shim: the union, for callers that only want names."""
    e, w = _parse_scope_md(prog)
    return e | w


def scope_gate(prog):
    """Return (predicate, source). ONE gate, and the rig's scope file wins.

    Two scope engines with their own parsers will eventually disagree, and the
    disagreement is invisible until something is permitted that should not have
    been. So when the target has a real scope file, this defers to the SAME
    tools/scope.py predicate the senders enforce with, wildcards, exclusions and
    all. STATE/SCOPE.md is a fallback for targets that have no scope file yet.
    """
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        import scope as _S
        if (_S.SCOPE_DIR / f"{prog}.json").is_file():
            sc = _S.load_scope(prog)
            return (lambda h: _S.host_allowed(h, sc)), f"{prog}.json (shared gate)"
    except Exception:
        pass
    exact, wild = _parse_scope_md(prog)
    if not (exact or wild):
        return None, "no scope"
    print(f"  note: no scope file for '{prog}' — falling back to STATE/SCOPE.md, "
          f"which carries NO exclusions. Prefer `vates target new {prog}`.",
          file=sys.stderr)

    def _gate(h):
        h = (h or "").lower().rstrip(".")
        if h in exact:
            return True
        return any(h.endswith("." + w) and h != w for w in wild)
    return _gate, "STATE/SCOPE.md"


def in_scope(host, gate):
    """Fail CLOSED.

    This used to read `(not roots) or ...`, so an unreadable or absent SCOPE.md
    produced an empty root set that was interpreted as "no restrictions" — the
    gate allowed every host on earth, silently, and looked exactly like a gate.
    An empty scope means nothing is permitted, which is what tools/scope.py has
    always done; the two engines now agree on the failure direction.
    """
    if gate is None:
        return False
    if callable(gate):
        try:
            return bool(gate(host))
        except Exception:
            return False
    host = (host or "").lower().rstrip(".")      # legacy set-of-roots form
    return bool(gate) and any(host == r or host.endswith("." + r) for r in gate)


# ---- fetch --------------------------------------------------------------------
class _NoAutoRedirect(UR.HTTPRedirectHandler):
    """Never follow a redirect inside urllib.

    urlopen follows 3xx silently and ACROSS HOSTS. The scope check used to run
    once, on the host argument, before the request — so an in-scope host whose
    root answered `301 -> someotherhost` sent the miner somewhere it had never
    been cleared to go, and the only trace was the content it brought back.
    Hops are walked by hand below, with the gate applied to every one.
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _headers():
    """Identify this traffic.

    The researcher header belongs to the programme, so take it from the scope
    file exactly as the scripted sender does; BBH_HEADER stays as a fallback.
    Previously only the env var was read, so the recon lane sent UNIDENTIFIED
    traffic whenever somebody forgot to export it.
    """
    h = {"User-Agent": UA}
    if _RS is not None:
        try:
            rh, _extra = _RS.resolve(strict=False)
            if rh and rh.get("name"):
                h[rh["name"]] = rh["value"]
        except Exception:
            pass
    if BBH and ":" in BBH:
        k, v = BBH.split(":", 1); h[k.strip()] = v.strip()
    return h


def _log(url, status, note=""):
    if _EV is None:
        return
    try:
        _EV.log({"tool": "js_miner", "tag": "recon-js", "method": "GET",
                 "url": url, "status": status, "note": note})
    except Exception:
        pass


def fetch(url, gate, max_hops=5):
    """GET `url`, re-checking scope at EVERY redirect hop. Returns body text."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # research posture
    opener = UR.build_opener(UR.HTTPSHandler(context=ctx), _NoAutoRedirect)
    for _hop in range(max_hops):
        host = (urlparse(url).hostname or "").lower()
        if not in_scope(host, gate):
            print(f"  !! REFUSED (out of scope): {host} <- {url[:110]}. Nothing sent.",
                  file=sys.stderr)
            _log(url, "refused", "out of scope at hop %d" % _hop)
            return ""
        try:
            with opener.open(UR.Request(url, headers=_headers()), timeout=TIMEOUT) as r:
                body = r.read(2_000_000).decode("utf-8", "replace")
                _log(url, getattr(r, "status", 200))
                return body
        except UE.HTTPError as e:
            loc = e.headers.get("Location") if e.headers else None
            if 300 <= e.code < 400 and loc:
                nxt = urljoin(url, loc)
                _log(url, e.code, "redirect -> %s" % nxt[:120])
                url = nxt
                continue            # loop re-checks scope on the new host
            _log(url, e.code)
            return ""
        except Exception as e:
            _log(url, "error", str(e)[:120])
            return ""
    print(f"  !! redirect limit reached for {url[:110]}", file=sys.stderr)
    return ""


def mine_host(host, gate):
    base = None
    html = ""
    for scheme in ("https", "http"):
        html = fetch("%s://%s/" % (scheme, host), gate)
        if html:
            base = "%s://%s" % (scheme, host); break
    texts = {}
    if html:
        texts["/"] = html
    if not base:
        return texts
    # collect candidate JS urls from HTML + inline refs
    cand = set()
    for src in SCRIPT_SRC.findall(html) + JS_REF.findall(html):
        cand.add(src)
    fetched = 0
    seen = set()
    queue = list(cand)
    while queue and fetched < CAP_FILES:
        src = queue.pop(0)
        if src in seen:
            continue
        seen.add(src)
        if src.startswith("//"):
            u = "https:" + src
        elif src.startswith("http"):
            u = src
        elif src.startswith("/"):
            u = base + src
        else:
            u = base + "/" + src
        # same-origin only — compare HOSTNAMES, not substrings.
        # `host not in u` was containment, so https://evil.example/?x=<host>
        # counted as same-origin. Parse it instead.
        if (urlparse(u).hostname or "").lower() != host.lower():
            continue
        time.sleep(RATE)
        js = fetch(u, gate)
        fetched += 1
        if js:
            texts[u] = js
            for ref in JS_REF.findall(js)[:20]:   # lazy chunks referenced inside JS
                if ref not in seen:
                    queue.append(ref)
    return texts


# ---- extract ------------------------------------------------------------------
#
# ESCAPED LITERALS
# ----------------
# A bundle does not have to spell a hostname in plain ASCII, and modern ones
# routinely do not. This miner once reported that an SPA bundle called only
# its own host; that bundle also drove an Apollo client at
# graph-service.example.net, embedded in a runtime config as PERCENT-ENCODED
# JSON. The regexes below look for `https://`, the bytes on disk said
# `https%3A%2F%2F`, and the miner returned a clean, confident, wrong answer.
#
# The repair is to scan the decoded forms as well as the raw text. Decoding is
# additive — never a replacement — so a literal that only parses in its raw
# form cannot be lost to a decoding that happened to mangle it.
#
# This widens what is FOUND. It does not make the result a census: a host
# assembled at runtime from fragments (`"//"+h+".example.net"`) is invisible to
# any static scan. Every host list this tool produces is a FLOOR, and the
# summary says so, because a floor presented as a total is how "the bundle
# shows no other hosts" became a claim in the first place.

_ESCAPES = [
    (re.compile(r'\\u00([0-9a-fA-F]{2})'), lambda m: chr(int(m.group(1), 16))),
    (re.compile(r'\\x([0-9a-fA-F]{2})'),   lambda m: chr(int(m.group(1), 16))),
    (re.compile(r'%([0-9a-fA-F]{2})'),     lambda m: chr(int(m.group(1), 16))),
]


def decoded_variants(text):
    """[raw, ...decoded forms]. Deduped, additive, never lossy.

    Each form is yielded separately rather than merged so that a decoding that
    corrupts one region cannot hide a literal that was readable in another.
    """
    out, seen = [text], {text}
    # backslash-escaped solidus: "https:\/\/host" is extremely common in
    # JSON embedded in JS, and defeats a regex looking for a bare //.
    unslashed = text.replace("\\/", "/")
    if unslashed not in seen:
        out.append(unslashed); seen.add(unslashed)
    for rx, fn in _ESCAPES:
        for base in list(out):
            try:
                dec = rx.sub(fn, base)
            except Exception:
                continue
            if dec not in seen and len(dec) <= 4_000_000:
                out.append(dec); seen.add(dec)
    return out


def extract(texts):
    secrets, endpoints = [], set()
    # Scan every decoded form of every file, not just the bytes as fetched.
    flat = {}
    for where, t in texts.items():
        for i, v in enumerate(decoded_variants(t)):
            flat[where if i == 0 else f"{where}#decoded{i}"] = v
    for where, t in flat.items():
        for tier, name, rx in SECRETS:
            for m in rx.findall(t):
                val = m if isinstance(m, str) else (m[-1] if m else "")
                if val and len(val) >= 10:
                    secrets.append({"tier": tier, "name": name,
                                    "redacted": redact(val), "sha": sha(val)[:12],
                                    "where": where[:80], "_raw": val})
        for rx in EP_PATTERNS:
            for m in rx.findall(t):
                ep = m if isinstance(m, str) else m[0]
                if ep and len(ep) < 200:
                    endpoints.add(ep)
    # dedupe secrets by sha
    seen, uniq = set(), []
    for s in secrets:
        if s["sha"] in seen:
            continue
        seen.add(s["sha"]); uniq.append(s)
    return uniq, sorted(endpoints)


def persist(prog, host, secrets, endpoints, nfiles):
    d = os.path.join(HOME, "targets", prog, "recon", "js")
    os.makedirs(d, exist_ok=True)
    detail = {"host": host, "files_fetched": nfiles,
              "secrets": [{k: v for k, v in s.items() if k != "_raw"} for s in secrets],
              "endpoints": endpoints}
    open(os.path.join(d, re.sub(r'[^\w.-]', "_", host) + ".json"), "w",
         encoding="utf-8").write(json.dumps(detail, indent=2))
    # raw HIGH secrets -> chmod 600 only (never chat / never the shared ndjson)
    highs = [s for s in secrets if s["tier"] == "HIGH"]
    if highs:
        p = os.path.join(d, re.sub(r'[^\w.-]', "_", host) + ".secrets")
        with open(p, "w", encoding="utf-8") as f:
            for s in highs:
                f.write("%s\t%s\t%s\n" % (s["name"], s["where"], s["_raw"]))
        try: os.chmod(p, 0o600)
        except Exception: pass
    sig = {"host": host,
           "high": sum(1 for s in secrets if s["tier"] == "HIGH"),
           "med":  sum(1 for s in secrets if s["tier"] == "MED"),
           "low":  sum(1 for s in secrets if s["tier"] == "LOW"),
           "endpoints": len(endpoints),
           "top": [s["name"] for s in secrets[:3]],
           "sample_ep": endpoints[:5]}
    sp = os.path.join(HOME, "targets", prog, "STATE", "JS_SIGNALS.ndjson")
    os.makedirs(os.path.dirname(sp), exist_ok=True)
    # read-before-persist: drop any prior line for this host, re-append
    lines = []
    if os.path.exists(sp):
        for ln in open(sp, encoding="utf-8", errors="replace"):
            try:
                if json.loads(ln).get("host") != host:
                    lines.append(ln.rstrip("\n"))
            except Exception:
                pass
    lines.append(json.dumps(sig, ensure_ascii=False))
    open(sp, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return sig


def top_hosts_from_surface(prog, top):
    p = os.path.join(HOME, "targets", prog, "STATE", "SURFACE_MAP.md")
    hosts = []
    try:
        for ln in open(p, encoding="utf-8", errors="replace"):
            m = re.match(r'\|\s*\d+\s*\|[^|]*\|\s*([^\s|]+)\s*\|', ln)
            if m and m.group(1) not in ("host",):
                hosts.append(m.group(1))
    except Exception:
        pass
    return hosts[:top]


def main():
    if "--selftest" in sys.argv:
        return selftest()
    if len(sys.argv) < 2 or sys.argv[1].startswith("--"):
        print(__doc__); sys.exit(2)
    prog = sys.argv[1]
    roots, _src = scope_gate(prog)
    if roots is None:
        print(f"REFUSING TO RUN: no in-scope hosts loaded for '{prog}'.\n"
              f"  Expected a '## In Scope' section in "
              f"~/targets/{prog}/STATE/SCOPE.md listing the permitted hosts.\n"
              f"  An empty scope permits nothing — it is not a licence to mine "
              f"anything.", file=sys.stderr)
        sys.exit(2)
    hosts = []
    if "--host" in sys.argv:
        hosts = [sys.argv[sys.argv.index("--host") + 1]]
    elif "--from-surface" in sys.argv:
        top = int(sys.argv[sys.argv.index("--top") + 1]) if "--top" in sys.argv else 10
        hosts = top_hosts_from_surface(prog, top)
    if not hosts:
        print("no hosts — use --host <h> or --from-surface (needs SURFACE_MAP.md)"); sys.exit(1)
    for h in hosts:
        if not in_scope(h, roots):
            print("  skip (out of scope): %s" % h); continue
        print("  gate: %s" % _src)
        # DEFECT #12: this read `mine_host(h, gate)`, and `gate` is defined
        # nowhere in this scope — the name the function returns is `roots`. Any
        # run that got past the scope check died with NameError before fetching
        # a byte, so `vates recon js` has never worked from the CLI. It was
        # invisible because the only exercised path was --selftest, which calls
        # extract() directly and never reaches here.
        texts = mine_host(h, roots)
        secrets, endpoints = extract(texts)
        sig = persist(prog, h, secrets, endpoints, len(texts))
        print("  %-40s files=%d secrets=H%d/M%d/L%d endpoints=%d"
              % (h, len(texts), sig["high"], sig["med"], sig["low"], sig["endpoints"]))
    print("-> STATE/JS_SIGNALS.ndjson ; re-rank: rank_surface.py %s" % prog)


# ---- selftest (offline: exercise the extractor) -------------------------------
SAMPLE_JS = r'''
  var cfg = {apiKey:"AIzaSyD-1234567890abcdefGHIJKLMNOPqrstu", token:"sk_live_abcDEF1234567890xyz"};
  const AWS="AKIAIOSFODNN7EXAMPLE";
  fetch("/api/v2/users/me"); axios.get("/internal/admin/flags");
  var jwt="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.ABCdef123456";
  $.post("/payment/charge", data); const u="https://api.acme.com/v1/orders";
  import("./lazy.chunk.js");
'''


def selftest():
    secrets, endpoints = extract({"/app.js": SAMPLE_JS})
    names = {s["name"] for s in secrets}
    tiers = {s["tier"] for s in secrets}
    ok = True
    def chk(n, c):
        nonlocal ok; print(("  PASS " if c else "  FAIL ") + n); ok = ok and c
    chk("AWS key (HIGH) found", "aws-akid" in names)
    chk("stripe sk_live (HIGH) found", "stripe-live" in names)
    chk("google api (MED) found", "google-api" in names)
    chk("jwt (MED) found", "jwt" in names)
    chk("HIGH tier present", "HIGH" in tiers)
    chk("endpoints extracted", "/api/v2/users/me" in endpoints and "/internal/admin/flags" in endpoints)
    chk("payment route found", "/payment/charge" in endpoints)
    chk("secrets are redacted (no raw akid in shared view)",
        all("AKIAIOSFODNN7EXAMPLE" not in s["redacted"] for s in secrets))
    print("selftest:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        print("js_miner error:", e); sys.exit(1)
