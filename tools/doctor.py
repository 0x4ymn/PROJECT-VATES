#!/usr/bin/env python3
"""
doctor — check the rig, and audit the repository for things that must never ship.

Two modes:

  vates doctor            environment check: deps, config, KB, scope, browser.
  vates doctor --audit    repository audit. Run this before every push.

WHY THE AUDIT EXISTS
VATES is published. The machine it is developed on also holds live engagement
data: client hostnames, session cookies, API tokens, findings under embargo,
and the operator's real identity. Exactly one mistake — a stray evidence file,
a pasted token in a note — turns an open-source release into a disclosure
incident, for a client who never agreed to it.

So the audit is a hard gate, not advice. It fails loudly and it is meant to be
wired into a pre-push hook.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
ROOT = Path(os.environ.get("VATES_ROOT", str(Path(__file__).resolve().parents[1])))

OK, BAD, WARN = "\033[1;32m ok \033[0m", "\033[1;31mFAIL\033[0m", "\033[1;33mwarn\033[0m"

# ---------------------------------------------------------------- audit rules
# Paths that must never appear in the repository at all.
FORBIDDEN_PATHS = [
    r"(^|/)\.env$", r"(^|/)\.creds$", r"(^|/)secrets?/",
    r"(^|/)\.profile-", r"(^|/)cookies?\.(txt|json|sqlite)$",
    r"(^|/)evidence/", r"(^|/)submissions?/", r"(^|/)requests\.jsonl$",
    r"(^|/)rag\.db$", r"(^|/)model-notes\.md$",
    r"\.pem$", r"\.key$", r"(^|/)id_(rsa|ed25519)",
    r"(^|/)NOTES\.md$", r"(^|/)RESUME\.md$", r"(^|/)HANDOFF",
]

# Content patterns that indicate a leak. Each is (name, regex, explanation).
SECRET_PATTERNS = [
    ("private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
     "a private key is in the tree"),
    ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b", "AWS access key id"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "GitHub token"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", "Slack token"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
     "a JSON Web Token — may be a live session"),
    ("bearer header", r"[Aa]uthorization:\s*(Bearer|Basic)\s+[A-Za-z0-9+/=._-]{16,}",
     "an Authorization header with a real-looking credential"),
    # Any /home/<name>/ whose <name> is not a well-known generic. /home/carlos
    # is a PortSwigger lab user, /home/vsphere-ui a target service account,
    # /home/user a documentation placeholder - all legitimate in write-ups. A
    # real operator username is not, and that is what this catches.
    ("home path",
     r"/home/(?!(?:user|users|kali|root|ubuntu|debian|admin|test|carlos|"
     r"vsphere-ui|www-data|vagrant|docker|ec2-user|azureuser|pi|"
     r"username|youruser|\$|<)[/\s\"'`]*)[a-z][a-z0-9_-]{1,31}/",
     "an absolute path naming a real user account"),
    ("private IP", r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b",
     "an RFC1918 address — may identify a client's internal network"),
]

# Where a match is EXPECTED because the file teaches the pattern. Reference and
# skill material is full of example payloads: 169.254.169.254, a sample Bearer
# header, a specimen JWT. Those are the content, not a leak.
#
# Note what is NOT allowlisted anywhere: "home path". An absolute /home/<user>/
# path is a leak wherever it appears — it names a real person and usually means
# a file was copied off a working machine without being generalised. There is no
# legitimate reason for one to ship, so it fails everywhere but in this file.
TEACHING_PATHS = [
    r"^kb/corpus/",       # third-party reference prose
    r"^kb/techniques/",   # our technique notes cite payload shapes
    r"^kb/payloads/",     # payload tables are payloads by definition
    r"^methodology/",     # the method quotes example payloads
    r"^skills/",          # hunt-* skills are payload documentation
    r"^commands/",
    r"^docs/",
    r"^tools/recon/",     # scanners CONTAIN the secret regexes they hunt for,
                          # and carry offline self-test fixtures
    r"^hooks/",           # same: the secret sink is built out of secret patterns
    r"^tools/learn\.py$",  # the scrub gate likewise
    r"^vendor/",          # third-party code with its own test fixtures
    r"^tools/doctor\.py$",
]
NEVER_ALLOWED = {"home path"}


def _allowlisted(rel: str, pattern_name: str) -> bool:
    if pattern_name in NEVER_ALLOWED:
        return re.search(r"^tools/doctor\.py$", rel) is not None
    return any(re.search(p, rel) for p in TEACHING_PATHS) or \
        re.search(r"^tools/doctor\.py$", rel) is not None


def _git_files(root: Path) -> list[str]:
    import subprocess
    # --others --exclude-standard so UNTRACKED files are audited too. `learn push`
    # runs `git add -A` after the audit, so auditing only the index would check
    # everything except the files the push is about to publish for the first time.
    r = subprocess.run(["git", "-C", str(root), "ls-files",
                        "--cached", "--others", "--exclude-standard"],
                       capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.splitlines()

    # Not a git checkout -- the installed build is one such place. The walk below
    # is a fallback, not an equivalent: git would have applied .gitignore, so
    # without it we re-apply the part that matters by hand. Build artifacts are
    # not publishable by any route, and auditing them produced phantom blockers
    # that buried the real hits (V18). Anything genuinely unpublishable that is
    # ALSO untracked stays out of the audit, which is the correct trade: the
    # audit exists to gate a push, and a push only ever carries tracked files.
    skip_dirs = {"__pycache__", ".git", ".mypy_cache", ".pytest_cache",
                 ".ruff_cache", "node_modules", ".venv", "venv", ".tox", ".idea"}
    skip_suffixes = {".pyc", ".pyo", ".so", ".o", ".egg-info"}
    out = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if skip_dirs & set(rel.parts):
            continue
        if p.suffix in skip_suffixes:
            continue
        out.append(str(rel))
    return out


# Extensions that look like a TLD to a naive regex. A brand sitting next to one
# of these is a filename the rig owns, not a hostname it is leaking (V20).
NOT_TLDS = {
    "env", "py", "md", "json", "txt", "sh", "yaml", "yml", "js", "ts", "log",
    "tsv", "csv", "conf", "ini", "cfg", "toml", "lock", "png", "jpg", "jpeg",
    "gif", "svg", "pdf", "zip", "tar", "gz", "html", "htm", "css", "xml",
    "jsonl", "bak", "tmp", "old", "sample", "example", "local", "test",
}

GENERIC_LABELS = {
    "com", "net", "org", "www", "api", "app", "web", "dev", "cdn", "shop",
    "mail", "blog", "docs", "test", "demo", "prod", "stage", "staging",
    "github", "gitlab", "google", "amazonaws", "cloudfront", "azure",
    "localhost", "example", "invalid", "local", "internal",
}


def _platform_hosts(root: Path) -> dict:
    """Full hosts the rig must NAME because it calls them, scoped to the files
    that call them.

    The bare-word allowlist deliberately cannot admit a hostname. But the rig
    talks to its own bug-bounty platform: `tools/scope_sync.py` has to contain
    the API host it fetches scope from, and defanging it would break the tool.
    That is not engagement data -- it is the platform every engagement is filed
    through, and it is public.

    Each entry names the exact files allowed to carry it. A host allowlisted for
    `tools/scope_sync.py` still fails in a skill, a KB file or a report draft, so
    this cannot be widened into a way of publishing a client's hostname.
    """
    import json
    f = root / ".vates-audit-allow.json"
    if not f.is_file():
        return {}
    try:
        data = json.loads(f.read_text())
    except Exception:
        return {}
    out = {}
    for host, spec in (data.get("platform_hosts") or {}).items():
        paths = spec.get("paths") if isinstance(spec, dict) else None
        if isinstance(paths, list) and paths:
            out[host.lower()] = set(paths)
    return out


def _brand_allowlist(root: Path) -> set[str]:
    """Words the repo has declared ordinary, each with a stated reason.

    Brand words collide with ordinary English, and this exists so a false
    positive has a narrow, reviewable answer. Without one the only way past a
    wrong block is
    to delete the check or pad GENERIC_LABELS, and both of those also hide the
    real leak the check is for.

    It suppresses the BARE WORD only. The full host, and the brand written next
    to any TLD, still fail — there is no way to allowlist your way into
    publishing a hostname.
    """
    import json
    f = root / ".vates-audit-allow.json"
    if not f.is_file():
        return set()
    try:
        data = json.loads(f.read_text())
    except Exception:
        return set()
    out = set()
    for word, reason in (data.get("ordinary_words") or {}).items():
        if str(reason).strip():        # an entry without a reason is not an entry
            out.add(str(word).lower().strip())
    return out


def _scope_hosts() -> tuple[set[str], set[str]]:
    """(full hosts, bare brand words) named in every scope file you hold.

    These are live engagement targets. Nothing in a public repository should
    name one, so the audit refuses a push that does -- the same gate
    `vates learn` applies to a lesson, applied to the whole tree.

    The two are returned separately because they deserve different treatment.
    A full host is unambiguous and the match is never wrong. A bare brand word
    is the leak that matters -- a bare brand slips into prose where the full
    hostname never would -- but it collides with ordinary English, and a check
    that blocks a push over a common noun while claiming you leaked client data
    is a check people switch off.
    """
    import json
    home = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
    hosts: set[str] = set()
    brands: set[str] = set()
    for f in (home / "scope").glob("*.json"):
        try:
            sc = json.loads(f.read_text())
        except Exception:
            continue
        # Compile through scope.py so that every entry form is seen. A host
        # written {"host": h, "paths": [...]} used to stringify to a dict
        # repr here, so the audit simply did not know it was a host — a leak
        # detector blind to exactly the entries the scope file is most careful
        # about.
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import scope as _s                             # noqa: PLC0415
            entries = [r.host for r in _s.compile_scope(sc)]
        except Exception:
            entries = []
            for key in ("hosts", "wildcards", "excluded"):
                for h in sc.get(key, []) or []:
                    entries.append(h.get("host", "") if isinstance(h, dict) else h)
        for h in entries:
            h = str(h).lstrip("*.").lower().strip()
            if h and "." in h:
                hosts.add(h)
        for h in hosts:
            # Three letters is a real brand length, so the floor is 3 with
            # a denylist of words that are infrastructure, not identity.
            brand = h.split(".")[-2] if h.count(".") >= 1 else ""
            if len(brand) >= 3 and brand not in GENERIC_LABELS:
                brands.add(brand)
        for key in ("name", "target"):
            n = str(sc.get(key, "")).lower().strip()
            if len(n) > 3:
                brands.add(n)
    return hosts, brands


def audit(root: Path, strict_paths_only: bool = False) -> int:
    print(f"auditing {root}\n")
    failures: list[str] = []
    warnings: list[str] = []
    files = _git_files(root)
    print(f"  {len(files)} tracked files")

    for rel in files:
        for pat in FORBIDDEN_PATHS:
            if re.search(pat, rel):
                failures.append(f"forbidden path: {rel}  (matched {pat})")

    # Symlinks are audited by their TARGET, not their contents. A link committed
    # from a working machine carries that machine's absolute path in the object
    # itself, and the content scan never sees it: a link to a directory is not
    # is_file(), and a link to a file is read as whatever it points at. It is
    # also simply broken for anyone who clones. Both reasons are blocking.
    for rel in files:
        p = root / rel
        if p.is_symlink():
            tgt = os.readlink(p)
            if os.path.isabs(tgt) or tgt.startswith("~") or ".." in tgt:
                failures.append(
                    f"symlink escapes the repo: {rel} -> {tgt}  "
                    f"(leaks a local path and breaks on clone; commit the real files)")
            else:
                warnings.append(f"symlink in tree: {rel} -> {tgt}")

    # A target name is engagement data wherever it appears -- in a technique,
    # a skill, a doc or a comment. There is no teaching-path exemption for it.
    hosts, brands = _scope_hosts()
    allowed = _brand_allowlist(root)
    _platform = _platform_hosts(root)
    if (hosts or brands) and not strict_paths_only:
        import re as _re
        for rel in files:
            if rel.startswith(("vendor/", "kb/corpus/")):
                continue          # third-party reference prose, not ours
            if rel == ".vates-audit-allow.json":
                # The declaration file has to name what it declares. Auditing it
                # against its own contents is circular: every platform_hosts
                # entry would flag the file that permits it.
                continue
            p_ = root / rel
            if not p_.is_file() or p_.is_symlink() or p_.stat().st_size > 2_000_000:
                continue
            try:
                raw = p_.read_text(errors="ignore")
            except Exception:
                continue
            body = raw.lower()

            hit = None
            for h in sorted(hosts, key=len, reverse=True):
                if _re.search(rf"\b{_re.escape(h)}\b", body):
                    permitted = _platform.get(h.lower())
                    if permitted and rel in permitted:
                        continue      # the rig calls this host from this file
                    hit = (h, "a host from your scope files", None)
                    break
            if hit is None:
                for b in sorted(brands, key=len, reverse=True):
                    # A brand next to a TLD is the host, however it was spelt.
                    # A brand next to a FILE EXTENSION is a filename, and the rig
                    # has every right to name its own files: `intigriti.env` is a
                    # credentials path, not a hostname (V20).
                    m = None
                    for cand in _re.finditer(
                            rf"\b{_re.escape(b)}\.([a-z]{{2,}})\b", body):
                        if cand.group(1) in NOT_TLDS:
                            continue
                        m = cand
                        break
                    if m:
                        # A platform host permitted in this file also permits
                        # the shorter form the regex finds inside it.
                        found = m.group(0)
                        if any(rel in paths and allowed_host.endswith(found)
                               for allowed_host, paths in _platform.items()):
                            continue
                        hit = (found, "a host from your scope files, "
                                      "spelt without its subdomain", None)
                        break
            if hit is None:
                for b in sorted(brands, key=len, reverse=True):
                    if b in allowed:
                        continue
                    m = _re.search(rf"\b{_re.escape(b)}\b", body)
                    if m:
                        line_no = raw[:m.start()].count("\n") + 1
                        line = raw.splitlines()[line_no - 1].strip()[:120]
                        hit = (b, "the BARE BRAND WORD of a host in your scope "
                                  "files", f"{line_no}: {line}")
                        break

            if hit:
                name, why, where = hit
                msg = f"target name in {rel}: '{name}' is {why} — engagement " \
                      f"data must not be published"
                if where:
                    # A bare brand word can be an ordinary English word, and
                    # plenty of real brands are. Show the line so the call takes
                    # one look rather than a grep, and say what to do
                    # about a false positive, because the alternative is that
                    # somebody deletes the check.
                    msg += (f"\n          {where}\n"
                            f"          If this is an ordinary word and not the "
                            f"client, add it to .vates-audit-allow.json with a "
                            f"reason. That suppresses the BARE word only — the "
                            f"full host and '{name}.<tld>' still fail.")
                failures.append(msg)

    # Residue from PAST engagements. A masked label like PROGRAM_42 is not
    # anonymisation: it survives alongside the details that identify the client
    # anyway (product mechanics, host counts, report numbers), and a platform
    # slug like h1-<name> is not masked at all. Both have been published from
    # this repo before. No teaching-path exemption -- a detector may name the
    # shape, never an instance, and doctor.py itself is the only file allowed to
    # carry these regexes.
    if not strict_paths_only:
        import json as _json2
        import re as _re2
        RESIDUE = [
            (r"PROGRAM_\d+", "a masked programme label from a past engagement"),
            (r"\bh1-[a-z0-9][a-z0-9-]{2,}", "a bug-bounty platform programme slug"),
            (r"\bcasefile\s+[A-Z][A-Za-z0-9_]{2,}", "a reference to a private casefile"),
        ]
        for rel in files:
            if rel.startswith(("vendor/", "kb/corpus/")) or rel == "tools/doctor.py":
                continue
            p_ = root / rel
            if not p_.is_file() or p_.is_symlink() or p_.stat().st_size > 2_000_000:
                continue
            try:
                body = p_.read_text(errors="ignore")
            except Exception:
                continue
            for rx, why in RESIDUE:
                m = _re2.search(rx, body)
                if m:
                    failures.append(
                        f"engagement residue in {rel}: '{m.group(0)}' — {why}; "
                        f"keep the lesson, drop the case")
                    break

        # ---- shipped-shell-snippet defects -------------------------------
        # The commands and skills are instructions a model will execute
        # verbatim. A broken snippet here is not a typo; it is a probe that
        # silently reports nothing and reads as a clean target.
        SNIPPETS = [
            (r"\bfor\s+PATH\s+in\b",
             "uses PATH as a loop variable, which overwrites the shell's "
             "executable search path — every command after the first "
             "iteration fails to resolve and the step reports no hits"),
            (r"^\s*python3\s+engine/",
             "runs python3 engine/..., a path that does not exist in this "
             "repo (the vendored tree is vendor/claude-bughunter/engine/)"),
        ]
        for rel in files:
            if rel.startswith(("vendor/", "kb/corpus/")) or rel == "tools/doctor.py":
                continue
            if not rel.startswith(("commands/", "skills/", "tools/")):
                continue
            p_ = root / rel
            if not p_.is_file() or p_.is_symlink() or p_.stat().st_size > 2_000_000:
                continue
            try:
                body = p_.read_text(errors="ignore")
            except Exception:
                continue
            for rx, why in SNIPPETS:
                m = _re2.search(rx, body, _re2.M)
                if m:
                    failures.append(f"broken shell snippet in {rel}: "
                                    f"'{m.group(0).strip()}' — {why}")
                    break

        # ---- provenance of bundled third-party material -------------------
        # This repo is public and MIT. Shipping somebody else's work with no
        # statement of where it came from or what it is licensed under is a
        # problem for everyone who forks it, and it is invisible until it is
        # somebody's legal problem. Every vendored tree declares itself.
        for parent in ("kb/corpus", "vendor"):
            d = root / parent
            if not d.is_dir():
                continue
            for child in sorted(x for x in d.iterdir() if x.is_dir()):
                rel = f"{parent}/{child.name}"
                has_src = (child / "SOURCE.md").is_file()
                has_lic = any((child / n).is_file() for n in
                              ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"))
                if not has_src and not has_lic:
                    failures.append(
                        f"no provenance for bundled {rel}: it carries neither a "
                        f"LICENSE nor a SOURCE.md saying where it came from and "
                        f"under what terms. Vendored work needs both named, even "
                        f"when the answer is 'upstream ships no licence'")

        # Every bundled payload file declares itself in the manifest, so what
        # the KB tells a hunter about a payload set's origin is never a guess.
        try:
            man = _json2.loads((root / "kb" / "corpus.manifest.json").read_text())
            declared = {str(e.get("path", "")) for e in man.get("payload_sets", [])}
        except Exception:
            declared = set()
        pdir = root / "kb" / "payloads"
        for f_ in sorted(pdir.iterdir()) if pdir.is_dir() else []:
            if f_.suffix.lower() not in {".tsv", ".txt", ".lst", ".csv"}:
                continue
            if f"payloads/{f_.name}" not in declared:
                failures.append(
                    f"payload set kb/payloads/{f_.name} is not declared in "
                    f"kb/corpus.manifest.json — add a payload_sets entry with "
                    f"its origin, so the KB can say where it came from")

    if not strict_paths_only:
        for rel in files:
            p = root / rel
            if not p.is_file() or p.stat().st_size > 2_000_000:
                continue
            try:
                text = p.read_text(errors="replace")
            except Exception:
                continue
            for name, rx, why in SECRET_PATTERNS:
                for m in re.finditer(rx, text):
                    line = text[:m.start()].count("\n") + 1
                    msg = f"{name} in {rel}:{line} — {why}"
                    (warnings if _allowlisted(rel, name) else failures).append(msg)

    print()
    for w in warnings[:15]:
        print(f"  {WARN}  {w}")
    if len(warnings) > 15:
        print(f"        … and {len(warnings) - 15} more allowlisted matches")
    for f in failures:
        print(f"  {BAD}  {f}")

    print()
    if failures:
        print(f"\033[1;31mAUDIT FAILED — {len(failures)} blocking issue(s). "
              f"Do not push.\033[0m")
        return 1
    print(f"\033[1;32mAUDIT PASSED\033[0m "
          f"({len(warnings)} expected matches inside reference material)")
    return 0


def environment() -> int:
    rc = 0

    def check(label, good, detail=""):
        nonlocal rc
        print(f"  [{OK if good else BAD}] {label}" + (f"  {detail}" if detail else ""))
        if not good:
            rc = 1

    print("environment\n")
    check("python >= 3.10", sys.version_info >= (3, 10), sys.version.split()[0])
    for mod in ("yaml", "numpy", "curl_cffi", "websocket"):
        try:
            __import__(mod)
            check(f"module {mod}", True)
        except ImportError:
            check(f"module {mod}", False, "pip install -r kb/requirements.txt")

    cfg = VATES_HOME / "config.json"
    check("config present", cfg.is_file(), str(cfg))
    if cfg.is_file():
        # Resolve the header the way the SENDERS resolve it: the current
        # target's scope file first, the global config only as a fallback.
        # Reading config.json alone reported FAIL on a target configured
        # exactly as the per-target checklist prescribes — a false alarm on a
        # safety check, which is worse than no check, because it teaches the
        # operator to scroll past this line.
        rh, src = None, "config"
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import researcher                                   # noqa: PLC0415
            rh, _extra = researcher.resolve()
            if rh:
                src = "scope file" if researcher._from_scope()[0] else "config"
        except Exception:
            c = json.loads(cfg.read_text())
            rh = c.get("researcher_header") or {}
        rh = rh or {}
        configured = bool(rh.get("name") and rh.get("value")
                          and "CHANGE" not in str(rh.get("value")))
        # A programme that mandates no header is a correct state, not a fault.
        exempt = False
        try:
            import scope as _scope                              # noqa: PLC0415
            sc = _scope.load_scope()
            srh = sc.get("researcher_header")
            if isinstance(srh, dict) and srh.get("name") is None \
                    and not sc.get("headers"):
                exempt = True
        except Exception:
            pass
        if configured:
            check("researcher_header configured", True, f"from {src}: {rh.get('name')}")
        elif exempt:
            check("researcher_header configured", True,
                  "target's scope file states this programme mandates none")
        else:
            check("researcher_header configured", False,
                  "a program that mandates it will void findings")

    db = VATES_HOME / "data" / "rag.db"
    check("knowledge base indexed", db.is_file(),
          f"{db.stat().st_size // 1024} KiB" if db.is_file() else "run: vates kb ingest")

    cur = VATES_HOME / "state" / "current-target"
    t = cur.read_text().strip() if cur.is_file() else ""
    check("target selected", bool(t), t or "run: vates target set <name>")
    if t:
        sf = VATES_HOME / "scope" / f"{t}.json"
        if sf.is_file():
            s = json.loads(sf.read_text())
            n = len(s.get("hosts", [])) + len(s.get("wildcards", []))
            na = len([a for a in s.get("assets", []) if isinstance(a, dict)])
            # Zero hosts is the CORRECT encoding of a mobile or hardware
            # programme. Calling that a failure makes a right configuration
            # indistinguishable from a broken one.
            check("scope non-empty", (n + na) > 0,
                  f"{n} host entries, {len(s.get('excluded', []))} excluded"
                  + (f", {na} non-host assets" if na else "")
                  + (" — host-less programme, no HTTP target is in scope"
                     if na and n == 0 else ""))

    ext = VATES_HOME / "browser" / "ext"
    check("researcher-header extension built", ext.is_dir(),
          "" if ext.is_dir() else "run: vates browser build-ext")
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(prog="vates doctor")
    ap.add_argument("--audit", action="store_true",
                    help="audit the repository for data that must not ship")
    ap.add_argument("--paths-only", action="store_true",
                    help="with --audit: skip content scanning")
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args()
    if a.audit:
        return audit(Path(a.root), a.paths_only)
    return environment()


if __name__ == "__main__":
    sys.exit(main())
