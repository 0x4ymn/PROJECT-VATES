#!/usr/bin/env python3
"""
build_ext — render the researcher-header MV3 extension from your config.

The header name and value are never baked into the repository. They are
resolved by tools/researcher.py -- the SAME lookup the scripted sender uses, so
the browser and `vates req` cannot identify you differently. The target's scope
file wins over config.json, because the header belongs to the program.

The build is stamped with what it was built for (.built-for.json), so a browser
launched for one program can be detected when the selected target has changed.
"""
import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import researcher                              # noqa: E402

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
ROOT = Path(os.environ.get("VATES_ROOT", str(Path(__file__).resolve().parents[2])))
TEMPLATE = ROOT / "tools" / "browser" / "ext-template"
OUT = VATES_HOME / "browser" / "ext"


def _stamp_matches() -> bool:
    """True if the built extension already carries the header we would build now."""
    try:
        got = json.loads((OUT / ".built-for.json").read_text())
        rh, _ = researcher.resolve(strict=True)
        from scope import _current_target
        return (got.get("header_name") == rh["name"]
                and got.get("header_value") == rh["value"]
                and got.get("target") == _current_target())
    except Exception:
        return False


def main() -> int:
    if "--check-stale" in sys.argv:
        return 0 if _stamp_matches() else 1

    try:
        rh, _extra = researcher.resolve(strict=True)
    except researcher.ResearcherError as e:
        sys.exit(str(e))
    name, value = rh["name"], rh["value"]

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    for f in TEMPLATE.glob("*.json"):
        text = f.read_text()
        text = text.replace("__VATES_HEADER_NAME__", name)
        text = text.replace("__VATES_HEADER_VALUE__", value)
        (OUT / f.name).write_text(text)
    shutil.copy(TEMPLATE / "README.md", OUT / "README.md")

    try:
        from scope import _current_target
        built_for = _current_target()
    except Exception:
        built_for = None
    (OUT / ".built-for.json").write_text(json.dumps(
        {"target": built_for, "header_name": name, "header_value": value}, indent=1))

    print(f"built {OUT}")
    print(f"  source: {researcher.source()}   target: {built_for or '(none)'}")
    print(f"  sets  {name}: {value}  on every request from the profile")
    print("  NOTE: MV3 extensions do not run in incognito/guest — never test there.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
