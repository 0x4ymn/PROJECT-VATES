#!/usr/bin/env python3
"""
build_ext — render the researcher-header MV3 extension from your config.

The header name and value are never baked into the repository: they come from
$VATES_HOME/config.json -> researcher_header. Different programs mandate
different headers (Intigriti's X-Intigriti-Username, HackerOne's
X-HackerOne-Research, a per-engagement token), and your handle is yours.
"""
import json
import os
import shutil
import sys
from pathlib import Path

VATES_HOME = Path(os.environ.get("VATES_HOME", str(Path.home() / ".vates")))
ROOT = Path(os.environ.get("VATES_ROOT", str(Path(__file__).resolve().parents[2])))
TEMPLATE = ROOT / "tools" / "browser" / "ext-template"
OUT = VATES_HOME / "browser" / "ext"


def main() -> int:
    cfg_path = VATES_HOME / "config.json"
    if not cfg_path.is_file():
        sys.exit(f"no config at {cfg_path} — run: vates init")
    cfg = json.loads(cfg_path.read_text())
    rh = cfg.get("researcher_header") or {}
    name, value = rh.get("name"), rh.get("value")
    if not name or not value:
        sys.exit(
            "config.researcher_header.name/.value are not set.\n"
            "If your program mandates researcher identification, set them — a\n"
            "request without it can get a finding voided. If no header is\n"
            "required, set them to a harmless marker so traffic is still\n"
            'attributable to you, e.g. {"name":"X-Bug-Bounty","value":"<handle>"}.')

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    for f in TEMPLATE.glob("*.json"):
        text = f.read_text()
        text = text.replace("__VATES_HEADER_NAME__", name)
        text = text.replace("__VATES_HEADER_VALUE__", value)
        (OUT / f.name).write_text(text)
    shutil.copy(TEMPLATE / "README.md", OUT / "README.md")

    print(f"built {OUT}")
    print(f"  sets  {name}: {value}  on every request from the profile")
    print("  NOTE: MV3 extensions do not run in incognito/guest — never test there.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
