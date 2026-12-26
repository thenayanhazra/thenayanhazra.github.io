#!/usr/bin/env python3
"""Lightweight structural and syntax validator for thenayanhazra.github.io."""

from __future__ import annotations

import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class StructureChecker(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.h1_count = 0
        self.has_title = False
        self.has_meta_desc = False
        self.ids: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "h1":
            self.h1_count += 1
        elif tag == "title":
            self.has_title = True
        elif tag == "meta" and attr_map.get("name") == "description" and attr_map.get("content"):
            self.has_meta_desc = True
        if "id" in attr_map and attr_map["id"]:
            self.ids.append(attr_map["id"])


def main() -> int:
    for required in ("index.html", "styles.css", "app.js", "LICENSE", "SECURITY.md"):
        path = ROOT / required
        if not path.is_file() or path.stat().st_size == 0:
            print(f"ERROR: Missing or empty required file: {required}", file=sys.stderr)
            return 1

    html = (ROOT / "index.html").read_text(encoding="utf-8")
    checker = StructureChecker()
    checker.feed(html)

    if checker.h1_count != 1:
        print(f"ERROR: Expected exactly 1 <h1>, found {checker.h1_count}", file=sys.stderr)
        return 1
    if not checker.has_title or not checker.has_meta_desc:
        print("ERROR: Missing <title> or meta description", file=sys.stderr)
        return 1
    if len(checker.ids) != len(set(checker.ids)):
        print("ERROR: Duplicate HTML element IDs detected", file=sys.stderr)
        return 1

    # Verify JS syntax via Node.js
    js_check = subprocess.run(["node", "--check", str(ROOT / "app.js")], capture_output=True, text=True)
    if js_check.returncode != 0:
        print(f"ERROR: JavaScript syntax check failed:\n{js_check.stderr}", file=sys.stderr)
        return 1

    # Ensure all internal anchor targets exist
    for target in re.findall(r'href="#([a-zA-Z0-9_-]+)"', html):
        if target not in checker.ids:
            print(f"ERROR: Broken in-page anchor #{target}", file=sys.stderr)
            return 1

    print("OK: index.html, styles.css, and app.js passed structural and syntax checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
