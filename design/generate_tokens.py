#!/usr/bin/env python3
"""Generate design/tokens.json from the CSS source of truth.

Run after editing openlms/webapp/static/tokens.css:

    py design/generate_tokens.py

The guard test (tests/test_design_system.py) re-runs :func:`build` and fails
when the committed JSON drifts from the CSS.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOKENS_CSS = REPO_ROOT / "openlms" / "webapp" / "static" / "tokens.css"
TOKENS_JSON = Path(__file__).resolve().parent / "tokens.json"

_DECL_RE = re.compile(r"(--[\w-]+)\s*:\s*([^;]+);")
# Match the opening banner of a numbered section. Section 5 carries an extra
# explanatory paragraph before its closing rule, so only the opening is
# required here; any trailing comment text stays with the previous section
# and is ignored by the declaration parser.
_SECTION_RE = re.compile(r"/\*\s*=+\s*\n\s*(\d)\.\s*([^\n]+)")

# Section number -> JSON key. The headings in tokens.css are the contract.
_SECTION_KEYS = {
    "1": "palette",
    "2": "scales",
    "3": "semanticDark",
    "4": "components",
    "5": "aliases",
}


def _block(css: str, opener: str) -> str:
    """Return the body of a top-level CSS block (no nested braces)."""
    start = css.index(opener) + len(opener)
    end = css.index("\n}", start)
    return css[start:end]


def _declarations(body: str) -> dict[str, str]:
    return {name: value.strip() for name, value in _DECL_RE.findall(body)}


def _split_sections(body: str) -> dict[str, dict[str, str]]:
    parts = _SECTION_RE.split(body)
    sections: dict[str, dict[str, str]] = {}
    # parts = [preamble, number, title, content, number, title, content, ...]
    for i in range(1, len(parts), 3):
        number, _title, content = parts[i], parts[i + 1], parts[i + 2]
        key = _SECTION_KEYS.get(number)
        if key:
            sections[key] = _declarations(content)
    return sections


def build(css_path: Path = TOKENS_CSS) -> dict:
    css = css_path.read_text(encoding="utf-8")
    root = _split_sections(_block(css, ":root {"))
    light = _declarations(_block(css, 'html[data-theme="light"] {'))
    return {
        "generatedFrom": "openlms/webapp/static/tokens.css",
        "layers": root,
        "semanticLight": light,
    }


def main() -> None:
    data = build()
    TOKENS_JSON.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    counts = ", ".join(f"{k}={len(v)}" for k, v in data["layers"].items())
    print(f"wrote {TOKENS_JSON.relative_to(REPO_ROOT)} ({counts}, "
          f"light={len(data['semanticLight'])})")


if __name__ == "__main__":
    main()
