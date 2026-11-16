"""Design-system guard rails.

`tokens.css` is the product contract. These tests fail when:

* a page bypasses the token layer and hard-codes a colour;
* the token stylesheets load in the wrong order;
* the light theme loses a semantic role or an alias stops resolving;
* a text pair drops below WCAG 2.2 AA (4.5:1) or a status graphic drops
  below the 3:1 non-text minimum;
* `design/tokens.json` drifts from the CSS source of truth.
"""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC = REPO_ROOT / "openlms" / "webapp" / "static"
TEMPLATES = REPO_ROOT / "openlms" / "webapp" / "templates"
TOKENS_CSS = STATIC / "tokens.css"
COMPONENT_CSS = STATIC / "openlms.css"
COMPONENT_JS = STATIC / "openlms.js"
TOKENS_JSON = REPO_ROOT / "design" / "tokens.json"

# HTML entities such as &#10005; are not colours; do not flag them.
RAW_COLOR = re.compile(
    r"(?<!&)#(?:[0-9a-fA-F]{3,8})\b|\brgba?\(|\bhsla?\(",
    re.IGNORECASE,
)
DECLARATION = re.compile(r"(--[\w-]+)\s*:\s*([^;]+);")
HEX_COLOR = re.compile(r"#([0-9a-fA-F]{3,8})")
RGB_COLOR = re.compile(
    r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?\s*\)"
)

# Text that sits on a solid surface or a tinted badge. The fifth field is the
# solid surface a translucent tint should be composited over, if any.
TEXT_PAIRS = [
    ("primary text / canvas", "--text-primary", "--surface-canvas", None, 4.5),
    ("secondary text / panel", "--text-secondary", "--surface-panel", None, 4.5),
    ("secondary text / raised", "--text-secondary", "--surface-raised", None, 4.5),
    ("tertiary text / panel", "--text-tertiary", "--surface-panel", None, 4.5),
    ("tertiary text / canvas", "--text-tertiary", "--surface-canvas", None, 4.5),
    ("link / canvas", "--link", "--surface-canvas", None, 4.5),
    ("link / panel", "--link", "--surface-panel", None, 4.5),
    ("button label / accent fill", "--text-on-accent", "--accent-fill", None, 4.5),
    ("up text / panel", "--ok-text", "--surface-panel", None, 4.5),
    ("warning text / panel", "--warn-text", "--surface-panel", None, 4.5),
    ("critical text / panel", "--crit-text", "--surface-panel", None, 4.5),
    ("info text / panel", "--info-text", "--surface-panel", None, 4.5),
    ("up text / up tint", "--ok-text", "--tint-ok-bg", "--surface-panel", 4.5),
    ("warning text / warning tint", "--warn-text", "--tint-warn-bg", "--surface-panel", 4.5),
    ("critical text / critical tint", "--crit-text", "--tint-crit-bg", "--surface-panel", 4.5),
    ("info text / info tint", "--info-text", "--tint-info-bg", "--surface-panel", 4.5),
    ("up text / up tint on raised", "--ok-text", "--tint-ok-bg", "--surface-raised", 4.5),
    ("warning text / warning tint on raised", "--warn-text", "--tint-warn-bg", "--surface-raised", 4.5),
    ("critical text / critical tint on raised", "--crit-text", "--tint-crit-bg", "--surface-raised", 4.5),
    ("info text / info tint on raised", "--info-text", "--tint-info-bg", "--surface-raised", 4.5),
    ("muted text / neutral tint", "--text-muted", "--tint-muted-bg", "--surface-panel", 4.5),
    ("muted text / neutral tint on raised", "--text-muted", "--tint-muted-bg", "--surface-raised", 4.5),
    ("diff add text / add tint", "--diff-add-text", "--diff-add-bg", "--surface-panel", 4.5),
    ("diff delete text / delete tint", "--diff-del-text", "--diff-del-bg", "--surface-panel", 4.5),
    ("up fill label / up fill", "--text-on-accent", "--status-up-fill", None, 4.5),
    ("warning fill label / warning fill", "--text-on-accent", "--status-warn-fill", None, 4.5),
    ("critical fill label / critical fill", "--text-on-accent", "--status-down-fill", None, 4.5),
    ("info fill label / info fill", "--text-on-accent", "--status-info-fill", None, 4.5),
    ("neutral fill label / neutral fill", "--text-on-accent", "--status-neutral-fill", None, 4.5),
]

# Meaningful graphics: dots, bars, IPAM cells, topology nodes, legend swatches.
GRAPHIC_TOKENS = [
    "--status-up",
    "--status-warn",
    "--status-down",
    "--status-info",
    "--status-neutral",
    "--graph-node-up",
    "--graph-node-down",
    "--graph-node-unknown",
    "--accent",
    "--link",
]

GRAPHIC_SURFACES = ["--surface-panel", "--surface-canvas", "--surface-raised"]

# Roles the light theme must re-declare rather than inheriting from dark.
THEMED_ROLES = [
    "--surface-canvas",
    "--surface-sidebar",
    "--surface-panel",
    "--surface-raised",
    "--surface-sunken",
    "--surface-input",
    "--surface-overlay",
    "--border-subtle",
    "--border-strong",
    "--text-primary",
    "--text-secondary",
    "--text-strong",
    "--text-tertiary",
    "--text-on-accent",
    "--text-inverse",
    "--link",
    "--link-hover",
    "--accent",
    "--accent-fill",
    "--status-up",
    "--status-up-text",
    "--status-warn",
    "--status-warn-text",
    "--status-down",
    "--status-down-text",
    "--status-info",
    "--status-info-text",
    "--status-neutral",
    "--status-neutral-text",
    "--tint-up-bg",
    "--tint-warn-bg",
    "--tint-down-bg",
    "--tint-info-bg",
    "--tint-neutral-bg",
    "--tint-accent-bg",
    "--diff-add-text",
    "--diff-del-text",
    "--graph-node-up",
    "--graph-node-down",
    "--graph-node-unknown",
    "--chart-cpu",
    "--chart-mem",
    "--device-router",
    "--device-firewall",
    "--device-switch",
    "--device-fill-ink",
]

ALIASES = [
    "--bg",
    "--bg-panel",
    "--bg-panel-2",
    "--bg-sunken",
    "--bg-sidebar",
    "--border",
    "--text",
    "--text-muted",
    "--muted-strong",
    "--brand-blue",
    "--brand-blue-hover",
    "--ok",
    "--warn",
    "--crit",
    "--crit-text",
    "--unk",
    "--info",
    "--ok-text",
    "--warn-text",
    "--info-text",
    "--ok-fill",
    "--crit-fill",
    "--tint-ok-bg",
    "--tint-ok-bd",
    "--tint-warn-bd",
    "--tint-crit-bg",
    "--tint-crit-bd",
    "--tint-info-bd",
    "--tint-muted-bg",
    "--tint-muted-bd",
    "--row-faded",
    "--diff-add-fg",
    "--diff-del-fg",
]


# --------------------------------------------------------------------------- #
# token parsing + WCAG maths
# --------------------------------------------------------------------------- #

def _block(css: str, opener: str) -> str:
    """Return the body of a top-level CSS block with no nested braces."""
    start = css.index(opener) + len(opener)
    end = css.index("\n}", start)
    return css[start:end]


def theme_tokens() -> tuple[dict[str, str], dict[str, str]]:
    """Parse the dark (`:root`) and light theme declaration maps."""
    css = TOKENS_CSS.read_text(encoding="utf-8")
    dark = dict(DECLARATION.findall(_block(css, ":root {")))
    light = dict(DECLARATION.findall(_block(css, 'html[data-theme="light"] {')))
    return dark, light


def _resolve(
    name: str,
    theme: dict[str, str],
    dark: dict[str, str],
    seen: set[str] | None = None,
) -> str:
    """Follow a chain of `var(--token)` references and return a raw value."""
    seen = set() if seen is None else seen
    if name in seen:
        raise AssertionError(f"cyclic token reference: {' -> '.join(sorted(seen))}")
    seen.add(name)
    raw = theme.get(name, dark.get(name))
    if raw is None:
        raise AssertionError(f"unknown token: {name}")
    match = re.fullmatch(r"var\((--[\w-]+)\)", raw.strip())
    return _resolve(match.group(1), theme, dark, seen) if match else raw.strip()


def _color(value: str) -> tuple[float, float, float, float]:
    """Parse a resolved CSS colour into normalised RGBA components."""
    value = value.strip().lower()
    match = HEX_COLOR.fullmatch(value)
    if match:
        digits = match.group(1)
        if len(digits) in (3, 4):
            digits = "".join(ch * 2 for ch in digits)
        if len(digits) == 6:
            digits += "ff"
        if len(digits) != 8:
            raise AssertionError(f"unsupported hex colour: {value}")
        return tuple(int(digits[i:i + 2], 16) / 255 for i in (0, 2, 4, 6))  # type: ignore[return-value]
    match = RGB_COLOR.fullmatch(value)
    if match:
        r, g, b, alpha = match.groups()
        return (int(r) / 255, int(g) / 255, int(b) / 255, float(alpha or 1.0))
    raise AssertionError(f"not a resolvable colour: {value}")


def _flatten(
    color: tuple[float, float, float, float],
    backdrop: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    alpha = color[3]
    return tuple(
        color[i] * alpha + backdrop[i] * (1 - alpha) for i in range(3)
    ) + (1.0,)


def _luminance(color: tuple[float, float, float, float]) -> float:
    def linear(value: float) -> float:
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

    return (
        0.2126 * linear(color[0])
        + 0.7152 * linear(color[1])
        + 0.0722 * linear(color[2])
    )


def contrast(
    fg: str,
    bg: str,
    dark: dict[str, str],
    theme: dict[str, str],
    overlay: str | None = None,
) -> float:
    """WCAG contrast ratio for a token pair in one theme.

    Translucent backgrounds are composited over ``overlay`` first, matching
    what the browser paints for tinted badges and diff rows.
    """
    fg_color = _color(_resolve(fg, theme, dark))
    bg_color = _color(_resolve(bg, theme, dark))
    if overlay:
        bg_color = _flatten(bg_color, _color(_resolve(overlay, theme, dark)))
    elif bg_color[3] < 1:
        raise AssertionError(f"{bg} is translucent; supply an overlay token")
    fg_color = _flatten(fg_color, bg_color)
    lighter = max(_luminance(fg_color), _luminance(bg_color))
    darker = min(_luminance(fg_color), _luminance(bg_color))
    return (lighter + 0.05) / (darker + 0.05)


def _assert_tokens_first(body: bytes) -> None:
    tokens = body.find(b"/static/tokens.css")
    components = body.find(b"/static/openlms.css")
    assert tokens != -1, "tokens.css is not linked"
    assert components != -1, "openlms.css is not linked"
    assert tokens < components, "tokens.css must load before openlms.css"


def _load_generator():
    path = REPO_ROOT / "design" / "generate_tokens.py"
    spec = importlib.util.spec_from_file_location("openlms_generate_tokens", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- #
# routes + asset wiring
# --------------------------------------------------------------------------- #

def test_design_page_requires_login(client):
    client.cookies.clear()
    response = client.get("/design", follow_redirects=False)
    assert response.status_code in (303, 401)


def test_design_page_renders_for_authenticated_users(client):
    response = client.get("/design")
    assert response.status_code == 200
    body = response.text
    for marker in (
        "Design system",
        "Token playground",
        "Contrast checker",
        "ds-palette",
        "Preview light",
        "tokens.css",
    ):
        assert marker in body, f"design page is missing {marker!r}"


def test_admin_links_to_design_system(client):
    response = client.get("/admin")
    assert response.status_code == 200
    assert b'href="/design"' in response.content


def test_app_shell_loads_tokens_before_components(client):
    response = client.get("/")
    assert response.status_code == 200
    _assert_tokens_first(response.content)


def test_login_shell_loads_tokens_before_components(client):
    client.cookies.clear()
    response = client.get("/login")
    assert response.status_code == 200
    _assert_tokens_first(response.content)


# --------------------------------------------------------------------------- #
# raw-colour leakage
# --------------------------------------------------------------------------- #

def test_tokens_css_is_the_only_file_with_raw_colours():
    targets = [COMPONENT_CSS, COMPONENT_JS, *sorted(TEMPLATES.glob("*.html"))]
    offenders: list[str] = []
    for path in targets:
        for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if RAW_COLOR.search(line):
                relative = path.relative_to(REPO_ROOT).as_posix()
                offenders.append(f"{relative}:{lineno}: {line.strip()}")
    assert not offenders, (
        "Raw colours must live in tokens.css only. Move these onto a token:\n"
        + "\n".join(offenders)
    )


def test_tokens_css_really_contains_the_palette():
    # A sanity check on the guard above: if this fails, the scan is broken.
    assert RAW_COLOR.search(TOKENS_CSS.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# theme completeness
# --------------------------------------------------------------------------- #

def test_every_themed_role_is_declared_in_both_themes():
    dark, light = theme_tokens()
    missing_dark = [name for name in THEMED_ROLES if name not in dark]
    missing_light = [name for name in THEMED_ROLES if name not in light]
    assert not missing_dark, f"missing from dark theme: {missing_dark}"
    assert not missing_light, f"missing from light theme: {missing_light}"


def test_compatibility_aliases_resolve_in_both_themes():
    dark, light = theme_tokens()
    for theme_name, theme in (("dark", dark), ("light", light)):
        for name in ALIASES:
            resolved = _resolve(name, theme, dark)
            assert "var(" not in resolved, (
                f"{name} does not resolve in the {theme_name} theme: {resolved}"
            )
            _color(resolved)


# --------------------------------------------------------------------------- #
# WCAG 2.2 contrast
# --------------------------------------------------------------------------- #

def test_text_pairs_meet_wcag_aa():
    dark, light = theme_tokens()
    failures: list[str] = []
    for theme_name, theme in (("dark", dark), ("light", light)):
        for label, fg, bg, overlay, minimum in TEXT_PAIRS:
            ratio = contrast(fg, bg, dark, theme, overlay)
            if ratio < minimum:
                failures.append(
                    f"{label} ({theme_name}) is {ratio:.2f}:1, needs {minimum}:1"
                )
    assert not failures, "\n".join(failures)


def test_status_graphics_meet_non_text_contrast():
    dark, light = theme_tokens()
    failures: list[str] = []
    for theme_name, theme in (("dark", dark), ("light", light)):
        for token in GRAPHIC_TOKENS:
            for surface in GRAPHIC_SURFACES:
                ratio = contrast(token, surface, dark, theme)
                if ratio < 3.0:
                    failures.append(
                        f"{token} on {surface} ({theme_name}) is "
                        f"{ratio:.2f}:1, needs 3:1"
                    )
    assert not failures, "\n".join(failures)


# --------------------------------------------------------------------------- #
# generated mirror
# --------------------------------------------------------------------------- #

def test_tokens_json_matches_tokens_css():
    expected = _load_generator().build()
    actual = json.loads(TOKENS_JSON.read_text(encoding="utf-8"))
    assert actual == expected, (
        "design/tokens.json is stale; run `py design/generate_tokens.py`"
    )


def test_tokens_json_exposes_every_layer():
    data = json.loads(TOKENS_JSON.read_text(encoding="utf-8"))
    assert data["generatedFrom"] == "openlms/webapp/static/tokens.css"
    for key in ("palette", "scales", "semanticDark", "components", "aliases"):
        assert data["layers"].get(key), f"tokens.json is missing the {key} layer"
    assert data["semanticLight"], "tokens.json is missing the light theme"
