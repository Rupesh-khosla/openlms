# OpenLMS design system

An Apple-inspired token system: one palette, one set of semantic roles, and a
component layer that consumes them. The goal is that changing a value in one
place updates the whole product — NOC wall, tables, IPAM grid, topology graph,
login card, dialogs and all.

Live reference: **`/design`** (login required). It renders swatches, type,
space, radius and shadow scales, real components, a token playground and a WCAG
contrast checker against the active theme.

## File map

| Path | Purpose |
| --- | --- |
| `openlms/webapp/static/tokens.css` | **Source of truth.** Palette, scales, semantic roles, component tokens, compatibility aliases. The only CSS file allowed to contain raw colour values. |
| `openlms/webapp/static/openlms.css` | Component layer. Consumes tokens only; contains no hex/rgba. |
| `openlms/webapp/templates/*.html` | Page markup. Inline styles may use tokens; no raw colours. |
| `openlms/webapp/templates/design_system.html` | The living `/design` reference page. |
| `design/tokens.json` | Machine-readable mirror, generated from `tokens.css`. |
| `design/generate_tokens.py` | Regenerates `tokens.json`. |
| `design/apple-palette-research.md` | Where the palette came from and the verified contrast table. |
| `tests/test_design_system.py` | Guard rails: load order, route, raw-colour leakage, contrast, JSON freshness. |

## Three layers

```
Palette          --apple-blue: #0071e3;                  raw values, no roles
   ↓
Semantic roles   --accent-fill: var(--apple-blue);       themed by data-theme
   ↓
Aliases          --brand-blue: var(--accent-fill);       legacy call sites
```

Components reference **semantic roles** (`--surface-panel`, `--text-primary`,
`--border-subtle`, `--accent-fill`, `--status-down`) or component tokens
(`--panel-radius`, `--btn-padding-x`). They never reference palette values
directly. Compatibility aliases such as `--bg`, `--accent`, `--ok` and
`--text-muted` exist so older templates and scripts keep working; new code
should prefer the semantic name.

## Theming contract

- Dark is the default; light is opt-in via `html[data-theme="light"]`.
- The boot script in `base.html` applies `localStorage.lms_theme` before first
  paint, so there is no flash of the wrong theme.
- `openlms.js` flips `data-theme`, persists the choice and dispatches
  `openlms:theme` on `document`. Canvas-driven pages (NOC board, topology)
  listen for that event and repaint.
- Sidebar background is the page canvas by contract; only colour, type and
  control styling are themed. Sidebar width, icon size and density must not
  change between themes.
- Scrollbar colour is set with `scrollbar-color` only. Styling
  `::-webkit-scrollbar` would reserve gutter space and move the rail icons.

## Changing a value

1. Edit **only** `openlms/webapp/static/tokens.css`.
   - Palette tweak: change an `--apple-*` value.
   - Role tweak: change a `--surface-*`, `--text-*`, `--status-*` or `--tint-*`
     declaration in the dark block and, if it applies to both themes, the light
     block too.
   - Component tweak: change a `--panel-*`, `--btn-*`, `--control-*` or
     `--table-*` token.
2. Regenerate the mirror: `py design/generate_tokens.py`.
3. Run the guards: `py -m pytest tests/test_design_system.py -q`.
4. Open `/design` and check both themes with **Preview light**.
5. Run the full suite: `py -m pytest -q`.

## Adding a token

- **New raw colour** → palette section, `--apple-<name>`.
- **New role** → semantic section, declare in the dark block *and* the light
  block; reference palette entries with `var()`.
- **New control size/space** → scales or component section. Use the 4px space
  grid, type scale, radius scale and motion tokens rather than new magic
  numbers.
- **Legacy name** → add to the compatibility alias section pointing at the new
  role, so templates do not need a coordinated edit.
- **AA text colour** → add an `--apple-*-aa` derivative and record the measured
  ratio in `apple-palette-research.md`; the test suite will enforce it.

## Rules of the component layer

1. No raw colours outside `tokens.css`. `openlms.css`, templates and inline
   page scripts are scanned by the guard test.
2. Do not de-emphasise text with `opacity`; opacity multiplies every child and
   pushes text below AA. Use a tinted surface plus `--text-muted`.
3. Status graphics (`--status-*`, `--graph-node-*`) must clear 3:1 on panel,
   canvas and raised surfaces. Dark theme uses the vivid HIG accents; light
   theme uses the deeper AA variants. Small text always uses `--*-text`.
4. Prefer `--radius-*`, `--space-*`, `--text-*`, `--shadow-*` over one-off
   pixel values. The design page is the quickest way to see which token applies.
5. A page that does not extend `base.html` (currently only `login.html`) must
   load `tokens.css` **before** `openlms.css`.

## The design page

- **Palette groups** show raw palette, semantic roles, status, data
  visualisation and compatibility aliases. Values are read live from the active
  theme.
- **Token playground** applies a colour override to the current page and emits
  the exact CSS block to paste into `tokens.css`. Overrides are never persisted.
- **Contrast checker** starts from real role pairs and accepts any two colours.
  It reports the ratio and the AA/AAA verdict, including the large-text-only
  band.

## Guard tests

`tests/test_design_system.py` enforces:

- `/design` requires a login and renders for authenticated users.
- `tokens.css` is loaded before `openlms.css` in both shells.
- `openlms.css`, `openlms.js` and templates contain no raw hex/rgb/hsl
  colours, and no `color-mix()`/gradient fallbacks that smuggle one in.
- Critical semantic roles exist in both themes.
- All normal-text pairs clear 4.5:1; large text and UI graphics clear 3:1,
  including tinted badge surfaces composited over panels.
- `design/tokens.json` matches the current `tokens.css`.

If a guard fails, fix the token rather than loosening the threshold. The
thresholds are the product requirement.
