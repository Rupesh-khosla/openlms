# Apple palette research

Source material for `openlms/webapp/static/tokens.css`. Extracted **2026-11-16**
from the public CSS of apple.com; no proprietary design files were used.

## Method

1. Fetched eight public pages — the homepage, iPhone, Mac, Store and the
   buy-iPhone flow — and downloaded every linked stylesheet (≈663 KB of CSS).
2. Extracted every `#rgb`, `#rrggbb`, `rgb()` and `rgba()` occurrence, lowercased
   hex values, and counted exact matches.
3. Kept the values that recurred across bundles (a one-off in a campaign page is
   usually not a system colour) and cross-checked hues against Apple's published
   Human Interface Guidelines system colours.
4. Derived small-text-safe variants where a HIG accent is designed for large
   graphics but too light for 12–14px text on our surfaces. Those derivatives
   are marked `-aa` and are not official Apple values.

## apple.com CSS frequency (top matches)

| Value | Occurrences | Role observed on apple.com |
| --- | ---: | --- |
| `#006edb` | 34 | CTA blue hover / pressed state |
| `#0076df` | 33 | CTA blue variant |
| `#0071e3` | 28 | Primary CTA fill |
| `#18181a` | 24 | Global navigation / dark chrome |
| `#272729` | 24 | Elevated dark surface |
| `#ededf2` | 19 | Soft light fill |
| `#333336` | 13 | Dark separators |
| `#e8e8ed` | 8 | Light raised surface |
| `#6e6e73` | 7 | Secondary text on light |
| `#f5f5f7` | 6 | Page background |
| `#86868b` | 6 | Tertiary text on light |
| `#1d1d1f` | 4 | Primary text on light |
| `#2997ff` | 2 | Link blue on dark |

The takeaway is a deliberately narrow palette: a near-black-to-white neutral
ramp, one CTA blue, and a brighter link blue for dark surfaces. Apple does not
sprinkle decorative hues through product chrome; colour is reserved for
interaction and status. OpenLMS follows the same rule.

## Apple Human Interface Guidelines system colours

Used for status and data visualisation, where a NOC wall needs unambiguous
red/amber/green/blue signals.

| Role | Light | Dark |
| --- | --- | --- |
| Red | `#ff3b30` | `#ff453a` |
| Orange | `#ff9500` | `#ff9f0a` |
| Yellow | `#ffcc00` | `#ffd60a` |
| Green | `#34c759` | `#30d158` |
| Mint | `#00c7be` | `#63e6e2` |
| Teal | `#30b0c7` | `#40c8e0` |
| Cyan | `#32ade6` | `#64d2ff` |
| Blue | `#007aff` | `#0a84ff` |
| Indigo | `#5856d6` | `#5e5ce6` |
| Purple | `#af52de` | `#bf5af2` |
| Pink | `#ff2d55` | `#ff375f` |
| Brown | `#a2845e` | `#ac8e68` |
| Gray | `#8e8e93` | `#8e8e93` |

OpenLMS keeps these as `--apple-*` palette entries. Components never reference
them directly; they resolve through status and data-visualisation roles.

## AA-tuned derivatives

The vivid HIG accents are tuned for large graphical elements. On our 12–14px
labels they can fall under 4.5:1, especially on light surfaces. These variants
were darkened until the tightest pairing in the product cleared AA:

| Token | Value | Used for |
| --- | --- | --- |
| `--apple-green-aa` | `#1a6d2f` | up text on light surfaces |
| `--apple-red-aa` | `#b11b1b` | critical text / diff text on light |
| `--apple-orange-aa` | `#8e5000` | warning text on light |
| `--apple-teal-aa` | `#0a6778` | informational text on light |
| `--apple-gray-aa` | `#5c5c5f` | secondary text on light |
| `--apple-red-text-dark` | `#ff7770` | critical text on dark surfaces |
| `--apple-gray-text-dark` | `#a7a7ab` | neutral text on dark surfaces |

### Verified contrast (WCAG 2.2)

Ratios are computed from the tokens themselves by
`tests/test_design_system.py`; the table below mirrors that run. Normal text
requires 4.5:1, large text and UI graphics require 3:1.

| Pair | Dark | Light |
| --- | ---: | ---: |
| primary text / canvas | 18.18 | 15.46 |
| secondary text / panel | 7.39 | 6.66 |
| secondary text / raised | 6.22 | 5.46 |
| tertiary text / panel | 4.89 | 5.07 |
| link / canvas | 6.56 | 5.11 |
| button label / accent fill | 4.70 | 4.70 |
| up text / panel | 8.77 | 6.42 |
| warning text / panel | 8.63 | 6.37 |
| critical text / panel | 6.86 | 6.90 |
| info text / panel | 10.30 | 6.51 |
| up text / up tint over panel | 6.51 | 5.63 |
| warning text / warning tint over panel | 6.40 | 5.60 |
| critical text / critical tint over panel | 5.58 | 5.72 |
| info text / info tint over panel | 7.31 | 5.64 |
| diff add text / add tint over panel | 8.70 | 5.80 |
| diff delete text / delete tint over panel | 7.53 | 5.88 |

Tinted pairs composite the `rgba()` tint over the panel colour before measuring,
which is what the browser actually paints. Badges also appear on raised rows,
so the same pairs are held to 4.5:1 over `--surface-raised` (dark 4.71–6.04,
light 4.70–4.76). White-on-CTA is intentionally right at 4.70 — enough headroom
for AA without drifting from Apple's `#0071e3`.

### Status graphics (3:1 minimum)

Dots, bars, IPAM cells, topology nodes and legend swatches carry meaning, so
they must clear 3:1 against every surface they sit on. The vivid HIG accents
are too light on white, so the light theme uses the deeper AA derivatives for
graphics as well — the hue is unchanged, only the value drops.

| Pair | Dark | Light |
| --- | ---: | ---: |
| up graphic / panel | 8.77 | 6.42 |
| warning graphic / panel | 8.63 | 6.37 |
| critical graphic / panel | 5.20 | 6.90 |
| info graphic / panel | 10.30 | 6.51 |
| neutral graphic / panel | 5.44 | 6.66 |
| up graphic / raised | 7.37 | 5.26 |
| warning graphic / raised | 7.25 | 5.21 |
| critical graphic / raised | 4.38 | 5.65 |
| info graphic / raised | 8.66 | 5.33 |
| neutral graphic / raised | 4.57 | 5.46 |

Graphic tokens are also checked against the canvas (dark 5.81–11.50, light
5.85–6.34). Vivid HIG accents remain available as `--apple-*` palette entries
and as tint sources; they are not used as light-theme foreground graphics.

## Mapping decisions

- **Canvas.** Dark `#0a0a0b` is one step deeper than apple.com's `#18181a`
  chrome so panels (`#18181a`) separate from the page without leaning on
  borders. Light `#f5f5f7` is apple.com's page background.
- **Panels and raised surfaces.** Dark panel `#18181a`, raised `#272729`,
  border `#333336` — all taken directly from the apple.com frequency list.
  Light panel `#ffffff`, raised `#e8e8ed`, border `#d2d2d7`.
- **Text.** Dark primary `#f5f5f7`; light primary `#1d1d1f`. Secondary text uses
  `#a7a7ab` (dark) and `#5c5c5f` (light) so muted copy still clears 4.5:1 on
  raised surfaces.
- **Interaction.** CTA fill stays Apple blue `#0071e3` in both themes; hover
  darkens to `#006edb` (white text stays above AA). Links use `#2997ff` on dark
  and `#0066cc` on light, matching Apple's own theme split.
- **Status.** Dark theme graphics use the vivid HIG accent; light theme graphics
  use the deeper AA derivative so dots, bars and topology nodes still clear 3:1
  on white. Small text always uses the AA variant in both themes. This is why
  `--status-up` and `--status-up-text` are separate tokens.

These are observations of a public website plus public HIG values, not Apple
brand assets. OpenLMS uses them as a neutral, well-tested palette; it is not
affiliated with Apple.
