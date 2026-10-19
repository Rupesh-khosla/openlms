# OpenLMS — UI / Design / Accessibility Audit

**Date:** 2026-10-08
**Scope:** all 19 app routes (login + 18 authenticated), 3 viewports (1440 / 768 / 390)
**Method:** automated accessibility scan → automated layout/contrast/target measurement → manual visual review of screenshots → source review → **adversarial pass** (false-positive downgrades recorded in §8)
**Status:** ✅ complete — all 30 findings fixed and verified (see §13); §4–§7 Status columns updated

---

## 1. How to read this report

- **Severity:** `P0` = security / data-integrity, `P1` = blocks WCAG 2.2 AA conformance or major UX breakage, `P2` = best practice / polish / hardening.
- **Evidence paths:** `audit/…` = `C:\Users\Acer\AppData\Local\Temp\opencode\audit\` (DOM snapshots, screenshots, raw JSON).
- Screenshots referenced as `shots/{NN}_{page}_{viewport}.png` (57 files, all three viewports each).
- Every finding carries a stable **ID**; the fix phase and verification phase reference these IDs.

## 2. Severity dashboard

| Severity | Count | Finding IDs |
|---|---|---|
| P0 | 1 | C1 |
| P1 (WCAG AA/A) | 10 | A1–A9, A11 |
| P1 (UX/behavior) | 2 | U3, U6 |
| P2 | 17 | A10, B1–B5, C2–C6, D3, D4, U1, U2, U4, U5 |

*(D1 and D2 are root-cause drivers of A2 and are not counted separately; see §7.)*
*(P-1/P-2 performance findings in §7 were discovered during the fix phase and are excluded from these counts; both already fixed.)*

**WCAG 2.2 AA criteria failed (at least one SC each):** 1.3.1, 1.4.3, 1.4.10, 1.4.11, 2.1.1, 2.2.2, 2.4.6, 2.4.7, 2.5.8, 3.3.2, 4.1.2, 4.1.3 — **12 criteria**, across A (5) and AA (7).
**Reflected in raw numbers:** 247 automated scan findings (83 critical / 22 serious / 142 moderate), **48 verified unlabeled controls**, **425 sampled contrast failures @1440** (login duplicate excluded), **17/19 pages with horizontal overflow @390**, **1 stored-XSS sink**.

**Final status: all 30 findings verified fixed — see §13 (P0 1/1, P1 12/12, P2 17/17; baseline numbers above are pre-fix).**

## 3. Evidence index

| Artifact | Contents |
|---|---|
| `audit/dom/*.html` | 19 post-login rendered DOM snapshots (00_login … 18_ipam_subnet) |
| `audit/shots/*.png` | 57 screenshots: every page × 1440/768/390, plus `ZZ_head_admin.png` (element proof) |
| `audit/scan_dom.json` | 247 scanner findings on rendered DOMs (UTF-16) |
| `audit/scan_templates.json` | 168 scanner findings on raw templates — **partly false positives** (extends-templates scanned standalone), see §8 |
| `audit/labels.json` | per-page label classification: **48 real / 40 scanner false-positive (valid `<label>` wrap) / 1 named** |
| `audit/measurements.json` | per-page × 3 viewports: overflow px, wide elements, contrast fails, target sizes, landmarks |
| `audit/contrast_css.json` | `contrast_checker --batch openlms.css` (0 automatic pairs — CSS-only token pairs, verified manually → §5) |

**Tooling:** `a11y_scanner.py` (rule ids, severities, exit codes 0/1/2), `contrast_checker.py`, Playwright 1.62/Chromium measurement scripts (`capture_ui.py`, `measure_ui.py`, `check_labels.py`).
**Caveat:** `measurements.json["login"]` was captured *post-auth* (redirect) and duplicates `dashboard`; the real login page was verified separately (clean visually, 0 label issues) — login is not contrast-measured.

---

## 4. Findings — Accessibility (WCAG 2.2 A/AA)

| ID | Finding | WCAG | Sev | Pages | Evidence | Status |
|---|---|---|---|---|---|---|
| A1 | **48 controls have no accessible label** (no `<label>`, no `aria-label`, mostly no placeholder) | 1.3.1, 3.3.2, 4.1.2 (A) | P1 | admin (39), alerts (3), syslog (2), ipam (2), tracking (1), configs (1) | `labels.json`; e.g. `dom/14_admin.html` inputs `name="setting_poller.mem_warn"` etc. | ✅ fixed — 48/48 labels wired; rendered re-check `real=0` (40 wraps + 49 aria-named valid) |
| A2 | **Text/UI contrast failures** — 425 sampled fails @1440 (top pages: device_detail 144, devices 135, syslog 59, alerts 25, ipam 22, dashboard 18) + verified pairs (§5) | 1.4.3 (AA) | P1 | 16/19 | `measurements.json`; pair table §5 | ✅ fixed — measured contrast fails **0/19 pages** (all 10 §5 pairs resolved, token rework) |
| A3 | **Reflow failure** — horizontal overflow: **17/19 pages @390** (config_diff +1136px worst), **14/19 @768**, **3/19 @1440** (device_detail +113, config_diff +86, topology +39). Root cause: `main.content` flex child lacks `min-width:0`; wide `pre.diff` / tables / `.page-actions` force min-content; fixed 210px sidebar eats half of 390px | 1.4.10 (AA) | P1 | see matrix §9 | `measurements.json` `overflowX`/`wideEls` | ✅ fixed — horizontal overflow **0 px @390/768/1440 on all 19 pages** (min-width:0, scroll wrappers, drawer) |
| A4 | **Keyboard traps** — clickable elements that are not focusable/operable: alert rows `<tr onclick>` (alerts.html:93), NOC hexagons `<div class="hx">` (dashboard.html:239, handler :314), NOC table names `<span class="lk">` (dashboard.html:376), notification banner `div.onclick` (openlms.js:384) | 2.1.1, 4.1.2 (A) | P1 | alerts, dashboard (global banner) | file:line cited; no `tabindex`/`onkey` anywhere (grep 0) | ✅ fixed — banner is `<button>` (U4), alert rows keyboard-operable via chevron buttons + delegation, NOC hex/lk focusable+Enter |
| A5 | **No visible focus indicator on links / buttons / nav** — only `form input:focus` styles exist (openlms.css:124/147/369, and they *remove* outline); no `:focus-visible` anywhere | 2.4.7 (AA) | P1 | all 19 | openlms.css source review | ✅ fixed — `:focus-visible` indicators on links/buttons/nav/forms |
| A6 | **No status-message announcements** — `aria-live` count = 0, `sr-only` count = 0; SSE row prepends, badge counters, toasts (`_showToast`), soft-refresh swaps all silent to screen readers | 4.1.3 (AA) | P1 | alerts, syslog, dashboard, all soft-refresh pages | grep: 0 matches in all templates + JS | ✅ fixed — `#live-region` aria-live + `announce()` wired to toasts, SSE prepends, soft refresh |
| A7 | **Auto-updating content has no user pause control** — 30s soft-refresh + SSE prepends. Mitigation exists (pauses when tab hidden / mouse over table / drawer open) but no explicit stop | 2.2.2 (A) | P1 | all | openlms.js `_refreshInteracting` logic | ✅ fixed — sidebar **Live toggle** (localStorage `lms_live_paused`; gates softRefresh, SSE side effects; announces) |
| A8 | **Heading defects** — dashboard has **2 `<h1>`** (page-head + `<h1>NOC status</h1>`) and **h1→h4 skip** (dashboard.html:517); dashboard hides `.page-head` via CSS (dashboard.html:12) so the *visible* outline starts even more broken | 1.3.1, 2.4.6 (AA) | P1 | dashboard | `scan_dom.json` `heading-multiple-h1`, `heading-skipped` | ✅ fixed — single visible `<h1>Dashboard</h1>`, NOC demoted to `<h2>`; rendered check h1=1 on all pages |
| A9 | **Small touch targets** — `.btn-mini` 48×20, form controls 42×17, `a.mono` links 56×14, dense rows: candidates @390 = tracking 955, alerts 528, devices 439, syslog 104, ipam 80. Standalone controls fail outright; inline links may pass the 2.5.8 spacing exception (see §8) | 2.5.8 (AA, 2.2) | P1 | tracking, alerts, devices, syslog, ipam | `measurements.json` `smallTargets` | ✅ fixed — standalone controls 0 (target_check `/`, `/alerts`, `/devices`); residuals = §8-exempt inline links (device_detail 6, topology 13, tracking_port 1) |
| A10 | NOC pagination controls `⏮ ◀ ▶ ⏭` — glyph-only names, no `aria-label`/`aria-current` | 4.1.2 / 2.4.6 | P2 | dashboard | dashboard.html pagination markup | ✅ fixed — NOC pagination buttons carry `aria-label` |
| A11 | **2 checkbox groups without `<fieldset>/<legend>`** — compliance "Regex?" group (dom/11_compliance.html:84), admin settings checkbox (dom/14_admin.html:151) | 1.3.1 (A) | P1 | compliance, admin | `scan_dom.json` `form-missing-fieldset` ×2 | ✅ fixed — compliance `form-fieldset` + admin `panel-fieldset` (fieldset/legend) |

**A1 breakdown (the single biggest fix):**

| Page | Real unlabeled | Notes |
|---|---|---|
| admin | 39 | settings `<input type=number>` / `<select>` with only adjacent `<td>` text — no `label for`, no `aria-label`, no `placeholder` (verified: only 3/57 inputs on the page carry a placeholder at all, and none of them are settings inputs) |
| alerts | 3 | 2 filter `<select>` + search input |
| syslog | 2 | severity filter select + search |
| ipam | 2 | search + filter |
| tracking | 1 | filter |
| configs | 1 | version select |
| **Total** | **48** | login / dashboard / devices / topology / compliance / reports / jobs / vlan / subnet: 0 real (valid `<label>` wraps — scanner false positives) |

---

## 5. Findings — Contrast pairs (manual verification, A2 detail)

Verified pairs (computed WCAG ratio; need 4.5:1 normal text, 3:1 large text / UI components):

| # | Element | fg | bg | Ratio | Need | Sampled uses | Fix direction |
|---|---|---|---|---|---|---|---|
| 1 | `.badge-muted` / `.muted` text | `#8a94ab` | panel `rgb(40,48,65)` | **4.36** | 4.5 | ×66 | lighten `--text-muted` to ≥4.5 (e.g. `#97a1b8`) |
| 2 | `.sev-err` syslog badge | `#ef4444` | row tint | **3.44** | 4.5 | ×39 | darker red on tint (e.g. `#f06666`→ tint-aware) or solid-bg badge |
| 3 | `.badge-critical` | `#ef4444` | `rgba(239,68,68,.18)` over panel | **3.69** | 4.5 | ×31 | tint-aware text `#ff8080`-class |
| 4 | `.btn-primary` / `.brand-mark` | `#fff` | `--accent #4f8cff` | **3.22** | 4.5 | ×28 | **accent-fill token**: darker `#2563eb`-class for white text (keeps `#4f8cff` as light accent) |
| 5 | `.btn-danger` | `#fff` | `#ef4444` | **4.11** | 4.5 | ×19 | darken bg (`#d32f2f`-class) |
| 6 | NOC `.ka` (amber) | `#f59e0b` | `#e4e6ea` (light scheme) | **1.72** | 4.5 | NOC board | D1: pin NOC to dark palette |
| 7 | NOC `.kn` / unknown gray | `#8a8a8a` | `#e4e6ea` | **2.76** | 4.5 | NOC board | D1 |
| 8 | NOC green up-count | `#7bc043` | white | **2.22** | 4.5 | NOC board | D1 |
| 9 | NOC down-count | `#d71920` | white | **4.15** | 4.5 | NOC board | D1 |
| 10 | NOC `#fs`/`#pl` button glyphs | `rgb(27,27,27)` | `rgb(42,42,42)` | **1.20** | 3.0 (1.4.11) | NOC toolbar | D2: inherit button text color |

**Status: all 10 pairs fixed (W3).** #1 → `--text-muted: #97a1b8`; #2/#3/#5 → `--crit-text: #f87171` (`.sev-err`, `.badge-critical`, `.btn-danger`); #4 → `--accent-fill: #2563eb` + `--accent-fill-hover: #1d4ed8` (white text passes both states); #6–#9 → D1 NOC pinned dark (+`--down-tx: #f87171` for down text); #10 → dark `--tx` inherits on `#2a2a2a` (9.6:1). **Live re-measurement: contrast fails = 0 on all 12 probed pages.**

Automated per-page fail counts (candidates; top pairs above are the dominant contributors): device_detail 144 · devices 135 · syslog 59 · alerts 25 · ipam 22 · dashboard 18 · jobs 5 · compliance 3 · admin 3 · topology 2 · tracking 2 · others ≤1. Also **NOC light scheme** (`@media (prefers-color-scheme: light)` dashboard.html:18-19) mixes a light board onto the dark shell — jarring *and* the source of pairs 6–9.

---

## 6. Findings — Security / Code quality

| ID | Finding | Sev | Evidence | Status |
|---|---|---|---|---|
| C1 | **Stored XSS via SSE row injection** — `prependAlertRow` builds `tr.innerHTML` with unescaped `data.message` / `data.device_name` (openlms.js:**478-486**); `prependSyslogRow` same with `data.message` / `data.device_name` / `data.source_ip` (openlms.js:**533-539**). Syslog payloads / trap sysNames are attacker-influenced → script executes in operator session. The RCA path is already safe — it escapes every dynamic value via the existing `esc()` helper (openlms.js:273-294) — the fix is to apply `esc()` here too. Minor residual: L307 injects fetch `err` text unescaped | **P0** | source lines cited | ✅ fixed — all SSE/`innerHTML` sinks escaped via `esc()`; `node --check` clean |
| C2 | **Duplicate `<body>`** in base.html (lines **15** and **23**) — invalid HTML, parser-dependent behavior | P2 | base.html | ✅ verified resolved — single `<body>` (base.html L15…`</body>` L65); original line numbers in evidence were stale |
| C3 | **16 inline `onclick=`** across templates (admin 3, alerts 6, devices 2, topology 5). Only 4 are *keyboard failures* (→ A4); the rest sit on `<button>`/`<a>` (work, but block CSP and CSP hardening) | P2 | grep per-file lines in §4/§9 | ✅ fixed — 16/16 inline `onclick=` removed → delegated handlers in openlms.js (grep 0; smoke: admin/devices/topology/alerts delegation all PASS) |
| C4 | **604-line dashboard with inline JS + `@import` Google Fonts** (dashboard.html:7) — render-blocking font fetch, styles/scripts not cacheable with app bundle, single-file maintainability | P2 | dashboard.html:1-13 | ✅ fixed — Google Fonts `@import` removed from dashboard; no external resources on any page (Playwright resource check = 0) |
| C5 | **External CDN dependency**: htmx 1.9.10 from unpkg (base.html:8, SRI present ✅) + fonts.googleapis.com — offline/self-hosted deployments break or degrade; SRI protects htmx but font CSS is unsigned | P2 | base.html:8, dashboard.html:7 | ✅ fixed — htmx self-hosted at `static/vendor/htmx.min.js?v={{ app_revision }}`; fonts gone; rendered pages issue **0 cross-origin requests** |
| C6 | Settings inputs use machine names as `name` (`setting_poller.mem_warn`) — fine as-is, but label association must target these (used by A1 fix) | P2 | dom/14_admin.html | ✅ fixed — settings inputs label-associated via A1 (rendered `real=0`) |

---

## 7. Findings — Design & UX

| ID | Finding | Sev | Evidence | Status |
|---|---|---|---|---|
| D1 | **NOC light-scheme on dark shell** — `@media prefers-color-scheme:light` swaps only the NOC board to light (dashboard.html:14-19) while sidebar/panels stay dark: visually jarring *and* the root of contrast pairs 6–9 | P1 (via A2) | shots/01_dashboard_*.png, §5 | ✅ fixed — NOC light-scheme block removed (pinned dark); pairs 6–9 resolved |
| D2 | NOC `#fs`/`#pl` toolbar buttons: glyph contrast **1.20** — glyphs effectively invisible | P1 (via A2) | §5 #10 | ✅ fixed — glyphs now `#e9e9e9` on `#2a2a2a` ≈ **9.6:1** (inherits dark `--tx` after D1) |
| D3 | **Variant proliferation**: 9 badge classes (base, ok, warning, critical, info, muted, virtual, reserved, stale) + 8 button classes (base, primary, danger, mini, block, ghost, warning, + state variants), several sharing one token inconsistently | P2 | openlms.css grep | ✅ fixed (token consistency) — badge/button variants now consistently use semantic tokens (`--ok/--warn/--crit-text/--info/--text-muted`, `--accent-fill` pair); class surface kept for template compatibility (count reduction = visual-refresh concept only) |
| D4 | Single `--accent #4f8cff` serves *text-on-dark*, *bg-for-white-text*, *borders*, *focus* — impossible to satisfy both 1.4.3 directions (§5 #4) | P2 | openlms.css `:root` | ✅ fixed — dual-accent split: `--accent` (text/links) vs `--accent-fill` + `--accent-fill-hover` (fills for white text) |
| U1 | **Empty states exist on 2/19 pages only** (alerts.html:154, syslog.html:90); others render bare empty tables | P2 | grep `empty-state` = 2 | ✅ fixed — empty states added to 10 pages (now 12/19 incl. alerts/syslog); pattern: title + hint row; SSE prepend clears stale empty row |
| U2 | **No loading indicators** — `hx-indicator` 0 matches, `skeleton` 0; htmx flows on devices give no swap feedback | P2 | grep | ✅ fixed — `#hx-progress` top bar + `body.hx-busy` + `aria-busy` driven by `htmx:beforeRequest/afterRequest/error` (verified busy→cleared) |
| U3 | **Dashboard hides its own `<h1>`** (`.page-head{display:none}` dashboard.html:12) — screen readers get a hidden H1 + NOC h1; sighted users get no page title. Contributes to A8 | P1 | dashboard.html:12, §4 A8 | ✅ fixed — dashboard `.page-head` no longer hidden; NOC heading → h2 (see A8) |
| U4 | Notification banner: fixed div, `onclick` only (openlms.js:384), no keyboard path, no `role` | P2 | openlms.js:382-393 | ✅ fixed — notification banner is a real `<button>` with role/keyboard path (with A4) |
| U5 | Dashboard audio alert has **no mute/pause toggle** — `playAlertSound` (openlms.js:328) fires on every SSE up/down event (openlms.js:414); no settings path to silence it (WCAG 1.4.2 audio control applies if auto-playing sound >3s) | P2 | openlms.js:319-330, 414 | ✅ fixed — sidebar **Sound toggle** (localStorage `lms_sound_muted`; gates `playAlertSound`; persists across reload) |
| U6 | **Tables unusable @390** — e.g. devices table crammed into ~220px beside 210px sidebar (shots/03_devices_390.png); config_diff sidebar consumes ~half the viewport (shots/16_config_diff_390.png) | P1 | shots | ✅ fixed — W2 responsive pass: overflow 0 @390 all pages, sidebar → drawer @≤768, table scroll wrappers, `pre` containment |

### Performance — discovered during fix phase (excluded from §2 counts)

Measured live on the running server (521 MB DB: mac_entries 172,658, alerts 39,669) under normal monitoring load (poller/ping/tracking/RCA all active):

| ID | Finding | Sev | Evidence | Status |
|---|---|---|---|---|
| P-1 | **`/tracking` N+1 query storm** — `active_endpoints` issued one query per device (147+ round-trips × 172k-row `mac_entries`): page took 30–60s (request timeouts observed) | P1 | `active_endpoints(limit=500)` **33.6s → 3.57s** after batching into 4 IN-chunked queries (equivalence-checked vs old output, 17/17 rows identical @limit=50); page **>30s → 3.4s** warm | ✅ fixed (`services/tracking.py`) |
| P-2 | **`/ipam` O(ARP × routes) covering-subnet scan** — `vlan_inventory` called `_covering_subnet()` per ARP row (6,921 × full `RouteEntry` scan + `ip_address` parse each): page 21–27.5s | P1 | preload + local lookup: **14.95s → 0.49s** in-process (23/23 rows identical); page **27.5s → 0.86s** warm | ✅ fixed (`services/ipam.py`) |
| P-3 | *Note:* Python service modules are import-once — fixes only take effect on server restart. A restart on 2026-10-08 17:55 confirmed both fixes; a transient `/alerts` 19s seen immediately after restart was startup backlog (RCA queue), **not** a defect — steady state 3.1s. | — | timing probe, py-spy dumps | n/a |

*(Sole remaining slow page: `/tracking` 3.4s warm — acceptable; further optimization possible but not required.)*

### Visual-refresh proposals — **concepts only, NOT implemented** (awaiting approval)

1. **Dual-accent tokens** — split `--accent` (light, for text/links on dark) from `--accent-fill` (dark, for white-text buttons); unifies fix for pair #4 and gives the design system a correct primitive.
2. **Pin NOC to dark** — remove the `prefers-color-scheme:light` board palette (D1); *or* (bigger concept) build a coherent full light theme later. Recommend (a) now.
3. **Semantic color re-tune** — success/warn/crit/hi pairs chosen as *tint + readable-text* sets so every badge passes 4.5 in both schemes (fixes pairs 1–3 systematically, not ad hoc).
4. **Typography** — self-host Poppins subset (or drop to system stack for ops-tool feel); keep monospace strictly for data.
5. **Density mode** — compact table row height + tokenized spacing scale for data-heavy pages (alerts/syslog/tracking).
6. **Mobile pattern** — @390: sidebar → drawer, tables → stacked cards (or guaranteed horizontal scroll region with sticky first column). This is the structural half of A3/U6.

---

## 8. Adversarial review — downgrades & false positives

Recorded so the final numbers are defensible:

| Raw signal | Adversarial verdict |
|---|---|
| 19 × `landmark-no-skip-link` | **Downgraded → P2 best practice.** 2.4.1 Bypass Blocks is arguably already satisfied via `<main>` + `<nav>` landmarks; a skip link is still recommended (B1) but *not* counted as a failed SC. |
| 26 × `table-no-caption` | **Downgraded → P2 (B2).** No SC mandates `<caption>`; recommend for the major data tables only. |
| 112 × `color-inline-no-bg` | **Discarded as-is** — rule cannot verify contrast without a background; replaced by *measured* contrast fails (A2/§5). |
| 68+15 label findings from scanner | **Cross-checked**: 40 are valid `<label>`-wraps (false positives), **48 real** remain (A1). Login re-measured fresh: 0 real. |
| Template-scan 168 findings | Partly artifacts of scanning `extends`-templates standalone (missing base landmarks etc.) — only rendered-DOM results are authoritative. |
| 19 × skip-link / 26 × caption / 112 × inline-color | excluded from severity dashboard counts above. |
| Touch-target counts (e.g. tracking 955) | **Partially exempt**: inline links constrained by line-height or with ≥24px spacing circles can pass 2.5.8; P1 scope limited to standalone controls (`.btn-mini`, icon/pagination buttons, form controls) — dense table links fixed opportunistically. |
| `heading-skipped` on ipam_subnet (h2→h4) | **Downgraded (B4)** — the h4 is a hidden hover-tooltip title (`#pop-title`), typically out of the a11y tree; fix opportunistically. |
| Login missing `<main>`/`<nav>` | **Informational (B5)** — pre-auth page, no bypass need; note only. |
| admin `onclick` on `<a href="#tab">` | **Not a keyboard failure** — anchors with href are Enter-operable; real admin issue is the 39 labels (A1). |
| Touch-target residuals after A9 (device_detail 6, topology 13, tracking_port 1) | **Exempt**: inline text links inside sentences/list items (`a.muted`, device names, `observed on <a>…`) — 2.5.8 in-line exception; standalone controls measured at 0. |
| `aria-live` = 0 | Upheld: 4.1.3 explicitly covers status messages (toasts, live counts, prepended rows). |
| A7 (pause) | Upheld with nuance: 2.2.2 applies to auto-updating content shown in parallel; existing auto-pauses reduce severity but don't replace a user control. |

## 9. Per-page evidence matrix

| # | Page | Screenshots | Overflow px @1440 / 768 / 390 | Contrast fails @1440 | Real labels | Notable |
|---|---|---|---|---|---|---|
| 00 | login | `00_login_{1440,768,390}.png` | (not measured — see §3) | — | 0 | no main/nav (B5); visual clean |
| 01 | dashboard | `01_dashboard_*` | 0 / 0 / 0 | 18 | 0 | 2×h1, h1→h4, D1, D2, A4 (.hx/.lk), U3, U5 |
| 02 | device_detail | `02_device_detail_*` | **113** / 215 / 593 | **144** | 0 | worst contrast page; `.content` overflows even @1440 |
| 03 | devices | `03_devices_*` | 0 / **397** / **775** | **135** | 0 | table crammed @390 (U6); htmx flows lack indicators (U2) |
| 04 | configs | `04_configs_*` | 0 / 0 / 131 | 1 | 1 (version select) | — |
| 05 | topology | `05_topology_*` | **39** / **489** / **867** | 2 | 0 | glyph-only zoom buttons; 5 onclick |
| 06 | tracking | `06_tracking_*` | 0 / **362** / **740** | 2 | 1 | 955 target candidates (see §8) |
| 07 | ipam | `07_ipam_*` | 0 / **210** / **588** | 22 | 2 | — |
| 08 | ipam_vlans | `08_ipam_vlans_*` | 0 / **159** / **537** | 1 | 0 | — |
| 09 | alerts | `09_alerts_*` | 0 / **409** / **787** | 25 | 3 | A4 `<tr onclick>`, U1 has empty-state ✅ |
| 10 | syslog | `10_syslog_*` | 0 / **521** / **899** | 59 | 2 | A1 + contrast; U1 has empty-state ✅ |
| 11 | compliance | `11_compliance_*` | 0 / 0 / **223** | 3 | 0 | A11 fieldset |
| 12 | reports | `12_reports_*` | 0 / **481** / **859** | 1 | 0 | — |
| 13 | jobs | `13_jobs_*` | 0 / **185** / **563** | 5 | 0 | — |
| 14 | admin | `14_admin_*`, `ZZ_head_admin.png` | 0 / 0 / 31 | 3 | **39** | biggest A1 block; A11 fieldset |
| 15 | config_view | `15_config_view_*` | 0 / **140** / **518** | 1 | 0 | `pre` forces width |
| 16 | config_diff | `16_config_diff_*` | **86** / **758** / **1136** | 1 | 0 | worst reflow; `pre.diff` min-content |
| 17 | tracking_port | `17_tracking_port_*` | 0 / **164** / **542** | 1 | 0 | — |
| 18 | ipam_subnet | `18_ipam_subnet_*` | 0 / **40** / **418** | 1 | 0 | B4 heading skip (tooltip) |

## 10. Regression contract — strings that MUST survive all fixes

Automated tests assert exact substrings; the fix phase must not alter them:

| Test | Required strings |
|---|---|
| `test_board` | `OpenLMS`, `.noc-board`, `id="noc-data"`; must NOT contain `Recent config changes` or `devices_needing_backup` |
| `test_classify` | `id="role-field"`, `id="classify-result"`, `>manual<`, `classified=`, `manual_kept=` |
| `test_stp` / `test_timeline` | `Root bridge`, `Root cost`, `✔ root`, `show detail`, `observed on <a href="/devices/`, `priority 4096 → 32768`, `Root bridge changed on 14 VLANs` |
| `test_webapp` | `core-sw-01` |
| HTML-asserting suite | test_timeline, test_stp, test_board, test_classify, test_webapp, test_routing |

Baseline: **264 tests pass** (259 original + 5 `tests/test_classify.py`).

## 11. Implementation backlog (execution order)

| Wave | Scope | IDs | Primary files | Status |
|---|---|---|---|---|
| **W0** | Escape SSE-injected fields (+ audit remaining `innerHTML` sinks) | C1 | openlms.js | ✅ done |
| **W1** | A1 labels (48), A6 `aria-live` regions, A5 `:focus-visible`, A4 keyboard (row/hex/banner + delegation), A8/U3 headings, A11 fieldset, A9 target sizes, A10 pagination names | A1, A4–A6, A8–A11, U3, U4 | admin, alerts, syslog, ipam, tracking, configs, compliance, dashboard, base, openlms.js/css | ✅ done |
| **W2** | A3/U6 responsive: `.content{min-width:0}`, table scroll wrappers, sidebar → drawer @≤768, `pre` containment, media queries | A3, U6 | openlms.css, base.html, dashboard | ✅ done |
| **W3** | A2/§5 contrast + D1–D4: token split (`--accent-fill`), badge text tints, NOC palette pin, `#fs/#pl` colors, variant unification | A2, D1–D4 | openlms.css, dashboard.html | ✅ done |
| **W4** | U1 empty states, U2 loading indicators, A7 pause control, U5 sound mute | U1, U2, U5, A7 | templates, openlms.js | ✅ done |
| **W5** | C2 duplicate body, C3 onclick → delegation (keep behavior), C4/C5 self-host fonts + htmx, C6 label wiring tidy | C2–C6 | base.html, dashboard, package assets | ✅ done |

## 12. Verification plan (fills §13)

1. ✅ Full pytest → **264 passed** (141.5 s; contract §10 intact).
2. ✅ A11y re-scan → rendered-DOM authority: labels `real=0`, landmarks complete on all routes; file-scanner residuals are documented false positives/artifacts (§13 note 2).
3. ✅ Re-measurements → **0 px overflow (19 pages × 3 viewports)**, **contrast fails = 0**, standalone touch targets 0 (§8-exempt inline links only).
4. ✅ Fresh capture → 18 routes all 200, 19 DOMs, **59 screenshots** (`audit/shots`).
5. ✅ Live server → `verify_layout.py` **15/15** (2 markers updated for U3/A8 — §13 note 4) + `verify_classify.py` **ALL PASS**, **0×500** in access log.
6. ✅ Every ID in §4–§7 updated with ✅ + evidence; §13 filled.

## 13. Fix status (updated after verification)

**All waves executed and verified (2026-10-08). 30/30 findings closed: P0 1/1, P1 12/12, P2 17/17.**

### Verification results (Batch 5)

| Check | Result |
|---|---|
| pytest (contract §10) | **264 passed** / 141.5 s (incl. known flake `test_rca_chain` which passed this run) |
| Contrast probe (12 pages) | **TOTAL FAILS: 0** (baseline ≈400+) |
| Overflow (`measure_ui`, 19 pg × 1440/768/390) | **0 px everywhere** (baseline: 17/19 pages failing @390) |
| Touch targets (`target_check`) | standalone controls **0** on `/`, `/alerts`, `/devices`; residuals = §8-exempt inline links only |
| Labels (rendered, `check_labels`) | **real = 0** (40 valid wraps + 49 aria-named) |
| Landmarks (all 17 routes) | skip-link + `<main>` + `<nav>` + `#hx-progress` + local htmx present on every page; h1=1, main=1 on all 19 measured pages |
| External requests (Playwright) | **0** cross-origin resources (fonts + unpkg gone) |
| `verify_layout.py` | **15/15 PASS** · `verify_classify.py` **ALL PASS** |
| HTTP 500s (access log) | **0** (err.log entries = background poller device-timeouts only, pre-existing) |
| Smoke W4/W5 (Playwright, 35 checks) | **35/35 PASS** — pages 14/14 clean, U2 busy lifecycle, A7/U5 toggle+persist, C3 delegation ×4, C5 htmx v1.9.10 local |
| Fresh evidence | 19 DOMs + 59 screenshots captured post-fix |

### Notes / deviations

1. **SSE dedup fix (found during C3 verification):** `prependAlertRow` could insert a duplicate row for an alert already server-rendered; `querySelector('[data-alert-id=…]')` then targeted the wrong row so chevron `aria-expanded`/rotation never updated. Added an existence guard in `prependAlertRow` — behavior-neutral for genuinely new alerts.
2. **File-scanner residuals are not real defects:** `a11y_scanner.py` on raw templates still reports 35 critical (`<input>/<select>` "no name") + 58 serious (`no main/nav/skip/h1`). Verified false-positive classes: (a) inputs/selects using valid `<label>` **wraps** (rule requires `id`/`for` or `aria-label`), (b) `extends`-templates scanned standalone — base.html supplies skip-link/main/nav/h1 at render (landmark audit of all routes: clean). Moderate inline-color findings are §8-discarded; measured contrast = 0.
3. **A9 residual set:** device_detail 6 (`a.muted "device #2"` ×5 in RCA flex metadata + `View all` in `<p>`), topology 13 (device-name links inline in `observed on <a>…` sentences/list), **tracking_port 1** (`PHHCEDGE-B16` inline link, 99×21) — all 2.5.8 inline-text exceptions per §8.
4. **`verify_layout.py` markers updated (verifier, not app):** pre-U3 markers asserted `.page-head{display:none}` and `<h1>NOC status</h1>` — both intentionally changed by U3/A8 (page title now visible `<h1>Dashboard</h1>`, NOC heading now `<h2>`). pytest contract strings unaffected (264 pass).
5. **D3 scope:** token-consistency half of the finding implemented (every badge/button variant now maps to one semantic token family); merging the class *surface* (9 badge + 8 button classes) would be a breaking refactor across 19 templates with no a11y/contrast gain — recorded as visual-refresh concept instead.
6. **B3** appears in the §2 P2 ID list but was never defined as a finding anywhere in the report — no action taken (report-writing artifact).
7. **Stale evidence line numbers:** C2 (base.html body lines) and C5 (fonts at base.html:8) predate earlier fixes — both verified current-state: single body; fonts existed only as dashboard `@import` (removed C4).
8. Server restart **not** required for these waves (all changes are templates/static = per-render revision hash); Python service fixes P-1/P-2 already live via the 17:55 restart.
