/* OpenLMS client helpers */
(function () {
  "use strict";

  // Confirm destructive actions
  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (form.matches('form[action$="/delete"], form[action*="/rules/"][action$="/delete"]')) {
      if (!window.confirm("Delete this item?")) e.preventDefault();
    }
  });

  // Relative time rendering for data-reltime spans
  function reltime(iso) {
    if (!iso) return '';
    // Append 'Z' if naive ISO (no timezone suffix) so Date parses as UTC
    var ts = iso + (iso.indexOf('Z') === -1 && iso.indexOf('+') === -1 && iso.lastIndexOf('-') <= 10 ? 'Z' : '');
    var then = new Date(ts).getTime();
    if (isNaN(then)) return iso;
    var s = Math.round((Date.now() - then) / 1000);
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    if (s < 86400) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + "d ago";
  }
  function applyReltime() {
    document.querySelectorAll("[data-reltime]").forEach(function (el) {
      el.textContent = reltime(el.getAttribute("data-reltime"));
    });
  }
  applyReltime();

  // HTML/attribute escaper for values injected via innerHTML (SSE rows, RCA)
  var esc = function (s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  };

  // Announce status messages to screen readers (WCAG 4.1.3)
  function announce(msg) {
    var region = document.getElementById("live-region");
    if (!region) return;
    window.setTimeout(function () { region.textContent = msg; }, 50);
  }

  // W2: mobile navigation drawer (sidebar off-canvas @<=768px)
  var _navToggle = document.querySelector(".nav-toggle");
  function _setNav(open) {
    document.body.classList.toggle("nav-open", open);
    if (!_navToggle) return;
    _navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    _navToggle.setAttribute("aria-label", open ? "Close main menu" : "Open main menu");
  }
  if (_navToggle) {
    _navToggle.addEventListener("click", function () {
      _setNav(!document.body.classList.contains("nav-open"));
    });
    document.addEventListener("click", function (e) {
      if (!document.body.classList.contains("nav-open")) return;
      if (e.target.closest("#app-sidebar, .nav-toggle")) return;
      _setNav(false);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key !== "Escape") return;
      if (!document.body.classList.contains("nav-open")) return;
      _setNav(false);
      _navToggle.focus();
    });
  }

  // Collapsible rail tooltips: hide redundant native tooltips while the rail
  // is expanded (labels are visible); restore them in the collapsed state.
  // Delegated on document so it survives htmx sidebar outerHTML swaps.
  (function () {
    var SEL = "#app-sidebar nav a, #app-sidebar .account-btn";
    function setTips(show) {
      document.querySelectorAll(SEL).forEach(function (el) {
        if (show) {
          if (el.getAttribute("data-tip")) {
            el.setAttribute("title", el.getAttribute("data-tip"));
            el.removeAttribute("data-tip");
          }
        } else {
          var t = el.getAttribute("title");
          if (t) {
            el.setAttribute("data-tip", t);
            el.removeAttribute("title");
          }
        }
      });
    }
    document.addEventListener("mouseover", function (e) {
      if (!e.target || !e.target.closest) return;
      var toSide = e.target.closest("#app-sidebar");
      var fromSide = e.relatedTarget && e.relatedTarget.closest &&
        e.relatedTarget.closest("#app-sidebar");
      if (toSide && !fromSide) setTips(false);
      else if (!toSide && fromSide) setTips(true);
    });
  })();


  // RCA refresh handler
  document.addEventListener("click", function (e) {
    var btn = e.target.closest(".rca-refresh-btn");
    if (!btn) return;
    var alertId = btn.getAttribute("data-alert-id");
    if (!alertId) return;
    
    var contentDiv = document.getElementById("rca-content-" + alertId);
    var btnText = btn.textContent;
    
    // Show loading state
    btn.disabled = true;
    btn.textContent = "Refreshing...";
    
    fetch("/api/alerts/" + alertId + "/rca/refresh", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || ""
      },
      credentials: 'include',
    })
    .then(function (resp) { return resp.json(); })
    .then(function (data) {
      // Reload the content div
      var url = "/api/alerts/" + alertId + "/rca";
      return fetch(url).then(function (r) { return r.json(); });
    })
    .then(function (data) {
      var container = document.getElementById("rca-content-" + alertId);
      if (!container) return;
      
      if (data.finding_status === "complete" && data.finding) {
        var f = data.finding;
        var html = '<div class="rca-finding">';
        html += '<div class="rca-meta">';
        var conf = f.confidence >= 0.8 ? 'ok' : (f.confidence >= 0.5 ? 'warning' : 'critical');
        html += '<span class="badge badge-' + conf + '">' + esc(f.root_cause) + '</span>';
        html += '<span class="badge badge-muted">' + Math.round(f.confidence * 100) + '% confidence</span>';
        if (f.details && f.details.verdict) {
          var vc = f.details.verdict === "confirmed" ? "ok"
            : (f.details.verdict === "probable" || f.details.verdict === "possible" ? "warning" : "critical");
          html += '<span class="badge badge-' + vc + '">' + esc(f.details.verdict) + '</span>';
        }
        if (f.details && f.details.confidence_label) {
          html += '<span class="badge badge-muted">' + esc(f.details.confidence_label) + ' confidence</span>';
        }
        html += '</div>';
        
        if (f.summary) {
          html += '<div class="summary">' + esc(f.summary) + '</div>';
        }

        if (f.conclusion) {
          html += '<div class="rca-conclusion"><div class="rca-title">Operational conclusion</div>';
          function cRow(label, val) {
            if (!val) return '';
            return '<div class="rca-crow"><span class="rca-label">' + label + '</span>'
              + '<span class="rca-val">' + esc(val) + '</span></div>';
          }
          html += cRow('Problem', f.conclusion.problem);
          html += cRow('When', f.conclusion.when);
          html += cRow('Impact', f.conclusion.impact);
          html += cRow('Why', f.conclusion.why);
          html += cRow('Solution', f.conclusion.solution);
          html += cRow('How', f.conclusion.how);
          if (f.conclusion.confidence_basis && f.conclusion.confidence_basis.length) {
            html += '<div class="rca-basis">Basis: ' + esc(f.conclusion.confidence_basis.join(' · ')) + '</div>';
          }
          html += '</div>';
        }
        
        if (f.details && f.details.llm_summary) {
          html += '<div class="rca-llm">' + esc(f.details.llm_summary) + ' <span class="muted small">(LLM)</span></div>';
        }
        
        if (f.details) {
          var evBits = [];
          if (f.details.engine) {
            evBits.push('<span class="badge badge-muted" title="' + esc(f.details.engine) + '">engine ' + esc(String(f.details.engine).split("-")[0]) + '</span>');
          }
          if (typeof f.details.evidence_quality === "number") {
            var eq = Math.round(f.details.evidence_quality * 100);
            var eqCls = eq >= 70 ? "ok" : (eq >= 40 ? "warning" : "critical");
            evBits.push('<span class="badge badge-' + eqCls + '">evidence ' + eq + '%</span>');
          }
          if (f.details.correlation && f.details.correlation.temporal && f.details.correlation.temporal.is_storm) {
            evBits.push('<span class="badge badge-warning">alert storm</span>');
          }
          if (f.details.blast_radius && f.details.blast_radius.length) {
            evBits.push('<span class="badge badge-critical">blast ' + f.details.blast_radius.length + '</span>');
          }
          if (f.details.reboot_suspected) evBits.push('<span class="badge badge-warning">reboot suspected</span>');
          if (f.details.llm_enhanced) {
            var prov = f.details.llm_provider || "llm";
            evBits.push('<span class="badge badge-muted">' + (prov === "deterministic" ? "evidence narrative" : "LLM: " + esc(prov)) + '</span>');
          }
          if (evBits.length) {
            html += '<div class="rca-meta">' + evBits.join("") + '</div>';
          }

          if (f.details.proof && f.details.proof.length) {
            html += '<details class="rca-details" open><summary>Proof (' + f.details.proof.length + ')</summary><ul class="rca-list">';
            f.details.proof.forEach(function (p) {
              html += '<li><span class="badge badge-muted">' + esc(p.source || "evidence") + '</span> ' + esc(p.claim || "") + '</li>';
            });
            html += '</ul></details>';
          }

          if (f.details.causal_chain && f.details.causal_chain.links && f.details.causal_chain.links.length) {
            var cc = f.details.causal_chain;
            var evById = {};
            (cc.events || []).forEach(function (e) { evById[e.id] = e.description; });
            html += '<details class="rca-details"' + (cc.verified ? ' open' : '')
              + '><summary>Causal chain (' + cc.links.length + ' link' + (cc.links.length === 1 ? '' : 's')
              + (cc.verified ? ', verified' : '') + ')</summary>';
            if (cc.summary) html += '<div class="muted small">' + esc(cc.summary) + '</div>';
            cc.links.forEach(function (l) {
              var failed = (l.checks || []).filter(function (c) { return c.ok === false; });
              var lc = l.verified ? 'ok' : (failed.length ? 'critical' : 'muted');
              html += '<div class="rca-hyp-item"><span class="badge badge-' + lc + '">'
                + (l.verified ? 'ok' : (failed.length ? 'fail' : '?')) + '</span><span>'
                + esc(evById[l.cause] || l.cause) + ' &rarr; ' + esc(evById[l.effect] || l.effect);
              if (failed.length) {
                html += ' <span class="muted small">(' + esc(failed.map(function (c) { return c.check; }).join(', ')) + ' failed)</span>';
              }
              html += '</span></div>';
            });
            if (cc.notes && cc.notes.length) {
              html += '<ul class="rca-list">';
              cc.notes.forEach(function (n) { html += '<li>' + esc(n) + '</li>'; });
              html += '</ul>';
            }
            html += '</details>';
          }

          if (f.details.precedents && f.details.precedents.length) {
            html += '<details class="rca-details" open><summary>Matched incidents (' + f.details.precedents.length + ')</summary>';
            f.details.precedents.forEach(function (c) {
              html += '<div class="rca-related-item">'
                + (c.confirmed ? '<span class="badge badge-ok">confirmed</span> ' : '<span class="badge badge-muted">auto</span> ')
                + '<strong>' + esc(c.root_cause || "") + '</strong>'
                + ' <span class="muted">&times;' + esc(String(c.occurrences || 1)) + '</span>'
                + (c.device_name ? ' <span class="muted">@ ' + esc(c.device_name) + '</span>' : '');
              if (c.last_seen_at) {
                html += ' <span class="muted mono">' + esc(String(c.last_seen_at).slice(0, 19).replace('T', ' ')) + '</span>';
              }
              if (c.summary) html += '<div class="muted small">' + esc(c.summary) + '</div>';
              html += '</div>';
            });
            html += '</details>';
          }

          if (f.details.runbook && f.details.runbook.steps) {
            var rb = f.details.runbook;
            var firstStep = rb.steps.length ? rb.steps[0] : "";
            var howHasSteps = !!(f.conclusion && f.conclusion.how && firstStep && f.conclusion.how.indexOf(firstStep) !== -1);
            html += '<details class="rca-details"' + (howHasSteps ? '' : ' open')
              + '><summary>Runbook: ' + esc(rb.title || rb.root_cause || "")
              + (rb.platform ? ' <span class="muted">(' + esc(rb.platform) + ')</span>' : '') + '</summary>';
            if (!howHasSteps && rb.steps.length) {
              html += '<ol class="rca-list">';
              rb.steps.forEach(function (s) { html += '<li>' + esc(s) + '</li>'; });
              html += '</ol>';
            }
            if (rb.verification && rb.verification.length) {
              html += '<div class="muted small">Verify:</div><ul class="rca-list">';
              rb.verification.forEach(function (v) { html += '<li class="mono">' + esc(v) + '</li>'; });
              html += '</ul>';
            }
            html += '</details>';
          }

          if (f.details.hypotheses && f.details.hypotheses.length) {
            html += '<details class="rca-details" open><summary>Ranked hypotheses (' + f.details.hypotheses.length + ')</summary>';
            f.details.hypotheses.forEach(function(h, i) {
              var hc = h.confidence >= 0.75 ? "ok" : (h.confidence >= 0.45 ? "warning" : "critical");
              html += '<div class="rca-hyp-item"><span class="badge badge-' + hc + '">' + Math.round(h.confidence * 100) + '%</span>';
              html += '<span><strong>' + (i === 0 ? "★ " : "") + esc(h.title) + '</strong>';
              if (h.evidence && h.evidence.length) {
                html += '<div class="muted small">' + esc(h.evidence.join(" · ")) + '</div>';
              }
              html += '</span></div>';
            });
            html += '</details>';
          }

          if (f.details.alternatives && f.details.alternatives.length) {
            html += '<details class="rca-details"><summary>Why not the alternatives (' + f.details.alternatives.length + ')</summary>';
            f.details.alternatives.forEach(function (a) {
              html += '<div class="rca-hyp-item"><span><strong>' + esc(a.title || a.root_cause || "?") + '</strong>';
              if (a.confidence != null) {
                html += ' <span class="muted">' + Math.round(a.confidence * 100) + '%</span>';
              }
              if (a.why_not) {
                html += '<div class="muted small">' + esc(a.why_not) + '</div>';
              }
              html += '</span></div>';
            });
            html += '</details>';
          }

          if (f.details.blast_radius && f.details.blast_radius.length) {
            html += '<details class="rca-details"><summary>Blast radius (' + f.details.blast_radius.length + ')</summary>';
            f.details.blast_radius.forEach(function(b) {
              html += '<div class="rca-blast-item"><span class="badge badge-muted">h' + b.hops + '</span> ' + esc(b.name || ("#" + b.device_id)) + (b.down_interfaces ? ' <span class="muted">(down ifaces: ' + b.down_interfaces + ')</span>' : '') + '</div>';
            });
            html += '</details>';
          }

          if (f.details.correlation && f.details.correlation.notes && f.details.correlation.notes.length) {
            html += '<details class="rca-details"><summary>Correlation (' + f.details.correlation.notes.length + ')</summary><ul class="rca-list">';
            f.details.correlation.notes.forEach(function(n) { html += '<li>' + esc(n) + '</li>'; });
            html += '</ul></details>';
          }

          if (f.details.config_diff_stats && (f.details.config_diff_stats.added || f.details.config_diff_stats.removed || f.details.config_diff_stats.changed_lines)) {
            var st = f.details.config_diff_stats;
            html += '<div class="rca-config-diff">Config diff: +' + (st.added || 0) + ' / -' + (st.removed || 0) + (st.changed_lines ? ' (' + st.changed_lines + ' changed)' : '') + '</div>';
          }

          if (f.details.related_alerts && f.details.related_alerts.length) {
            html += '<details class="rca-details"><summary>Related alerts (' + f.details.related_alerts.length + ')</summary>';
            f.details.related_alerts.forEach(function(r) {
              var t = (r.opened_at || r.timestamp || "").slice(0, 19).replace("T", " ");
              html += '<div class="rca-related-item"><span class="badge badge-muted">' + esc(r.kind || "?") + '</span> <span class="muted mono" style="margin-left:6px;">' + esc(t) + '</span> ' + esc(r.message || "") + '</div>';
            });
            html += '</details>';
          }

          if (f.details.evidence_notes && f.details.evidence_notes.length) {
            html += '<details class="rca-details"><summary>Evidence notes (' + f.details.evidence_notes.length + ')</summary><ul class="rca-list">';
            f.details.evidence_notes.forEach(function(n) { html += '<li>' + esc(n) + '</li>'; });
            html += '</ul></details>';
          }

          if (f.details.llm_rationale) {
            html += '<div class="rca-rationale"><strong>Rationale:</strong> ' + esc(f.details.llm_rationale) + '</div>';
          }

          html += '<details class="rca-details"><summary>Show details</summary>';
          html += '<pre>' + esc(JSON.stringify(f.details, null, 2)) + '</pre></details>';
        }
        
        if (f.recommendation) {
          html += '<div class="rca-rec"><strong>Recommendation:</strong> ' + esc(f.recommendation) + '</div>';
        }
        
        if (f.timeline && f.timeline.length) {
          html += '<details class="rca-details" open><summary>Timeline (' + f.timeline.length + ' events)</summary>';
          f.timeline.forEach(function(event) {
            html += '<div class="rca-timeline-row"><span class="muted mono rca-ts">' + esc((event.timestamp || "").slice(0,19).replace('T', ' ')) + '</span>';
            html += '<span class="badge badge-muted">' + esc(event.source) + '</span>';
            html += '<span>' + esc(event.description) + '</span></div>';
          });
          html += '</details>';
        }
        html += '</div>';
        contentDiv.innerHTML = html;
      } else if (data.finding_status === "pending") {
        contentDiv.innerHTML = '<div class="rca-state"><div class="spinner"></div><div>Analyzing root cause...</div><button class="btn btn-mini rca-refresh-btn" data-alert-id="' + esc(alertId) + '" style="margin-top: 8px;">Retry</button></div>';
      } else if (data.finding_status === "skipped") {
        contentDiv.innerHTML = '<div class="rca-state">No RCA rule for this alert type<button class="btn btn-mini rca-refresh-btn" data-alert-id="' + esc(alertId) + '" style="margin-top: 8px;">Retry</button></div>';
      } else if (data.finding_status === "failed") {
        contentDiv.innerHTML = '<div class="rca-state error">RCA failed<button class="btn btn-mini rca-refresh-btn" data-alert-id="' + esc(alertId) + '" style="margin-top: 8px;">Retry</button></div>';
      } else {
        contentDiv.innerHTML = '<div class="rca-state">No RCA data available<button class="btn btn-mini rca-refresh-btn" data-alert-id="' + esc(alertId) + '" style="margin-top: 8px;">Run RCA</button></div>';
      }
    })
    .catch(function (err) {
      console.error("RCA refresh failed:", err);
      contentDiv.innerHTML = '<div class="rca-state error">RCA refresh failed: ' + esc(String(err)) + '<button class="btn btn-mini rca-refresh-btn" data-alert-id="' + esc(alertId) + '" style="margin-top: 8px;">Retry</button></div>';
    })
    .finally(function () {
      btn.disabled = false;
      btn.textContent = "Refresh RCA";
    });
  });

  // ------------------------------------------------------------------ //
  // ---- Live updates + sound controls (A7 pause, U5 mute) ---- //
  var _livePaused = false;
  var _soundMuted = false;
  try {
    _livePaused = localStorage.getItem("lms_live_paused") === "1";
    _soundMuted = localStorage.getItem("lms_sound_muted") === "1";
  } catch (e) { /* storage unavailable */ }

  function _syncLiveControls() {
    var lt = document.getElementById("live-toggle");
    if (lt) {
      var lab = lt.querySelector(".ctl-label");
      if (lab) lab.textContent = _livePaused ? "Live: paused" : "Live: on";
      else lt.textContent = _livePaused ? "Live: paused" : "Live: on";
      lt.setAttribute("aria-pressed", _livePaused ? "false" : "true");
      lt.title = _livePaused ? "Resume live updates" : "Pause live updates";
    }
    var st = document.getElementById("sound-toggle");
    if (st) {
      var slab = st.querySelector(".ctl-label");
      if (slab) slab.textContent = _soundMuted ? "Sound: muted" : "Sound: on";
      else st.textContent = _soundMuted ? "Sound: muted" : "Sound: on";
      st.setAttribute("aria-pressed", _soundMuted ? "false" : "true");
      st.title = _soundMuted ? "Enable alert sound" : "Mute alert sound";
    }
  }
  _syncLiveControls();

  // ---- Theme toggle (dark / light) ---- //
  function _currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
  }
  function _syncThemeControl() {
    var tt = document.getElementById("theme-toggle");
    if (!tt) return;
    var cur = _currentTheme();
    var lab = tt.querySelector(".ctl-label");
    if (lab) lab.textContent = "Theme: " + cur;
    tt.setAttribute("aria-pressed", cur === "light" ? "true" : "false");
    tt.title = cur === "dark" ? "Switch to light theme" : "Switch to dark theme";
    tt.setAttribute("aria-label", tt.title);
  }
  _syncThemeControl();

  // ---- Account menu (non-modal dialog anchored above the rail footer) ---- //
  // Resolve both nodes on every interaction: the soft refresh replaces the
  // sidebar, so a node captured at load would later measure 0x0 and park the
  // menu off-screen (looked like the button had stopped working).
  function _accountDialogEl() { return document.getElementById("account-dialog"); }
  function _accountBtnEl() { return document.getElementById("account-btn"); }

  function _positionAccountMenu() {
    var dlg = _accountDialogEl();
    if (!dlg) return;
    var btn = _accountBtnEl();
    var desktop = window.matchMedia("(min-width: 769px)").matches;
    var r = btn ? btn.getBoundingClientRect() : null;
    if (!desktop || !r) {
      dlg.style.left = "";
      dlg.style.bottom = "";
      return;
    }
    var w = Math.min(276, window.innerWidth - 24);
    var left = Math.min(Math.max(8, r.left), window.innerWidth - w - 8);
    dlg.style.left = left + "px";
    dlg.style.bottom = Math.max(8, window.innerHeight - r.top + 8) + "px";
  }

  function _openAccountMenu() {
    var dlg = _accountDialogEl();
    if (!dlg || dlg.open) return;
    if (document.body.classList.contains("nav-open")) _setNav(false);
    _positionAccountMenu();
    if (typeof dlg.show === "function") dlg.show();
    else dlg.setAttribute("open", "");
    var btn = _accountBtnEl();
    if (btn) btn.setAttribute("aria-expanded", "true");
  }

  function _closeAccountMenu(returnFocus) {
    var dlg = _accountDialogEl();
    if (!dlg || !dlg.open) return;
    var hadFocus = dlg.contains(document.activeElement);
    dlg.close();
    var btn = _accountBtnEl();
    if (btn) btn.setAttribute("aria-expanded", "false");
    if (returnFocus && hadFocus && btn) btn.focus();
  }

  document.addEventListener("click", function (e) {
    var dlg = _accountDialogEl();
    if (!dlg || !dlg.open) return;
    if (e.target.closest && e.target.closest("#account-dialog, #account-btn")) return;
    _closeAccountMenu(false);
  });

  document.addEventListener("keydown", function (e) {
    var dlg = _accountDialogEl();
    if (e.key !== "Escape" || !dlg || !dlg.open) return;
    e.preventDefault();
    _closeAccountMenu(true);
  });

  window.addEventListener("resize", function () {
    var dlg = _accountDialogEl();
    if (dlg && dlg.open) _positionAccountMenu();
  });

  document.addEventListener("openlms:refreshed", function () {
    _syncLiveControls();
    _syncThemeControl();
    // A refresh may land while the menu is open: re-anchor to the new button.
    var dlg = _accountDialogEl();
    if (dlg && dlg.open) {
      _positionAccountMenu();
      var btn = _accountBtnEl();
      if (btn) btn.setAttribute("aria-expanded", "true");
    }
  });

  // ---- U2: htmx request progress bar ---- //
  function _setHxBusy(busy) {
    document.body.classList.toggle("hx-busy", busy);
    if (busy) document.body.setAttribute("aria-busy", "true");
    else document.body.removeAttribute("aria-busy");
  }
  document.body.addEventListener("htmx:beforeRequest", function () { _setHxBusy(true); });
  document.body.addEventListener("htmx:afterRequest", function () { _setHxBusy(false); });
  ["htmx:responseError", "htmx:sendError", "htmx:timeout"].forEach(function (n) {
    document.body.addEventListener(n, function () { _setHxBusy(false); });
  });

  // ---- Delegated click handlers (C3: inline onclick -> delegation) ---- //
  document.addEventListener("click", function (e) {
    var el = e.target;
    if (!el || !el.closest) return;

    // Generic native-dialog controls. Delegation survives the soft refresh,
    // so page content can be swapped without re-binding handlers.
    var opener = el.closest("[data-dialog-open]");
    if (opener) {
      var target = document.getElementById(opener.getAttribute("data-dialog-open"));
      if (target && typeof target.showModal === "function") {
        e.preventDefault();
        target.showModal();
        return;
      }
    }
    var closer = el.closest("[data-dialog-close]");
    if (closer) {
      var owner = closer.closest("dialog");
      if (owner) {
        e.preventDefault();
        owner.close();
        return;
      }
    }
    var backdrop = el.closest("dialog[data-backdrop-close]");
    if (backdrop) {
      var box = backdrop.getBoundingClientRect();
      var outside = e.clientX < box.left || e.clientX > box.right ||
                    e.clientY < box.top || e.clientY > box.bottom;
      if (outside) {
        backdrop.close();
        return;
      }
    }

    // Account menu: the avatar opens a dialog with settings + logout.
    if (el.closest("#account-btn")) {
      var accountDlg = _accountDialogEl();
      if (accountDlg && accountDlg.open) _closeAccountMenu(true);
      else _openAccountMenu();
      return;
    }
    if (el.closest("#account-close")) {
      _closeAccountMenu(true);
      return;
    }

    // Live/sound controls (account dialog)
    if (el.closest("#live-toggle")) {
      _livePaused = !_livePaused;
      try { localStorage.setItem("lms_live_paused", _livePaused ? "1" : "0"); } catch (err) {}
      _syncLiveControls();
      announce(_livePaused ? "Live updates paused" : "Live updates resumed");
      if (!_livePaused) _showToast("Live updates resumed");
      return;
    }
    if (el.closest("#sound-toggle")) {
      _soundMuted = !_soundMuted;
      try { localStorage.setItem("lms_sound_muted", _soundMuted ? "1" : "0"); } catch (err) {}
      _syncLiveControls();
      announce(_soundMuted ? "Alert sound muted" : "Alert sound enabled");
      return;
    }
    if (el.closest("#theme-toggle")) {
      var nextTheme = _currentTheme() === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", nextTheme);
      try { localStorage.setItem("lms_theme", nextTheme); } catch (err) {}
      _syncThemeControl();
      announce(nextTheme === "light" ? "Light theme enabled" : "Dark theme enabled");
      document.dispatchEvent(new CustomEvent("openlms:theme", { detail: { theme: nextTheme } }));
      return;
    }

    // Tab switchers (admin showTab / devices switchTab)
    var tab = el.closest("[data-tab]");
    if (tab) {
      var tabName = tab.getAttribute("data-tab");
      var tabFn = (tabName === "scan" || tabName === "add") ? window.switchTab : window.showTab;
      if (typeof tabFn === "function") { e.preventDefault(); tabFn(tabName); return; }
    }

    // Topology toolbar
    var topo = el.closest("[data-topo]");
    if (topo) {
      var topoFn = window[{ "collect": "collectAll" }[topo.getAttribute("data-topo")] || ""];
      if (typeof topoFn === "function") topoFn();
      return;
    }

    // Alerts RCA buttons
    var rca = el.closest("[data-rca]");
    if (rca) {
      var rcaId = parseInt(rca.getAttribute("data-alert-id"), 10);
      var rcaOp = rca.getAttribute("data-rca");
      if (rcaOp === "load" && typeof window.loadAlertRca === "function") window.loadAlertRca(rcaId);
      if (rcaOp === "refresh" && typeof window.refreshAlertRca === "function") window.refreshAlertRca(rcaId);
      return;
    }

    // Alert rows: chevron / row click (replaces tr onclick)
    var row = el.closest("tr.alert-main");
    if (row && typeof window.toggleAlertRow === "function") {
      var rowId = parseInt(row.getAttribute("data-alert-id"), 10);
      if (el.closest(".chevron-btn")) { window.toggleAlertRow(rowId); return; }
      if (el.closest("form, a, button, input, select, textarea")) return;
      window.toggleAlertRow(rowId);
    }
  });

  // Live SSE — real-time updates across the entire app                   //
  // ------------------------------------------------------------------ //

  var _alertAudioCtx = null;

  function _getAudioCtx() {
    if (!_alertAudioCtx) {
      _alertAudioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    return _alertAudioCtx;
  }

  function playAlertSound(action) {
    if (_soundMuted) return;
    try {
      var ctx = _getAudioCtx();
      if (ctx.state === "suspended") ctx.resume();
      if (action === "raised") {
        [0, 0.18, 0.36].forEach(function(delay) {
          var osc = ctx.createOscillator();
          var gain = ctx.createGain();
          osc.connect(gain);
          gain.connect(ctx.destination);
          osc.type = "sine";
          osc.frequency.value = 440;
          gain.gain.setValueAtTime(0.5, ctx.currentTime + delay);
          gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + delay + 0.12);
          osc.start(ctx.currentTime + delay);
          osc.stop(ctx.currentTime + delay + 0.15);
        });
      } else {
        var osc = ctx.createOscillator();
        var gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.type = "sine";
        osc.frequency.value = 880;
        gain.gain.setValueAtTime(0.3, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.5);
        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + 0.55);
      }
    } catch (e) { /* silent fallback */ }
  }

  function showDesktopNotification(title, body, tag) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    try {
      new Notification(title, { body: body, tag: tag || "openlms" });
    } catch (e) { /* unsupported */ }
  }

  function updateAlertBadge(data) {
    var badge = document.querySelector('.sidebar a[href="/alerts"] .badge');
    if (!badge) return;
    var count = parseInt(badge.textContent) || 0;
    count = data.action === "raised" ? count + 1 : Math.max(0, count - 1);
    badge.textContent = count;
    badge.className = count > 0 ? "badge badge-warning" : "badge badge-muted";
  }

  // ---- Page detection ---- //
  var _path = window.location.pathname;

  // Show notification permission banner on any page (first visit only)
  if ("Notification" in window && Notification.permission === "default") {
    var banner = document.createElement("button");
    banner.type = "button";
    banner.className = "notif-banner";
    banner.innerHTML = "\uD83D\uDD14 Click here to enable <b>desktop notifications</b> for device up/down alerts";
    banner.onclick = function () {
      Notification.requestPermission().then(function (perm) {
        if (perm === "granted") {
          banner.className = "notif-banner ok";
          banner.innerHTML = "\u2705 Notifications enabled! You'll see desktop alerts.";
          setTimeout(function () { banner.remove(); }, 2000);
        } else {
          banner.className = "notif-banner err";
          banner.innerHTML = "\u274c Notifications blocked. Enable them in browser settings.";
          setTimeout(function () { banner.remove(); }, 5000);
        }
      });
    };
    document.body.appendChild(banner);
  }

  // ---- Unified SSE connection ---- //
  // Start from the sequence the page was rendered at. Without this, the
  // first connection replays the whole 100-event buffer as "new" activity.
  var _lastSeq = (function () {
    var meta = document.querySelector('meta[name="event-seq"]');
    var seq = meta ? parseInt(meta.getAttribute("content"), 10) : 0;
    return isNaN(seq) ? 0 : seq;
  })();
  var _alertLiveCount = 0;

  function noteAlertEvent() {
    var live = document.getElementById("alerts-live");
    if (!live) return;
    _alertLiveCount += 1;
    var count = live.querySelector("[data-live-count]");
    var label = live.querySelector("[data-live-label]");
    if (count) count.textContent = String(_alertLiveCount);
    if (label) {
      label.textContent = _alertLiveCount === 1
        ? "new alert event" : "new alert events";
    }
    live.hidden = false;
  }

  function connectSSE() {
    var evtSource = new EventSource("/api/events/live?since=" + _lastSeq);

    evtSource.onmessage = function (event) {
      try {
        var data = JSON.parse(event.data);
        if (data.type === "heartbeat") return;
        _lastSeq = data.seq || _lastSeq;
        if (_livePaused) return; // paused (A7): keep seq, skip side effects

        // --- Alert events --- //
        // Job completions carry a ``kind`` too; only real alert events may
        // notify, play a sound, or touch the alerts table.
        if (data.type === "alert") {
          playAlertSound(data.action);
          showDesktopNotification(
            (data.device_name || "Device") + " — " + data.kind,
            data.message,
            "alert-" + data.id
          );
          announce(
            (data.device_name || "Device") + ": " +
            (data.action === "cleared" ? "alert cleared" : (data.severity || "alert") + " alert") +
            (data.kind ? " \u2014 " + data.kind : "")
          );
          updateAlertBadge(data);
          // Never insert rows under the operator. Keep the current page
          // stable and offer an explicit refresh instead.
          if (_path === "/alerts") noteAlertEvent();
          if (_path === "/" || _path === "/dashboard") updateDashboardAlerts(data);
        }

        // --- Device status events --- //
        if (data.type === "device_status") {
          showDesktopNotification(
            data.device_name + " is " + data.status.toUpperCase(),
            data.mgmt_ip || "",
            "devstatus-" + data.device_id
          );
          announce(data.device_name + " is " + data.status);
          updateDeviceStatus(data);
        }

        // --- Syslog events --- //
        if (data.type === "syslog") {
          if (_path === "/syslog") {
            prependSyslogRow(data);
            announce("New syslog from " + (data.device_name || data.source_ip || "device"));
          }
        }

        // --- Tracking events --- //
        if (data.type === "tracking") {
          if (_path === "/tracking") updateTrackingPage(data);
        }

        // --- Job complete events --- //
        if (data.type === "job_complete") {
          if (_path === "/jobs") updateJobRow(data);
        }

      } catch (e) {
        console.error("SSE parse error:", e);
      }
    };

    evtSource.onerror = function () {
      evtSource.close();
      setTimeout(connectSSE, 5000);
    };
  }

  // ---- Per-page DOM updaters ---- //

  function updateDashboardAlerts(data) {
    // Update the alert count on dashboard cards
    var alertCard = document.querySelector('[data-stat="active-alerts"]');
    if (alertCard) {
      var count = parseInt(alertCard.textContent) || 0;
      alertCard.textContent = data.action === "raised" ? count + 1 : Math.max(0, count - 1);
    }
  }

  function updateDeviceStatus(data) {
    // Update status badge in device list
    var row = document.querySelector('tr[data-device-id="' + data.device_id + '"]');
    if (row) {
      var badge = row.querySelector(".badge");
      if (badge) {
        badge.textContent = data.status;
        badge.className = data.status === "up" ? "badge badge-ok" : "badge badge-critical";
      }
    }
    // Update device detail page if on it
    var statusEl = document.querySelector('[data-field="status"]');
    if (statusEl && window.location.pathname.indexOf("/devices/" + data.device_id) !== -1) {
      statusEl.textContent = data.status;
      statusEl.className = data.status === "up" ? "badge badge-ok" : "badge badge-critical";
    }
    // NOC status board: flip hexagon color + ring counts live
    if (window.NOC && typeof window.NOC.setStatus === "function") {
      window.NOC.setStatus(data.device_id, data.status);
    }
  }

  function prependSyslogRow(data) {
    var tbody = document.querySelector("#syslog-table tbody");
    if (!tbody) return;
    var tr = document.createElement("tr");
    var sev = typeof data.severity === "number" ? data.severity : 6;
    var sevCls = sev <= 2 ? "sev-crit" : sev <= 3 ? "sev-err" : sev <= 4 ? "sev-warning"
      : sev <= 5 ? "sev-notice" : sev <= 6 ? "sev-info" : "sev-debug";
    var sevName = ["emerg","alert","crit","err","warning","notice","info","debug"][sev] || sev;
    tr.className = sev <= 2 ? "row-critical" : sev <= 4 ? "row-warning" : "";
    tr.innerHTML =
      '<td class="muted mono small">' + esc(data.received_at || "just now") + '</td>' +
      '<td>' + esc(data.device_name || data.source_ip || "\u2014") + '</td>' +
      '<td class="muted mono small">\u2014</td>' +
      '<td><span class="sev-badge ' + sevCls + '" title="severity ' + sev + '">' + sevName + '</span></td>' +
      '<td class="mono small">' + esc(data.mnemonic || "\u2014") + '</td>' +
      '<td class="mono small" style="max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(data.message || "") + '</td>';
    var empty = tbody.querySelector(".empty-state");
    if (empty && empty.closest("tr")) empty.closest("tr").remove();
    tbody.insertBefore(tr, tbody.firstChild);
    while (tbody.children.length > 100) tbody.removeChild(tbody.lastChild);
  }

  function updateTrackingPage(data) {
    _showToast("Tracking collected from " + data.device_count + " devices");
  }

  function updateJobRow(data) {
    var row = document.querySelector('tr[data-job-id="' + data.job_id + '"]');
    if (row) {
      var badge = row.querySelector(".badge");
      if (badge) {
        badge.textContent = data.status;
        badge.className = data.status === "success" ? "badge badge-ok" : "badge badge-critical";
      }
    }
  }

  function _showToast(msg) {
    announce(msg);
    var t = document.createElement("div");
    t.className = "toast";
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(function () { t.classList.add("on"); }, 10);
    setTimeout(function () { t.classList.remove("on"); setTimeout(function () { t.remove(); }, 300); }, 3000);
  }

  // ---- Soft auto-refresh (background fetch + content swap) ---- //
  var _refreshMeta = document.querySelector('meta[name="auto-refresh-interval"]');
  var _softMeta = document.querySelector('meta[name="soft-refresh"]');
  var _revMeta = document.querySelector('meta[name="app-revision"]');
  var _pendingHardReload = false;

  function _softRefreshDisabled() {
    return !!_softMeta && _softMeta.getAttribute("content") === "off";
  }

  function _refreshIntervalSecs() {
    if (!_refreshMeta) return 0;
    var n = parseInt(_refreshMeta.getAttribute("content"), 10);
    return (isNaN(n) || n < 0 || n > 3600) ? 0 : n;
  }

  function _refreshInteracting() {
    if (document.hidden) return true;
    var ae = document.activeElement;
    if (ae && ae !== document.body && ae.closest &&
        ae.closest("input, textarea, select, [contenteditable='true']")) return true;
    var details = document.querySelectorAll("tr.alert-detail");
    for (var i = 0; i < details.length; i++) {
      if (details[i].style.display !== "none") return true;
    }
    if (document.querySelector("dialog[open], #ip-popover.open")) return true;
    // NOC board: don't swap the page while a device drawer is open
    if (document.querySelector(".noc-board .dr.on")) return true;
    return false;
  }

  function _formKey(el) {
    var form = el.closest("form");
    return (form ? (form.getAttribute("action") || "") : "") + "|" +
           (el.name || "") + "|" + (el.type || el.tagName.toLowerCase());
  }

  function _snapshotFormState() {
    var state = {};
    var els = document.querySelectorAll(
      "main.content input, main.content textarea, main.content select"
    );
    els.forEach(function (el) {
      if (el.type === "hidden" || el.type === "checkbox" || el.type === "radio") return;
      var key = _formKey(el);
      (state[key] = state[key] || []).push(el.value);
    });
    return state;
  }

  function _restoreFormState(state) {
    var idx = {};
    var els = document.querySelectorAll(
      "main.content input, main.content textarea, main.content select"
    );
    els.forEach(function (el) {
      if (el.type === "hidden" || el.type === "checkbox" || el.type === "radio") return;
      var key = _formKey(el);
      var arr = state[key];
      if (!arr) return;
      var i = idx[key] = (idx[key] || 0) + 1;
      if (arr[i - 1] !== undefined) el.value = arr[i - 1];
    });
  }

  function _runScriptTag(code) {
    var el = document.createElement("script");
    el.textContent = code;
    document.body.appendChild(el);
    el.parentNode.removeChild(el);
  }

  function _isExecJs(s) {
    var t = (s.getAttribute("type") || "").toLowerCase();
    return !t || t === "text/javascript" || t === "application/javascript" || t === "module";
  }

  function _rerunPageScripts(doc, newMain) {
    // Scripts inside <main> (innerHTML swap does not execute them)
    if (newMain) {
      newMain.querySelectorAll("script:not([src])").forEach(function (s) {
        if (!_isExecJs(s)) return; // e.g. <script type="application/json"> data blocks
        var code = s.textContent || "";
        if (code.trim()) _runScriptTag(code);
      });
    }
    // Scripts in {% block scripts %} (after /static/openlms.js in the doc)
    var scripts = Array.prototype.slice.call(doc.querySelectorAll("script"));
    var afterMain = false;
    scripts.forEach(function (s) {
      var src = s.getAttribute("src") || "";
      if (src.indexOf("/static/openlms.js") !== -1) { afterMain = true; return; }
      if (!afterMain || src) return;
      if (!_isExecJs(s)) return;
      // skip scripts already handled as part of <main>
      var code = s.textContent || "";
      if (code.trim()) _runScriptTag(code);
    });
  }

  var _refreshBusy = false;

  // Sidebar markup with tooltip state normalised (the rail shim moves
  // `title` into `data-tip` while the pointer is inside), so an unchanged
  // sidebar is not needlessly replaced on every refresh tick.
  function _sidebarMarkup(el) {
    var copy = el.cloneNode(true);
    copy.querySelectorAll("[data-tip]").forEach(function (n) {
      var t = n.getAttribute("data-tip");
      if (t) n.setAttribute("title", t);
      n.removeAttribute("data-tip");
    });
    return copy.outerHTML;
  }

  function softRefresh() {
    if (_livePaused || _softRefreshDisabled()) return; // paused (A7) or page opted out
    if (_refreshBusy || _refreshInteracting()) return;
    if (_path === "/login") return;
    _refreshBusy = true;
    fetch(window.location.href, { cache: "no-store", credentials: "same-origin" })
      .then(function (resp) {
        if (!resp.ok || resp.redirected) return null;
        return resp.text();
      })
      .then(function (html) {
        if (!html) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        var newMain = doc.querySelector("main.content");
        var curMain = document.querySelector("main.content");
        if (!newMain || !curMain) return;
        var newRev = doc.querySelector('meta[name="app-revision"]');
        if (_revMeta && newRev &&
            newRev.getAttribute("content") !== _revMeta.getAttribute("content")) {
          // Sticky assets (CSS/JS/base head) changed server-side — a content
          // swap would keep running stale code. Full reload picks up ?v= URLs.
          if (!_refreshInteracting()) { window.location.reload(); return; }
          _pendingHardReload = true; // reload on a later, safe tick
        }
        var formState = _snapshotFormState();
        var y = window.scrollY;
        curMain.innerHTML = newMain.innerHTML;
        var newSide = doc.querySelector("aside.sidebar");
        var curSide = document.querySelector("aside.sidebar");
        if (newSide && curSide && _sidebarMarkup(newSide) !== _sidebarMarkup(curSide)) {
          curSide.outerHTML = newSide.outerHTML;
        }
        var newMeta = doc.querySelector('meta[name="auto-refresh-interval"]');
        if (newMeta && _refreshMeta) _refreshMeta.setAttribute("content", newMeta.getAttribute("content"));
        _restoreFormState(formState);
        window.scrollTo(0, y);
  applyReltime();
        _rerunPageScripts(doc, curMain);
        document.dispatchEvent(new CustomEvent("openlms:refreshed"));
      })
      .catch(function () { /* network hiccup — retry next tick */ })
      .then(function () { _refreshBusy = false; });
  }

  (function scheduleRefresh() {
    var secs = _refreshIntervalSecs();
    if (secs <= 0 || _path === "/login" || _softRefreshDisabled()) return;
    setTimeout(function () {
      if (_pendingHardReload && !_refreshInteracting()) {
        window.location.reload();
      } else {
        softRefresh();
      }
      scheduleRefresh();
    }, secs * 1000);
  })();

  connectSSE();
})();

/* Device overview: faceplate port popover.
   Hover previews, keyboard focus pins the card, Escape dismisses.
   Delegation + rebind on soft refresh means handlers never go stale. */
(function () {
  "use strict";

  var LEGEND_KEY = "openlms.faceplate.legend";
  var panel = null;
  var popover = null;
  var fields = {};
  var activeTile = null;

  function badgeClass(state) {
    if (state === "up") return "badge badge-ok";
    if (state === "admin down") return "badge badge-muted";
    return "badge badge-warning";
  }

  function readLegendPref() {
    try {
      return window.localStorage.getItem(LEGEND_KEY);
    } catch (err) {
      return null;
    }
  }

  function writeLegendPref(value) {
    try {
      window.localStorage.setItem(LEGEND_KEY, value);
    } catch (err) {
      /* Private mode: the toggle still works for this page view. */
    }
  }

  function bindLegend() {
    var root = panel && panel.closest ? panel.closest(".port-panel") : null;
    var input = root ? root.querySelector("[data-legend-toggle]") : null;
    var legend = root ? root.querySelector("[data-port-legend]") : null;
    if (!input || !legend) return;
    if (readLegendPref() === "off") input.checked = false;
    legend.hidden = !input.checked;
    input.addEventListener("change", function () {
      legend.hidden = !input.checked;
      writeLegendPref(input.checked ? "on" : "off");
    });
  }

  function bind() {
    panel = document.querySelector("[data-faceplate]");
    popover = panel ? panel.querySelector("[data-port-popover]") : null;
    activeTile = null;
    fields = {};
    if (!panel || !popover) {
      panel = null;
      popover = null;
      return;
    }
    Array.prototype.forEach.call(
      popover.querySelectorAll("[data-pp]"),
      function (node) {
        var key = node.getAttribute("data-pp");
        if (key) fields[key] = node;
      }
    );
    bindLegend();
  }

  function fill(tile) {
    var state = tile.getAttribute("data-state") || "down";
    if (fields.name) fields.name.textContent = tile.getAttribute("data-port") || "";
    if (fields.state) {
      fields.state.textContent = state;
      fields.state.className = badgeClass(state);
    }
    if (fields.host) fields.host.textContent = tile.getAttribute("data-neighbor") || "";
    if (fields.ip) fields.ip.textContent = tile.getAttribute("data-neighbor-ip") || "";
    if (fields.platform) fields.platform.textContent = tile.getAttribute("data-neighbor-platform") || "";
    if (fields.desc) fields.desc.textContent = tile.getAttribute("data-desc") || "";
    if (fields.type) fields.type.textContent = tile.getAttribute("data-type") || "";
    if (fields.speed) fields.speed.textContent = tile.getAttribute("data-speed") || "";
    if (fields.vlan) fields.vlan.textContent = tile.getAttribute("data-vlan") || "";
    if (fields.mode) fields.mode.textContent = tile.getAttribute("data-mode") || "";
    if (fields.flap) fields.flap.textContent = tile.getAttribute("data-flap") || "";
  }

  function show(tile) {
    if (!popover || !tile) return;
    activeTile = tile;
    fill(tile);
    popover.hidden = false;
    popover.style.visibility = "hidden";
    var rect = tile.getBoundingClientRect();
    var box = popover.getBoundingClientRect();
    var viewport = document.documentElement.clientWidth;
    var left = rect.left + rect.width / 2 - box.width / 2;
    left = Math.max(8, Math.min(left, viewport - box.width - 8));
    var top = rect.bottom + 8;
    if (top + box.height > window.innerHeight - 8) {
      var above = rect.top - box.height - 8;
      top = above > 8 ? above : Math.max(8, window.innerHeight - box.height - 8);
    }
    popover.style.left = left + "px";
    popover.style.top = top + "px";
    popover.style.visibility = "";
  }

  function focusedTile() {
    if (!panel) return null;
    var active = document.activeElement;
    if (!active || active === document.body) return null;
    var tile = active.closest ? active.closest(".port-tile") : null;
    return tile && panel.contains(tile) ? tile : null;
  }

  function hide() {
    if (!popover) return;
    popover.hidden = true;
    activeTile = null;
  }

  function tileFrom(target) {
    if (!panel || !target || !target.closest) return null;
    var tile = target.closest(".port-tile");
    return tile && panel.contains(tile) ? tile : null;
  }

  document.addEventListener("pointerover", function (e) {
    var tile = tileFrom(e.target);
    if (tile && tile !== activeTile) show(tile);
  });

  document.addEventListener("pointerout", function (e) {
    var tile = tileFrom(e.target);
    if (!tile) return;
    var next = tileFrom(e.relatedTarget);
    if (next === tile) return;
    hide();
  });

  document.addEventListener("focusin", function (e) {
    var tile = tileFrom(e.target);
    if (tile) show(tile);
  });

  document.addEventListener("focusout", function (e) {
    if (!tileFrom(e.target)) return;
    var next = tileFrom(e.relatedTarget);
    if (next) return;
    hide();
  });

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && popover && !popover.hidden) hide();
  });

  window.addEventListener("scroll", hide, true);
  window.addEventListener("resize", hide);

  bind();
  document.addEventListener("openlms:refreshed", function () {
    bind();
    var tile = focusedTile();
    if (tile) show(tile);
  });
})();
