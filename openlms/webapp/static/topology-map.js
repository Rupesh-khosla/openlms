/* Layer-2 topology map — dashboard pop-out.
 *
 * The map lives in a native <dialog> so focus trapping, Escape, focus
 * return and the top-layer backdrop come from the platform. D3 and
 * /api/topology/graph are only loaded when the operator opens the map,
 * keeping the NOC wall light. Device names/IPs are untrusted, so every
 * value rendered into the tooltip is escaped first.
 */
(function () {
  "use strict";

  var GRAPH_URL = "/api/topology/graph";
  var D3_SRC = "/static/vendor/d3.v7.min.js";

  var d3Promise = null;
  var sim = null;
  var runToken = 0;
  var showLabels = true;
  var returnFocus = null;
  var view = { svg: null, zoom: null, labelGroup: null, initial: null, d3: null };

  function byId(id) { return document.getElementById(id); }
  function dialog() { return byId("map-modal"); }
  function bodyEl() { return byId("map-body"); }

  function reducedMotion() {
    return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function setStatus(text, isError) {
    var box = byId("map-state");
    var msg = byId("map-status");
    var retry = byId("map-retry");
    if (box) box.hidden = !text;
    if (msg) {
      msg.textContent = text || "";
      msg.classList.toggle("err", !!isError);
    }
    if (retry) retry.hidden = !isError;
  }

  function stopSim() {
    if (sim) {
      sim.on("tick", null);
      sim.stop();
      sim = null;
    }
  }

  function clearGraph() {
    stopSim();
    var body = bodyEl();
    if (!body) return;
    var svg = body.querySelector("svg");
    if (svg) svg.remove();
    var tip = byId("map-tooltip");
    if (tip) {
      tip.hidden = true;
      tip.innerHTML = "";
    }
    view = { svg: null, zoom: null, labelGroup: null, initial: null, d3: view.d3 };
  }

  function loadD3(src) {
    if (window.d3) return Promise.resolve(window.d3);
    if (d3Promise) return d3Promise;
    d3Promise = new Promise(function (resolve, reject) {
      var script = document.createElement("script");
      script.src = src || D3_SRC;
      script.async = true;
      script.onload = function () {
        if (window.d3) { resolve(window.d3); return; }
        d3Promise = null;
        reject(new Error("D3 did not initialise."));
      };
      script.onerror = function () {
        d3Promise = null;
        reject(new Error("D3 could not be loaded."));
      };
      document.head.appendChild(script);
    });
    return d3Promise;
  }

  function fetchGraph() {
    return fetch(GRAPH_URL, { credentials: "same-origin", cache: "no-store" }).then(function (res) {
      if (!res.ok) throw new Error("Graph request failed (" + res.status + ").");
      return res.json();
    });
  }

  function updateLabelsButton() {
    var btn = document.querySelector('#map-modal [data-map-action="labels"]');
    if (btn) btn.setAttribute("aria-pressed", showLabels ? "true" : "false");
  }

  function render(graph, d3) {
    var container = bodyEl();
    if (!container) return;
    clearGraph();
    container.setAttribute("aria-busy", "false");

    var nodes = (graph && graph.nodes) || [];
    if (!nodes.length) {
      setStatus("No devices to map yet. Collect CDP neighbours from Topology & STP.");
      return;
    }
    setStatus("");

    var W = Math.max(320, container.clientWidth || 960);
    var H = Math.max(240, container.clientHeight || 600);
    var reduce = reducedMotion();

    var svg = d3.select(container).append("svg")
      .attr("viewBox", "0 0 " + W + " " + H)
      .attr("preserveAspectRatio", "xMidYMid meet")
      .attr("role", "img")
      .attr("aria-label", "Layer-2 topology: " + nodes.length + " devices");
    var root = svg.append("g");
    var linkGroup = root.append("g");
    var nodeGroup = root.append("g");
    var labelGroup = root.append("g");

    var zoom = d3.zoom()
      .scaleExtent([0.05, 10])
      .on("zoom", function (ev) { root.attr("transform", ev.transform); });
    svg.call(zoom);
    // Small graphs read better at 1:1; large ones start zoomed out.
    var startScale = nodeCount > 100 ? 0.35 : (nodeCount > 30 ? 0.6 : 1);
    var initial = d3.zoomIdentity.translate(W / 2, H / 2).scale(startScale).translate(-W / 2, -H / 2);
    svg.call(zoom.transform, initial);

    var links = (graph.links || []).map(function (l) {
      return {
        source: l.source,
        target: l.target,
        source_port: l.source_port || "",
        target_port: l.target_port || ""
      };
    });

    var nodeCount = nodes.length;
    var chargeStrength = nodeCount > 100 ? -250 : (nodeCount > 30 ? -150 : -100);
    var linkDistance = nodeCount > 100 ? 100 : 60;

    sim = d3.forceSimulation(nodes)
      .force("link", d3.forceLink(links).id(function (d) { return d.id; }).distance(linkDistance))
      .force("charge", d3.forceManyBody().strength(chargeStrength))
      .force("center", d3.forceCenter(W / 2, H / 2))
      .force("collision", d3.forceCollide().radius(function (d) { return d.role === "core" ? 14 : 10; }))
      .force("x", d3.forceX(W / 2).strength(0.03))
      .force("y", d3.forceY(H / 2).strength(0.03));

    var link = linkGroup.selectAll("line").data(links).join("line")
      .style("stroke", "var(--graph-link)")
      .attr("stroke-width", 1.5)
      .style("stroke-opacity", 1);

    var nodeRadius = function (d) {
      if (d.role === "core") return 10;
      if (d.role === "distribution") return 8;
      return 6;
    };

    var tip = byId("map-tooltip");

    function placeTip(ev) {
      if (!tip) return;
      var rect = container.getBoundingClientRect();
      var tx = ev.clientX - rect.left + 15;
      var ty = ev.clientY - rect.top - 10;
      var tw = tip.offsetWidth || 200;
      var th = tip.offsetHeight || 60;
      if (tx + tw + 8 > rect.width) tx = ev.clientX - rect.left - tw - 15;
      if (ty + th + 8 > rect.height) ty = rect.height - th - 8;
      if (ty < 8) ty = 8;
      if (tx < 8) tx = 8;
      tip.style.left = tx + "px";
      tip.style.top = ty + "px";
    }

    function showTip(ev, d) {
      if (!tip) return;
      tip.innerHTML = '<div class="tt-name">' + esc(d.name) + "</div>" +
        '<div class="tt-ip">' + esc(d.ip) + "</div>" +
        '<div class="tt-role">' + esc(d.role || "device") + "</div>" +
        '<div class="tt-status">Status: <strong>' + esc(d.status) + "</strong></div>";
      tip.hidden = false;
      placeTip(ev);
    }

    function hideTip() {
      if (tip) tip.hidden = true;
    }

    var node = nodeGroup.selectAll("circle").data(nodes).join("circle")
      .attr("r", nodeRadius)
      .style("fill", function (d) {
        return d.status === "up" ? "var(--graph-node-up)"
          : (d.status === "down" ? "var(--graph-node-down)" : "var(--graph-node-unknown)");
      })
      .attr("stroke", "none")
      .attr("cursor", "grab")
      .on("mouseover", showTip)
      .on("mousemove", placeTip)
      .on("mouseout", hideTip)
      .on("click", function (ev, d) { showTip(ev, d); })
      .call(d3.drag()
        .on("start", function (ev, d) {
          if (!ev.active) sim.alphaTarget(0.3).restart();
          d.fx = d.x; d.fy = d.y;
        })
        .on("drag", function (ev, d) { d.fx = ev.x; d.fy = ev.y; })
        .on("end", function (ev, d) {
          if (!ev.active) sim.alphaTarget(0);
          d.fx = null; d.fy = null;
        }));

    var labelFontSize = nodeCount > 100 ? 7 : (nodeCount > 30 ? 9 : 11);
    var label = labelGroup.selectAll("text").data(nodes).join("text")
      .text(function (d) { return d.name; })
      .attr("fill", "var(--graph-label)")
      .attr("font-size", labelFontSize)
      .attr("text-anchor", "middle")
      .attr("dy", function (d) { return nodeRadius(d) + 14; })
      .attr("pointer-events", "none");

    var tick = function () {
      link.attr("x1", function (d) { return d.source.x; }).attr("y1", function (d) { return d.source.y; })
        .attr("x2", function (d) { return d.target.x; }).attr("y2", function (d) { return d.target.y; });
      node.attr("cx", function (d) { return d.x; }).attr("cy", function (d) { return d.y; });
      label.attr("x", function (d) { return d.x; }).attr("y", function (d) { return d.y; });
    };

    if (reduce) {
      // Settle the layout before paint so no force animation runs.
      sim.stop();
      for (var i = 0; i < 300; i++) sim.tick();
      tick();
    } else {
      sim.on("tick", tick);
      tick();
    }

    view = { svg: svg, zoom: zoom, labelGroup: labelGroup, initial: initial, d3: d3 };
    updateLabelsButton();
  }

  function load() {
    var d = dialog();
    if (!d) return;
    var token = ++runToken;
    var body = bodyEl();
    if (body) body.setAttribute("aria-busy", "true");
    setStatus("Loading Layer-2 map…");
    clearGraph();
    var src = d.getAttribute("data-d3-src") || D3_SRC;
    loadD3(src).then(function (d3) {
      if (token !== runToken) return null;
      return fetchGraph().then(function (graph) {
        if (token !== runToken) return;
        render(graph, d3);
      });
    }).catch(function (err) {
      if (token !== runToken) return;
      stopSim();
      clearGraph();
      if (body) body.setAttribute("aria-busy", "false");
      setStatus("Layer-2 map unavailable. " + (err && err.message ? err.message : "Try again."), true);
    });
  }

  function act(action) {
    if (action === "close") { close(); return; }
    if (action === "retry") { load(); return; }
    if (!view.svg || !view.zoom) return;
    var dur = reducedMotion() ? 0 : 250;
    if (action === "zoom-in") view.svg.transition().duration(dur).call(view.zoom.scaleBy, 1.5);
    else if (action === "zoom-out") view.svg.transition().duration(dur).call(view.zoom.scaleBy, 0.67);
    else if (action === "zoom-reset") view.svg.transition().duration(dur).call(view.zoom.transform, view.initial);
    else if (action === "labels") {
      showLabels = !showLabels;
      if (view.labelGroup) view.labelGroup.style("display", showLabels ? null : "none");
      updateLabelsButton();
    }
  }

  function onClose() {
    runToken++;
    stopSim();
    clearGraph();
    if (returnFocus && document.contains(returnFocus) && typeof returnFocus.focus === "function") {
      returnFocus.focus();
    }
    returnFocus = null;
  }

  function close() {
    var d = dialog();
    if (!d) return;
    if (d.open) d.close();
    else onClose();
  }

  function open() {
    var d = dialog();
    if (!d) return;
    if (!d.open) {
      returnFocus = document.activeElement;
      showLabels = true;
      updateLabelsButton();
      if (typeof d.showModal === "function") d.showModal();
      else d.setAttribute("open", "");
    }
    d.onclose = onClose;
    d.onclick = function (ev) {
      if (ev.target === d) { close(); return; }
      var btn = ev.target.closest("[data-map-action]");
      if (btn) {
        ev.preventDefault();
        act(btn.getAttribute("data-map-action"));
      }
    };
    // Let the dialog lay out before measuring the graph viewport.
    requestAnimationFrame(load);
  }

  // The button lives inside the dashboard content, which the 30s soft
  // refresh replaces. Delegation on document survives that swap.
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest && ev.target.closest("#mp");
    if (!btn) return;
    ev.preventDefault();
    open();
  });

  window.OpenLMSMap = { open: open, close: close };
})();
