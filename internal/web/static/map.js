// Connection map: polls /api/v1/graph (ETag) and draws containers on the
// left, destinations grouped by kind on the right, as plain SVG. Positions
// are deterministic, so a poll that adds no node never moves anything.
(function () {
  "use strict";
  const root = document.getElementById("map");
  if (!root) return;
  const form = document.getElementById("map-filters");
  const detail = document.getElementById("map-detail");
  const status = document.getElementById("map-status");
  const range = root.dataset.range || "1h";
  const NS = "http://www.w3.org/2000/svg";
  const NODE_H = 26, GAP = 6, GROUP_GAP = 26, LEFT_W = 220, RIGHT_W = 240, COL_GAP = 200, PAD = 20, ARC = 110;
  const GROUPS = [
    ["container", "Containers"], ["domain", "Domains"], ["private", "IPs (private)"],
    ["public", "IPs (public)"], ["dns", "DNS resolvers"], ["other", "Other"],
  ];

  let etag = "", data = null, selected = "";

  function el(tag, attrs, ...children) {
    const svg = ["svg", "g", "rect", "text", "path", "title", "tspan"].includes(tag);
    const e = svg ? document.createElementNS(NS, tag) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v);
    }
    for (const c of children) {
      if (c !== undefined && c !== null) e.append(c);
    }
    return e;
  }

  function fromURL() {
    const q = new URLSearchParams(location.search);
    const c = q.get("container");
    if (c) {
      if (![...form.container.options].some((o) => o.value === c)) form.container.append(el("option", { value: c }, c));
      form.container.value = c;
    }
    if (q.has("verdict")) {
      const vs = q.getAll("verdict");
      form.querySelectorAll("[name=verdict]").forEach((cb) => { cb.checked = vs.includes(cb.value); });
    }
    if (q.has("ip")) form.ip.checked = q.get("ip") !== "0";
    if (q.has("dns")) form.dns.checked = q.get("dns") === "1";
  }

  function verdicts() {
    return [...form.querySelectorAll("[name=verdict]:checked")].map((cb) => cb.value);
  }

  function toURL() {
    const q = new URLSearchParams({ range });
    if (form.container.value) q.set("container", form.container.value);
    const vs = verdicts();
    if (vs.length !== 2) (vs.length ? vs : ["none"]).forEach((v) => q.append("verdict", v));
    if (!form.ip.checked) q.set("ip", "0");
    if (form.dns.checked) q.set("dns", "1");
    history.replaceState(null, "", "?" + q);
    document.querySelectorAll('nav[aria-label="Time range"] a').forEach((a) => {
      const r = new URLSearchParams(q);
      r.set("range", a.textContent.trim());
      a.setAttribute("href", "?" + r);
    });
  }

  function apiQuery() {
    const q = new URLSearchParams({ window: range, include_ip: form.ip.checked, include_dns: form.dns.checked });
    if (form.container.value) q.set("container", form.container.value);
    const vs = verdicts();
    if (vs.length === 1) q.set("verdict", vs[0]);
    return q;
  }

  async function load() {
    if (!verdicts().length) {
      etag = "";
      data = { nodes: [], edges: [], truncated: false };
      render();
      return;
    }
    let r;
    try {
      r = await fetch("/api/v1/graph?" + apiQuery(), { headers: etag ? { "If-None-Match": etag } : {} });
    } catch (e) {
      status.textContent = "update failed";
      return;
    }
    if (r.status === 304) return;
    if (!r.ok) {
      status.textContent = "update failed: HTTP " + r.status;
      return;
    }
    etag = r.headers.get("ETag") || "";
    data = await r.json();
    render();
  }

  function groupOf(n) {
    if (n.kind === "ip") return n.scope === "private" ? "private" : "public";
    return n.kind;
  }

  function trim(s, max) {
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function portName(p) {
    return p.port === 0 ? "other/" + p.proto : (p.reply ? "reply " : "") + p.port + "/" + p.proto;
  }

  function portList(e) {
    const ps = e.ports.map(portName);
    return ps.length > 3 ? ps.slice(0, 3).join(" · ") + " +" + (ps.length - 3) : ps.join(" · ");
  }

  function render() {
    const nodes = new Map(data.nodes.map((n) => [n.id, n]));
    const sources = new Set(data.edges.map((e) => e.source));
    const left = data.nodes.filter((n) => sources.has(n.id)).sort((a, b) => a.label.localeCompare(b.label));
    const right = data.nodes.filter((n) => !sources.has(n.id));
    const pos = new Map();
    const svg = el("svg", { role: "group", "aria-label": "Connection map" });

    // Edges between two source containers loop around the left of the column.
    const lx0 = PAD + (data.edges.some((e) => sources.has(e.target)) ? ARC : 0);
    let y = PAD + 18;
    svg.append(el("text", { class: "map-group", x: lx0, y: PAD + 8 }, "Sources"));
    for (const n of left) {
      pos.set(n.id, { x: lx0, y, w: LEFT_W, left: true });
      y += NODE_H + GAP;
    }
    let height = y;
    const rx = lx0 + LEFT_W + COL_GAP;
    y = PAD;
    for (const [key, title] of GROUPS) {
      const members = right.filter((n) => groupOf(n) === key).sort((a, b) => a.label.localeCompare(b.label));
      if (!members.length) continue;
      svg.append(el("text", { class: "map-group", x: rx, y: y + 8 }, title));
      y += 18;
      for (const n of members) {
        pos.set(n.id, { x: rx, y, w: RIGHT_W });
        y += NODE_H + GAP;
      }
      y += GROUP_GAP - GAP;
    }
    height = Math.max(height, y, 120) + PAD;
    const width = rx + RIGHT_W + PAD;
    svg.setAttribute("width", width);
    svg.setAttribute("height", height);
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.classList.toggle("map-busy", data.edges.length > 40);

    if (!data.edges.length) {
      svg.append(el("text", { class: "map-empty", x: PAD, y: PAD + 40 }, "No connections in the last " + range + " match the filters."));
    }

    const edgeLayer = el("g");
    const maxFlows = Math.max(1, ...data.edges.map((e) => e.ports.reduce((s, p) => s + p.flows, 0)));
    for (const e of data.edges) {
      const a = pos.get(e.source), b = pos.get(e.target);
      if (!a || !b) continue;
      const x1 = a.x + a.w, y1 = a.y + NODE_H / 2, y2 = b.y + NODE_H / 2;
      let d, lx, ly, anchor = "end";
      if (b.left) {
        const x0 = a.x, bulge = Math.min(ARC - 10, 30 + Math.abs(y2 - y1) / 2);
        d = `M${x0},${y1} C${x0 - bulge},${y1} ${x0 - bulge},${y2} ${x0 - 2},${y2}`;
        lx = x0 - 6; ly = y2 - 4;
      } else {
        const x2 = b.x, mx = (x1 + x2) / 2;
        d = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2 - 2},${y2}`;
        lx = x2 - 8; ly = y2 - 4;
      }
      const flows = e.ports.reduce((s, p) => s + p.flows, 0);
      const sw = 1.2 + 3 * Math.log(1 + flows) / Math.log(1 + maxFlows);
      const label = `${nodes.get(e.source).label} → ${nodes.get(e.target).label}: ${portList(e)} (${e.verdict})`;
      edgeLayer.append(el("g", {
        class: "edge edge--" + e.verdict, "data-id": e.id, "data-source": e.source, "data-target": e.target,
        tabindex: 0, role: "button", "aria-label": label,
      },
      el("title", null, label),
      el("path", { class: "edge__hit", d }),
      el("path", { class: "edge__line", d, "stroke-width": sw.toFixed(2) }),
      el("text", { class: "edge__ports", x: lx, y: ly, "text-anchor": anchor }, portList(e))));
    }
    svg.append(edgeLayer);

    for (const n of data.nodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      const max = p.left ? 24 : 34;
      const badge = n.kind === "container" ? (n.status === "gone" ? "gone" : n.mode || "") : "";
      const g = el("g", {
        class: `node node--${n.kind}` + (n.status === "gone" ? " node--gone" : ""),
        "data-id": n.id, "data-kind": n.kind, tabindex: 0, role: "button",
        "aria-label": `${n.kind} ${n.label}` + (badge ? ` (${badge})` : ""),
        transform: `translate(${p.x},${p.y})`,
      },
      el("title", null, n.label + (n.image ? " · " + n.image : "")),
      el("rect", { width: p.w, height: NODE_H, rx: n.kind === "container" ? 5 : NODE_H / 2 }),
      el("text", { x: 10, y: NODE_H / 2 + 4 }, trim(n.label, badge ? max - 6 : max)));
      if (badge) g.append(el("text", { class: "node__badge", x: p.w - 8, y: NODE_H / 2 + 4, "text-anchor": "end" }, badge));
      svg.append(g);
    }

    root.replaceChildren(svg);
    const shown = data.edges.length;
    status.textContent = `${data.nodes.length} nodes · ${shown} connections · last ${range}` +
      (data.truncated ? " · showing the most recent only, narrow by container or time range" : "");
    if (selected && !(nodes.has(selected) || data.edges.some((e) => e.id === selected))) selected = "";
    highlight();
    if (selected) showDetail(false);
  }

  function highlight() {
    const items = root.querySelectorAll(".node, .edge");
    items.forEach((i) => i.classList.remove("is-dim", "is-active"));
    if (!selected) return;
    const keep = new Set([selected]);
    for (const e of data.edges) {
      if (e.id === selected) { keep.add(e.source); keep.add(e.target); }
      if (e.source === selected || e.target === selected) { keep.add(e.id); keep.add(e.source); keep.add(e.target); }
    }
    items.forEach((i) => {
      i.classList.toggle("is-dim", !keep.has(i.dataset.id));
      i.classList.toggle("is-active", i.dataset.id === selected);
    });
  }

  function when(ts) {
    return new Date(ts).toLocaleTimeString();
  }

  function portsTable(ports) {
    return el("table", null,
      el("thead", null, el("tr", null, ...["port", "flows", "allow", "drop", "reasons"].map((h) => el("th", null, h)))),
      el("tbody", null, ...ports.map((p) => el("tr", null,
        el("td", null, portName(p)), el("td", null, String(p.flows)),
        el("td", { class: "is-allow" }, String(p.allowed)), el("td", { class: "is-drop" }, String(p.dropped)),
        el("td", null, p.reasons.join(", "))))));
  }

  function showDetail(fetchFlows) {
    const nodes = new Map(data.nodes.map((n) => [n.id, n]));
    const edge = data.edges.find((e) => e.id === selected);
    const parts = [];
    if (edge) {
      const s = nodes.get(edge.source), t = nodes.get(edge.target);
      parts.push(el("h2", null, `${s.label} → ${t.label}`),
        el("div", { class: "is-" + edge.verdict }, edge.verdict),
        el("div", null, `first ${when(edge.first_seen)} · last ${when(edge.last_seen)}`),
        el("h3", null, "Ports"), portsTable(edge.ports));
      if (edge.queries) parts.push(el("h3", null, "Queried names"), el("ul", null, ...edge.queries.map((q) => el("li", null, q))));
      if (t.ips) parts.push(el("h3", null, "Addresses"), el("ul", null, ...t.ips.map((ip) => el("li", null, ip))));
      const old = !fetchFlows && detail.querySelector("#map-flows");
      const flows = old || el("div", { id: "map-flows" }, "loading…");
      parts.push(el("h3", null, "Recent flows"), flows);
      if (!old) loadFlows(s.label, edge.target, flows);
    } else {
      const n = nodes.get(selected);
      const edges = data.edges.filter((e) => e.source === selected || e.target === selected);
      parts.push(el("h2", null, n.label), el("div", null, n.kind + (n.image ? " · " + n.image : "") +
        (n.mode ? " · " + n.mode : "") + (n.status ? " · " + n.status : "")));
      if (n.ips) parts.push(el("h3", null, "Addresses"), el("ul", null, ...n.ips.map((ip) => el("li", null, ip))));
      parts.push(el("h3", null, "Connections"), el("ul", null, ...edges.map((e) => {
        const other = nodes.get(e.source === selected ? e.target : e.source);
        return el("li", { class: "is-" + e.verdict }, `${e.source === selected ? "→" : "←"} ${other.label} ${portList(e)}`);
      })));
      if (n.kind === "container" && !n.id.startsWith("if:")) {
        parts.push(el("p", null, el("a", { href: "/containers/" + encodeURIComponent(n.label), class: "btn" }, "Traffic history")));
      } else if (n.kind === "domain" || (n.kind === "ip" && n.label !== "IPv6")) {
        parts.push(el("p", null, el("a", { href: "/destinations?" + new URLSearchParams({ host: n.label }), class: "btn" }, "Destination history")));
      }
      if (n.kind === "container" && form.container.value !== n.label) {
        const b = el("button", { type: "button", class: "btn" }, "Show only " + n.label);
        b.addEventListener("click", () => focusOn(n.label));
        parts.push(b);
      }
    }
    detail.replaceChildren(...parts);
  }

  async function loadFlows(container, node, target) {
    const q = new URLSearchParams({ container, node, limit: 20 });
    try {
      const r = await fetch("/api/v1/graph/flows?" + q);
      const body = await r.json();
      const rows = (body.flows || []).map((f) => el("tr", { class: "is-" + f.verdict },
        el("td", null, when(f.ts)), el("td", null, `${f.dst_ip}:${f.dst_port}/${f.protocol}`), el("td", null, f.reason)));
      target.replaceChildren(rows.length ? el("table", null, el("tbody", null, ...rows)) : "none in the flow buffer");
    } catch (e) {
      target.textContent = "could not load flows";
    }
  }

  function focusOn(label) {
    if (![...form.container.options].some((o) => o.value === label)) form.container.append(el("option", { value: label }, label));
    form.container.value = label;
    changed();
  }

  function select(id) {
    selected = id;
    highlight();
    if (id) showDetail(true);
    else detail.replaceChildren(el("p", { class: "map-detail__hint" }, "Select a container, destination or connection."));
  }

  function changed() {
    toURL();
    load();
  }

  root.addEventListener("click", (ev) => {
    const item = ev.target.closest(".node, .edge");
    select(item && item.dataset.id !== selected ? item.dataset.id : "");
  });
  root.addEventListener("dblclick", (ev) => {
    const item = ev.target.closest(".node--container");
    if (item) focusOn(data.nodes.find((n) => n.id === item.dataset.id).label);
  });
  root.addEventListener("keydown", (ev) => {
    const item = ev.target.closest(".node, .edge");
    if (item && (ev.key === "Enter" || ev.key === " ")) {
      ev.preventDefault();
      select(item.dataset.id);
    } else if (ev.key === "Escape") {
      select("");
    }
  });
  form.addEventListener("change", changed);
  form.addEventListener("submit", (ev) => ev.preventDefault());
  document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });

  fromURL();
  toURL();
  load();
  setInterval(() => { if (!document.hidden) load(); }, 5000);
})();
