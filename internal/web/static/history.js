// Traffic history chart: polls the history API named by #history-chart's
// data-src and draws allowed / blocked / observed per bucket with uPlot. A
// series with containers (destination statistics) adds unique containers on
// a second axis. Also refreshes the totals tiles ([data-total]).
(function () {
  "use strict";
  const mount = document.getElementById("history-chart");
  if (!mount || !window.uPlot) return;
  const LEGEND = 36;
  let chart = null, withContainers = false;

  function cssVar(name, fallback) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
  }

  function series(label, colour) {
    return { label, stroke: colour, fill: colour + "33", width: 1.5, paths: uPlot.paths.stepped({ align: 1 }), points: { show: false } };
  }

  function build(containers) {
    const axis = { stroke: cssVar("--text-muted", "#94a3b8"), grid: { stroke: cssVar("--border", "#1e293b") } };
    const s = [
      {},
      series("allowed", cssVar("--allow-2", "#22c55e")),
      series("blocked", cssVar("--block", "#f87171")),
      series("observed", cssVar("--info", "#67e8f9")),
    ];
    const axes = [axis, Object.assign({}, axis, { label: "flows", incrs: [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 1e4, 2e4, 5e4, 1e5, 1e6] })];
    const scales = { x: { time: true }, y: { range: (u, min, max) => [0, Math.max(1, max)] } };
    if (containers) {
      s.push({ label: "containers", stroke: cssVar("--warn", "#fbbf24"), width: 1.5, dash: [4, 3], scale: "c",
        paths: uPlot.paths.stepped({ align: 1 }), points: { show: false } });
      axes.push(Object.assign({}, axis, { label: "containers", scale: "c", side: 1, grid: { show: false },
        incrs: [1, 2, 5, 10, 20, 50, 100, 200, 500], values: (u, splits) => splits.map((v) => String(v)) }));
      scales.c = { range: (u, min, max) => [0, Math.max(1, max)] };
    }
    if (chart) chart.destroy();
    chart = new uPlot({
      width: mount.clientWidth,
      height: Math.max(120, mount.clientHeight - LEGEND),
      scales, axes, series: s,
      legend: { show: true },
      cursor: { drag: { x: false, y: false } },
    }, null, mount);
    withContainers = containers;
  }

  function draw(body) {
    const pts = body.series || [];
    const containers = mount.dataset.containers === "true";
    if (!chart || containers !== withContainers) build(containers);
    const data = [
      pts.map((p) => Date.parse(p.ts) / 1000),
      pts.map((p) => p.allowed),
      pts.map((p) => p.blocked),
      pts.map((p) => p.observed),
    ];
    if (containers) data.push(pts.map((p) => p.containers || 0));
    chart.setData(data);
    mount.dataset.points = String(pts.length);
    for (const k of ["allowed", "blocked", "observed"]) {
      document.querySelectorAll(`[data-total="${k}"]`).forEach((el) => {
        el.textContent = Number(body.totals[k]).toLocaleString("en-US");
      });
    }
  }

  async function load() {
    try {
      const r = await fetch(mount.dataset.src, { headers: { Accept: "application/json" } });
      if (!r.ok) {
        mount.dataset.error = String(r.status);
        return;
      }
      draw(await r.json());
    } catch (e) {
      mount.dataset.error = String(e);
    }
  }

  load();
  setInterval(() => { if (!document.hidden) load(); }, 30000);
  new ResizeObserver(() => { if (chart) chart.setSize({ width: mount.clientWidth, height: Math.max(120, mount.clientHeight - LEGEND) }); }).observe(mount);
})();
