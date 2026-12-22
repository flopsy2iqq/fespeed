// Braid chart: one band per source, stacked bottom-up, so the outline of the
// stack is the combined speed. Bands are separated by a hairline of the
// background colour, which reads as twisted strands of one cable.

const HISTORY = 60;

export class BraidChart {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.series = new Map(); // id -> { color, values: number[] }
    this.order = [];
    this.max = 0;
    this.resize = this.resize.bind(this);
    new ResizeObserver(this.resize).observe(canvas);
    this.resize();
  }

  resize() {
    const dpr = window.devicePixelRatio || 1;
    const { width, height } = this.canvas.getBoundingClientRect();
    this.w = Math.max(1, width);
    this.h = Math.max(1, height);
    this.canvas.width = Math.round(this.w * dpr);
    this.canvas.height = Math.round(this.h * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.draw();
  }

  // push adds one sample per source; links: [{id, color, bps}] in stacking order.
  push(links) {
    const seen = new Set();
    this.order = links.map((l) => l.id);
    for (const l of links) {
      seen.add(l.id);
      let s = this.series.get(l.id);
      if (!s) {
        s = { color: l.color, values: new Array(HISTORY).fill(0) };
        this.series.set(l.id, s);
      }
      s.color = l.color;
      s.values.push(Math.max(0, l.bps || 0));
      if (s.values.length > HISTORY) s.values.shift();
    }
    for (const [id, s] of this.series) {
      if (!seen.has(id)) {
        s.values.push(0);
        s.values.shift();
        if (s.values.every((v) => v === 0)) this.series.delete(id);
      }
    }
    this.draw();
  }

  scaleMax() {
    return this.max;
  }

  draw() {
    const { ctx, w, h } = this;
    ctx.clearRect(0, 0, w, h);
    const styles = getComputedStyle(document.documentElement);
    const bg = styles.getPropertyValue("--bg").trim() || "#fff";
    const line = styles.getPropertyValue("--line").trim() || "#ddd";
    const ink = styles.getPropertyValue("--ink").trim() || "#000";

    const ids = this.order.filter((id) => this.series.has(id));
    for (const id of this.series.keys()) if (!ids.includes(id)) ids.push(id);

    // Stack.
    const totals = new Array(HISTORY).fill(0);
    const layers = ids.map((id) => {
      const s = this.series.get(id);
      const lower = totals.slice();
      for (let i = 0; i < HISTORY; i++) totals[i] += s.values[i] || 0;
      return { color: s.color, lower, upper: totals.slice() };
    });

    this.max = niceMax(Math.max(...totals, 1e6));
    const top = 18;
    const y = (v) => h - 1 - (v / this.max) * (h - top - 1);
    const x = (i) => (i / (HISTORY - 1)) * w;

    // Guide at the top of the scale; its value is printed above it.
    ctx.strokeStyle = line;
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 4]);
    ctx.beginPath();
    ctx.moveTo(0, Math.round(y(this.max)) + 0.5);
    ctx.lineTo(w, Math.round(y(this.max)) + 0.5);
    ctx.stroke();
    ctx.setLineDash([]);

    for (const layer of layers) {
      ctx.beginPath();
      tracePath(ctx, layer.upper.map((v, i) => [x(i), y(v)]), false);
      tracePath(ctx, layer.lower.map((v, i) => [x(i), y(v)]).reverse(), true);
      ctx.closePath();
      ctx.fillStyle = layer.color;
      ctx.globalAlpha = 0.88;
      ctx.fill();
      ctx.globalAlpha = 1;

      // Strand separator.
      ctx.beginPath();
      tracePath(ctx, layer.upper.map((v, i) => [x(i), y(v)]), false);
      ctx.strokeStyle = bg;
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    // Outline of the combined stream.
    ctx.beginPath();
    tracePath(ctx, totals.map((v, i) => [x(i), y(v)]), false);
    ctx.strokeStyle = ink;
    ctx.globalAlpha = 0.55;
    ctx.lineWidth = 1.2;
    ctx.stroke();
    ctx.globalAlpha = 1;

    // Baseline.
    ctx.strokeStyle = line;
    ctx.beginPath();
    ctx.moveTo(0, h - 0.5);
    ctx.lineTo(w, h - 0.5);
    ctx.stroke();
  }
}

// tracePath draws a monotone cubic through pts (Fritsch–Carlson), so the
// curve never overshoots below zero or above the true value.
function tracePath(ctx, pts, continuing) {
  const n = pts.length;
  if (n === 0) return;
  if (continuing) ctx.lineTo(pts[0][0], pts[0][1]);
  else ctx.moveTo(pts[0][0], pts[0][1]);
  if (n < 3) {
    for (let i = 1; i < n; i++) ctx.lineTo(pts[i][0], pts[i][1]);
    return;
  }
  const dx = [], dy = [], m = [];
  for (let i = 0; i < n - 1; i++) {
    dx.push(pts[i + 1][0] - pts[i][0]);
    dy.push(pts[i + 1][1] - pts[i][1]);
    m.push(dy[i] / dx[i]);
  }
  const t = [m[0]];
  for (let i = 1; i < n - 1; i++) {
    if (m[i - 1] * m[i] <= 0) t.push(0);
    else t.push((3 * (dx[i - 1] + dx[i])) / ((2 * dx[i] + dx[i - 1]) / m[i - 1] + (dx[i] + 2 * dx[i - 1]) / m[i]));
  }
  t.push(m[n - 2]);
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i];
    ctx.bezierCurveTo(
      pts[i][0] + h / 3, pts[i][1] + (t[i] * h) / 3,
      pts[i + 1][0] - h / 3, pts[i + 1][1] - (t[i + 1] * h) / 3,
      pts[i + 1][0], pts[i + 1][1],
    );
  }
}

function niceMax(v) {
  const steps = [1, 2, 2.5, 5, 10];
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const s of steps) if (s * p >= v * 1.08) return s * p;
  return 10 * p;
}
