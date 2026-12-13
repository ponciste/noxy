// DOM helpers. Rule: sample-derived text only ever reaches the page through text nodes (never innerHTML).

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "data") for (const [dk, dv] of Object.entries(v)) el.dataset[dk] = dv;
    else el.setAttribute(k, v === true ? "" : v);
  }
  add(el, kids);
  return el;
}

function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === undefined || k === null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}

export function svg(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) el.setAttribute(k, v);
  for (const k of kids.flat()) if (k !== undefined && k !== null) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}

export function clear(el) { while (el.firstChild) el.firstChild.remove(); return el; }

// ---------------------------------------------------------------- formatting (all UTC, one format: "Oct 3, 12:20")
const pad = (n, w = 2) => String(Math.floor(n)).padStart(w, "0");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
// "Oct 3", with the year only when it is not this year ("Mar 2, 1997").
export function fmtD(ts) {
  if (ts == null || ts === "") return "";
  const d = new Date(ts * 1000);
  const y = d.getUTCFullYear() !== new Date().getUTCFullYear() ? `, ${d.getUTCFullYear()}` : "";
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}${y}`;
}
// "Oct 3, 12:20"; with seconds ("Oct 3, 12:20:15") where precision matters.
export function fmt(ts, withSeconds = false) {
  if (ts == null || ts === "") return "";
  const d = new Date(ts * 1000);
  // A one-digit day gets a figure space (as wide as a digit, invisible), so "Dec 2" and "Dec 12" line up in a column.
  const day = d.getUTCDate() < 10 ? fmtD(ts).replace(" ", " \u2007") : fmtD(ts);
  return `${day}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}${withSeconds ? `:${pad(d.getUTCSeconds())}` : ""}`;
}
export function fmtS(ts) { return fmt(ts, true); }
export function dur(sec) {
  if (sec == null) return "";
  if (sec < 60) return `${Math.round(sec)}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${pad(sec % 60)}s`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ${pad((sec % 3600) / 60)}m`;
  return `${Math.floor(sec / 86400)}d ${Math.floor((sec % 86400) / 3600)}h`;
}
export function ago(ts) {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts;
  return s < 10 ? "just now" : `${dur(s)} ago`;
}
export function into(ts, start) { return ts == null || start == null ? "" : `${dur(Math.max(0, ts - start))} into the session`; }
export function bytes(n) {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return i ? `${n.toFixed(1)} ${u[i]}` : `${n} B`;
}
export function defangHost(v) {
  if (!v) return v;
  if (v.includes(":") && !v.includes(".")) { const i = v.lastIndexOf(":"); return v.slice(0, i) + "[:]" + v.slice(i + 1); }
  const i = v.lastIndexOf(".");
  return i < 0 ? v : v.slice(0, i) + "[.]" + v.slice(i + 1);
}
export function defangDest(dest) {
  if (!dest) return dest;
  const m = /^(\[?[^\]]+\]?):(\d+)$/.exec(dest);
  return m ? `${defangHost(m[1])}:${m[2]}` : defangHost(dest);
}
export function defangUrl(u) {
  if (!u) return u;
  const v = u.replace(/^http/i, "hxxp");
  const m = /^([\w+.-]+:\/\/)([^/:?#\[]+|\[[^\]]+\])(.*)$/.exec(v);
  return m ? m[1] + defangHost(m[2]) + m[3] : v;
}
// Defang addresses inside free text (findings, beacons): URLs first, then bare IPv4 and host:port.
export function defangText(t) {
  if (!t) return t;
  return t.replace(/\b(?:https?|wss?|ftp):\/\/[^\s'"<>]+/gi, u => defangUrl(u))
    .replace(/\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})\b/g, "$1[.]$2")
    .replace(/\b((?:[a-z0-9-]+\.)+)(com|net|org|io|app|dev|xyz|top|ru|cn|info|biz|cc|me|co|site|online|link|live|vercel|pages|example)\b(?![.\w])/gi,
      (m, a, b) => a.slice(0, -1) + "[.]" + b);
}

// ---------------------------------------------------------------- small components
// Severity is shown by colour only (the row edge and the text); the word stays in the filters and the drawer.
export function sev(level) { return h("span", { class: `sev ${level}` }, level === "medium" ? "medium" : level); }
export function hx(text, title) { return h("span", { class: "hx", title: title || text }, text); }
export function tag(text, cls = "") { return h("span", { class: `tag ${cls}` }, text); }

// ---------------------------------------------------------------- icons
// One hand-drawn family (16 px grid, thin round stroke, no fill), inline SVG, no font, no external file.
// Icon-only buttons always carry their words as aria-label and tooltip. Every trash icon asks first.
const ICONS = {
  shield: "M8 1.5l5.5 2v4.2c0 3.3-2.3 5.8-5.5 6.8-3.2-1-5.5-3.5-5.5-6.8V3.5z",
  refresh: "M13 8a5 5 0 1 1-1.6-3.7M13.2 2.6v2.8h-2.8",
  terminal: "M2.5 3h11v10h-11zM4.8 6.2l2 1.8-2 1.8M8.2 10.2h3",
  globeplus: "M7 3a5 5 0 1 0 5 5M7 3c-1.7 1.4-1.7 8.6 0 10M7 3c1.2 1 1.6 3 1.7 5M2 8h7.5M12.5 1.5v4M10.5 3.5h4",
  external: "M9.5 2.5h4v4M13.5 2.5L7.5 8.5M11.5 9.5v3.5a.5.5 0 0 1-.5.5H3a.5.5 0 0 1-.5-.5V5a.5.5 0 0 1 .5-.5h3.5",
  download: "M8 2.5v7.5M4.8 7L8 10.2 11.2 7M3 13.5h10",
  copy: "M5.5 5.5h7.5v8H5.5zM3 10.5V2.5h7.5",
  filter: "M2.5 3h11l-4.2 5v4.3l-2.6 1.4V8z",
  x: "M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6",
  trash: "M2.8 4.5h10.4M6.3 4.5V2.8h3.4v1.7M4.3 4.5l.7 9h6l.7-9M6.8 7v4.2M9.2 7v4.2",
  plus: "M8 3v10M3 8h10",
  search: "M7 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM10 10l3.5 3.5",
  pause: "M5.5 3.5v9M10.5 3.5v9",
  play: "M5 3.2l7.5 4.8L5 12.8z",
  stop: "M4 4h8v8H4z",
  arrow: "M3 8h9.5M9 4.5L12.5 8 9 11.5",
  info: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM8 7.2v4M8 4.9v.2",
  check: "M3.5 8.5l3 3 6-7",
  send: "M8 10.5V2.5M4.8 5.7L8 2.5l3.2 3.2M3 13.5h10",
  up: "M8 13V3.5M4.5 7L8 3.5 11.5 7",
  down: "M8 3v9.5M4.5 9L8 12.5 11.5 9",
  ip: "M2.5 5.5h11v5h-11zM5 5.5v5M8 7.2v1.6M10.5 7.2v1.6",
  db: "M3 4c0-1 2.2-1.8 5-1.8s5 .8 5 1.8v8c0 1-2.2 1.8-5 1.8S3 13 3 12zM3 4c0 1 2.2 1.8 5 1.8S13 5 13 4M3 8c0 1 2.2 1.8 5 1.8S13 9 13 8",
  pin: "M6 2.5h4l-.6 4 2.1 2.2v1H4.5v-1l2.1-2.2zM8 9.7v3.8",
  dot: "M8 5.2a2.8 2.8 0 1 0 0 5.6 2.8 2.8 0 0 0 0-5.6z",
  box: "M8 1.8l5.5 3v6.4L8 14.2l-5.5-3V4.8zM2.5 4.8L8 7.8l5.5-3M8 7.8v6.4",
  lock: "M4 7.5h8v6H4zM5.8 7.5V5.2a2.2 2.2 0 0 1 4.4 0v2.3",
  warn: "M8 2.2l6 10.8H2zM8 6.5v3.2M8 11.3v.2",
  gear: "M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM8 1.6v1.8M8 12.6v1.8M1.6 8h1.8M12.6 8h1.8M3.5 3.5l1.3 1.3M11.2 11.2l1.3 1.3M3.5 12.5l1.3-1.3M11.2 4.8l1.3-1.3",
};
export function icon(name, size = 14) {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 16 16"); s.setAttribute("width", String(size)); s.setAttribute("height", String(size));
  s.setAttribute("aria-hidden", "true"); s.setAttribute("class", "ico");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", ICONS[name] || ICONS.x);
  s.append(p);
  return s;
}
// A status shown as an icon (not a button): the words are the tooltip and what a screen reader says.
export function sicon(name, label, cls = "") {
  return h("span", { class: `sico ${cls}`, role: "img", "aria-label": label, title: label }, icon(name));
}
// An icon-only button: the label is the tooltip and what a screen reader says.
export function ibtn(name, label, onclick, opts = {}) {
  return h("button", { type: "button", class: `btn ibtn ${opts.cls || ""}`, title: opts.title || label, "aria-label": label, onclick,
    disabled: opts.disabled }, icon(name));
}
// An icon with its words: for actions with consequences and noxy's own concepts.
export function itbtn(name, label, onclick, opts = {}) {
  return h("button", { type: "button", class: `btn itbtn ${opts.cls || ""}`, title: opts.title, onclick, disabled: opts.disabled },
    icon(name), h("span", {}, label));
}
// A trash icon that always asks first, so a misclick costs nothing.
export function trashBtn(label, question, onConfirm, opts = {}) {
  return ibtn("trash", label, e => { if (e) e.stopPropagation(); confirmDelete(label, question, onConfirm); },
    { cls: `danger ${opts.cls || ""}`, title: opts.title });
}
export function confirmDelete(title, question, onConfirm) {
  modal(title, h("div", {}, h("p", {}, question),
    h("div", { class: "row end" }, btn("cancel", closeModal), itbtn("trash", "delete", async () => { closeModal(); await onConfirm(); }, { cls: "danger" }))));
}
export function btn(label, onclick, opts = {}) {
  return h("button", { class: `btn ${opts.cls || ""}`, onclick, title: opts.title, type: "button", disabled: opts.disabled }, label);
}
// A row of joined buttons: actions that belong together.
export function grp(...buttons) { return h("span", { class: "grp" }, buttons.flat().filter(Boolean)); }
// An on/off switch (role="switch", announced as on or off). The label, if any, sits to its right and is part of the button.
export function toggle(on, onChange, label, opts = {}) {
  const b = h("button", { type: "button", role: "switch", "aria-checked": String(!!on), class: `tgl ${on ? "on" : ""} ${opts.cls || ""}`,
    title: opts.title || "", "aria-label": opts.aria || (typeof label === "string" ? label : null) || opts.title || "switch",
    onclick: e => { e.stopPropagation(); onChange(!on); } },
  h("span", { class: "tgl-track", "aria-hidden": "true" }, h("span", { class: "tgl-knob" })),
  label ? h("span", { class: "tgl-l" }, label) : null);
  return b;
}
// A short explanation behind an info icon: shown on hover, focus or click. Use sparingly.
export function info(text, label = "about this") {
  const pop = h("span", { class: "info-pop", role: "note" }, text);
  const b = h("button", { type: "button", class: "info-b", "aria-label": label, "aria-expanded": "false" }, icon("info", 13));
  const w = h("span", { class: "info" }, b, pop);
  b.addEventListener("click", e => { e.stopPropagation(); e.preventDefault(); const o = w.classList.toggle("open"); b.setAttribute("aria-expanded", String(o)); });
  return w;
}
// A choice out of several: a dropdown.
export function dropdown(options, value, onChange, label) {
  const sel = h("select", { class: "dd", "aria-label": label || "choice" },
    options.map(([v, l]) => h("option", { value: String(v), selected: String(v) === String(value) }, l)));
  sel.addEventListener("change", () => { const o = options.find(([v]) => String(v) === sel.value); onChange(o ? o[0] : sel.value); });
  return sel;
}
// Every panel folds: click its title. The state is kept per panel in this browser.
export function panel(id, title, opts = {}, ...kids) {
  const key = `fold.${id}`;
  let collapsed = store.get(key, !!opts.collapsed);
  const body = h("div", { class: "pbody" }, kids);
  const tools = opts.tools && [opts.tools].flat().filter(Boolean).length ? h("div", { class: "tools" }, opts.tools) : null;
  const caret = h("span", { class: "caret", "aria-hidden": "true" });
  const head = h("button", { type: "button", class: "ph", "aria-expanded": String(!collapsed) },
    caret, h("span", { class: "pt" }, title), opts.count != null ? h("span", { class: "n" }, `[${opts.count}]`) : null);
  const el = h("section", { class: `box ${opts.cls || ""} ${collapsed ? "collapsed" : ""}`, data: { panel: id } },
    h("h2", {}, head), tools, body);
  head.addEventListener("click", () => {
    collapsed = !collapsed;
    store.set(key, collapsed);
    el.classList.toggle("collapsed", collapsed);
    head.setAttribute("aria-expanded", String(!collapsed));
  });
  return el;
}
export function notice(text, cls = "") { return text ? h("div", { class: `notice ${cls}` }, text) : null; }
export function empty(art, title, text, ...actions) {
  return h("div", { class: "empty" }, art ? h("pre", {}, art) : null, h("div", {}, h("b", {}, title)),
    text ? h("div", {}, text) : null, actions.length ? h("div", { class: "acts" }, actions) : null);
}
export function kv(pairs) {
  const dl = h("dl", { class: "kv" });
  for (const [k, v] of pairs) if (v !== undefined && v !== null && v !== "") dl.append(h("dt", {}, k), h("dd", {}, v));
  return dl;
}
export function rawBlock(label, value) {
  const copy = ibtn("copy", `copy: ${label}`, async () => {
    try { await navigator.clipboard.writeText(value); toast("Copied raw value."); }
    catch (_) { toast("Clipboard not available here.", true); }
  });
  return h("div", {}, h("div", { class: "raw-h" }, h("span", {}, label), copy), h("div", { class: "raw" }, value));
}

// ---------------------------------------------------------------- tables (click a row to open it)
export function table(columns, rows, opts = {}) {
  const t = { columns, rows, filtered: rows, opts, el: null, body: null };
  const thead = h("thead", {}, h("tr", {}, columns.map((c, i) => {
    const th = h("th", { class: [c.num ? "num" : "", c.sort ? "sortable" : ""].join(" ") }, c.label);
    if (c.sort && opts.onSort) {
      const s = opts.sortState || {};
      if (s.col === i) th.append(h("span", { class: "sd" }, s.dir > 0 ? " \u2191" : " \u2193"));
      th.setAttribute("tabindex", "0");
      th.setAttribute("role", "button");
      th.title = "sort";
      th.addEventListener("click", () => opts.onSort(i));
    }
    return th;
  })));
  t.body = h("tbody");
  t.el = h("table", { class: "tbl" }, thead, t.body);
  t.render = () => {
    clear(t.body);
    if (!t.filtered.length) {
      t.body.append(h("tr", {}, h("td", { colspan: columns.length, class: "faint" }, opts.emptyText || "nothing here")));
      return;
    }
    t.filtered.forEach(r => {
      const cls = [opts.open ? "row" : "", opts.dim && opts.dim(r) ? "dim" : "", opts.rowCls ? opts.rowCls(r) : ""].join(" ");
      const tr = h("tr", { class: cls },
        columns.map(c => h("td", { class: [c.cls, c.num ? "num" : ""].filter(Boolean).join(" ") }, c.render ? c.render(r) : r[c.key])));
      if (opts.open) tr.addEventListener("click", () => {
        for (const x of t.body.querySelectorAll("tr.sel")) x.classList.remove("sel");
        tr.classList.add("sel");
        opts.open(r);
      });
      t.body.append(tr);
    });
  };
  t.render();
  return t;
}

// ---------------------------------------------------------------- shared time window (drag on a timeline)
const winSubs = new Set();
export const timeWin = {
  v: null,                                   // {sid, a, b} in epoch seconds
  get(sid) { return this.v && this.v.sid === sid ? this.v : null; },
  set(v) { this.v = v; for (const f of [...winSubs]) f(v); },
  on(f) { winSubs.add(f); },
  reset() { winSubs.clear(); },
};

// Histogram of event times; drag across it to focus every table on the page on that window.
export function timeline(sid, title, times, start, end) {
  const W = 600, H = 44, N = 72;
  end = Math.max(end, start + 60);
  const width = (end - start) / N;
  const bins = new Array(N).fill(0);
  for (const t of times) { const i = Math.floor((t - start) / width); if (i >= 0 && i < N) bins[i]++; }
  const max = Math.max(1, ...bins);
  const g = svg("svg", { class: "hist brush", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img",
    "aria-label": `${title}: drag to choose a time window` }, svg("line", { x1: 0, y1: H - 0.5, x2: W, y2: H - 0.5 }));
  bins.forEach((v, i) => {
    if (!v) return;
    const bh = Math.max(2, (v / max) * (H - 3));
    g.append(svg("rect", { x: i * (W / N) + 0.5, y: H - 1 - bh, width: Math.max(1, W / N - 1), height: bh, class: v === max ? "hot" : "" },
      svg("title", {}, `${fmt(start + i * width)}  ${v}`)));
  });
  const sel = svg("rect", { class: "selwin", x: 0, y: 0, width: 0, height: H });
  g.append(sel, svg("title", {}, "drag to focus every table on a time window"));
  const label = h("span", { class: "winl" });
  const clearB = ibtn("x", "clear the time window: all of the session", () => timeWin.set(null), { cls: "small" });
  const draw = () => {
    const w = timeWin.get(sid);
    if (w) {
      const x1 = ((w.a - start) / (end - start)) * W, x2 = ((w.b - start) / (end - start)) * W;
      sel.setAttribute("x", Math.max(0, x1)); sel.setAttribute("width", Math.max(2, Math.min(W, x2) - Math.max(0, x1)));
      label.textContent = `window ${fmt(w.a, true)} to ${fmt(w.b, true)}`;
      label.classList.add("acc");
      clearB.hidden = false;
    } else {
      sel.setAttribute("width", 0);
      label.textContent = "";
      label.classList.remove("acc");
      clearB.hidden = true;
    }
  };
  let x0 = null;
  const toTs = ev => { const r = g.getBoundingClientRect(); return start + Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)) * (end - start); };
  g.addEventListener("pointerdown", ev => { x0 = toTs(ev); g.setPointerCapture(ev.pointerId); });
  g.addEventListener("pointermove", ev => {
    if (x0 == null) return;
    const x1 = toTs(ev), a = Math.min(x0, x1), b = Math.max(x0, x1);
    sel.setAttribute("x", ((a - start) / (end - start)) * W); sel.setAttribute("width", ((b - a) / (end - start)) * W);
  });
  g.addEventListener("pointerup", ev => {
    if (x0 == null) return;
    const x1 = toTs(ev), a = Math.min(x0, x1), b = Math.max(x0, x1);
    x0 = null;
    if (b - a < (end - start) / 200) { timeWin.set(null); return; }      // a click clears
    timeWin.set({ sid, a, b });
  });
  timeWin.on(draw);
  draw();
  return h("div", { class: "tl" }, g, h("div", { class: "hist-l" }, h("span", {}, fmt(start)), h("span", { class: "winbar" }, label, clearB), h("span", {}, fmt(end))));
}

// ---------------------------------------------------------------- explorer: a table with one filter box
// One search box. Facets and grouping sit behind a single "filters" button; active filters show as small chips you
// can clear. Background rows (noise rules, common infrastructure) are one quiet line under the table.
// Filter state lives in memory per explorer id, so a refresh (or a live update) keeps what you were looking at.
const EXP = new Map();
const num = n => Number(n || 0).toLocaleString("en-US");

const expDefaults = () => ({ q: "", facets: {}, toggles: {}, group: "", sort: null, limit: 200, open: false });
// Open another explorer with a filter already set (used by "show these" links between views).
export function presetFilter(id, patch) { EXP.set(id, Object.assign(EXP.get(id) || expDefaults(), patch)); }

export function explorer(spec) {
  const st = EXP.get(spec.id) || Object.assign(expDefaults(), { limit: spec.pageSize || 200 });
  EXP.set(spec.id, st);
  for (const t of spec.toggles || []) if (st.toggles[t.key] === undefined) st.toggles[t.key] = !!t.def;
  const root = h("div", { class: "exp" });
  const bar = h("div", { class: "fbar" });
  const fpanel = h("div", { class: "fpanel" });
  const out = h("div", { class: "scroll" });
  const foot = h("div", { class: "pager" });
  root.append(bar, fpanel, out, foot);
  const api = { filtered: [] };

  const inWin = r => {
    const w = spec.sid != null ? timeWin.get(spec.sid) : null;
    if (!w || !spec.time) return true;
    const [a, b] = spec.time(r);
    return (b ?? a) >= w.a && a <= w.b;
  };
  const passToggles = r => (spec.toggles || []).every(t => st.toggles[t.key] || !t.hide(r));
  const passFacets = (r, except) => (spec.facets || []).every(f => {
    if (f.key === except) return true;
    const sel = st.facets[f.key];
    return !sel || !sel.length || sel.includes(f.get(r));
  });
  const passSearch = (r, search) => {
    if (!st.q) return true;
    const q = st.q.toLowerCase();
    return (search ? search(r) : JSON.stringify(r)).toLowerCase().includes(q);
  };
  const reset = () => { st.limit = spec.pageSize || 200; };
  const activeFacets = () => (spec.facets || []).flatMap(f => (st.facets[f.key] || []).map(v => [f, v]));
  const hasOptions = (spec.facets || []).length || (spec.groups && spec.groups.length > 1);

  function buildBar() {
    clear(bar);
    const input = h("input", { class: "filter", type: "search", placeholder: spec.placeholder || "search...", value: st.q, "aria-label": "Search the rows" });
    let tmo = null;
    input.addEventListener("input", () => { clearTimeout(tmo); tmo = setTimeout(() => { st.q = input.value; reset(); render(); }, 120); });
    bar.append(input);
    const act = activeFacets();
    const g = (spec.groups || []).find(x => x.key === st.group && x.key);
    if (hasOptions) {
      const n = act.length + (g ? 1 : 0);
      bar.append(h("button", { type: "button", class: `btn small ftoggle ${st.open ? "on" : ""}`, "aria-expanded": String(st.open),
        title: st.open ? "hide filters" : "filters", "aria-label": n ? `filters, ${n} active` : "filters",
        onclick: () => { st.open = !st.open; buildBar(); } }, icon("filter", 13), n ? h("span", { class: "fcount" }, String(n)) : null));
    }
    for (const [f, v] of act) {
      const label = (f.options.find(o => o[0] === v) || [v, v])[1];
      bar.append(h("button", { type: "button", class: `btn chip on ${f.cls ? f.cls(v) : ""}`, title: `${f.label || f.key}: clear`,
        onclick: () => { st.facets[f.key] = (st.facets[f.key] || []).filter(x => x !== v); reset(); buildBar(); render(); } }, label, h("span", { class: "x" }, "\u00d7")));
    }
    if (g) bar.append(h("button", { type: "button", class: "btn chip on", title: "back to rows",
      onclick: () => { st.group = ""; st.sort = null; buildBar(); render(); } }, g.label, h("span", { class: "x" }, "\u00d7")));
    bar.append(h("span", { class: "sp" }));
    if (spec.actions) bar.append(grp(spec.actions));
    buildPanel();
  }

  function buildPanel() {
    clear(fpanel);
    fpanel.hidden = !st.open || !hasOptions;
    if (fpanel.hidden) return;
    const base = spec.rows.filter(r => inWin(r) && passToggles(r));
    for (const f of spec.facets || []) {
      const g = h("span", { class: "grp chips", role: "group", "aria-label": f.label || f.key });
      const sel = st.facets[f.key] || [];
      for (const [v, l] of f.options) {
        const n = base.filter(r => passFacets(r, f.key) && f.get(r) === v).length;
        if (!n && !sel.includes(v) && f.hideEmpty !== false) continue;
        g.append(h("button", { type: "button", class: `btn chip ${sel.includes(v) ? "on" : ""} ${f.cls ? f.cls(v) : ""}`, "aria-pressed": String(sel.includes(v)),
          onclick: () => { st.facets[f.key] = sel.includes(v) ? sel.filter(x => x !== v) : [...sel, v]; reset(); buildBar(); render(); } },
        l, h("span", { class: "cn" }, num(n))));
      }
      if (g.childNodes.length) fpanel.append(h("div", { class: "frow" }, h("span", { class: "faint lbl" }, f.label || f.key), g));
    }
    if (spec.groups && spec.groups.length > 1) {
      fpanel.append(h("div", { class: "frow" }, h("span", { class: "faint lbl" }, "show"),
        dropdown(spec.groups.map(g => [g.key, g.label]), st.group, v => { st.group = v; st.sort = null; buildBar(); render(); }, "grouping")));
    }
  }

  function render() {
    const g = (spec.groups || []).find(x => x.key === st.group) || null;
    let rows = spec.rows.filter(r => inWin(r) && passToggles(r) && passFacets(r));
    const allCols = g && g.columns ? g.columns : spec.columns;
    if (g && g.agg) rows = g.agg(rows);
    rows = rows.filter(r => passSearch(r, g && g.search ? g.search : spec.search));
    // Newest first: rows come oldest first; a list with times shows them the other way round unless you sort.
    // (A tree keeps its order: children follow their parent.)
    // A list can set its own order (indicators: URLs, then domains, then IPs).
    if (!st.sort && spec.order && !(g && g.agg)) rows = [...rows].sort(spec.order);
    else if (!st.sort && spec.time && !spec.flat && !(g && g.agg)) rows = [...rows].reverse();
    if (st.sort && allCols[st.sort.col] && allCols[st.sort.col].sort) {
      const k = allCols[st.sort.col].sort, d = st.sort.dir;
      rows = [...rows].sort((a, b) => { const x = k(a), y = k(b); return (x > y ? 1 : x < y ? -1 : 0) * d; });
    }
    // Pinned rows go first, in their order; a tree keeps its order (children follow their parent).
    if (spec.pinned && !spec.flat && !(g && g.agg)) {
      const top = [], rest = [];
      for (const r of rows) (spec.pinned(r) ? top : rest).push(r);
      rows = top.concat(rest);
    }
    api.filtered = rows;
    // A column whose value is the same on every row says nothing: hide it (e.g. one user for every process).
    const columns = allCols.filter(c => !c.same || rows.length < 2 || new Set(rows.map(c.same)).size > 1);
    const filtering = !!st.q || Object.values(st.facets).some(v => v && v.length) || (spec.sid != null && !!timeWin.get(spec.sid));
    const slice = rows.slice(0, st.limit);
    const t = table(columns, slice, {
      emptyText: spec.rows.length ? (filtering ? "nothing matches the filter" : (spec.quietText || "only background so far")) : (spec.emptyText || "nothing here"),
      open: g && g.agg ? (g.drill ? (r => { st.q = g.drill(r); st.group = ""; st.sort = null; buildBar(); render(); }) : null) : spec.open,
      dim: g && g.agg ? g.dim : spec.dim, rowCls: g && g.agg ? null : spec.rowCls,
      sortState: st.sort && { col: columns.indexOf(allCols[st.sort.col]), dir: st.sort.dir }, onSort: ci => { const i = allCols.indexOf(columns[ci]); st.sort = st.sort && st.sort.col === i ? { col: i, dir: -st.sort.dir } : { col: i, dir: 1 }; render(); },
      filtering,
    });
    if (spec.flat && filtering) t.el.classList.add("flat");
    clear(out).append(t.el);
    clear(foot);
    if (spec.rows.length) {
      // The panel title already has the count: say "12 of 18" only while filtering, or the groups while grouping.
      const sep = () => (foot.childNodes.length ? foot.append(h("span", { class: "faint" }, " · ")) : null);
      if (g && g.agg) foot.append(h("span", { class: "faint" }, `${num(rows.length)} group${rows.length === 1 ? "" : "s"}`));
      else if (filtering) foot.append(h("span", { class: "faint" }, `${num(rows.length)} of ${num(spec.rows.length)}`));
      for (const tg of spec.toggles || []) {
        const hidden = spec.rows.filter(r => inWin(r) && tg.hide(r)).length;
        if (!hidden) continue;
        const on = !!st.toggles[tg.key];
        sep();
        foot.append(toggle(on, v => { st.toggles[tg.key] = v; reset(); buildBar(); render(); }, `${num(hidden)} ${tg.label}`,
            { cls: "small", aria: `show ${tg.label} (${num(hidden)} rows, dimmed)`,
              title: `${on ? "shown, dimmed" : "hidden"}${tg.title ? `: ${tg.title}` : ""}` }));
      }
      if (rows.length > st.limit) {
        sep();
        foot.append(h("span", { class: "faint" }, `showing ${num(st.limit)} `),
          btn("show 500 more", () => { st.limit += 500; render(); }, { cls: "small" }));
      }
    }
    if (spec.onChange) spec.onChange(rows);
    if (spec.onRender) spec.onRender();
  }
  if (spec.sid != null) timeWin.on(() => { buildBar(); render(); });
  buildBar();
  render();
  api.el = root;
  return api;
}

export function aggregate(rows, keyFn, init, step) {
  const m = new Map();
  for (const r of rows) {
    const k = keyFn(r);
    let a = m.get(k);
    if (!a) { a = init(r); m.set(k, a); }
    step(a, r);
  }
  return [...m.values()];
}

// ---------------------------------------------------------------- terminal recipes
export function cmdRow(cmd) {
  const copy = ibtn("copy", "copy the command", async () => {
    try { await navigator.clipboard.writeText(cmd); toast("Copied."); } catch (_) { toast("Clipboard not available here.", true); }
  }, { cls: "small" });
  return h("div", { class: "cmd" }, h("code", {}, cmd), copy);
}

export function recipeCard(r) {
  const cls = r.safety === "read-only" ? "" : r.safety.startsWith("sudo") ? "med" : "warn";
  return h("div", { class: "recipe" },
    h("div", { class: "rh" }, h("span", {}, r.title), tag(r.safety, cls)),
    cmdRow(r.cmd),
    h("details", { class: "explain" }, h("summary", {}, "explain"),
      h("dl", { class: "kv parts" }, r.parts.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      r.note ? h("p", { class: "faint" }, r.note) : null));
}

// ---------------------------------------------------------------- drawer, modal, toast
const $ = id => document.getElementById(id);

export function openDrawer(title, ...sections) {
  const d = $("drawer");
  clear(d);
  d.append(h("header", {}, h("h3", {}, title), ibtn("x", "close", closeDrawer)), h("div", { class: "body" }, sections));
  d.hidden = false;
  d.scrollTop = 0;
}
export function closeDrawer() { const d = $("drawer"); d.hidden = true; clear(d); }
export function drawerOpen() { return !$("drawer").hidden; }

let modalClose = null;
export function modal(title, content) {
  const scrim = $("scrim");
  clear(scrim);
  const m = h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
    h("div", { class: "mhead" }, h("h2", {}, title), ibtn("x", "close", () => closeModal(), { cls: "bare" })), content);
  scrim.append(m);
  scrim.hidden = false;
  const onScrim = e => { if (e.target === scrim) closeModal(); };
  scrim.addEventListener("click", onScrim);
  const onKey = e => { if (e.key === "Escape") closeModal(); };       // closing a dialog, not a shortcut
  document.addEventListener("keydown", onKey);
  modalClose = () => { scrim.removeEventListener("click", onScrim); document.removeEventListener("keydown", onKey); scrim.hidden = true; clear(scrim); modalClose = null; };
  const first = (content && content.querySelector && (content.querySelector("input,select,textarea") || content.querySelector("button"))) || m.querySelector("button");
  if (first) first.focus();
  return closeModal;
}
export function closeModal() { if (modalClose) modalClose(); }
export function modalOpen() { return !!modalClose; }

export function toast(msg, err = false) {
  const t = h("div", { class: `toast ${err ? "err" : ""}` }, msg);
  $("toasts").append(t);
  setTimeout(() => t.remove(), err ? 7000 : 3500);
}

// ---------------------------------------------------------------- per-viewer settings (best effort)
export const store = {
  get(k, d) { try { const v = localStorage.getItem("noxy." + k); return v === null ? d : JSON.parse(v); } catch (_) { return d; } },
  set(k, v) { try { localStorage.setItem("noxy." + k, JSON.stringify(v)); } catch (_) { /* private mode */ } },
};
