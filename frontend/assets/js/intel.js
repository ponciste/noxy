// Threat intel (VirusTotal): the small icon next to URLs, domains, IPs and file hashes, the result panel on the right,
// and the case section with the queue and the budget. Everything VirusTotal returns is text nodes only, defanged.
import { api } from "./api.js";
import {
  h, panel, btn, grp, notice, kv, rawBlock, tag, table, openDrawer, toast, modal, closeModal,
  fmt, fmtS, fmtD, defangHost, defangUrl, icon, ibtn, itbtn, toggle, info, trashBtn, sicon, confirmDelete, clear, explorer,
} from "./ui.js";

const n = v => Number(v || 0).toLocaleString("en-US");
let TI = { sid: null, map: {}, rows: [], lists: null, key: false, enabled: true, url_lookup: "hash" };
let onChange = () => {};

export async function loadIntel(sid, refresh) {
  if (refresh) onChange = refresh;
  try { TI = Object.assign({ sid }, await api(`/api/sessions/${sid}/intel`)); }
  catch (_) { TI = { sid, map: {}, rows: [], lists: null, key: false, enabled: true }; }
  return TI;
}

// ---------------------------------------------------------------- pins
// Pin what needs another look: a pinned indicator goes to the top of every list it is in, and to the pinned section.
// Stored per case on the server; keys follow the server's rules (domains and hashes in lower case).
let PINS = { sid: null, set: new Set(), rows: [] };
let onPin = () => {};
// A "domain" that is an address (no DNS name seen) is pinned as an IP, so it matches the indicators list.
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const pinKind = (kind, v) => (kind === "domain" && (IPV4.test(v) || v.includes(":")) ? "ip" : kind);
// The server's rules, so a value it would refuse gets an empty slot instead of a button.
const PIN_OK = {
  url: v => /^https?:\/\/[^/]/i.test(v),
  domain: v => /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(v) && v.length <= 253,
  ip: v => IPV4.test(v) ? v.split(".").every(o => +o <= 255) : /^[0-9a-f:.]+$/i.test(v) && v.includes(":"),
  file: v => /^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/.test(v),
};
const pinNorm = (kind, value) => {
  let v = String(value ?? "").trim();
  const k = pinKind(kind, v);
  if (k === "domain" || k === "file") v = v.toLowerCase().replace(/\.$/, "");
  return PIN_OK[k] && v && v.length <= 2048 && !/[\s\x00-\x1f\x7f]/.test(v) && PIN_OK[k](v) ? [k, v] : null;
};
export const pinKey = (kind, value) => { const kv_ = pinNorm(kind, value); return kv_ ? `${kv_[0]}|${kv_[1]}` : ""; };
export async function loadPins(sid, refresh) {
  if (refresh) onPin = refresh;
  try { const r = await api(`/api/sessions/${sid}/pins`); PINS = { sid, rows: r.pins, set: new Set(r.pins.map(p => pinKey(p.kind, p.value))) }; }
  catch (_) { PINS = { sid, set: new Set(), rows: [] }; }
  return PINS;
}
export const pinRows = () => PINS.rows;
export const isPinned = (kind, value) => { const k = pinKey(kind, value); return !!k && PINS.set.has(k); };
// True when any of the (kind, value) pairs is pinned: for rows that carry more than one indicator.
export const anyPinned = (...pairs) => { for (let i = 0; i + 1 < pairs.length; i += 2) if (isPinned(pairs[i], pairs[i + 1])) return true; return false; };
export function pinBtn(kind, value) {
  const norm = pinNorm(kind, value);
  if (!norm) return h("span", { class: "pin-slot" });
  const key = `${norm[0]}|${norm[1]}`;
  const on = PINS.set.has(key);
  const label = on ? "unpin" : "pin: keep it on top and in the pinned section";
  return h("button", { type: "button", class: `pin ${on ? "on" : ""}`, "data-pin": key, title: label, "aria-label": label, "aria-pressed": String(on),
    onclick: async e => {
      e.stopPropagation(); e.preventDefault();
      const now = !PINS.set.has(key);
      try {
        await api(`/api/sessions/${PINS.sid}/pins`, { method: "POST", body: { kind: norm[0], value: norm[1], pinned: now } });
        now ? PINS.set.add(key) : PINS.set.delete(key);
        onPin();
      } catch (err) { toast(err.message, true); }
    } }, icon("pin", 13));
}

// ---------------------------------------------------------------- the name noxy looks up (same rules as the server)
function sharedSuffix(host) {
  for (const s of (TI.lists && TI.lists.shared) || []) if (host === s || host.endsWith("." + s)) return s;
  return null;
}
function registered(host) {
  const l = host.split(".");
  if (l.length <= 2) return host;
  const two = l.slice(-2).join(".");
  return ((TI.lists && TI.lists.multi) || []).includes(two) ? l.slice(-3).join(".") : two;
}
export function domainKey(host) {
  const hst = String(host || "").toLowerCase().replace(/\.$/, "");
  const suf = sharedSuffix(hst);
  return suf && hst !== suf ? hst : registered(hst);
}
function benignWhy(host) {
  const hst = String(host || "").toLowerCase();
  if (sharedSuffix(hst)) return null;
  return ((TI.lists && TI.lists.benign) || []).includes(registered(hst)) ? `known platform domain (${registered(hst)})` : null;
}
const PRIVATE = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.|::1$|fe80:|f[cd][0-9a-f]{2}:)/i;
const isHash = v => /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v || "");

function norm(kind, value) {
  if (!value) return null;
  if (kind === "domain") {
    if (/^[\d.]+$/.test(value) || value.includes(":")) return PRIVATE.test(value) ? null : ["ip", value];
    return ["domain", domainKey(value)];
  }
  if (kind === "ip") return PRIVATE.test(value) ? null : ["ip", value];
  if (kind === "file") return isHash(value) ? ["file", value.toLowerCase()] : null;
  if (kind === "url") return /^https?:\/\//i.test(value) ? ["url", value] : null;
  return null;
}
const stateOf = (k, v) => TI.map[`${k}|${v}`] || null;

// ---------------------------------------------------------------- icon
const ICON_TEXT = {
  malicious: "malicious in VirusTotal", suspicious: "suspicious or very new (VirusTotal)", clean: "VirusTotal: no detections",
  unknown: "not in VirusTotal", error: "lookup failed",
};
// An icon for one indicator, or null when there is nothing to look up (private addresses, odd values).
// The shield for a value that cannot be looked up (a file noxy has no copy, hence no hash, of): shown, not clickable.
export function tiOff(why) {
  return h("span", { class: "ti-ic ti-off", role: "img", title: `threat intel: ${why}`, "aria-label": `threat intel not available: ${why}` }, icon("shield", 13));
}

export function tiIcon(kind, value, opts = {}) {
  const kv_ = norm(kind, value);
  if (!kv_) return null;
  const [k, v] = kv_;
  const st = stateOf(k, v);
  const why = k === "domain" ? benignWhy(value) : null;
  let cls = "none", title = `threat intel: look up ${k === "file" ? "this hash" : `this ${k}`} in VirusTotal`;
  if (st && st.state === "done") { cls = st.verdict || "unknown"; title = `threat intel: ${ICON_TEXT[cls] || cls} (open)`; }
  else if (st && (st.state === "queued" || st.state === "running")) { cls = "queued"; title = "threat intel: waiting in the queue (open)"; }
  else if (st && st.state === "skipped") { cls = "benign"; title = `threat intel: not looked up automatically, ${st.detail || "known benign"} (click to look up)`; }
  else if (why) { cls = "benign"; title = `threat intel: ${why}, no lookup needed (click to look up anyway)`; }
  const b = h("button", { type: "button", class: `ti-ic ti-${cls}`, title, "aria-label": title }, icon("shield", 13));
  b.addEventListener("click", async e => {
    e.stopPropagation();
    e.preventDefault();                                   // inside a tree root's <summary>: do not fold it
    if (st && ["done", "queued", "running"].includes(st.state)) return openIntel(k, v, value);
    await lookup(k, v, value, opts);
  });
  return b;
}
// The shield comes first, so the values line up in a column; a value with nothing to look up keeps an empty slot.
export const withIcon = (content, kind, value) => h("span", { class: "ti-cell" }, pinBtn(kind, value),
  tiIcon(kind, value) || h("span", { class: "ti-slot" }), h("span", { class: "ti-txt" }, content));

async function lookup(kind, value, shown, opts = {}) {
  if (!TI.key) { toast("No VirusTotal key yet (threat intel section).", true); return; }
  try {
    const r = await api("/api/ti/lookup", { method: "POST", body: { value: kind === "domain" && opts.asEntered ? shown : value,
      as_entered: !!opts.asEntered, mode: opts.mode, force: !!opts.force, session: TI.sid } });
    TI.map[`${r.kind}|${r.value}`] = { state: "queued" };
    toast(`Queued: ${r.kind === "url" ? defangUrl(r.value) : defangHost(r.value)}`);
    onChange();
  } catch (e) { toast(e.message, true); }
}

function submitModal(url) {
  modal("submit to VirusTotal", h("div", {},
    h("p", { class: "med" }, "VirusTotal visits the page and shows the URL to its users. ",
      info("That can burn a one-time link, warn the operator, and expose what is in the URL (an email address, a token). Only URLs without victim data.")),
    rawBlock("url (defanged)", defangUrl(url)),
    h("div", { class: "row end" }, btn("cancel", closeModal), itbtn("send", "submit", async () => {
      try {
        await api("/api/ti/submit", { method: "POST", body: { url, confirm: true, session: TI.sid } });
        closeModal();
        toast("Queued. noxy looks it up again 2 minutes after VirusTotal accepts it.");
        onChange();
      } catch (e) { toast(e.message, true); }
    }, { cls: "primary" }))));
}

// ---------------------------------------------------------------- the result panel (right)
const ageText = d => (d == null ? "" : d < 1 ? "today" : d < 60 ? `${d} days` : d < 730 ? `${Math.round(d / 30)} months` : `${Math.round(d / 365)} years`);
const VPILL = { malicious: "high", suspicious: "med", clean: "ok", unknown: "info", error: "info" };
const VWORD = { malicious: "malicious", suspicious: "suspicious", clean: "no detections", unknown: "not in VirusTotal", error: "lookup failed" };
const showVal = (kind, v) => (kind === "url" ? defangUrl(v) : kind === "file" ? v : defangHost(v));

export async function openIntel(kind, value, shown) {
  let d;
  try { d = await api(`/api/ti/result?kind=${encodeURIComponent(kind)}&value=${encodeURIComponent(value)}`); }
  catch (e) { toast(e.message, true); return; }
  const r = d.result, job = d.job;
  const waiting = job && (job.state === "queued" || job.state === "running");
  const head = h("div", { class: "ti-head" },
    h("div", { class: "ti-val ti-cell" }, tiIcon(kind, value), showVal(kind, value)),
    r && r.stats && r.status === "found" ? h("span", { class: VPILL[r.verdict] || "muted", title: VWORD[r.verdict] || r.verdict },
      `${r.stats.malicious + r.stats.suspicious}/${r.stats.malicious + r.stats.suspicious + r.stats.harmless + r.stats.undetected} engines`) : null);
  const parts = [head];
  const meta = [];
  if (kind === "domain" && shown && String(shown).toLowerCase() !== value) meta.push(h("span", {}, `as ${defangHost(value)} `, info("The registered domain: age, rank and category live there.")));
  if (r) meta.push(h("span", {}, `looked up ${fmt(r.fetched)}${r.looked_up_by && kind === "url" ? ` by ${r.looked_up_by}` : ""}`));
  if (waiting) meta.push(h("span", {}, job.state === "running" ? "asking now" : "in the queue"));
  if (meta.length) parts.push(h("p", { class: "faint ti-meta" }, meta.flatMap((m, i) => (i ? [" · ", m] : [m]))));
  if (r && r.status === "error") parts.push(notice(`Lookup failed: ${r.error || "unknown error"}.`, "warn"));
  if (r && r.status === "not_found") {
    parts.push(kind === "url" && r.looked_up_by === "hash"
      ? h("div", { class: "notice" }, "Not found by hash. ", info("VirusTotal normalises URLs before hashing and does not publish how, so it may still know this URL. A full-URL lookup sends the URL itself; nothing visits the page."))
      : notice("Not in VirusTotal."));
  }
  if (r && r.status === "found") parts.push(...details(kind, r, value));
  if (kind === "domain") parts.push(...domainUrls(value));
  const acts = [];
  if (!waiting) acts.push(itbtn(r ? "refresh" : "search", r ? "again" : "look up", () => lookup(kind, value, shown, { force: true }), { title: "Ask VirusTotal now (one lookup)" }));
  if (kind === "url" && !waiting && (!r || r.looked_up_by !== "full URL")) acts.push(itbtn("search", "full URL", () => lookup(kind, value, shown, { mode: "full", force: true }), { title: "Look up by the full URL: the URL goes to VirusTotal, nothing visits the page" }));
  if (kind === "domain" && shown && String(shown).toLowerCase() !== value && !waiting) acts.push(itbtn("search", defangHost(shown), () => lookup(kind, value, shown, { asEntered: true, force: true }), { title: "Look up the exact hostname" }));
  if (kind === "url" && !waiting) acts.push(itbtn("send", "submit", () => submitModal(value), { title: "Submit for scanning: VirusTotal visits the page (asks first)" }));
  parts.push(h("div", { class: "row" }, grp(...acts)));
  if (r && r.link) parts.push(rawBlock("VirusTotal page (copy)", r.link));
  openDrawer(`threat intel: ${kind}`, ...parts);
}

function engines(r) {
  if (!r.detections || !r.detections.length) return null;
  return h("div", {}, h("h4", {}, "engines that flag it"),
    table([{ label: "engine", key: "engine" }, { label: "verdict", render: x => h("span", { class: x.category === "malicious" ? "high" : "med" }, x.category) },
      { label: "result", key: "result" }], r.detections).el);
}
const catList = c => [...new Set(Object.values(c || {}).map(v => String(v).toLowerCase()))].join(", ");
const fold = (title, ...kids) => h("details", { class: "ti-fold" }, h("summary", {}, title), ...kids);
const when = ts => (ts ? fmtD(ts) : "");

function details(kind, r, value) {
  const out = [];
  const rep = r.reputation == null ? "" : `${r.reputation}${r.votes && (r.votes.malicious || r.votes.harmless) ? ` (votes: ${r.votes.malicious} bad, ${r.votes.harmless} good)` : ""}`;
  if (kind === "domain") {
    const ranks = Object.entries(r.ranks || {}).sort((a, b) => a[1] - b[1]);
    out.push(kv([
      ["reputation", rep],
      ["age", r.created ? h("span", {}, `${fmtD(r.created)}, ${ageText(r.age_days)}`, r.age_days != null && r.age_days < 30 ? h("span", {}, " ", tag("new", "high")) : null) : "unknown"],
      ["category", catList(r.categories) || "none"],
      ["ranking", ranks.length ? ranks.slice(0, 3).map(([k, v]) => `${k} #${n(v)}`).join(", ") : tag("unranked")],
      ["registrar", r.registrar], ["tags", (r.tags || []).join(", ")],
    ]));
    const e = engines(r); if (e) out.push(e);
    if (r.dns && r.dns.length) out.push(fold(`DNS records (${r.dns.length})`,
      table([{ label: "type", key: "type" }, { label: "value", render: x => defangHost(x.value) }], r.dns).el));
    if (r.whois) out.push(fold("whois", rawBlock("whois", r.whois)));
  } else if (kind === "url") {
    const chain = (r.redirects || []).concat(r.final_url && !(r.redirects || []).includes(r.final_url) ? [r.final_url] : []);
    out.push(kv([
      ["lands on", chain.length > 1 ? "" : r.final_url && r.final_url !== value ? defangUrl(r.final_url) : ""],
      ["status", r.http_code ? String(r.http_code) : ""], ["title", r.title],
      ["time (first)", when(r.first_seen)], ["submissions", r.submissions == null ? "" : n(r.submissions)],
      ["reputation", rep], ["category", catList(r.categories)],
    ]));
    if (chain.length > 1) out.push(h("div", {}, h("h4", {}, "redirects"), h("ol", { class: "ti-chain" }, chain.map(u => h("li", {}, defangUrl(u))))));
    const e = engines(r); if (e) out.push(e);
    if (r.outgoing && r.outgoing.length) out.push(fold(`links on the page (${r.outgoing.length})`, h("ul", { class: "ti-chain" }, r.outgoing.map(u => h("li", {}, defangUrl(u))))));
  } else if (kind === "ip") {
    out.push(kv([["owner", r.as_owner ? `${r.as_owner}${r.asn ? ` (AS${r.asn})` : ""}` : ""], ["country", r.country], ["network", r.network], ["reputation", rep]]));
    const e = engines(r); if (e) out.push(e);
  } else if (kind === "file") {
    out.push(kv([["name", r.name], ["type", r.type], ["threat label", r.threat_label], ["size", r.size == null ? "" : `${n(r.size)} bytes`],
      ["time (first)", when(r.first_seen)], ["submissions", r.submissions == null ? "" : n(r.submissions)], ["reputation", rep]]));
    const e = engines(r); if (e) out.push(e);
    if ((r.names || []).length) out.push(fold(`other names (${r.names.length})`, h("ul", { class: "ti-chain" }, r.names.map(x => h("li", {}, x)))));
  }
  return out;
}

// URLs of this case on a domain: their redirect, so the domain panel answers "where does it send people".
function domainUrls(domain) {
  const urls = (TI.rows || []).filter(x => x.kind === "url" && x.result && x.result.status === "found" && (() => {
    try { return domainKey(new URL(x.value).hostname) === domain; } catch (_) { return false; }
  })());
  if (!urls.length) return [];
  return [h("div", {}, h("h4", {}, "redirects of this case's URLs on it"), h("ul", { class: "ti-chain" }, urls.map(x =>
    h("li", {}, defangUrl(x.value), " ", h("span", { class: "faint" }, x.result.final_url && x.result.final_url !== x.value ? `-> ${defangUrl(x.result.final_url)}` : "(no redirect seen)")))))];
}

// A block for the existing drawers (dns, tls, http, connection, indicator, file).
// ---------------------------------------------------------------- the case section
// The API key as one control: a chip with its last characters; click it to type a new one (Enter saves, Escape keeps it).
// Saving an empty field removes the key, after a confirmation.
function keyField(hint, done) {
  const wrap = h("span", { class: "keyf" });
  const save = async v => {
    try {
      const r = await api("/api/ti/key", { method: "POST", body: { key: v } });
      toast(r.key ? `Key saved (${r.key}).` : "Key removed.");
      done();
    } catch (e) { toast(e.message, true); }
  };
  const edit = () => {
    const inp = h("input", { type: "password", autocomplete: "off", class: "keyin", "aria-label": "VirusTotal API key",
      placeholder: hint ? "new key" : "API key", title: hint ? "Enter saves. Empty and Enter removes (asks first). Escape keeps the key." : "Paste the key, then Enter." });
    inp.addEventListener("keydown", e => {
      if (e.key === "Escape" && hint) { e.stopPropagation(); show(); }
      if (e.key !== "Enter") return;
      const v = inp.value.trim();
      if (v) save(v);
      else if (hint) confirmDelete("remove the key", "Remove the VirusTotal API key? Lookups stop until you add one again.", () => save(""));
    });
    if (hint) inp.addEventListener("blur", () => { if (!inp.value) setTimeout(show, 150); });
    clear(wrap).append(inp);
    if (hint) inp.focus();
  };
  const show = () => clear(wrap).append(h("button", { type: "button", class: "tag ok keychip", title: "change or remove the key", "aria-label": `API key ${hint}: change or remove`, onclick: edit }, hint));
  if (hint) show(); else edit();
  return wrap;
}

export async function intelSection(ctx, sid) {
  await loadIntel(sid, () => ctx.reload());
  let st;
  try { st = await api("/api/ti/status"); } catch (e) { return [notice(e.message, "warn")]; }
  const cfg = st.settings, now = Date.now() / 1000;
  const manual = h("input", { type: "text", placeholder: "URL, domain, IP or hash", "aria-label": "Indicator to look up", spellcheck: "false" });
  const go = async () => {
    const v = manual.value.trim();
    if (!v) return;
    try {
      const r = await api("/api/ti/lookup", { method: "POST", body: { value: v, session: sid } });
      toast(`Queued: ${r.kind === "url" ? defangUrl(r.value) : defangHost(r.value)}`);
      ctx.reload();
    } catch (e) { toast(e.message, true); }
  };
  manual.addEventListener("keydown", e => { if (e.key === "Enter") go(); });

  const setting = async body => { try { await api("/api/ti/settings", { method: "POST", body }); ctx.reload(); } catch (e) { toast(e.message, true); } };
  const w = st.worker || {};
  // Only a worker that cannot work is worth a line.
  const broken = st.key && ["paused", "error", "off", "not running"].includes(w.state);
  const statusPanel = panel("ti.status", "VirusTotal", {
    tools: info("Free key: 4 lookups a minute, 500 a day, non-commercial use. Lookups never visit a page; submitting does, after a confirmation. Files: only their hash.") },
  broken ? notice(`Lookups ${w.state === "paused" ? "paused" : "stopped"}${w.detail ? `: ${w.detail}` : ""}${w.next && w.next > now ? `, again at ${fmt(w.next)}` : ""}.`, "warn") : null,
  kv([
    ["key", keyField(st.key, () => ctx.reload())],
    ["look up", h("span", { class: "ti-row" }, manual, ibtn("search", "look up", go))],
    ["today", `${n(st.used_today)}/${n(cfg.per_day)}`],
    ["automatic", h("span", { class: "tgl-row" }, toggle(cfg.auto, v => setting({ auto: v }), null, { aria: "automatic lookups" }),
      info("The URL you open in a disposable, and its domain."))],
    ["full URL", h("span", { class: "tgl-row" }, toggle(cfg.url_lookup === "full", v => setting({ url_lookup: v ? "full" : "hash" }), null, { aria: "look URLs up by the full URL" }),
      info("Off: only a hash of the URL leaves noxy (private, may miss). On: the URL itself goes to VirusTotal (reliable); nothing visits the page."))],
  ]));

  const q = st.queue || [];
  const queuePanel = panel("ti.queue", "queue", { count: q.length, tools: q.length ? ibtn("x", "cancel all waiting", async () => {
    try { const r = await api("/api/ti/cancel", { method: "POST", body: {} }); toast(`Cancelled ${r.cancelled}.`); ctx.reload(); } catch (e) { toast(e.message, true); }
  }, { cls: "small" }) : null },
  q.length ? table([
    { label: "", render: j => showVal(j.kind, j.value), cls: "clip" },
    { label: "", render: j => (j.action === "submit" ? sicon("send", "submit for scanning", "high") : "") },
    { label: "", render: j => (j.state === "running" ? tag("now", "acc") : j.eta ? h("span", { class: "faint" }, j.eta - now < 5 ? "next" : `~${Math.ceil((j.eta - now) / 60)} min`) : "") },
    { label: "", render: j => (j.state === "queued" ? ibtn("x", "cancel", async e => {
      e.stopPropagation();
      try { await api("/api/ti/cancel", { method: "POST", body: { id: j.id } }); ctx.reload(); } catch (err) { toast(err.message, true); }
    }, { cls: "small bare" }) : "") },
  ], q, { open: j => openIntel(j.kind, j.value) }).el : null);

  const rows = (TI.rows || []).slice().reverse();
  const redirect = x => (x.kind === "url" && x.result && x.result.final_url && x.result.final_url !== x.value ? `-> ${defangUrl(x.result.final_url)}` : "");
  const verdictOf = x => (x.result ? x.result.verdict : x.job && x.job.state === "skipped" ? "skipped" : "waiting");
  const ex = explorer({
    id: `ti.results.${sid}`, rows, placeholder: "search...", pinned: x => isPinned(x.kind, x.value),
    facets: [
      { key: "kind", label: "type", options: [["url", "url"], ["domain", "domain"], ["ip", "ip"], ["file", "file"]], get: x => x.kind },
      { key: "verdict", label: "verdict", options: Object.entries(VWORD).map(([k, w]) => [k, w]).concat([["skipped", "skipped"], ["waiting", "waiting"]]), get: verdictOf },
    ],
    columns: [
      { label: "", cls: "wide", render: x => h("span", { class: "ti-cell" }, pinBtn(x.kind, x.value), tiIcon(x.kind, x.value), h("div", {}, h("div", { class: "ti-val2" }, showVal(x.kind, x.value)),
        redirect(x) ? h("div", { class: "muted ti-sub" }, redirect(x)) : null)) },
    ],
    search: x => `${x.value} ${x.result && x.result.final_url ? x.result.final_url : ""}`,
    emptyText: "Nothing looked up yet.", open: x => openIntel(x.kind, x.value),
  });
  const resultsPanel = panel("ti.results", "analyzed", { count: rows.length }, ex.el);

  return [statusPanel, queuePanel, resultsPanel];
}
