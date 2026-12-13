// The views. Every panel folds; every long table filters, groups and pages. Sample-derived text is text nodes only.
// Terminal equivalents live in one place only: the lab page.
import { api, download } from "./api.js";
import {
  h, panel, btn, grp, notice, explorer, aggregate, presetFilter, timeline, table, sev, hx, tag, empty, kv, rawBlock,
  openDrawer, closeDrawer, modal, closeModal, toast, store, fmt, fmtS, dur, into, bytes, defangHost, defangDest,
  defangText, defangUrl, recipeCard, cmdRow, clear,
  icon, ibtn, itbtn, trashBtn, toggle, info, dropdown, fmtD, sicon,
} from "./ui.js";
import { loadIntel, tiIcon, tiOff, withIcon, intelSection, openIntel, loadPins, isPinned, anyPinned, pinBtn, pinRows } from "./intel.js";

const ART_IDLE = " _ __   ___ __  __ _   _\n| '_ \\ / _ \\\\ \\/ /| | | |\n| | | | (_) |>  < | |_| |\n|_| |_|\\___//_/\\_\\ \\__, |\n                   |___/";
const ART_CUP = "   ( (\n    ) )\n  ........\n  |      |]\n  \\      /\n   `----'";
const SEV_FACET = { key: "sev", label: "severity", options: [["high", "high"], ["medium", "medium"], ["info", "other"]], get: r => r.sev, cls: v => `c-${v}` };
const sevCls = r => (r.noise ? "" : r.sev === "high" ? "sev-high" : r.sev === "medium" ? "sev-medium" : "");
const whatCell = (text, level) => h("span", { class: level === "high" ? "high" : level === "medium" ? "med" : "" }, text);
const n = v => Number(v || 0).toLocaleString("en-US");

function treePrefix(p) {
  if (!p.depth) return "";
  const t = p.trail || [];
  return t.slice(0, -1).map(last => (last ? "   " : "│  ")).join("") + (t[t.length - 1] ? "└─ " : "├─ ");
}

const EXPORT_FORMATS = {
  pdf: "Report with tables; background in an appendix.",
  csv: "One CSV per table, in a zip.",
  json: "Every table as JSON.",
  tuning: "Everything, scrubbed, for tuning noxy's rules. Tuning cases only.",
};

function exportModal(x) {
  const list = Array.isArray(x) ? x : [x];
  if (!list.length) return;
  const s = list[0];
  let fmtSel = "pdf";
  const desc = h("span", { class: "faint" }, EXPORT_FORMATS.pdf);
  const pick = dropdown([["pdf", "PDF"], ["csv", "CSV"], ["json", "JSON"], ["tuning", "tuning bundle"]], fmtSel, v => { fmtSel = v; desc.textContent = EXPORT_FORMATS[v]; }, "export format");
  const go = async () => {
    try {
      toast("Exporting...");
      const r = list.length === 1 ? await api(`/api/sessions/${s.id}/export`, { method: "POST", body: { format: fmtSel } })
        : await api("/api/exports", { method: "POST", body: { ids: list.map(c => c.id), format: fmtSel } });
      closeModal();
      await download(`/api/exports/${r.name}`, r.name);
      toast(`Saved ${r.name} in data/exports (${bytes(r.size)}). Move it out with qvm-copy.`);
    } catch (e) { toast(e.message, true); }
  };
  modal(list.length === 1 ? `export: ${s.name}` : `export ${list.length} cases`, h("div", {},
    h("div", { class: "row start" }, pick, desc, info("Text only: captures and samples never leave the lab. Kept in data/exports and downloaded; move it out with qvm-copy.")),
    h("div", { class: "row end" }, itbtn("download", "export", go, { cls: "primary" }))));
}

const IOC_RANK = { url: 0, domain: 1, ip: 2 };
// Encrypted Client Hello: the name is from DNS, the wire showed the provider's (or nothing better was found).
const echTag = r => h("span", { class: "tag ech", title: r.name !== r.outer ? `Encrypted Client Hello: the wire showed ${r.outer}; name from DNS` : "Encrypted Client Hello: the real name is hidden and no DNS answer matched" }, "ech");

function needSession(ctx) {
  if (ctx.state.sessionId) return null;
  return empty(ART_IDLE, "No case open.", null,
    itbtn("plus", "new case", () => newSessionModal(ctx), { cls: "primary" }), itbtn("arrow", "pick a case", () => ctx.go("cases")));
}

function sessionEnd(s) { return s.ended || Date.now() / 1000; }

function findingsPanel(ctx, id, findings, s, extra) {
  const kinds = [["exec", "execution"], ["net", "connection"], ["watch", "persistence"], ["file", "file"], ["artefact", "artefact"]];
  const kindsHere = kinds.filter(([k]) => findings.some(f => (f.kind || "net") === k));
  const anyDvm = findings.some(f => f.origin && f.origin !== "noxy");
  const ex = explorer({
    id: `${id}.${s.id}`, sid: s.id, rows: findings, placeholder: "search...",
    facets: [SEV_FACET, ...(kindsHere.length > 1 ? [{ key: "kind", label: "source", options: kindsHere, get: f => f.kind || "net" }] : [])],
    columns: [
      { label: "time", render: f => fmt(f.ts), cls: "faint", sort: f => f.ts || 0 },
      ...(anyDvm ? [{ label: "source", render: f => originTag(f.origin), sort: f => shortOrigin(f.origin) }] : []),
      { label: "finding", render: f => whatCell(f.what, f.origin && f.origin !== "noxy" ? "" : f.sev), sort: f => f.what },
      { label: "evidence", render: f => hx(defangText(f.evidence)), cls: "clip" },
      { label: "count", render: f => (f.count > 1 ? n(f.count) : ""), num: true, sort: f => f.count || 1 },
    ],
    search: f => `${f.what} ${f.evidence} ${f.origin || ""}`, time: f => [f.ts || s.started], rowCls: f => (f.origin && f.origin !== "noxy" ? "" : `sev-${f.sev}`),
    emptyText: "no findings", open: f => findingDrawer(ctx, f, s), pageSize: 100,
  });
  return panel(id, "findings", { count: findings.length, cls: "findings" }, extra, ex.el);
}

// A value in a panel: its threat intel shield first (when it has one), then the value, then a copy icon (copies the raw value).
function val(display, opts = {}) {
  const { kind, ti, copy } = opts;
  const shield = kind && ti ? [pinBtn(kind, ti), tiIcon(kind, ti) || h("span", { class: "ti-slot" })] : null;
  const cp = copy == null ? null : ibtn("copy", "copy", async () => {
    try { await navigator.clipboard.writeText(String(copy)); toast("Copied."); } catch (_) { toast("Clipboard not available here.", true); }
  }, { cls: "small bare" });
  return h("span", { class: "ti-cell kvv" }, shield, h("span", { class: "kvt" }, display), cp);
}
const ipList = ips => (ips && ips.length ? h("span", { class: "iplist" }, ips.map(ip => val(defangHost(ip), { kind: "ip", ti: ip, copy: ip }))) : "");

function findingDrawer(ctx, f, s) {
  const jump = f.kind === "file" ? itbtn("arrow", "files", () => {
    presetFilter(`files.${s.id}`, { q: f.evidence.split(" (and ")[0].replace(/\/[^/]*$/, "/"), group: "", facets: {} });
    closeDrawer(); ctx.state.section = "files"; ctx.reload();
  }) : null;
  openDrawer("finding", kv([["severity", sev(f.sev)], ["finding", f.what], ["source", f.origin && f.origin !== "noxy" ? f.origin : ""],
    ["time (first)", f.ts ? `${fmt(f.ts, true)} (${into(f.ts, s.started)})` : ""], ["count", `${f.count} time${f.count === 1 ? "" : "s"}`]]),
  rawBlock("evidence (defanged)", defangText(f.evidence)), rawBlock("evidence (raw, from the sample: do not open)", f.evidence),
  jump ? h("div", { class: "acts" }, jump) : null);
}


// ================================================================= lab (status and console)
export async function lab(ctx) {
  const [st, ip, c, d, fw, cmds] = await Promise.all([api("/api/status"), ctx.publicIp(false), api("/api/console"), api("/api/disk"),
    api(`/api/firewall${ctx.state.fwRefresh ? "?refresh=1" : ""}`).catch(e => ({ available: false, error: e.message })),
    api(`/api/commands?topic=all${ctx.state.sessionId ? `&session=${ctx.state.sessionId}` : ""}`)]);
  const eg = st.egress;
  const ipText = eg.mode === "offline" ? "offline" : ip && ip.ip ? ip.ip : ip && ip.error ? "unknown" : store.get("publicip", true) ? "..." : "lookup off";
  const network = panel("lab.network", "network", { tools: ibtn("refresh", "check the public IP again", () => ctx.publicIp(true).then(() => ctx.reload()), { cls: "small" }) },
    h("div", { class: `egress t-${eg.tone || "ok"}` },
      h("div", { class: "lbl" }, eg.mode === "offline" ? "no internet" : eg.ip_label || eg.mode),
      h("div", { class: "v" }, ipText, ip && ip.error && eg.mode !== "offline" ? info(`Public IP lookup failed: ${ip.error}`, "why unknown") : null)),
    st.qubes ? qubesEgress(eg, st.qubes) : plainEgress(ctx, eg, st.vpn || {}));

  const disk = panel("lab.disk", "disk", {}, kv([
    ...d.filesystems.map(f => [f.label, h("span", { class: f.free < 2 * 1024 ** 3 ? "med" : "" }, `${bytes(f.free)} free of ${bytes(f.total)}`)]),
    ["audit log", `${bytes(d.audit.size)} of ${bytes(d.audit.cap)}, back to ${d.audit.earliest ? fmt(d.audit.earliest) : "?"}`],
    ["captures", d.captures.files ? `${bytes(d.captures.size)} in ${d.captures.files} file${d.captures.files === 1 ? "" : "s"}${d.captures.oldest ? `, oldest ${fmt(d.captures.oldest)}` : ""}` : ""],
    ["file events", d.sysmon && d.sysmon.size ? bytes(d.sysmon.size) : ""],
    ["database", bytes(d.database.size)], ["exports", d.exports.files ? `${bytes(d.exports.size)} in ${d.exports.files} file${d.exports.files === 1 ? "" : "s"}` : ""]]));
  const w = d.wipe || {};
  const fresh = panel("lab.fresh", "start fresh", { count: bytes(w.logs || 0),
    tools: info("Deletes the audit log, captures, Sysmon log and journal. Asks for your password; refuses while a case is open. --dry-run previews, --keep-journal keeps the journal. Cases are deleted on the cases tab.") },
    cmdRow(w.command || "sudo python3 ~/noxy/noxy.py wipe"),
    h("p", { class: "faint" }, `last wipe ${w.last ? fmt(w.last) : "never"}`));

  // Problems first and alone; ok and info lines sit behind one switch.
  const problems = st.checks.filter(x => x.state === "fail" || x.state === "warn");
  const rest = st.checks.filter(x => !problems.includes(x));
  const showAll = store.get("checks.all", false);
  const checks = panel("lab.checks", "checks", {
    count: problems.length ? `${problems.length} to fix` : "all good",
    tools: ibtn("refresh", "run the checks again", () => ctx.reload(), { cls: "small" }),
  }, h("ul", { class: "checks" }, (showAll ? st.checks : problems).map(checkLine)),
  rest.length ? h("div", { class: "pager" }, toggle(showAll, v => { store.set("checks.all", v); ctx.reload(); }, `${rest.length} ok`, { cls: "small", aria: "show the checks that are ok" })) : null);

  ctx.state.fwRefresh = false;
  return [h("div", { class: "cols" }, network, disk), checks, firewallPanel(ctx, fw), fresh, terminalPanel(ctx, cmds.topics), commandLog(c.log)];
}

const CHECK_ICON = { ok: "check", info: "info", warn: "warn", fail: "x" };
const CHECK_CLS = { ok: "ok", info: "info", warn: "med", fail: "high" };
// One compact line per check; the explanation and the fix open on click. Problems open by themselves.
function checkLine(x) {
  const head = [sicon(CHECK_ICON[x.state] || "info", x.state, `st ${CHECK_CLS[x.state] || ""}`), h("span", { class: "cl" }, x.label), h("span", { class: "muted cd" }, x.detail)];
  if (!x.hint) return h("li", {}, h("div", { class: "crow" }, h("span", { class: "cx" }), head));
  return h("li", {}, h("details", { class: "check", open: x.state === "fail" || x.state === "warn" },
    h("summary", { class: "crow" }, h("span", { class: "cx", "aria-hidden": "true" }), head),
    h("div", { class: "hint" }, x.hint)));
}

// Qubes: the exit, DNS and firewall live outside this qube. noxy shows the dom0 commands, never runs them.
function qubesEgress(eg, q) {
  const text = eg.mode === "offline" ? "No net qube: nothing leaves this qube."
    : eg.mode === "direct" ? `Through ${eg.exit}: attacker infrastructure sees your home IP.`
      : eg.ip_label === "net qube" ? `Through an unnamed net qube (gateway ${eg.gateway}). Name it under "exits" in data/config.json.`
        : `Through ${eg.exit} (gateway ${eg.gateway}).`;
  return h("div", {},
    h("p", { class: eg.mode === "direct" ? "med" : "muted" }, text),
    h("details", { class: "explain" }, h("summary", {}, "change the exit (dom0) ", info("Run in dom0. Disposables using noxy move with it. Free Proton plan: shut down the old VPN qube.")),
      cmdRow(q.commands.exit), cmdRow(q.commands.offline),
      h("div", { class: "faint" }, "name a new exit ", info("Read its gateway with this command, then add it under \"exits\" in data/config.json.")),
      cmdRow(q.commands.gateway)));
}

function plainEgress(ctx, eg, v) {
  return h("div", {},
    h("p", { class: "muted" }, eg.mode === "home"
      ? "Attacker infrastructure sees this address. Turn the VPN on first."
      : eg.mode === "vpn" ? `Via ${eg.iface}${eg.killswitch ? ", kill switch on." : ". Kill switch OFF: run vpn on again."}`
        : eg.killswitch ? "Tunnel down, kill switch on: nothing leaves."
          : "No default route: nothing leaves the VM."),
    vpnBlock(ctx, v));
}

// Proton with a kill switch: the commands, never a button (a passwordless switch would let anything running as your
// user turn the VPN off and expose your home IP).
function vpnBlock(ctx, v) {
  const cfgs = v.configs || [];
  if (!cfgs.length) {
    return h("div", { class: "vpn" }, h("div", { class: "faint" }, "VPN: not set up. Download WireGuard configs from Proton (one per country), then:"),
      cmdRow(`${v.command || "sudo python3 noxy.py vpn"} install ~/path/to/*.conf`));
  }
  const active = v.active || [];
  const chips = h("span");
  const cmds = h("div", { class: "pbody" });
  const select = name => {
    ctx.state.vpnPick = name;
    clear(chips).append(dropdown(cfgs.map(c => [c.name, active.includes(`proton-${c.name}`) ? `${c.name} (on)` : c.name]), name, select, "VPN country"));
    clear(cmds);
    if (!active.includes(`proton-${name}`)) cmds.append(cmdRow(`${v.command} on ${name}`));
    if (v.mode !== "off") cmds.append(cmdRow(`${v.command} off`));
  };
  select(cfgs.some(c => c.name === ctx.state.vpnPick) ? ctx.state.vpnPick : (cfgs.find(c => active.includes(`proton-${c.name}`)) || cfgs[0]).name);
  return h("div", { class: "vpn" },
    h("div", { class: "vrow" }, h("span", { class: "faint" }, "VPN"),
      h("span", { class: v.mode === "on" && v.killswitch ? "ok" : v.mode === "off" ? "muted" : "med" }, v.text),
      info("Run it in a terminal. On applies the kill switch first: if the tunnel drops, the VM goes offline instead of using your home IP.")),
    h("div", { class: "vrow" }, h("span", { class: "faint" }, "through"), chips),
    cmds);
}

// The VM firewall (ufw) as a read-only snapshot (plain VM; on Qubes the firewall is set in dom0).
function firewallPanel(ctx, fw) {
  if (fw.qubes) return null;                               // set in dom0: the firewall check says so
  const refresh = ibtn("refresh", "read the firewall again", () => { ctx.state.fwRefresh = true; ctx.reload(); }, { cls: "small" });
  if (!fw.available) return panel("lab.firewall", "firewall", { tools: refresh }, notice(fw.error || "not available", "warn"));
  const dflt = fw.defaults || {};
  const tone = v => (v === "deny" || v === "reject" ? "ok" : "med");
  const ks = dflt.outgoing === "deny" || dflt.outgoing === "reject";
  const summary = h("div", { class: "fwsum" },
    h("span", { class: fw.status === "active" ? "ok" : "high" }, fw.status || "?"),
    h("span", {}, h("span", { class: "faint" }, "incoming "), h("span", { class: tone(dflt.incoming) }, dflt.incoming || "?")),
    h("span", {}, h("span", { class: "faint" }, "outgoing "), h("span", { class: ks ? "ok" : "muted" }, `${dflt.outgoing || "?"}${ks ? " (kill switch on)" : ""}`)),
    h("span", {}, h("span", { class: "faint" }, "routed "), h("span", { class: tone(dflt.routed) }, dflt.routed || "?")),
    h("span", { class: "faint" }, `logging ${fw.logging || "?"}`));
  const ex = explorer({
    id: "lab.firewall", rows: fw.rules || [], placeholder: "search...", pageSize: 100,
    facets: [{ key: "dir", label: "direction", options: [["in", "in"], ["out", "out"]], get: r => r.direction },
      { key: "act", label: "action", options: [["allow", "allow"], ["deny", "deny"], ["reject", "reject"], ["limit", "limit"]], get: r => r.action },
      { key: "ip", label: "ip version", options: [["v4", "IPv4"], ["v6", "IPv6"]], get: r => (r.v6 ? "v6" : "v4") }],
    columns: [
      { label: "action", render: r => h("span", { class: r.action === "allow" ? "ok" : r.action === "limit" ? "med" : "high" }, `${r.action} ${r.direction}`) },
      { label: "to", render: r => r.to, cls: "clip" },
      { label: "from", render: r => r.from },
      { label: "ip", render: r => (r.v6 ? "v6" : "v4"), cls: "faint" },
      { label: "comment", render: r => (r.comment ? tag(r.comment, r.comment.includes("noxy-vpn") ? "acc" : "") : "") },
    ],
    search: r => `${r.to} ${r.from} ${r.action} ${r.comment}`, emptyText: "no rules: only the defaults apply",
  });
  return panel("lab.firewall", "firewall (VM)", { count: (fw.rules || []).length,
    tools: [info(`ufw status, read ${fw.ts ? fmt(fw.ts) : "?"}. Rules apply top to bottom; noxy-vpn rules come from vpn on.`), refresh] },
    summary, ex.el, fw.error ? notice(fw.error, "warn") : null);
}

function terminalPanel(ctx, topics) {
  const st = ctx.state.term || (ctx.state.term = { q: "", topic: "" });
  const list = h("div", { class: "recipes" });
  const input = h("input", { class: "filter", type: "search", placeholder: "search...", value: st.q, "aria-label": "Search commands" });
  const chips = dropdown([["", "all topics"], ...topics.map(t => [t.topic, t.title])], st.topic, v => { st.topic = v; draw(); }, "topic");
  const draw = () => {
    clear(list);
    const q = st.q.toLowerCase();
    let total = 0;
    for (const t of topics) {
      if (st.topic && st.topic !== t.topic) continue;
      const rs = t.recipes.filter(r => !q || `${r.title} ${r.cmd} ${r.parts.flat().join(" ")} ${r.note}`.toLowerCase().includes(q));
      if (!rs.length) continue;
      total += rs.length;
      list.append(h("details", { class: "cat", open: !!(q || st.topic) || undefined },
        h("summary", {}, t.title, h("span", { class: "n" }, ` [${rs.length}]`)), h("div", { class: "recipes" }, rs.map(recipeCard))));
    }
    if (!total) list.append(h("p", { class: "faint" }, "no command matches"));
  };
  input.addEventListener("input", () => { st.q = input.value; draw(); });
  draw();
  return panel("lab.terminal", "terminal equivalents", { count: topics.reduce((a, t) => a + t.recipes.length, 0),
    tools: info(ctx.state.sessionId ? "The Linux commands behind every panel, filled in with the selected case's times and captures."
      : "The Linux commands behind every panel. Select a case to fill in its times and captures.") },
    h("div", { class: "fbar" }, input, chips), list);
}

function commandLog(rows) {
  const ex = explorer({
    id: "lab.log", rows, placeholder: "search...",
    facets: [{ key: "ok", label: "result", options: [["ok", "ok"], ["failed", "failed"]], get: r => (r.exit === 0 ? "ok" : "failed") }],
    columns: [
      { label: "time", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
      { label: "command", render: r => h("span", {}, h("code", {}, r.command), r.python ? h("span", { class: "faint" }, "  (python)") : null), cls: "clip" },
      { label: "", render: r => (r.exit === 0 ? sicon("check", "exit 0", "ok") : sicon("x", `exit ${r.exit}`, "high")) },
    ],
    search: r => `${r.command} ${r.action} ${r.output}`, emptyText: "noxy hasn't run anything yet", pageSize: 100,
    open: r => openDrawer(r.action || "command", kv([["time", fmtS(r.ts)], ["source", r.source], ["exit", String(r.exit)], ["duration", `${r.seconds}s`],
      ["how", r.python ? "performed by noxy in Python; the command shown is the terminal equivalent" : "executed by noxy"]]),
    cmdRow(r.command), rawBlock("output", r.output || "(no output)")),
  });
  return panel("lab.log", "command log", { count: rows.length, collapsed: true,
    tools: info("Every command noxy has run, or performed in Python where marked.") }, ex.el);
}

// ================================================================= sessions
export function newSessionModal(ctx) {
  if (ctx.state.current) { toast("A case is already open. End it first.", true); return; }
  const name = h("input", { type: "text", maxlength: "80", placeholder: "lure-demo", "aria-label": "Case name" });
  const when = h("select", { "aria-label": "Start time" },
    [["", "now"], ["15m", "15 minutes ago"], ["1h", "1 hour ago"], ["4h", "4 hours ago"], ["custom", "custom time (UTC)"]].map(([v, l]) => h("option", { value: v }, l)));
  const custom = h("input", { type: "text", placeholder: "2026-11-07 09:00", hidden: true, "aria-label": "Custom start time (UTC)" });
  when.addEventListener("change", () => { custom.hidden = when.value !== "custom"; });
  const go = async () => {
    const at = when.value === "custom" ? custom.value.trim() : when.value;
    try {
      const s = await api("/api/sessions", { method: "POST", body: { name: name.value.trim() || "session", at: at || null } });
      closeModal();
      ctx.state.sessionId = s.id;
      toast(`Case started ${fmt(s.started)}.`);
      await ctx.pulse();
      ctx.state.section = "processes";
      ctx.go("case");
    } catch (e) { toast(e.message, true); }
  };
  name.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  const eg = (ctx.state.pulse && ctx.state.pulse.egress) || {};
  const warn = eg.mode === "home" || eg.mode === "direct"
    ? h("p", { class: "notice warn" }, eg.mode === "direct" ? `Home IP (${eg.exit}): switch to a VPN exit in dom0 before opening live URLs.`
      : "Home IP: turn the VPN on (lab) before opening live URLs.")
    : eg.mode === "vpn" || eg.mode === "exit" ? h("p", { class: "faint" }, `egress ${eg.label}`) : null;
  modal("new case", h("div", {}, warn,
    h("label", {}, "name", name), h("label", {}, h("span", {}, "starts ", info("Backdate it if you started before opening a case.")), when, custom),
    h("div", { class: "row end" }, itbtn("play", "start", go, { cls: "primary" }))));
}

// The cases: tick the boxes to export or delete several at once (the header box ticks every case shown).
export async function cases(ctx) {
  const data = await api("/api/sessions");
  const rows = data.sessions;
  const sel = ctx.state.caseSel = new Set([...(ctx.state.caseSel || [])].filter(id => rows.some(s => s.id === id)));
  const exportBtn = ibtn("download", "export the ticked cases", () => exportModal(rows.filter(s => sel.has(s.id))));
  const deleteBtn = ibtn("trash", "delete the ticked cases", () => deleteCases(ctx, rows.filter(s => sel.has(s.id))), { cls: "danger" });
  const all = h("input", { type: "checkbox", class: "pick", "aria-label": "tick every case shown", title: "tick every case shown" });
  let ex = null;
  const sync = () => {
    if (!ex) return;
    exportBtn.disabled = deleteBtn.disabled = !sel.size;
    const shown = ex.filtered || rows;
    all.checked = shown.length > 0 && shown.every(s => sel.has(s.id));
    all.indeterminate = !all.checked && shown.some(s => sel.has(s.id));
    for (const b of ex.el.querySelectorAll("input.pick[data-id]")) b.checked = sel.has(Number(b.dataset.id));
  };
  all.addEventListener("click", e => {
    e.stopPropagation();
    const shown = ex.filtered || rows;
    const on = shown.some(s => !sel.has(s.id));
    for (const s of shown) on ? sel.add(s.id) : sel.delete(s.id);
    sync();
  });
  const pick = s => {
    const b = h("input", { type: "checkbox", class: "pick", "data-id": String(s.id), "aria-label": `tick ${s.name}`, checked: sel.has(s.id) });
    b.addEventListener("click", e => { e.stopPropagation(); b.checked ? sel.add(s.id) : sel.delete(s.id); sync(); });
    return b;
  };
  ex = explorer({
    id: "sessions", rows, placeholder: "search...",
    columns: [
      { label: all, render: pick },
      { label: "", render: s => (s.ended == null ? sicon("dot", "open", "acc open") : sicon("lock", "ended", "faint")), sort: s => (s.ended == null ? 0 : 1) },
      { label: "name", render: s => h("span", { class: s.id === ctx.state.sessionId ? "acc" : "" }, hx(s.name)), cls: "clip", sort: s => s.name.toLowerCase() },
      { label: "started", render: s => fmt(s.started), sort: s => s.started },
      { label: "ended", render: s => (s.ended ? fmt(s.ended) : ""), sort: s => s.ended || Infinity },
      { label: "duration", render: s => dur(s.duration), num: true, sort: s => s.duration || 0 },
    ],
    search: s => s.name, emptyText: "no cases yet", open: s => sessionDrawer(ctx, s),
    onRender: () => sync(),
    actions: [ibtn("plus", "new case", () => newSessionModal(ctx), { cls: "primary" }), exportBtn, deleteBtn,
      ibtn("db", "backup: the whole database in one zip (captures excluded)", backupAll)],
  });
  sync();
  return [panel("sessions", "cases", { count: rows.length }, ex.el)];
}

function sessionDrawer(ctx, s) {
  openDrawer(s.name, kv([["started", fmt(s.started)], ["ended", s.ended ? fmt(s.ended) : ""], ["duration", dur(s.duration)], ["egress", s.egress]]),
  h("div", { class: "acts" },
    grp(itbtn("arrow", "open case", () => { ctx.state.sessionId = s.id; closeDrawer(); ctx.go("case"); }, { cls: "primary" }),
      s.ended == null ? itbtn("stop", "end case", () => endSession(ctx)) : null,
      itbtn("download", "export", () => exportModal(s))),
    itbtn("trash", "delete", () => deleteSession(ctx, s), { cls: "danger", title: "Delete this case (asks you to type a confirmation)" })));
}

function deleteCases(ctx, list) {
  if (!list.length) return;
  if (ctx.state.current && list.some(s => s.id === ctx.state.current.id)) { toast("A ticked case is open: end it first.", true); return; }
  const word = `delete ${list.length} case${list.length === 1 ? "" : "s"}`;
  const inp = h("input", { type: "text", placeholder: word, "aria-label": "Confirmation" });
  const go = async () => {
    if (inp.value.trim() !== word) { toast(`Type: ${word}`, true); return; }
    try {
      const r = await api("/api/sessions", { method: "DELETE", body: { ids: list.map(s => s.id), confirm: word } });
      closeModal();
      if (list.some(s => s.id === ctx.state.sessionId)) ctx.state.sessionId = null;
      ctx.state.caseSel = new Set();
      toast(`Deleted ${r.deleted} case${r.deleted === 1 ? "" : "s"}.`);
      await ctx.pulse();
      ctx.reload();
    } catch (e) { toast(e.message, true); }
  };
  inp.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  modal(word, h("div", {},
    h("p", {}, list.length === 1 ? `"${list[0].name}" with its evidence and notes. Raw logs and captures stay.`
      : `${list.map(s => `"${s.name}"`).slice(0, 5).join(", ")}${list.length > 5 ? ` and ${list.length - 5} more` : ""}, with their evidence and notes. Raw logs and captures stay.`),
    h("label", {}, `type "${word}" to confirm`, inp),
    h("div", { class: "row end" }, btn("cancel", closeModal), itbtn("trash", "delete", go, { cls: "danger" }))));
}

export async function endSession(ctx) {
  const cur = ctx.state.current;
  if (!cur) { toast("No open case.", true); return; }
  try {
    toast("Reading the evidence one last time...");
    await api(`/api/sessions/${cur.id}/refresh`, { method: "POST", body: {} });
    await api(`/api/sessions/${cur.id}/end`, { method: "POST", body: {} });
    closeDrawer();
    toast("Case closed.");
    await ctx.pulse();
    ctx.reload();
  } catch (e) { toast(e.message, true); }
}

function deleteSession(ctx, s) {
  const inp = h("input", { type: "text", placeholder: `delete ${s.id}`, "aria-label": "Confirmation" });
  const go = async () => {
    if (inp.value.trim() !== `delete ${s.id}`) { toast(`Type: delete ${s.id}`, true); return; }
    try {
      await api(`/api/sessions/${s.id}`, { method: "DELETE", body: { confirm: `delete ${s.id}` } });
      closeModal();
      closeDrawer();
      if (ctx.state.sessionId === s.id) ctx.state.sessionId = null;
      toast("Case deleted.");
      await ctx.pulse();
      ctx.reload();
    } catch (e) { toast(e.message, true); }
  };
  modal("delete case", h("div", {},
    h("p", {}, "Deletes ", hx(s.name), " with its evidence and notes. Raw logs and captures stay."),
    h("label", {}, `type "delete ${s.id}" to confirm`, inp),
    h("div", { class: "row end" }, itbtn("trash", "delete", go, { cls: "danger" }))));
}

export async function backupAll() {
  try {
    const r = await api("/api/backup", { method: "POST", body: {} });
    await download(`/api/exports/${r.name}`, r.name);
    toast(`Backed up ${r.sessions} cases.\nSHA-256 ${r.sha256.slice(0, 16)}...`);
  } catch (e) { toast(e.message, true); }
}

// ================================================================= case
// One page per case: what the case is and how it reads, activity over time, findings, then one section at a time.
const SECTIONS = [
  ["processes", "processes", (ctx, sid) => processesSection(ctx, sid)],
  ["network", "network", (ctx, sid) => networkSection(ctx, sid)],
  ["files", "files", (ctx, sid) => filesSection(ctx, sid)],
  ["indicators", "indicators", (ctx, sid) => indicatorsSection(ctx, sid)],
  ["intel", "threat intel", (ctx, sid) => intelSection(ctx, sid)],
  ["pinned", "pinned", (ctx, sid) => pinnedSection(ctx, sid)],
  ["notes", "notes", (ctx, sid) => notesSection(ctx, sid)],
];
export const SECTION_IDS = SECTIONS.map(x => x[0]);
// "pinned" shows once something is pinned in this case (0.20.1); unpinning the last one takes it away again.
const shownSections = () => SECTIONS.filter(([id]) => id !== "pinned" || pinRows().length > 0);

export async function casePage(ctx) {
  QUBES = !!(ctx.state.pulse && ctx.state.pulse.qubes);
  const none = needSession(ctx);
  if (none) return none;
  const sid = ctx.state.sessionId;
  const o = await api(`/api/sessions/${sid}/case`);
  if (!o.session) return empty(ART_IDLE, "Case not found.", null, itbtn("arrow", "pick a case", () => ctx.go("cases")));
  const s = o.session;
  ctx.state.caseInfo = { id: s.id, open: s.ended == null, refreshed: o.refreshed, name: s.name };
  await Promise.all([loadIntel(sid, () => ctx.reload()), loadPins(sid, () => ctx.reload())]);
  const sec = shownSections().some(x => x[0] === ctx.state.section) ? ctx.state.section : "processes";
  const body = await SECTIONS.find(x => x[0] === sec)[2](ctx, sid);
  return [caseHead(ctx, o), activityPanel(sid, o),
    o.findings.length ? findingsPanel(ctx, "case.findings", o.findings, s) : null,
    sectionTabs(ctx, o, sec), ...body];
}

function caseHead(ctx, o) {
  const s = o.session, open = s.ended == null;
  const actions = h("span", { class: "chacts" }, grp(
    ibtn("refresh", open ? "read now" : "read the evidence again", () => ctx.refresh()),
    ibtn("terminal", "REMnux terminal in this case's folder", () => remnuxModal(s)),
    QUBES && open ? ibtn("globeplus", "open a URL in a disposable", () => openUrlModal()) : null,
    ibtn("download", "export", () => exportModal(s))),
  open ? itbtn("stop", "end case", () => endSession(ctx), { cls: "danger endcase" }) : null);
  const cov = o.coverage || {};
  const notes = cov.notes || [];
  return h("section", { class: "casehead" },
    h("div", { class: "ch1" }, stateIcon(ctx, s), h("span", { class: "cname" }, hx(s.name)),
      notes.length ? info(notes.join(". ") + ".", "coverage notes") : null,
      h("span", { class: "sp" }), actions),
    cov.state && cov.state !== "ok" ? notice(cov.text, "warn") : null);
}

// The case's state as one icon. Open: the live dot (click to pause); paused: a pause icon (click to resume); ended: a lock.
function stateIcon(ctx, s) {
  if (s.ended != null) return sicon("lock", `ended ${fmt(s.ended)}`, "ended");
  const on = store.get("live", true);
  const label = on ? "live: reads new evidence every 15 s (click to pause)" : "paused (click to resume live updates)";
  return h("button", { type: "button", class: `livebtn ${on ? "on" : "off"}`, title: label, "aria-label": label,
    onclick: () => { store.set("live", !on); ctx.reload(); } }, on ? h("i", { class: "dot", "aria-hidden": "true" }) : icon("pause"));
}

function activityPanel(sid, o) {
  const times = [];
  for (const k of ["exec", "files", "net"]) {
    const hg = o.histograms && o.histograms[k];
    if (!hg || !hg.bins) continue;
    hg.bins.forEach((v, i) => { for (let j = 0; j < v; j++) times.push(hg.start + (i + 0.5) * hg.width); });
  }
  return panel("case.timeline", "activity over time", {}, timeline(sid, "activity", times, o.session.started, sessionEnd(o.session)));
}

function sectionTabs(ctx, o, cur) {
  const c = o.counts || {};
  return h("nav", { class: "sectabs", role: "tablist", "aria-label": "Case sections" }, shownSections().map(([id, label]) =>
    h("button", { type: "button", role: "tab", "aria-selected": String(id === cur),
      onclick: () => { ctx.state.section = id; store.set("section", id); ctx.go(`case/${id}`); } },
    label, c[id] != null ? h("span", { class: "cn" }, n(c[id])) : null)));
}

// ================================================================= case: processes
async function processesSection(ctx, sid) {
  const x = await api(`/api/sessions/${sid}/exec`);
  if (!x.session) return [];
  const out = [];

  const pt = explorer({
    id: `exec.procs.${sid}`, sid, rows: x.processes, flat: true, placeholder: "search...",
    facets: [SEV_FACET],
    toggles: [{ key: "noise", label: "background", hide: p => !!p.noise, title: x.noise_rules.map(r => `${r.id}: ${r.label}`).join("\n") }],
    columns: [
      { label: "time", render: p => fmt(p.ts), cls: "faint", sort: p => p.ts },
      { label: "process", render: p => h("span", {}, h("span", { class: "tree" }, treePrefix(p)), whatCell(p.name, p.noise ? "" : p.sev)), sort: p => p.name },
      { label: "user", render: p => h("span", { class: p.user === "root" || /^root /.test(p.user || "") ? "med" : "muted" }, p.user || p.uid || ""), sort: p => p.user || "", same: p => p.user || p.uid || "" },
      { label: "command line", render: p => hx(defangText(p.cmdline)), cls: "clip" },
      { label: "", render: p => (p.noise ? tag(p.noise) : p.context === "terminal" ? sicon("terminal", "you ran this in a terminal", "acc")
        : p.context === "container" ? sicon("box", "in the REMnux container") : p.context ? tag(p.context) : "") },
    ],
    search: p => `${p.name} ${p.user} ${p.cmdline} ${p.cwd}`, time: p => [p.ts], dim: p => !!p.noise, rowCls: sevCls,
    emptyText: "no executions recorded yet", quietText: "only background noise so far",
    open: p => procDrawer(p, x),
  });
  out.push(panel("exec.procs", "process tree", { count: x.processes.filter(p => !p.noise).length }, pt.el));


  const wt = explorer({
    id: `exec.watch.${sid}`, sid, rows: x.watches, placeholder: "search...",
    toggles: [{ key: "noise", label: "background", hide: w => !!w.noise }],
    columns: [
      { label: "time", render: w => fmt(w.ts), cls: "faint", sort: w => w.ts },
      { label: "process", render: w => whatCell(w.name, w.noise ? "" : w.sev) },
      { label: "path", render: w => hx(w.paths.join(", ")), cls: "clip" },
    ],
    search: w => `${w.name} ${w.paths.join(" ")}`, time: w => [w.ts], dim: w => !!w.noise, rowCls: sevCls,
    emptyText: "nothing written to persistence locations or editor settings",
    open: w => openDrawer("write", kv([["time", fmt(w.ts, true)], ["process", `${w.name} (pid ${w.pid})`], ["rule", w.key], ["assessment", w.why || w.sev]]),
      rawBlock("paths (raw)", w.paths.join("\n"))),
  });
  if (x.watches.length) out.push(panel("exec.watch", "persistence and editor writes", { count: x.watches.filter(w => !w.noise).length }, wt.el));
  out.push(artefactsPanel(x.artefacts || {}));
  return out;
}

function procDrawer(p, x) {
  const kids = x.processes.filter(c => c.ppid === p.pid && c.ts >= p.ts);
  openDrawer(p.name, kv([["time", `${fmt(p.ts, true)} (${into(p.ts, x.session.started)})`], ["pid / ppid", `${p.pid} / ${p.ppid}`], ["exe", p.exe],
    ["user", `${p.user || "?"} (uid ${p.uid})`], ["terminal", p.tty && p.tty !== "(none)" ? p.tty : "none"],
    ["how it started", p.context === "terminal" ? "typed at an interactive shell prompt (you ran it)" : p.context === "container" ? "inside the REMnux container" : "started by another program"],
    ["folder", p.cwd], ["result", p.success === "yes" ? "executed" : `failed (${p.success})`],
    ["assessment", p.noise ? `background noise: ${p.noise}` : `${p.sev}${p.why ? ": " + p.why : ""}`],
    ["started", kids.length ? kids.map(k => `${k.name} (${k.pid})`).join(", ") : "nothing"]]),
  rawBlock("command line (raw, from the sample)", p.cmdline || ""));
}

function artefactsPanel(a) {
  const vs = a.vscode || {};
  const parts = [kv([["VS Code auto tasks", String(vs.automatic_tasks ?? "unknown")], ["trusted folders", String((vs.trusted || []).length)],
    ["opened this session", String((vs.opened || []).length)], ["npm runs", String((a.npm || []).length)], ["changed files (scan)", String((a.files || []).length)]])];
  if ((vs.trusted || []).length) parts.push(table([{ label: "trusted folder", render: t => hx(t.path), cls: "clip" }, { label: "", render: t => t.trusted ? tag("trusted", "acc") : tag("no") }], vs.trusted).el);
  if ((a.npm || []).length) parts.push(table([{ label: "time", render: x => fmt(x.ts) }, { label: "npm command", render: x => hx(x.argv), cls: "clip" }, { label: "exit", key: "exit" }], a.npm).el);
  if ((a.files || []).length) parts.push(h("div", { class: "scroll short" }, table([
    { label: "time", render: f => fmt(f.ts), cls: "faint" }, { label: "path", render: f => whatCell(hx(f.path), f.flag ? "medium" : ""), cls: "clip" }], a.files).el));
  return panel("exec.artefacts", "artefacts outside auditd", { collapsed: true }, parts);
}

// ================================================================= case: files (Sysmon file creation)
async function filesSection(ctx, sid) {
  const f = await api(`/api/sessions/${sid}/files`);
  if (!f.session) return [];
  const s = f.session;
  const src = f.source || {};
  const out = [];
  if (src.capped) out.push(notice("Only the first 200,000 file events were read.", "warn"));
  const dr = f.dropped;
  if (dr && !dr.enabled) out.push(notice("Copying dropped files is off (settings)."));
  // The copy state and the shield sit before the path, so they line up; both show (dimmed) where they do not apply.
  const fileCell = r => {
    const ok = r.copy && /^copied/.test(r.copy.status);
    const copyIc = ok ? sicon("check", `${r.copy.status}: ${r.copy.copy}`, "ok")
      : r.copy ? sicon("x", r.copy.status, "med") : sicon("check", "not copied: only files dropped in the case are", "off");
    const ti = ok && r.copy.sha256 ? tiIcon("file", r.copy.sha256) : tiOff(r.copy ? "no copy, so no hash to look up" : "only copied files have a hash to look up");
    return h("span", { class: "ti-cell" }, pinBtn("file", ok ? r.copy.sha256 : null), copyIc, ti, h("span", { class: "ti-txt" }, hx(r.path)));
  };
  const byFolder = rows => aggregate(rows, r => r.folder, r => ({ folder: r.folder, n: 0, procs: new Set(), first: r.ts, last: r.ts, sev: "info", noise: true }),
    (a, r) => { a.n++; a.procs.add(r.name); a.first = Math.min(a.first, r.ts); a.last = Math.max(a.last, r.ts); if (!r.noise) a.noise = false; if (r.sev === "high" || (r.sev === "medium" && a.sev !== "high")) a.sev = r.sev; });
  const byProc = rows => aggregate(rows, r => r.image || r.name, r => ({ image: r.image || r.name, name: r.name, n: 0, folders: new Set(), first: r.ts, last: r.ts, noise: true }),
    (a, r) => { a.n++; a.folders.add(r.folder); a.first = Math.min(a.first, r.ts); a.last = Math.max(a.last, r.ts); if (!r.noise) a.noise = false; });
  const ex = explorer({
    id: `files.${sid}`, sid, rows: f.rows, placeholder: "search...", pinned: r => isPinned("file", r.copy && r.copy.sha256),
    facets: [SEV_FACET, { key: "area", label: "location", options: [["home", "home"], ["temp", "temp"], ["system", "system"], ["other", "other"]], get: r => r.area }],
    toggles: [{ key: "noise", label: "background", hide: r => !!r.noise, title: f.noise_rules.map(r => `${r.id} (${r.count}): ${r.label}`).join("\n") }],
    groups: [
      { key: "", label: "files" },
      { key: "folder", label: "by folder", agg: byFolder, search: a => a.folder, dim: a => a.noise, drill: a => a.folder + "/",
        columns: [
          { label: "folder", render: a => whatCell(hx(a.folder), a.noise ? "" : a.sev), cls: "clip", sort: a => a.folder },
          { label: "files", render: a => n(a.n), num: true, sort: a => a.n },
          { label: "processes", render: a => [...a.procs].slice(0, 3).join(", ") + (a.procs.size > 3 ? ` +${a.procs.size - 3}` : "") },
          { label: "time (first)", render: a => fmt(a.first), cls: "faint", sort: a => a.first },
        ] },
      { key: "proc", label: "by process", agg: byProc, search: a => a.image, dim: a => a.noise, drill: a => a.image,
        columns: [
          { label: "process", render: a => hx(a.image), cls: "clip", sort: a => a.name },
          { label: "folders", render: a => n(a.folders.size), num: true, sort: a => a.folders.size },
          { label: "time (first)", render: a => fmt(a.first), cls: "faint", sort: a => a.first },
          { label: "count", render: a => n(a.n), num: true, sort: a => a.n },
        ] },
    ],
    columns: [
      { label: "time", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
      { label: "process", render: r => whatCell(r.name, r.noise ? "" : r.sev), sort: r => r.name },
      { label: "user", render: r => h("span", { class: "muted" }, r.user || ""), sort: r => r.user || "", same: r => r.user || "" },
      { label: "file", render: fileCell, cls: "clip", sort: r => r.path },
      { label: "", render: r => (r.noise ? tag(r.noise) : r.why && r.sev === "info" ? tag(r.why) : "") },
    ],
    search: r => `${r.path} ${r.image}`, time: r => [r.ts], dim: r => !!r.noise, rowCls: sevCls,
    emptyText: src.error ? "file creation is not watched yet" : "no files created in this case",
    open: r => openDrawer("file created", kv([["time", `${fmt(r.ts, true)} (${into(r.ts, s.started)})`], ["process", `${r.name} (pid ${r.pid})`],
      ["image", r.image], ["user", r.user], ["assessment", r.noise ? `background noise: ${r.noise}` : `${r.sev}${r.why ? ": " + r.why : ""}`],
      ["path", val(r.path, { copy: r.path })],
      ["copy", r.copy ? r.copy.status + (r.copy.copy ? ` (${r.copy.copy} in the case folder)` : "") : "none"],
      ["sha256", r.copy && r.copy.sha256 ? val(r.copy.sha256, { kind: "file", ti: r.copy.sha256, copy: r.copy.sha256 }) : ""]])),
  });
  out.push(panel("files.list", "files created", { count: f.rows.filter(r => !r.noise).length }, ex.el));
  const dl = (f.downloads && f.downloads.rows) || [];
  if (dl.length) out.push(downloadsPanel(sid, s, dl));
  return out;
}

// Files a disposable's Firefox saved, sent back when it closed (0.19.0). Same order as files: pin, state, shield, name.
function downloadsPanel(sid, s, rows) {
  const kept = r => r.status === "received" || /^hash mismatch/.test(r.status || "");
  const cell = r => {
    const st = r.status === "received" ? sicon("check", `received: ${r.file}`, "ok") : sicon("x", r.status, "med");
    const ti = r.sha256 ? tiIcon("file", r.sha256) : tiOff("not kept, so no hash to look up");
    return h("span", { class: "ti-cell" }, pinBtn("file", r.sha256 || null), st, ti, h("span", { class: "ti-txt" }, hx(r.name || "(transfer)")));
  };
  const ex = explorer({
    id: `downloads.${sid}`, sid, rows, placeholder: "search...", pinned: r => isPinned("file", r.sha256),
    columns: [
      { label: "time", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
      { label: "source", render: () => tag("dvm"), same: () => "dvm" },
      { label: "file", render: cell, cls: "clip", sort: r => r.name || "" },
      { label: "size", render: r => (r.size != null ? bytes(r.size) : ""), num: true, sort: r => r.size || 0 },
    ],
    search: r => `${r.name} ${r.url} ${r.sha256}`, time: r => [r.ts],
    emptyText: "nothing downloaded",
    open: r => openDrawer("download from a disposable", kv([["time", `${fmt(r.ts, true)} (${into(r.ts, s.started)})`],
      ["status", r.status], ["file", r.file ? `${r.file} in the case folder` : "not kept"],
      ["size", r.size != null ? bytes(r.size) : ""],
      ["sha256", r.sha256 ? val(r.sha256, { kind: "file", ti: r.sha256, copy: r.sha256 }) : ""],
      ["url", r.url ? val(defangUrl(r.url), { kind: "url", ti: r.url }) : ""], ["user agent", r.user_agent || ""]])),
  });
  return panel("files.downloads", "downloads", { count: rows.filter(kept).length,
    tools: info("Saved by a disposable's Firefox and sent back when you closed it (open URL with a user agent). Never opened; 0600 in the case folder under downloads/.") }, ex.el);
}

// ================================================================= case: network
async function networkSection(ctx, sid) {
  const nt = await api(`/api/sessions/${sid}/net`);
  if (!nt.session) return [];
  const cap = nt.capture || {};
  const out = [];
  if (cap.error) out.push(notice(cap.error, "warn"));
  if (cap.errors && cap.errors.length) out.push(notice(cap.errors.join(" · "), "warn"));

  const urls = nt.command_urls || [];
  const kinds = [["tree", `tree (${n((nt.tree || []).length)})`], ["flows", `connections (${n((nt.conn_rows || nt.flows).length)})`], ["http", `http (${n(nt.http.length)})`],
    ["dns", `dns (${n(nt.dns.length)})`], ["tls", `tls (${n(nt.tls.length)})`], ["urls", `urls in commands (${n(urls.length)})`]];
  const kind = kinds.some(k => k[0] === ctx.state.netKind) ? ctx.state.netKind : "tree";
  const common = { key: "common", label: "common infrastructure", hide: r => !!r.benign, title: "OS and browser vendors, package registries and lookups noxy makes" };
  const dvms = (nt.disposables || []).length > 0;
  const fromCol = { label: "source", render: r => originTag(r.origin), sort: r => shortOrigin(r.origin) };
  const fromFacet = dvms ? [{ key: "origin", label: "source", options: [["noxy", "noxy"], ["dvm", "dvm"]], get: r => shortOrigin(r.origin) }] : [];
  let ex;
  if (kind === "tree") {
    out.push(panel("net.traffic", "traffic", { tools: dropdown(kinds, kind, v => { ctx.state.netKind = v; ctx.reload(); }, "traffic view") },
      treeView(ctx, nt)));
    return out;
  } else if (kind === "urls") {
    ex = explorer({
      id: `net.urls.${sid}`, sid, rows: urls, placeholder: "search...", pinned: r => isPinned("url", r.url),
      toggles: [common],
      columns: [
        { label: "time", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
        { label: "process", render: r => whatCell(r.process, r.sev), sort: r => r.process },
        { label: "user", render: r => h("span", { class: "muted" }, r.user || ""), sort: r => r.user || "", same: r => r.user || "" },
        { label: "url", render: r => withIcon(hx(defangUrl(r.url)), "url", r.url), cls: "clip", sort: r => r.url },
        { label: "", render: r => (r.context === "terminal" ? sicon("terminal", "you ran this in a terminal", "acc") : "") },
      ],
      search: r => `${r.url} ${r.process}`, time: r => [r.ts], dim: r => r.benign, emptyText: "no URLs in recorded command lines",
      open: r => openDrawer("url in a command line", kv([["url", val(defangUrl(r.url), { kind: "url", ti: r.url })], ["time", fmt(r.ts, true)], ["process", `${r.process} (pid ${r.pid})`], ["user", r.user]]),
        dvmActions(r.url), rawBlock("url (raw, live: open only in a disposable)", r.url), decodeBlock("?" + (r.url.split("?")[1] || ""))),
    });
  } else if (kind === "http") {
    ex = explorer({
      id: `net.http.${sid}`, sid, rows: nt.http, placeholder: "search...", pinned: r => anyPinned("domain", r.name || r.dst, "url", r.url),
      facets: [...fromFacet, { key: "method", label: "method", options: [["GET", "GET"], ["POST", "POST"], ["other", "other"]], get: r => (["GET", "POST"].includes(r.method) ? r.method : "other") }],
      toggles: [common],
      groups: [{ key: "", label: "requests" },
        { key: "host", label: "by host", search: a => a.host, dim: a => a.benign, drill: a => a.host,
          agg: rows => aggregate(rows, r => r.name || r.dst, r => ({ host: r.name || r.dst, n: 0, paths: new Set(), first: r.ts, last: r.ts, benign: r.benign }),
            (a, r) => { a.n++; a.paths.add((r.uri || "").split("?")[0]); a.first = Math.min(a.first, r.ts); a.last = Math.max(a.last, r.ts); }),
          columns: [
            { label: "time (first)", render: a => fmt(a.first), cls: "faint", sort: a => a.first },
            { label: "time (last)", render: a => fmt(a.last), cls: "faint", sort: a => a.last },
            { label: "host", render: a => withIcon(hx(defangHost(a.host)), "domain", a.host), cls: "clip", sort: a => a.host },
            { label: "paths", render: a => n(a.paths.size), num: true, sort: a => a.paths.size },
            { label: "count", render: a => n(a.n), num: true, sort: a => a.n },
          ] }],
      columns: [
        { label: "time", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
        ...(dvms ? [fromCol] : []),
        { label: "method", key: "method" },
        { label: "host", render: r => withIcon(hx(defangHost(r.name || r.dst)), "domain", r.name || r.dst), sort: r => r.name || r.dst },
        { label: "path", render: r => hx(r.uri), cls: "clip" },
      ],
      search: r => `${r.name} ${r.dst} ${r.uri} ${r.ua}`, time: r => [r.ts], dim: r => r.benign, emptyText: "no HTTP requests captured",
      open: r => openDrawer("http request", kv([["time", fmt(r.ts, true)], ["source", r.origin && r.origin !== "noxy" ? r.origin : "noxy"],
        ["method", r.method], ["host", r.name ? val(defangHost(r.name), { kind: "domain", ti: r.name, copy: r.name }) : ""],
        ["ip address", val(r.public === false ? r.dst : defangHost(r.dst), { kind: "ip", ti: r.dst, copy: r.dst })], ["port", String(r.dport)],
        ["url", val(defangUrl(r.url), { kind: "url", ti: r.url })], ["user-agent", r.ua]]),
        dvmActions(r.url), rawBlock("url (raw, live: open only in a disposable)", r.url), decodeBlock("?" + ((r.url || "").split("?")[1] || ""))),
    });
  } else if (kind === "dns") {
    const types = [...new Set(nt.dns.map(r => r.qtype || "?"))].sort();
    ex = explorer({
      id: `net.dns.${sid}`, sid, rows: nt.dns, placeholder: "search...", pinned: r => isPinned("domain", r.name),
      facets: [...fromFacet, ...(types.length > 1 ? [{ key: "qtype", label: "type", options: types.map(t => [t, t]), get: r => r.qtype || "?" }] : [])],
      toggles: [common],
      columns: [
        { label: "time (first)", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
        ...(dvms ? [fromCol] : []),
        { label: "type", render: r => r.qtype || "", sort: r => r.qtype || "" },
        { label: "domain", render: r => withIcon(hx(defangHost(r.name)), "domain", r.name), cls: "clip wide", sort: r => r.name },
        { label: "count", render: r => n(r.count), num: true, sort: r => r.count },
      ],
      search: r => r.name, time: r => [r.ts, r.last], dim: r => r.benign, emptyText: "no DNS queries",
      open: r => openDrawer("dns query", kv([["domain", val(defangHost(r.name), { kind: "domain", ti: r.name, copy: r.name })], ["type", r.qtype],
        ["source", r.origin && r.origin !== "noxy" ? r.origin : "noxy"], ["time (first)", fmt(r.ts, true)], ["time (last)", fmt(r.last, true)], ["queries", String(r.count)],
        ["ip address", (r.answers || []).length ? ipList(r.answers) : "none seen"]]),
        dvmActions(r.name)),
    });
  } else if (kind === "tls") {
    ex = explorer({
      id: `net.tls.${sid}`, sid, rows: nt.tls.map(r => Object.assign(r, { benign: r.benign ?? false })), placeholder: "search...", pinned: r => isPinned("domain", r.name),
      facets: fromFacet, toggles: [common],
      columns: [
        { label: "time (first)", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
        ...(dvms ? [fromCol] : []),
        { label: "domain", render: r => withIcon(h("span", {}, hx(defangHost(r.name)), r.outer ? [" ", echTag(r)] : null), "domain", r.outer && r.name === r.outer ? null : r.name),
          cls: "clip wide", sort: r => r.name },
        { label: "count", render: r => n(r.count), num: true, sort: r => r.count },
      ],
      search: r => `${r.name} ${r.dst} ${r.outer || ""}`, time: r => [r.ts], dim: r => r.benign, emptyText: "no TLS handshakes",
      open: r => openDrawer("tls server name", kv([["domain", val(defangHost(r.name), { kind: "domain", ti: r.name, copy: r.name })],
        ...(r.outer ? [["on the wire", h("span", {}, defangHost(r.outer), " ", info("Encrypted Client Hello: the browser put its provider's name on the wire. The domain above is the name this source resolved to the address just before."))]] : []),
        ["ip address", val(defangHost(r.dst), { kind: "ip", ti: r.dst, copy: r.dst })], ["port", String(r.dport)],
        ["source", r.origin && r.origin !== "noxy" ? r.origin : "noxy"], ["time (first)", fmt(r.ts, true)], ["handshakes", String(r.count)]]),
        dvmActions(r.name)),
    });
  } else {
    // Connections: what was captured, with the process that made it when audit saw one, plus the attempts the
    // capture did not see. Bytes, attempts and the result are in the panel that opens on a click.
    const rows = nt.conn_rows || [];
    const portCls = p => (p === 443 || p === 80 ? "web" : p === 53 || p === 853 ? "dns" : "other");
    const srcs = [...new Set(rows.map(r => r.source))].sort();
    ex = explorer({
      // A timeline (owner, 0.17.2): pinned rows keep their place here; the pin icon still marks them.
      id: `net.conns.${sid}`, sid, rows, placeholder: "search...",
      toggles: [common, { key: "noise", label: "background", hide: r => !!r.noise }],
      facets: [SEV_FACET,
        { key: "source", label: "source", options: srcs.map(x => [x, x]), get: r => r.source },
        { key: "proto", label: "protocol", options: [["tcp", "tcp"], ["udp", "udp"], ["", "not captured"]], get: r => r.proto },
        { key: "scope", label: "destination", options: [["public", "public"], ["private", "private"]], get: r => (r.public ? "public" : "private") },
        { key: "port", label: "port", options: [["web", "80 / 443"], ["dns", "53"], ["other", "other ports"]], get: r => portCls(r.port) }],
      groups: [{ key: "", label: "connections" },
        { key: "ip", label: "by address", search: a => `${a.ip} ${a.domain}`, drill: a => a.ip,
          agg: rs => aggregate(rs, r => r.ip, r => ({ ip: r.ip, domain: r.domain, public: r.public, n: 0, ports: new Set(), first: r.ts }),
            (a, r) => { a.n += r.count; a.ports.add(r.port); a.first = Math.min(a.first, r.ts); a.domain = a.domain || r.domain; }),
          columns: [
            { label: "time (first)", render: a => fmt(a.first), cls: "faint", sort: a => a.first },
            { label: "domain", render: a => (a.domain ? withIcon(hx(defangHost(a.domain)), "domain", a.domain) : ""), cls: "clip wide", sort: a => a.domain },
            { label: "ip address", render: a => withIcon(a.public ? defangHost(a.ip) : a.ip, "ip", a.public ? a.ip : null), cls: "nowrap", sort: a => a.ip },
            { label: "ports", render: a => [...a.ports].sort((x, y) => x - y).slice(0, 6).join(", ") + (a.ports.size > 6 ? " ..." : "") },
            { label: "count", render: a => n(a.n), num: true, sort: a => a.n },
          ] }],
      columns: [
        { label: "time", render: r => fmt(r.ts), cls: "faint", sort: r => r.ts },
        { label: "source", render: r => (r.source === "dvm" ? tag("dvm", "dvm") : r.source === "noxy" ? h("span", { class: "faint" }, "noxy") : whatCell(r.source, r.noise ? "" : r.sev)), sort: r => r.source },
        { label: "pid", render: r => h("span", { class: "muted" }, (r.pids || []).join(", ")), num: true, sort: r => (r.pids || [])[0] || 0 },
        { label: "domain", render: r => (r.domain ? withIcon(hx(defangHost(r.domain)), "domain", r.domain) : ""), cls: "clip wide", sort: r => r.domain },
        { label: "ip address", render: r => withIcon(r.public ? defangHost(r.ip) : r.ip, "ip", r.public ? r.ip : null), cls: "nowrap", sort: r => r.ip },
        { label: "protocol", render: r => h("span", { class: "muted" }, r.proto), sort: r => r.proto },
        { label: "port", render: r => (r.port == null ? "" : String(r.port)), num: true, sort: r => r.port || 0 },
      ],
      search: r => `${r.source} ${r.ip} ${r.domain} ${r.port} ${r.proto}`, time: r => [r.ts, r.last], dim: r => r.benign || r.noise,
      rowCls: r => (r.noise ? "" : sevCls(r)), emptyText: "no connections yet",
      open: r => openDrawer("connection", kv([
        ["source", r.source === "dvm" ? r.origin : r.source], ["pid", (r.pids || []).join(", ")], ["user", r.user],
        ["domain", r.domain ? val(defangHost(r.domain), { kind: "domain", ti: r.domain, copy: r.domain }) : ""],
        ["ip address", val(r.public ? defangHost(r.ip) : r.ip, { kind: "ip", ti: r.public ? r.ip : null, copy: r.ip })],
        ["protocol", r.proto || "not captured"], ["port", r.port == null ? "" : String(r.port)], ["time (first)", fmt(r.ts, true)], ["time (last)", fmt(r.last, true)],
        [r.kind === "attempt" ? "attempts" : nt.bytes ? "connections" : "packets", n(r.count)], ["result", r.result],
        ["sent", r.bytes_out == null ? "" : bytes(r.bytes_out)], ["received", r.bytes_in == null ? "" : bytes(r.bytes_in)],
        ["duration", r.duration ? dur(r.duration) : ""], ["assessment", r.why]]),
      r.domain ? dvmActions(r.domain) : null),
    });
  }
  out.push(panel("net.traffic", "traffic", { tools: dropdown(kinds, kind, v => { ctx.state.netKind = v; ctx.reload(); }, "traffic view") }, ex.el));
  return out;
}

// A disposable is "dvm" in lists; which one (its address) is in the row's panel.
const shortOrigin = o => (!o || o === "noxy" ? "noxy" : "dvm");
function originTag(o) { return !o || o === "noxy" ? h("span", { class: "faint" }, "noxy") : tag(shortOrigin(o), "dvm"); }
// Open a URL or domain in a noxy-sketchy disposable (qvm-open-in-dvm, after a confirmation). Qubes only.
let QUBES = false;
function dvmButton(value, label = "disposable", iconOnly = false) {
  if (!QUBES || !value) return null;
  const title = "Open it in a throwaway noxy-sketchy disposable, optionally as Windows Firefox (asks first)";
  return iconOnly ? ibtn("external", title, () => openInDvm(value), { cls: "small bare" })
    : itbtn("external", label, () => openInDvm(value), { title });
}
let UAS = null;
async function uaPicker() {
  if (!UAS) {
    try { UAS = (await api("/api/user-agents")).user_agents || []; } catch (_) { UAS = []; }
  }
  const cur = store.get("dvmUa", "");
  const sel = h("select", { "aria-label": "User agent" },
    h("option", { value: "", selected: cur === "" }, "as is: the disposable's own Firefox"),
    UAS.map(u => h("option", { value: u.id, selected: cur === u.id }, u.label)));
  if (sel.selectedIndex < 0) sel.selectedIndex = 0;
  const shown = h("div", { class: "faint ua-line" });
  const show = () => { const u = UAS.find(x => x.id === sel.value); shown.textContent = u ? u.ua : "Opens with qvm-open-in-dvm, as configured in noxy-sketchy."; };
  sel.addEventListener("change", () => { store.set("dvmUa", sel.value); show(); });
  show();
  return { el: h("div", { class: "srow" }, h("span", { class: "muted" }, "user agent"), sel), line: shown, value: () => sel.value };
}
async function sendToDvm(url, ua, button) {
  if (button) { button.disabled = true; button.textContent = ua ? "starting the disposable ..." : "opening ..."; }
  try {
    const r = await api("/api/open-dvm", { method: "POST", body: { url, ua, confirm: true } });
    closeModal();
    if (!r.ua) toast("Opening in a disposable. It takes a few seconds to appear.");
    else if (r.state === "opened") toast(`Firefox is open in the disposable, as ${r.ua.label}.`);
    else toast(`The disposable is still starting; Firefox should appear shortly, as ${r.ua.label}.`);
    // A key is set but the automatic lookups were not queued: say so (the command log has the same line).
    if (r.ti && !r.ti.queued && r.ti.logged) toast(`Threat intel: ${r.ti.why}.`, true);
  } catch (e) {
    if (button) { button.disabled = false; button.textContent = "open in disposable"; }
    toast(e.message, true);
  }
}
async function openUrlModal() {
  const pick = await uaPicker();
  const inp = h("input", { class: "urlin", type: "text", maxlength: "2000", placeholder: "https://example.com/path", "aria-label": "URL to open", spellcheck: "false" });
  const go = () => {
    const v = inp.value.trim();
    if (!v) { inp.focus(); return; }
    closeModal();
    openInDvm(v, true);
  };
  inp.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  modal("open a URL in a disposable", h("div", {},
    inp, pick.el, pick.line,
    h("div", { class: "row" }, info("In a terminal: python3 noxy.py open URL --ua ID (--list for the user agents)."), h("span", { class: "sp" }),
      itbtn("arrow", "next", go, { cls: "primary" }))));
  inp.focus();
}
function dvmActions(...values) {
  const b = values.map(v => dvmButton(v)).filter(Boolean)[0];
  return b ? h("div", { class: "acts" }, b) : null;
}
async function openInDvm(value) {
  const url = /^[a-z]+:\/\//i.test(value) ? value : `https://${value}/`;
  const pick = await uaPicker();
  modal("open in a disposable", h("div", {},
    h("p", { class: "muted" }, "A new noxy-sketchy disposable, destroyed when you close it. ",
      info("dom0 sends it there; nothing from the disposable reaches noxy. Its traffic still passes noxy's capture and shows in this case.")),
    rawBlock("address (raw: this is what opens)", url),
    pick.el, pick.line,
    h("div", { class: "row end" }, itbtn("external", "open", e => sendToDvm(url, pick.value(), e.currentTarget), { cls: "primary" }))));
}

async function remnuxModal(s) {
  let plan;
  try { plan = await api(`/api/sessions/${s.id}/remnux`); } catch (e) { toast(e.message, true); return; }
  modal("REMnux", h("div", {},
    h("p", { class: "muted" }, "Static analysis only. ", info("A podman container, removed when you exit. You start in the case folder (/root/files); dropped files are in dropped/. Container root is your own user. GUI tools such as Ghidra open on noxy's screen.")),
    kv([["case folder", plan.folder], ["shortcuts", plan.rc || "none (~/.config/remnux/bash_aliases)"]]),
    cmdRow(plan.text),
    plan.podman ? null : notice("podman is not installed in this qube.", "warn"),
    h("div", { class: "row" }, plan.podman ? itbtn("terminal", "open terminal", async () => {
      try { await api(`/api/sessions/${s.id}/remnux`, { method: "POST", body: {} }); closeModal(); toast("REMnux terminal opening."); }
      catch (e) { toast(e.message, true); }
    }, { cls: "primary" }) : null)));
}

function byteCell(v, out) {
  if (v == null) return "";
  const cls = out && v >= 1000000 ? "high" : out && v >= 100000 ? "med" : "";
  return h("span", { class: cls }, bytes(v));
}

// Traffic as a tree: a root per disposable (the URL it was opened with) and per process in noxy, then the servers
// each one contacted, in order of first contact. Two levels, both exact; common infrastructure folds into one line.
// The traffic tree: a root per process or disposable, then the servers it contacted. Every row is the same grid,
// so the byte columns line up under one header (arrow up: sent, arrow down: received). Shields come first; addresses
// and ports sit behind a small icon and in the server's panel, which opens on a click.
const TREE_COLS = h => [h("span", { class: "tg-n" }), h("span", { class: "tg-b", title: "sent" }, icon("up")), h("span", { class: "tg-b", title: "received" }, icon("down")), h("span", { class: "tg-c" }, "conns")];
function treeView(ctx, nt) {
  const roots = nt.tree || [];
  if (!roots.length) return h("p", { class: "faint" }, nt.bytes ? "no traffic to the internet yet" : "no traffic yet (captures read before 0.10.0 are read again on the next update)");
  const showCommon = !!ctx.state.treeCommon;
  const nCommon = roots.reduce((a, r) => a + r.children.filter(k => k.benign).length, 0);
  const opts = nCommon ? h("div", { class: "tree-opts" }, toggle(showCommon, v => { ctx.state.treeCommon = v; ctx.reload(); },
    `${nCommon} common infrastructure`, { cls: "small", aria: `show common infrastructure (${nCommon} servers, dimmed)`,
      title: "OS and browser vendors, package registries and lookups noxy makes" })) : null;
  const manyUsers = new Set(roots.filter(r => r.kind === "process").map(r => r.user || "?")).size > 1;
  const header = h("div", { class: "tg thead" }, ...TREE_COLS(h));
  const nums = (o, i, c) => [h("span", { class: "tg-b" }, byteCell(o, true)), h("span", { class: "tg-b" }, byteCell(i)), h("span", { class: "tg-c faint" }, c == null ? "" : n(c))];
  return h("div", { class: "ttree" }, opts, header, roots.map(r => {
    const shown = r.children.filter(k => showCommon || !k.benign);
    const kids = shown.filter(k => isPinned("domain", k.name)).concat(shown.filter(k => !isPinned("domain", k.name)));   // pinned first
    const folded = r.children.length - shown.length;
    const who = r.kind === "disposable" ? h("span", { title: `disposable ${r.id}` }, tag("dvm", "dvm"), r.ua ? h("span", {}, " ", tag(`as ${r.ua}`)) : null)
      : r.kind === "process" ? h("span", {}, manyUsers ? tag(r.user || "?") : null, r.context === "terminal" ? h("span", {}, " ", sicon("terminal", "you ran this in a terminal", "acc")) : null) : tag("noxy");
    const isUrl = r.kind === "disposable" && r.url;
    const label = isUrl
      ? h("button", { type: "button", class: "tlink", title: "details", onclick: e => { e.preventDefault(); e.stopPropagation(); rootDrawer(r); } }, hx(defangUrl(r.url)))
      : hx(r.label);
    const conns = r.children.reduce((a, k) => a + k.conns, 0);
    const head = h("summary", { class: "tg troot" },
      h("span", { class: "tg-n ti-cell" }, isUrl ? pinBtn("url", r.url) : h("span", { class: "pin-slot" }), isUrl ? tiIcon("url", r.url) : h("span", { class: "ti-slot" }), label, who),
      ...nums(r.bytes_out, r.bytes_in, conns));
    const rows = kids.map((k, i) => h("div", { class: `tg tkid row ${k.benign ? "dim" : ""}`, onclick: () => serverDrawer(k, r) },
      h("span", { class: "tg-n ti-cell" }, h("span", { class: "tree" }, i === kids.length - 1 ? "└─ " : "├─ "), pinBtn("domain", k.name), tiIcon("domain", k.name) || h("span", { class: "ti-slot" }),
        hx(defangHost(k.name)), k.hop ? [" ", tag(k.hop, "hop")] : null),
      ...nums(k.bytes_out, k.bytes_in, k.conns)));
    if (r.kind === "process" && r.cmdline) rows.unshift(h("div", { class: "tcmd faint" }, hx(defangText(r.cmdline))));
    return h("details", { class: "tblock", open: true }, head, rows.length ? rows : h("div", { class: "tkid faint" }, folded ? `only common infrastructure (${folded}, hidden)` : "no servers contacted"));
  }));
}

// A server in the traffic tree: everything the row leaves out.
function serverDrawer(k, r) {
  const ips = k.addrs.filter(a => a !== k.name);
  openDrawer(defangHost(k.name), kv([
    [ips.length ? "domain" : "ip address", val(defangHost(k.name), { kind: "domain", ti: k.name, copy: k.name })],
    ["ip address", ips.length ? ipList(ips) : ""], ["ports", k.ports.join(", ")],
    ["source", r.kind === "disposable" ? `disposable ${r.id}` : r.label],
    ["time (first)", fmt(k.first, true)], ["time (last)", fmt(k.last, true)], ["connections", n(k.conns)],
    ["sent", bytes(k.bytes_out || 0)], ["received", bytes(k.bytes_in || 0)], ["used as", k.hop || ""], ["common infrastructure", k.benign ? "yes" : ""]]),
  dvmActions(k.name));
}

// A disposable's root: the URL it was opened with.
function rootDrawer(r) {
  openDrawer("opened in a disposable", kv([
    ["url", val(defangUrl(r.url), { kind: "url", ti: r.url })], ["source", `disposable ${r.id}`], ["user agent", r.ua || "as is"],
    ["time (first)", fmt(r.first, true)], ["time (last)", fmt(r.last, true)],
    ["servers", n(r.children.length)], ["sent", bytes(r.bytes_out || 0)], ["received", bytes(r.bytes_in || 0)]]),
  dvmActions(r.url), rawBlock("url (raw, live: open only in a disposable)", r.url), decodeBlock(r.url));
}

function decodeBlock(uri) {
  const q = (uri || "").split("?")[1];
  if (!q) return null;
  const parts = [];
  for (const kvp of q.split("&").slice(0, 30)) {
    const [k, ...rest] = kvp.split("=");
    let v = rest.join("=");
    try { v = decodeURIComponent(v.replace(/\+/g, " ")); } catch (_) { /* keep raw */ }
    let pretty = v;
    try { const j = JSON.parse(v); pretty = JSON.stringify(j, null, 2); if (j && typeof j === "object" && !Array.isArray(j)) pretty = `${Object.keys(j).length} keys: ${Object.keys(j).join(", ")}\n\n${pretty}`; } catch (_) { /* not JSON */ }
    parts.push(rawBlock(`query: ${k} (decoded)`, pretty));
  }
  return h("div", {}, parts);
}

// ================================================================= case: indicators
async function indicatorsSection(ctx, sid) {
  const data = await api(`/api/sessions/${sid}/iocs`);
  let ex = null;
  const copy = async () => {
    const rows = ex ? ex.filtered : [];
    try { await navigator.clipboard.writeText(rows.map(i => `${i.type}\t${i.defanged}`).join("\n")); toast(`Copied ${rows.length} indicators (defanged).`); }
    catch (_) { toast("Clipboard not available here.", true); }
  };
  ex = explorer({
    id: `iocs.${sid}`, sid, rows: data.iocs, placeholder: "search...", pinned: i => isPinned(i.type, i.value),
    order: (a, b) => (IOC_RANK[a.type] ?? 9) - (IOC_RANK[b.type] ?? 9) || (b.last || 0) - (a.last || 0),
    facets: [{ key: "type", label: "type", options: [["url", "url"], ["domain", "domain"], ["ip", "ip"]], get: i => i.type }],
    toggles: [{ key: "common", label: "common infrastructure", hide: i => !!i.benign }],
    columns: [
      { label: "indicator", render: i => h("span", { class: "ti-cell" }, pinBtn(i.type, i.value), tag(i.type, "ttag"),
        tiIcon(i.type, i.value) || h("span", { class: "ti-slot" }), h("span", { class: "ti-txt" }, hx(i.defanged))), cls: "clip", sort: i => i.value },
      { label: "count", render: i => n(i.count), num: true, sort: i => i.count },
    ],
    search: i => `${i.type} ${i.value}`, time: i => [i.first, i.last], dim: i => i.benign, emptyText: "no indicators in this case",
    open: i => openDrawer(i.type, kv([
      [i.type === "ip" ? "ip address" : i.type, val(hx(i.defanged), { kind: i.type, ti: i.value, copy: i.type === "url" ? null : i.value })],
      ["ip address", i.type !== "ip" && (i.ips || []).length ? ipList(i.ips) : ""],
      ["time (first)", fmt(i.first, true)], ["time (last)", fmt(i.last, true)], ["count", n(i.count)],
      ["common infrastructure", i.benign ? "yes" : ""]]), i.type !== "ip" ? dvmActions(i.value) : null,
    i.type === "url" ? rawBlock("url (raw, live: open only in a disposable)", i.value) : null, i.type === "url" ? decodeBlock(i.value) : null),
    actions: [ibtn("copy", "copy the indicators shown (defanged)", copy),
      ibtn("download", "download all indicators of the case as CSV", () => download(`/api/sessions/${sid}/iocs.csv`, `noxy-session-${sid}-iocs.csv`).catch(e => toast(e.message, true)))],
  });
  return [panel("iocs", "indicators", { count: data.iocs.filter(i => !i.benign).length }, ex.el)];
}

// ================================================================= case: notes
// ================================================================= case: pinned
// What you pinned for another look, newest first. Unpin with the same icon; a click opens the threat intel panel.
async function pinnedSection(ctx, sid) {
  const rows = pinRows();
  const ex = explorer({
    id: `pinned.${sid}`, sid, rows, placeholder: "search...",
    facets: [{ key: "kind", label: "type", options: [["url", "url"], ["domain", "domain"], ["ip", "ip"], ["file", "file"]], get: p => p.kind }],
    columns: [
      { label: "time", render: p => fmt(p.ts), cls: "faint", sort: p => p.ts },
      { label: "indicator", render: p => h("span", { class: "ti-cell" }, pinBtn(p.kind, p.value), tag(p.kind, "ttag"),
        tiIcon(p.kind, p.value) || h("span", { class: "ti-slot" }),
        h("span", { class: "ti-txt" }, p.kind === "url" ? defangUrl(p.value) : p.kind === "file" ? p.value : defangHost(p.value))), cls: "clip wide", sort: p => p.value },
    ],
    search: p => `${p.kind} ${p.value}`, emptyText: "nothing pinned",
    open: p => openIntel(p.kind, p.value),
  });
  return [panel(`pinned.${sid}`, "pinned", { count: rows.length }, ex.el)];
}

async function notesSection(ctx, sid) {
  const data = await api(`/api/sessions/${sid}/notes`);
  const input = h("input", { class: "note-in", type: "text", maxlength: "4000", placeholder: "note (Enter)", "aria-label": "New note", id: "note-input" });
  const save = async () => {
    const text = input.value.trim();
    if (!text) return;
    try { await api(`/api/sessions/${sid}/notes`, { method: "POST", body: { text } }); input.value = ""; ctx.reload(); }
    catch (e) { toast(e.message, true); }
  };
  input.addEventListener("keydown", e => { if (e.key === "Enter") save(); });
  const list = data.notes.length ? h("ul", { class: "notes" }, data.notes.slice().reverse().map(x => h("li", {},
    h("span", { class: "acc" }, fmt(x.ts)), h("span", { class: "t" }, x.text),
    trashBtn("delete note", `Delete the note from ${fmt(x.ts)}? It cannot be brought back.`, async () => {
      try { await api(`/api/sessions/${sid}/notes/${x.id}`, { method: "DELETE", body: {} }); ctx.reload(); } catch (e) { toast(e.message, true); }
    }, { cls: "small" }))))
    : empty(ART_CUP, "No notes yet.", "Type what you saw and press Enter. Each note gets the time.");
  return [panel("notes", "notes", { count: data.notes.length }, h("div", { class: "note-form" }, input, ibtn("plus", "add note (or press Enter)", save, { cls: "primary" })), list)];
}


// ================================================================= settings
export function settingsModal(ctx, apply) {
  const ACCENTS = ["green", "cyan", "magenta", "red", "yellow", "amber", "white"];
  const cur = store.get("accent", "green");
  const re = () => { apply(); settingsModal(ctx, apply); ctx.reload(); };
  const sw = ACCENTS.map(a => h("button", { class: `swatch sw-${a}`, title: a, "aria-label": a, "aria-pressed": String(a === cur), type: "button",
    onclick: () => { store.set("accent", a); re(); } }));
  const onOff = (key, def, label) => toggle(store.get(key, def), v => { store.set(key, v); re(); }, null, { aria: label });
  const row = (label, control) => h("div", { class: "srow" }, h("span", { class: "muted" }, label), control);
  modal("settings", h("div", {},
    row("accent", h("div", { class: "choices" }, sw)),
    row("rain", onOff("rain", true, "rain")),
    row("boot screen", onOff("boot", true, "boot screen")),
    row("public IP lookup", onOff("publicip", true, "public IP lookup (api.ipify.org)")),
    row("copy dropped files", toggle(!ctx.state.pulse || ctx.state.pulse.copy_dropped !== false, async v => {
      try { await api("/api/settings/copy-dropped", { method: "POST", body: { on: v } }); await ctx.pulse(); } catch (e) { toast(e.message, true); }
      re();
    }, null, { aria: "copy dropped files to the case folder" }))));
}
