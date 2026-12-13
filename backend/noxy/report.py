"""Case exports: one model of a session's evidence, written as a PDF report, CSV tables (zip), JSON, or a scrubbed
tuning bundle for noise tuning.

Every format is built from the same model, so the tables match. Rows a noise rule or the common-infrastructure list
hides are kept apart as background: the PDF puts them in an appendix with counts per rule, CSV and JSON keep them
with a hidden_by column. Text only: no captures, no samples. Exports go to data/exports/ (mode 0600).
"""
import csv
import io
import json
import os
import tempfile
import pwd
import re
import zipfile
from collections import Counter
from pathlib import Path

from . import VERSION, analysis, downloads, dropped, pdf, qubes, sessions, ti, util

FORMATS = ("pdf", "csv", "json", "tuning")
EXPORT_NAME = re.compile(r"^noxy-(case|tuning)-\d{1,9}-\d{8}T\d{6}Z(\.pdf|-csv\.zip|\.json)$")
APPENDIX_CAP = 300                     # background rows per table in the PDF; CSV and JSON have all of them
TUNING_CAP = 5000                      # rows per table in a tuning bundle
NET_RULES = {"common-infra": "common infrastructure (OS and browser vendors, package registries, lookups noxy makes)",
             "private-address": "private or local address"}


def col(key, label, width, defang=None):
    return {"key": key, "label": label, "width": width, "defang": defang}


def _defang_dest(d):
    if not d:
        return d
    m = re.fullmatch(r"(\[[^\]]+\]|[^:]+):(\d+)", d)
    if not m:
        return util.defang_host(d)
    host = m.group(1)
    return (("[" + util.defang_host(host.strip("[]")) + "]") if host.startswith("[") else util.defang_host(host)) + ":" + m.group(2)


DEFANG = {"url": util.defang_url, "host": util.defang_host, "dest": _defang_dest, "text": util.defang_text}


def defanged(value, kind):
    return DEFANG[kind](value) if kind and isinstance(value, str) and value else value


# ------------------------------------------------------------------ the model

def _section(sid_, title, columns, rows, rules=None, note="", extra=()):
    sig = [r for r in rows if not r.get("hidden_by")]
    bg = [r for r in rows if r.get("hidden_by")]
    counts = Counter(r["hidden_by"] for r in bg)
    labels = rules or {}
    return {"id": sid_, "title": title, "columns": columns, "rows": sig, "background": bg, "note": note,
            "rules": {k: {"label": labels.get(k, k), "count": v} for k, v in counts.most_common()}, "extra": tuple(extra)}


def model(con, sid):
    """Everything a case export holds, as plain dicts. Raw values; defanging happens per format."""
    s = sessions.get(con, sid)                       # raises SessionError for an unknown session
    x = analysis.execution(con, sid) or {}
    fc = analysis.file_creations(con, sid) or {}
    n = analysis.network(con, sid) or {}
    iocs = analysis.indicators(con, sid) or []
    proc_rules = {r["id"]: r["label"] for r in x.get("noise_rules", [])}
    file_rules = {r["id"]: r["label"] for r in fc.get("noise_rules", [])}
    iso = util.iso
    sev = lambda r: r.get("sev") or "info"                                   # noqa: E731

    findings = [{"time": iso(f.get("ts")), "sev": sev(f), "source": f.get("kind") or "wire", "what": f["what"],
                 "evidence": f.get("evidence") or "", "count": f.get("count", 1), "origin": f.get("origin") or "noxy"}
                for f in sorted(list(x.get("findings", [])) + [dict(f, kind="wire") for f in n.get("findings", [])],
                                key=lambda f: (analysis.SEV_ORDER.get(f["sev"], 3), f.get("ts") or 0))]
    procs = [{"time": p["iso"], "pid": p["pid"], "ppid": p["ppid"], "process": p["name"], "command": p["cmdline"],
              "cwd": p["cwd"], "user": p.get("user") or p["uid"], "uid": p["uid"], "tty": p.get("tty", ""),
              "context": p.get("context", ""),
              "sev": sev(p), "why": p["why"], "hidden_by": p["noise"]}
             for p in sorted(x.get("processes", []), key=lambda p: p["ts"])]
    conns = [{"time": c["iso"], "process": c["name"], "user": c.get("user", ""), "pid": c["pid"], "destination": c["dest"],
              "result": util.connect_result(c["success"], c.get("exit")), "count": c.get("count", 1),
              "sev": sev(c), "why": c["why"], "hidden_by": c["noise"]} for c in x.get("connections", [])]
    watches = [{"time": w["iso"], "process": w["name"], "pid": w["pid"], "key": w["key"], "paths": ", ".join(w["paths"]),
                "sev": sev(w), "why": w["why"], "hidden_by": w["noise"]} for w in x.get("watches", [])]
    copies = dropped.status_map(con, sid)
    files = [{"time": iso(f["ts"]), "process": f["name"], "user": f.get("user") or "", "pid": f["pid"], "path": f["path"], "area": f["area"],
              "copy": (copies.get(f["path"]) or {}).get("status", ""), "sha256": (copies.get(f["path"]) or {}).get("sha256") or "",
              "sev": sev(f), "why": f["why"], "hidden_by": f["noise"]} for f in fc.get("rows", [])]
    dns = [{"first": d["iso"], "last": iso(d["last"]), "origin": d.get("origin", "noxy"), "name": d["name"], "type": d["qtype"],
            "count": d["count"], "answers": " ".join(d.get("answers") or []), "server": d["dst"], "sev": "info",
            "hidden_by": "common-infra" if d["benign"] else None} for d in n.get("dns", [])]
    http = [{"time": h["iso"], "origin": h.get("origin", "noxy"), "method": h["method"], "url": h["url"], "dst": f"{h['dst']}:{h['dport']}", "user_agent": h["ua"],
             "sev": "high" if h["raw_ip_host"] and util.is_public_ip(h["dst"]) else "info",
             "hidden_by": "common-infra" if h["benign"] else None} for h in n.get("http", [])]
    tls = [{"time": t["iso"], "origin": t.get("origin", "noxy"), "server_name": t["name"], "on_wire": t.get("outer") or "", "dst": f"{t['dst']}:{t['dport']}", "count": t["count"], "sev": "info",
            "hidden_by": "common-infra" if analysis._benign(t["name"]) else None} for t in n.get("tls", [])]
    flows = [{"first": f["iso"], "last": iso(f["last"]), "origin": f.get("origin", "noxy"), "proto": f["proto"],
              "name": f.get("name") or "", "dst": f["dst"], "port": f["dport"], "count": f["count"],
              "bytes_out": f.get("bytes_out"), "bytes_in": f.get("bytes_in"), "duration_s": int(f.get("duration") or 0), "sev": "medium" if f["public"] and f["dport"] not in analysis.STANDARD_PORTS else "info",
              "hidden_by": "private-address" if not f["public"] else ("common-infra" if f.get("benign") else None)}
             for f in n.get("flows", [])]
    cmd_urls = [{"time": u["iso"], "process": u["process"], "user": u.get("user", ""), "url": u["url"], "sev": "info",
                 "hidden_by": "common-infra" if u["benign"] else None} for u in analysis.command_urls(x)]
    ind = [{"type": i["type"], "value": i["value"], "first": i["first_iso"], "last": i["last_iso"], "count": i["count"],
            "sources": " ".join(i["sources"]), "sev": "info", "hidden_by": "common-infra" if i["benign"] else None} for i in iocs]
    notes = [{"time": iso(nt["ts"]), "text": nt["text"]} for nt in sessions.notes(con, sid)]
    pinned = [{"time": iso(pn["ts"]), "kind": pn["kind"], "value": pn["value"],
               "_defang": "url" if pn["kind"] == "url" else "host"} for pn in sessions.pins(con, sid)]

    file_note = ""
    if fc.get("total", 0) > fc.get("shown", 0):
        file_note = f"{fc['total']} file events, {fc['shown']} kept (noxy keeps the first {analysis.FILE_ROWS_CAP})."
    if copies:
        n_copied = sum(1 for c in copies.values() if c["status"] == "copied")
        file_note = (file_note + " " if file_note else "") + (
            f"{n_copied} dropped files copied to the case folder (dropped/, SHA-256 in MANIFEST.csv and in the CSV and JSON exports).")
    dl = [{"time": iso(r.get("ts")), "name": r.get("name") or "", "status": r.get("status") or "", "size": r.get("size"),
           "sha256": r.get("sha256") or "", "url": short_url(r.get("url") or ""), "ua": r.get("user_agent") or ""}
          for r in sorted(downloads.for_case(con, sid)["rows"], key=lambda r: r.get("ts") or 0)]
    intel, intel_note = _intel_rows(con, sid)
    opened = _opened_rows(con, sid, n, x)
    secs = [
        _section("findings", "Findings", [col("time", "time (UTC)", 15), col("sev", "severity", 6), col("source", "source", 6),
                                          col("origin", "from", 11), col("what", "what", 28),
                                          col("evidence", "evidence", 40, "text"), col("count", "n", 3)],
                 findings),
        _section("opened", "Opened in disposables", [col("time", "time (UTC)", 15), col("origin", "disposable", 14),
                                                     col("url", "URL", 70, "url"), col("ua", "user agent", 14)],
                 opened, note="Query strings are left out (\"?...\"): they can carry the recipient's address or a token."
                 if any("?..." in r["url"] for r in opened) else ""),
        _section("processes", "Processes", [col("time", "time (UTC)", 15), col("pid", "pid", 5), col("ppid", "ppid", 5),
                                            col("process", "process", 12), col("user", "user", 9),
                                            col("command", "command line", 46, "text"),
                                            col("cwd", "cwd", 15), col("why", "why", 18)], procs, proc_rules),
        _section("connections", "Connections (audit)", [col("time", "time (UTC)", 15), col("process", "process", 12), col("user", "user", 9),
                                                        col("pid", "pid", 5), col("destination", "destination", 20, "dest"),
                                                        col("result", "result", 10), col("count", "n", 3), col("why", "why", 25)],
                 conns, proc_rules),
        _section("persistence", "Persistence and editor writes", [col("time", "time (UTC)", 15), col("process", "process", 12),
                                                                  col("pid", "pid", 5), col("key", "key", 7), col("paths", "paths", 50),
                                                                  col("why", "why", 25)], watches, proc_rules),
        _section("files", "Files created", [col("time", "time (UTC)", 15), col("process", "process", 12), col("user", "user", 9), col("pid", "pid", 5),
                                            col("path", "path", 47), col("area", "area", 8), col("copy", "copy", 8), col("why", "why", 22)],
                 files, file_rules, file_note, extra=("sha256",)),
        _section("downloads", "Downloads from disposables", [col("time", "time (UTC)", 15), col("name", "file", 36, "text"),
                                                             col("status", "status", 14), col("size", "bytes", 10),
                                                             col("url", "opened URL", 40, "url")],
                 dl, note="Saved in the case folder under downloads/, SHA-256 in MANIFEST.csv and in the CSV and JSON exports."
                 if dl else "", extra=("sha256",)),
        _section("dns", "DNS queries", [col("first", "first (UTC)", 15), col("origin", "from", 11), col("name", "name", 36, "host"),
                                        col("type", "type", 5), col("count", "n", 4), col("answers", "answers", 28, "text")],
                 dns, NET_RULES),
        _section("http", "HTTP requests", [col("time", "time (UTC)", 15), col("origin", "from", 11), col("method", "method", 6), col("url", "URL", 55, "url"),
                                           col("dst", "destination", 16, "dest"), col("user_agent", "user agent", 25)], http, NET_RULES),
        _section("tls", "TLS server names", [col("time", "time (UTC)", 15), col("origin", "from", 11), col("server_name", "server name", 32, "host"),
                                             col("on_wire", "on the wire (ECH)", 14, "host"),
                                             col("dst", "destination", 18, "dest"), col("count", "n", 4)], tls, NET_RULES,
                 note="Encrypted Client Hello hides the server name; noxy shows the name the source resolved to that address "
                      "just before, and the provider's name it saw on the wire." if any(t["on_wire"] for t in tls) else ""),
        _section("flows", "Connections on the wire", [col("first", "first (UTC)", 15), col("origin", "from", 11),
                                                      col("proto", "proto", 5), col("name", "name", 26, "host"),
                                                      col("dst", "address", 16, "host"), col("port", "port", 5), col("count", "n", 4),
                                                      col("bytes_out", "out (bytes)", 10), col("bytes_in", "in (bytes)", 10)],
                 flows, NET_RULES),
        _section("urls", "URLs in command lines", [col("time", "time (UTC)", 15), col("process", "process", 12), col("user", "user", 9),
                                                   col("url", "URL", 70, "url")], cmd_urls, NET_RULES),
        _section("iocs", "Indicators", [col("type", "type", 6), col("value", "indicator", 60, "url"), col("first", "first (UTC)", 15),
                                        col("last", "last (UTC)", 15), col("count", "n", 4), col("sources", "sources", 12)],
                 ind, NET_RULES),
        _section("intel", "Threat intel (VirusTotal)", [col("kind", "kind", 6), col("value", "indicator", 46, "url"),
                                                         col("verdict", "verdict", 12), col("detections", "flagged", 8),
                                                         col("details", "details", 44), col("looked_up", "looked up (UTC)", 15)],
                 intel, note=intel_note),
        _section("pinned", "Pinned", [col("time", "pinned (UTC)", 15), col("kind", "type", 6), col("value", "indicator", 90, "url")], pinned),
        _section("notes", "Notes", [col("time", "time (UTC)", 15), col("text", "note", 100, "text")], notes),
    ]
    for r in intel:
        r["_defang"] = "url" if r["kind"] == "url" else "host"
    for r in ind:                                    # indicators: URLs defang as URLs, the rest as hosts
        r["_defang"] = "url" if r["type"] == "url" else "host"
    end = s["ended"]
    return {"app": "noxy", "version": VERSION, "created": util.iso(util.now_ts()),
            "profile": "qubes" if qubes.is_qubes() else "plain",
            "session": {"id": s["id"], "name": s["name"], "started": iso(s["started"]), "ended": iso(end),
                        "duration_s": int((end or util.now_ts()) - s["started"]), "host": s["host"],
                        "egress": qubes.display_egress(s["egress"]), "egress_end": qubes.display_egress(s["egress_end"]),
                        "tags": s["tags"]},
            "verdict": analysis.overall_verdict(x, n) if x and n else {}, "coverage": {k: v for k, v in (x.get("coverage") or {}).items() if k != "marks"},
            "sections": secs}


def _cell(r, c):
    v = r.get(c["key"])
    kind = r.get("_defang") if c["defang"] == "url" and r.get("_defang") else c["defang"]
    return defanged(v, kind), kind


def _plain_rows(sec, rows, with_defanged=True, extra=()):
    """Rows as ordered dicts for CSV and JSON: raw values, plus <key>_defanged for every defanged column."""
    out = []
    for r in rows:
        d = {}
        for c in sec["columns"]:
            d[c["key"]] = r.get(c["key"])
            if c["defang"] and with_defanged:
                d[c["key"] + "_defanged"] = _cell(r, c)[0]
        for k in tuple(extra) + tuple(sec.get("extra", ())):
            if k in r:
                d[k] = r[k]
        if "sev" in r and "sev" not in d:
            d["sev"] = r["sev"]
        d["hidden_by"] = r.get("hidden_by") or ""
        out.append(d)
    return out


# ------------------------------------------------------------------ writers

def to_pdf(m):
    s = m["session"]
    doc = pdf.Doc(f"noxy case report: {s['name']}", f"noxy {m['version']}  case {s['id']} {s['name']}  all times UTC")
    doc.heading("noxy case report", 18)
    doc.space(4)
    cov = m["coverage"]
    doc.pairs([("case", s["name"]), ("session", str(s["id"])), ("started", s["started"]), ("ended", s["ended"] or "open"),
               ("duration", _dur(s["duration_s"])), ("host", s["host"] or ""), ("egress", s["egress"] or ""),
               ("egress at end", s["egress_end"] or ("(open)" if not s["ended"] else "")),
               ("verdict", m["verdict"].get("title", "")), ("", m["verdict"].get("text", "")),
               ("coverage", f"{cov.get('state', '?')}: {cov.get('text', '')}"),
               *[("", nt) for nt in cov.get("notes", [])],
               ("generated", f"{m['created']} by noxy {m['version']} ({m['profile']} profile)")])
    doc.space(10)
    doc.text("What this report holds", 9, bold=True)
    doc.space(2)
    doc.table([("table", 30), ("shown", 8), ("background (appendix)", 18), ("hidden by", 60)],
              [[sec["title"], str(len(sec["rows"])), str(len(sec["background"])),
                ", ".join(f"{k} {v['count']}" for k, v in sec["rules"].items())] for sec in m["sections"]], size=7.5)
    doc.space(6)
    doc.text("Addresses, domains and URLs are defanged. Background rows were hidden by a noise rule or are common "
             "infrastructure; the appendix lists them with the rule that hid each one. Text only: captures and samples "
             "stay in the lab.", 7, rgb=(0.4, 0.4, 0.4))
    for sec in m["sections"]:
        doc.new_page() if sec["id"] in ("findings", "dns") else doc.space(8)
        doc.heading(sec["title"], 12)
        line = f"{len(sec['rows'])} rows"
        if sec["background"]:
            line += f"; {len(sec['background'])} background rows in the appendix"
        doc.text(line + (f". {sec['note']}" if sec["note"] else ""), 7, rgb=(0.4, 0.4, 0.4))
        doc.space(3)
        doc.table([(c["label"], c["width"]) for c in sec["columns"]],
                  [[_text(_cell(r, c)[0]) for c in sec["columns"]] + [r.get("sev")] for r in sec["rows"]],
                  sev_key=lambda row: row[-1])
    bg = [sec for sec in m["sections"] if sec["background"]]
    if bg:
        doc.new_page()
        doc.heading("Appendix: background activity", 14)
        doc.text("Rows hidden during the case: background noise matched by a rule, common infrastructure and private "
                 "addresses. Listed so the hiding can be checked and tuned.", 7.5, rgb=(0.4, 0.4, 0.4))
        for sec in bg:
            doc.space(8)
            doc.heading(f"{sec['title']}: {len(sec['background'])} background rows", 11)
            doc.table([("rule", 18), ("what it hides", 70), ("rows", 8)],
                      [[k, v["label"], str(v["count"])] for k, v in sec["rules"].items()], size=7)
            doc.space(4)
            rows = sec["background"][:APPENDIX_CAP]
            doc.table([(c["label"], c["width"]) for c in sec["columns"]] + [("hidden by", 12)],
                      [[_text(_cell(r, c)[0]) for c in sec["columns"]] + [r["hidden_by"]] for r in rows])
            if len(sec["background"]) > APPENDIX_CAP:
                doc.text(f"... and {len(sec['background']) - APPENDIX_CAP} more in the CSV and JSON exports.", 7,
                         rgb=(0.4, 0.4, 0.4))
    return doc.render()


def _text(v):
    return "" if v is None else str(v)


def _dur(sec):
    sec = int(sec or 0)
    h, rem = divmod(sec, 3600)
    return f"{h}h {rem // 60:02d}m" if h else f"{rem // 60}m {rem % 60:02d}s"


def to_csv_zip(m):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        meta = io.StringIO()
        w = csv.writer(meta)
        w.writerow(["field", "value"])
        for k, v in m["session"].items():
            w.writerow([k, util.csv_safe(v)])
        w.writerow(["verdict", util.csv_safe(m["verdict"].get("title", ""))])
        w.writerow(["coverage", util.csv_safe(f"{m['coverage'].get('state', '')}: {m['coverage'].get('text', '')}")])
        for nt in m["coverage"].get("notes", []):
            w.writerow(["coverage note", util.csv_safe(nt)])
        w.writerow(["generated", m["created"]])
        w.writerow(["noxy", m["version"]])
        z.writestr("00-case.csv", meta.getvalue())
        for i, sec in enumerate(m["sections"], 1):
            rows = _plain_rows(sec, sec["rows"] + sec["background"])
            out = io.StringIO()
            keys = list(rows[0].keys()) if rows else [c["key"] for c in sec["columns"]] + ["hidden_by"]
            w = csv.writer(out)
            w.writerow(keys)
            for r in rows:
                w.writerow([util.csv_safe(r.get(k)) for k in keys])
            z.writestr(f"{i:02d}-{sec['id']}.csv", out.getvalue())
    return buf.getvalue()


def to_json(m):
    doc = {k: v for k, v in m.items() if k != "sections"}
    doc["kind"] = "case"
    doc["sections"] = {sec["id"]: {"title": sec["title"], "note": sec["note"], "rules": sec["rules"],
                                   "rows": _plain_rows(sec, sec["rows"]), "background": _plain_rows(sec, sec["background"])}
                       for sec in m["sections"]}
    return json.dumps(doc, indent=1, ensure_ascii=False).encode()


# ------------------------------------------------------------------ tuning bundle

GENERIC_USERS = {"user", "root"}            # Qubes' default account name says nothing about you, and is a common word
SCRUB_SKIP = {"context", "tty", "hidden_by", "sev", "type", "proto", "area", "key", "source", "kind", "profile", "app", "version"}


def scrubber(m, home=None):
    """Replace the analyst's username, home folder, qube or host name and the case name with placeholders."""
    reps = []
    home = str(home or Path.home())
    if len(home) > 1:
        reps.append((re.compile(re.escape(home) + r"(?=/|\b|$)"), "~"))
    try:
        user = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user = ""
    names = {m["session"].get("host") or "", os.uname().nodename}
    if qubes.is_qubes():
        names.add(qubes.name())
    for word, ph in ([] if user in GENERIC_USERS else [(user, "<user>")]) + [(nm, "<qube>") for nm in names]:
        if word and len(word) >= 3 and word.lower() != "noxy":           # "noxy" is the app's own name everywhere
            reps.append((re.compile(r"(?<![\w.-])" + re.escape(word) + r"(?![\w-])"), ph))
    case = m["session"].get("name") or ""

    def scrub(v, key=None):
        if isinstance(v, dict):
            return {k: scrub(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [scrub(x, key) for x in v]
        if isinstance(v, str) and key not in SCRUB_SKIP:
            if case and len(case) >= 3:
                v = v.replace(case, "<case>")
            for rx, ph in reps:
                v = rx.sub(ph, v)
        return v
    return scrub


def _os_name():
    try:
        m = re.search(r'(?m)^PRETTY_NAME="?([^"\n]*)', Path("/etc/os-release").read_text())
        return m.group(1) if m else ""
    except OSError:
        return ""


def _intel_rows(con, sid):
    """The case's VirusTotal results as plain rows (text only, as everything in an export)."""
    iso = util.iso
    out = []
    for x in ti.case_intel(con, sid)["rows"]:
        r, job = x["result"], x["job"] or {}
        verdict, flagged, details, when = "", "", "", ""
        if r:
            verdict = {"malicious": "malicious", "suspicious": "suspicious", "clean": "no detections",
                       "unknown": "not in VirusTotal", "error": "lookup failed"}.get(r["verdict"], r["verdict"] or "")
            when = iso(r["fetched"])
            if r["status"] == "found":
                st = r.get("stats") or {}
                flagged = f"{st.get('malicious', 0) + st.get('suspicious', 0)}/{sum(st.values())}"
                if x["kind"] == "domain":
                    bits = [f"registered {iso(r['created'])[:10]} ({r['age_days']} days)" if r.get("created") else None,
                            "ranked" if r.get("ranks") else "unranked",
                            ", ".join(sorted(set((r.get("categories") or {}).values())))[:80] or None]
                elif x["kind"] == "url":
                    bits = [f"HTTP {r['http_code']}" if r.get("http_code") else None,
                            f"lands on {r['final_url']}" if r.get("final_url") and r["final_url"] != x["value"] else None,
                            f"{len(r.get('redirects') or [])} redirects" if r.get("redirects") else None]
                elif x["kind"] == "ip":
                    bits = [r.get("as_owner"), r.get("country")]
                else:
                    bits = [r.get("threat_label"), r.get("type")]
                details = "; ".join(b for b in bits if b)
        else:
            verdict = f"skipped: {job.get('detail')}" if job.get("state") == "skipped" else (job.get("state") or "")
        out.append({"kind": x["kind"], "value": x["value"], "verdict": verdict, "detections": flagged,
                    "details": details, "looked_up": when})
    note = ("Lookups only: VirusTotal was asked about these indicators; nothing visited the pages and no file was "
            "uploaded. Verdicts are VirusTotal's at the time shown.") if out else ""
    return out, note


def short_url(url):
    """The URL without its query string and fragment, which can carry the recipient's address or a one-time token."""
    base, q = (url or ""), ""
    for sep in ("#", "?"):
        if sep in base:
            base, rest = base.split(sep, 1)
            q = "?..." if (sep == "?" or q) else q
    return base + q


def _opened_rows(con, sid, n, x):
    """What was opened in disposables: the URL each disposable started with (as in the traffic tree)."""
    try:
        tree = analysis.traffic_tree(n, x, analysis.logged_opens(con, sid))
    except Exception:                                # noqa: BLE001  never let the export fail on this
        return []
    rows = []
    for r in tree:
        if r.get("kind") == "disposable" and r.get("url"):
            rows.append({"time": util.iso(r.get("first")), "origin": r.get("origin") or "", "url": short_url(r["url"]),
                         "ua": r.get("ua") or "as is"})
    return rows


def to_tuning(m, home=None):
    """Everything, noise included, for tuning noxy's rules in a chat. Notes, threat intel and pins are left out."""
    scrub = scrubber(m, home)
    secs = {}
    for sec in m["sections"]:
        if sec["id"] in ("notes", "intel", "pinned", "opened", "downloads"):
            continue
        rows = sec["rows"] + sec["background"]
        name_key = next((k for k in ("process", "name", "server_name", "dst", "value") if any(k in r for r in rows)), None)
        top = {}
        if name_key:
            for part, rs in (("signal", sec["rows"]), ("background", sec["background"])):
                top[part] = [[k, v] for k, v in Counter(str(r.get(name_key)) for r in rs).most_common(40)]
        secs[sec["id"]] = {"title": sec["title"], "note": sec["note"], "signal": len(sec["rows"]),
                           "background": len(sec["background"]), "rules": sec["rules"], "top_by": name_key, "top": top,
                           "truncated": max(0, len(rows) - TUNING_CAP),
                           "rows": _plain_rows(sec, rows[:TUNING_CAP], with_defanged=False,
                                               extra=("ppid", "uid", "tty", "context"))}
    s = m["session"]
    doc = {"app": "noxy", "kind": "tuning", "version": m["version"], "created": m["created"], "profile": m["profile"],
           "os": _os_name(), "note": "Tuning session export: usernames, home folder, qube and case names replaced; "
           "notes left out. Share only tuning sessions, never a real case.",
           "session": {"name": s["name"], "started": s["started"], "ended": s["ended"], "duration_s": s["duration_s"],
                       "host": s["host"], "egress": s["egress"], "egress_end": s["egress_end"]},
           "verdict": m["verdict"], "coverage": m["coverage"],
           "noise_rules": {"processes": dict(analysis.NOISE_RULES), "files": dict(analysis.FILE_NOISE_RULES), "network": NET_RULES},
           "sections": secs}
    return json.dumps(scrub(doc), indent=1, ensure_ascii=False).encode()


# ------------------------------------------------------------------ export

def export(con, sid, fmt, dest=None, home=None):
    if fmt not in FORMATS:
        raise ValueError(f"unknown format '{fmt}': choose from {', '.join(FORMATS)}")
    m = model(con, sid)
    dest = Path(dest or (util.DATA / "exports"))
    dest.mkdir(parents=True, exist_ok=True)
    stamp = util.utcnow().strftime("%Y%m%dT%H%M%SZ")
    kind = "tuning" if fmt == "tuning" else "case"
    suffix = {"pdf": ".pdf", "csv": "-csv.zip", "json": ".json", "tuning": ".json"}[fmt]
    out = dest / f"noxy-{kind}-{sid}-{stamp}{suffix}"
    data = {"pdf": to_pdf, "csv": to_csv_zip, "json": to_json}[fmt](m) if fmt != "tuning" else to_tuning(m, home)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return {"path": str(out), "name": out.name, "format": fmt, "size": len(data), "sha256": util.sha256_file(out),
            "rows": sum(len(sc["rows"]) for sc in m["sections"]),
            "background": sum(len(sc["background"]) for sc in m["sections"])}


def export_many(con, sids, fmt, dest=None, home=None):
    """Several cases in one zip: each case's export, as export() writes it, side by side."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown format '{fmt}': choose from {', '.join(FORMATS)}")
    sids = sorted({int(x) for x in sids})
    if not sids:
        raise ValueError("no cases selected")
    dest = Path(dest or (util.DATA / "exports"))
    dest.mkdir(parents=True, exist_ok=True)
    stamp = util.utcnow().strftime("%Y%m%dT%H%M%SZ")
    out = dest / f"noxy-export-{stamp}.zip"
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        parts = [export(con, sid, fmt, dest=tmp, home=home) for sid in sids]
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f, zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
            for p in parts:
                z.write(p["path"], p["name"])
    return {"path": str(out), "name": out.name, "format": fmt, "size": out.stat().st_size, "sha256": util.sha256_file(out),
            "cases": len(parts)}


# JSON downloads go out as octet-stream: the UI saves them as files instead of parsing them
CONTENT_TYPES = {".pdf": "application/pdf", ".zip": "application/zip", ".json": "application/octet-stream"}
