"""Local HTTP server: 127.0.0.1 only, per-launch token on every API call, strict CSP, no login by design.

Threat model for the UI: everything noxy shows comes from attacker-controlled input, and any page open in the
VM's browser (a phishing page, say) can send requests to 127.0.0.1. So:
  - the Host header must be noxy's own address (blocks DNS rebinding);
  - every /api/ call needs the per-launch token in a custom header, which another origin can neither read nor
    send without a CORS preflight that noxy never approves;
  - state-changing calls also need a matching Origin when the browser sends one;
  - responses carry a strict CSP and are never cached; the frontend renders sample text with textContent only.
"""
import csv
import io
import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import VERSION, analysis, audit, backup, commands, control, db, downloads, dropped, ingest, launch, qubes, report, sessions, status, ti, util, vpn

FRONTEND = util.ROOT / "frontend"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
                ".woff2": "font/woff2", ".png": "image/png", ".ico": "image/x-icon", ".txt": "text/plain; charset=utf-8"}
MAX_BODY = 64 * 1024
CONFIG_DEFAULTS = util.CONFIG_DEFAULTS
load_config = util.load_config


def static_map():
    m = {}
    assets = FRONTEND / "assets"
    for p in assets.rglob("*"):
        if p.is_file() and p.suffix in STATIC_TYPES and not p.is_symlink():
            m["/assets/" + p.relative_to(assets).as_posix()] = p
    return m


class App:
    def __init__(self, port):
        self.port = port
        self.token = secrets.token_urlsafe(32)
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.origins = {f"http://{h}" for h in self.hosts}
        self.static = static_map()
        self.refresh_lock = threading.Lock()
        self.started = util.now_ts()
        self.cfg = load_config()
        self.public_ip = control.PublicIP()
        self.cap_state = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "noxy"
    sys_version = ""
    app = None                                       # set in serve()

    def log_message(self, fmt, *args):               # quiet: errors only, via log_error
        pass

    def log_error(self, fmt, *args):
        sys.stderr.write("noxy: " + (fmt % args) + "\n")

    # ---------------------------------------------------------------- plumbing
    def _send(self, code, body=b"", ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=str).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), clipboard-read=()")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _err(self, code, msg):
        self._send(code, {"error": msg})

    def _host_ok(self):
        return (self.headers.get("Host") or "").lower() in self.app.hosts

    def _api_ok(self, state_changing):
        tok = self.headers.get("X-Noxy-Token") or ""
        if not secrets.compare_digest(tok, self.app.token):
            return False
        origin = self.headers.get("Origin")
        if state_changing and origin is not None and origin not in self.app.origins:
            return False
        site = self.headers.get("Sec-Fetch-Site")
        if site and site not in ("same-origin", "none"):
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("request too large")
        if n and not (self.headers.get("Content-Type") or "").startswith("application/json"):
            raise ValueError("JSON only")
        raw = self.rfile.read(n) if n else b"{}"
        data = json.loads(raw or b"{}")
        if not isinstance(data, dict):
            raise ValueError("JSON object expected")
        return data

    # ---------------------------------------------------------------- verbs
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._host_ok():
            return self._err(421, "wrong host")
        url = urlsplit(self.path)
        p = unquote(url.path)
        if p in ("/", "/index.html"):
            html = (FRONTEND / "index.html").read_text().replace("{{NOXY_TOKEN}}", self.app.token)
            html = html.replace("{{NOXY_VERSION}}", VERSION)
            return self._send(200, html, "text/html; charset=utf-8")
        if p == "/favicon.ico":
            p = "/assets/img/favicon.svg"
        if p in self.app.static:
            f = self.app.static[p]
            return self._send(200, f.read_bytes(), STATIC_TYPES[f.suffix], {"Cache-Control": "no-cache"})
        if p.startswith("/api/"):
            if not self._api_ok(False):
                return self._err(403, "forbidden")
            return self._route("GET", p, parse_qs(url.query))
        return self._err(404, "not found")

    def do_POST(self):
        self._mutate("POST")

    def do_DELETE(self):
        self._mutate("DELETE")

    def _mutate(self, verb):
        if not self._host_ok():
            return self._err(421, "wrong host")
        p = unquote(urlsplit(self.path).path)
        if not p.startswith("/api/") or not self._api_ok(True):
            return self._err(403, "forbidden")
        try:
            body = self._body()
        except (ValueError, json.JSONDecodeError) as e:
            return self._err(400, str(e))
        return self._route(verb, p, {}, body)

    # ---------------------------------------------------------------- routes
    def _route(self, verb, p, q, body=None):
        con = db.connect()
        try:
            return self._dispatch(con, verb, p, q, body or {})
        except (sessions.SessionError, control.ControlError) as e:
            return self._err(400, str(e))
        except (KeyError, ValueError) as e:
            return self._err(400, f"bad request: {e}")
        except Exception as e:                       # never leak a traceback to the page
            self.log_error("internal error on %s %s: %r", verb, p, e)
            return self._err(500, "internal error (see journalctl --user -u noxy)")
        finally:
            con.close()

    def _dispatch(self, con, verb, p, q, body):
        m = re.fullmatch(r"/api/sessions/(\d+)(/[a-z.]+)?(/\d+)?", p)
        sid = int(m.group(1)) if m else None
        sub = (m.group(2) or "") if m else None
        if verb == "GET":
            if p == "/api/status":
                st = status.checks()
                st.update(version=VERSION, session=sessions.current(con), now=util.now_ts(),
                          vpn=None if st.get("qubes") else vpn.state(),
                          audit_rate=audit.growth_rate(), uptime=util.now_ts() - self.app.started)
                return self._send(200, st)
            if p == "/api/user-agents":
                try:
                    tpl = launch.dvm_template()
                except launch.LaunchError as e:
                    tpl = str(e)
                return self._send(200, {"user_agents": launch.user_agents(), "template": tpl})
            if p == "/api/pulse":
                cur = sessions.current(con)
                return self._send(200, {"now": util.now_ts(), "audit_rate": audit.growth_rate(),
                                        "egress": status.egress(), "session": cur,
                                        "restartable": control.under_systemd(), "version": VERSION,
                                        "qubes": qubes.is_qubes(), "copy_dropped": dropped.enabled(),
                                        "ti": {"key": bool(ti.get_key()), "enabled": ti.settings()["enabled"]}})
            if p == "/api/ti/status":
                return self._send(200, ti.status(con))
            if p == "/api/ti/result":
                kind, value = (q.get("kind") or [""])[0], (q.get("value") or [""])[0]
                if kind not in ti.KINDS:
                    return self._err(400, "unknown kind")
                return self._send(200, {"result": ti.get_result(con, kind, value), "job": ti_job(con, kind, value)})
            if p == "/api/sessions":
                return self._send(200, {"sessions": sessions.listing(con), "current": sessions.current(con)})
            if p == "/api/publicip":
                return self._send(200, self.app.public_ip.get(con, force=q.get("refresh") == ["1"]))
            if p == "/api/console":
                return self._send(200, {"log": control.command_log(con), "under_systemd": control.under_systemd(),
                                        "capture": status.capture_running(), "actions": control.ACTIONS,
                                        "config": self.app.cfg})
            if p == "/api/disk":
                return self._send(200, control.disk(con))
            if p == "/api/commands":
                topic = (q.get("topic") or ["all"])[0]
                ses, files = None, None
                if q.get("session") and q["session"][0].isdigit():
                    ses = sessions.get(con, int(q["session"][0]))
                    info = analysis._ingest_info(con, ses["id"], "pcap") or {}
                    files = sorted((info.get("files") or {}).keys())
                return self._send(200, {"topics": commands.recipes(topic, ses, files)})
            if m and sub == "/stats":
                return self._send(200, session_stats(con, sid))
            if m and sub == "/case":
                return self._send(200, case_overview(con, sid))
            if m and sub == "/remnux":
                s = sessions.get(con, sid)
                return self._send(200, dict(launch.remnux_plan(s["name"]), command=None,
                                            podman=bool(launch.shutil.which("podman"))))
            if m and sub == "":
                return self._send(200, sessions.get(con, sid))
            if m and sub == "/exec":
                return self._send(200, analysis.execution(con, sid) or {})
            if p == "/api/firewall":
                return self._send(200, control.firewall(force=q.get("refresh") == ["1"]))
            if m and sub == "/intel":
                sessions.get(con, sid)
                return self._send(200, ti.case_intel(con, sid))
            if m and sub == "/files":
                fc = analysis.file_creations(con, sid) or {}
                if fc:
                    copies = dropped.status_map(con, sid)
                    for r in fc["rows"]:
                        c = copies.get(r["path"])
                        r["copy"] = {"status": c["status"], "copy": c.get("copy"), "sha256": c.get("sha256")} if c else None
                    s = sessions.get(con, sid)
                    fc["dropped"] = {"enabled": dropped.enabled(), "folder": str(launch.case_folder(s["name"]) / "dropped"),
                                     "copied": sum(1 for c in copies.values() if c["status"] == "copied")}
                    fc["downloads"] = downloads.for_case(con, sid)
                return self._send(200, fc)
            if m and sub == "/net":
                n = analysis.network(con, sid)
                if not n:
                    return self._send(200, {})
                x = analysis.execution(con, sid)
                n["tree"] = analysis.traffic_tree(n, x, analysis.logged_opens(con, sid))
                n["command_urls"] = analysis.command_urls(x)
                n["conn_rows"] = analysis.connection_rows(n, x)
                return self._send(200, n)
            if m and sub == "/iocs":
                return self._send(200, {"iocs": analysis.indicators(con, sid) or []})
            if m and sub == "/iocs.csv":
                return self._send(200, iocs_csv(con, sid), "text/csv; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="noxy-session-{sid}-iocs.csv"'})
            if m and sub == "/notes":
                return self._send(200, {"notes": sessions.notes(con, sid)})
            if m and sub == "/pins":
                return self._send(200, {"pins": sessions.pins(con, sid)})
            em = re.fullmatch(r"/api/exports/([\w.-]{1,80})", p)
            if em and (re.fullmatch(r"noxy-(export|backup)-\d{8}T\d{6}Z\.zip", em.group(1))
                       or report.EXPORT_NAME.fullmatch(em.group(1))):
                f = util.DATA / "exports" / em.group(1)
                if not f.is_file():
                    return self._err(404, "no such export")
                ctype = report.CONTENT_TYPES.get(f.suffix, "application/octet-stream")
                return self._send(200, f.read_bytes(), ctype,
                                  {"Content-Disposition": f'attachment; filename="{em.group(1)}"'})
            return self._err(404, "not found")
        if verb == "POST":
            if p == "/api/sessions":
                new = sessions.start(con, body.get("name"), body.get("at") or None, body.get("tags") or "")
                return self._send(201, sessions.get(con, new))
            if m and sub == "/end":
                sessions.end(con, sid)
                warm(sid)
                return self._send(200, sessions.get(con, sid))
            if m and sub == "/notes":
                nid = sessions.add_note(con, sid, body.get("text"))
                return self._send(201, {"id": nid})
            if m and sub == "/pins":
                return self._send(200, sessions.set_pin(con, sid, body.get("kind"), body.get("value"), bool(body.get("pinned", True))))
            if m and sub == "/refresh":
                if not self.app.refresh_lock.acquire(timeout=1):
                    return self._err(409, "a refresh is already running")
                try:
                    t0 = time.monotonic()
                    out = ingest.refresh(con, sid)
                    out["seconds"] = round(time.monotonic() - t0, 2)
                finally:
                    self.app.refresh_lock.release()
                return self._send(200, out)
            if p == "/api/backup":
                return self._send(201, backup.export())
            if m and sub == "/export":
                fmt = str((body or {}).get("format") or "")
                if fmt not in report.FORMATS:
                    return self._err(400, f"format must be one of: {', '.join(report.FORMATS)}")
                s = sessions.get(con, sid)                   # SessionError -> 4xx for an unknown session
                if s["ended"] is None:                       # an open session: export what is in the logs now
                    if not self.app.refresh_lock.acquire(timeout=30):
                        return self._err(409, "a refresh is running: try again in a moment")
                    try:
                        ingest.refresh(con, sid)
                    finally:
                        self.app.refresh_lock.release()
                return self._send(201, report.export(con, sid, fmt))
            if p == "/api/exports":
                fmt = str((body or {}).get("format") or "")
                ids = body.get("ids")
                if fmt not in report.FORMATS:
                    return self._err(400, f"format must be one of: {', '.join(report.FORMATS)}")
                if not isinstance(ids, list) or not ids or not all(isinstance(x, int) for x in ids):
                    return self._err(400, "ids must be a list of case ids")
                for sid_ in ids:
                    s = sessions.get(con, sid_)              # SessionError -> 4xx for an unknown case
                    if s["ended"] is None:                   # the open case: export what is in the logs now
                        if not self.app.refresh_lock.acquire(timeout=30):
                            return self._err(409, "a refresh is running: try again in a moment")
                        try:
                            ingest.refresh(con, sid_)
                        finally:
                            self.app.refresh_lock.release()
                return self._send(201, report.export_many(con, ids, fmt))
            if p == "/api/control":
                return self._send(200, run_control(self.app, con, str(body.get("action") or "")))
            if p == "/api/ti/lookup":
                try:
                    kind, value = ti.classify(str(body.get("value") or ""))
                except ValueError as e:
                    return self._err(400, str(e))
                if kind == "domain" and body.get("as_entered") is not True:
                    value = ti.domain_key(value)
                if not ti.get_key():
                    return self._err(400, "no VirusTotal API key yet: add it in settings (threat intel)")
                sid_ = body.get("session") if isinstance(body.get("session"), int) else None
                mode = "full" if body.get("mode") == "full" else (ti.settings()["url_lookup"] if kind == "url" else None)
                jid = ti.enqueue(con, kind, value, sid_, "manual", mode=mode, force=body.get("force") is True)
                con.commit()
                ti.poke()
                return self._send(201, {"id": jid, "kind": kind, "value": value, "mode": mode})
            if p == "/api/ti/submit":
                if body.get("confirm") is not True:
                    return self._err(400, "confirmation missing")
                if not ti.get_key():
                    return self._err(400, "no VirusTotal API key yet: add it in settings (threat intel)")
                try:
                    sid_ = body.get("session") if isinstance(body.get("session"), int) else None
                    jid = ti.submit_url(con, str(body.get("url") or ""), sid_)
                except ValueError as e:
                    return self._err(400, str(e))
                con.commit()
                ti.poke()
                return self._send(201, {"id": jid})
            if p == "/api/ti/key":
                try:
                    hint = ti.set_key(str(body.get("key") or ""))
                except ValueError as e:
                    return self._err(400, str(e))
                control.log(con, "ui", "threat intel", "set VirusTotal API key" if hint else "remove VirusTotal API key", 0,
                            f"key {hint}" if hint else "removed", python=True)
                con.commit()
                ti.poke()
                return self._send(200, {"key": hint})
            if p == "/api/ti/settings":
                allowed = {k: body[k] for k in ("auto", "url_lookup", "enabled") if k in body}
                cfg = ti.save_settings(**allowed)
                ti.poke()
                return self._send(200, {"settings": {k: cfg[k] for k in ("enabled", "auto", "per_minute", "per_day", "url_lookup")}})
            if p == "/api/ti/cancel":
                n = ti.cancel(con, body.get("id") if isinstance(body.get("id"), int) else None)
                con.commit()
                return self._send(200, {"cancelled": n})
            if p == "/api/settings/copy-dropped":
                return self._send(200, {"copy_dropped": dropped.set_enabled(bool(body.get("on")))})
            if p == "/api/open-dvm":
                if body.get("confirm") is not True:
                    return self._err(400, "confirmation missing")
                try:
                    return self._send(201, launch.open_in_dvm(con, str(body.get("url") or ""), str(body.get("ua") or "")))
                except launch.LaunchError as e:
                    return self._err(400, str(e))
            if m and sub == "/remnux":
                s = sessions.get(con, sid)
                try:
                    return self._send(201, dict(launch.remnux_terminal(con, s["name"]), command=None))
                except launch.LaunchError as e:
                    return self._err(400, str(e))
            return self._err(404, "not found")
        if verb == "DELETE":
            if p == "/api/sessions" and isinstance(body.get("ids"), list):
                ids = body["ids"]
                if not ids or not all(isinstance(x, int) for x in ids):
                    return self._err(400, "ids must be a list of case ids")
                if body.get("confirm") != f"delete {len(set(ids))} case{'' if len(set(ids)) == 1 else 's'}":
                    return self._err(400, "confirmation missing")
                try:
                    return self._send(200, {"deleted": sessions.delete_many(con, ids)})
                except sessions.SessionError as e:
                    return self._err(409, str(e))
            if p == "/api/sessions":
                if body.get("confirm") != "delete all":
                    return self._err(400, "confirmation missing")
                try:
                    return self._send(200, {"deleted": sessions.purge(con)})
                except sessions.SessionError as e:
                    return self._err(409, str(e))
            if m and sub == "/notes" and m.group(3):
                sessions.delete_note(con, sid, int(m.group(3)[1:]))
                return self._send(200, {"ok": True})
            if m and sub == "" and body.get("confirm") == f"delete {sid}":
                sessions.delete(con, sid)
                return self._send(200, {"ok": True})
            return self._err(400, "confirmation missing")
        return self._err(405, "method not allowed")


def iocs_csv(con, sid):
    rows = analysis.indicators(con, sid) or []
    s = sessions.get(con, sid)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "defanged", "first_seen_utc", "last_seen_utc", "count", "sources", "common_infra",
                "session"])
    for i in rows:
        w.writerow([i["type"], _csv_safe(i["value"]), _csv_safe(i["defanged"]), i["first_iso"], i["last_iso"],
                    i["count"], " ".join(i["sources"]), "yes" if i["benign"] else "no", _csv_safe(s["name"])])
    return buf.getvalue()


_csv_safe = util.csv_safe                            # kept for the IOC CSV and its tests


def run_control(app, con, action):
    """The web UI can only restart noxy. Capture control, pruning and the rest stay in the CLI."""
    if action == "noxy-restart":
        return control.noxy_service(con, "restart")
    raise control.ControlError("unknown action")


def session_stats(con, sid):
    x = analysis.execution(con, sid)
    n = analysis.network(con, sid)
    if not x or not n:
        return {}
    s = x["session"]
    end = s["ended"] or util.now_ts()
    au = analysis._ingest_info(con, sid, "audit") or {}
    ing = {r["source"]: r["last_run"] for r in con.execute("SELECT source, last_run FROM ingest WHERE session_id=?", (sid,))}
    fc = analysis.file_creations(con, sid) or {"rows": [], "total": 0, "histogram": None}
    sev = {"high": 0, "medium": 0, "info": 0}
    for f in x["findings"] + n["findings"]:
        sev[f["sev"]] += 1
    return {"session": s, "duration": end - s["started"], "refreshed": max(ing.values()) if ing else None,
            "exec": x["counts"], "verdict": analysis.overall_verdict(x, n), "coverage": x["coverage"], "findings": sev,
            "audit": {"parsed": au.get("parsed"), "earliest": au.get("earliest"), "files": len(au.get("files") or [])},
            "net": {"dns": len(n["dns"]), "http": len(n["http"]), "tls": len(n["tls"]), "flows": len(n["flows"]),
                    "beacons": len(n["beacons"]),
                    "packets": (n.get("capture") or {}).get("packets", 0),
                    "capture_files": len((n.get("capture") or {}).get("files") or {})},
            "files": {"total": fc["total"], "noise": sum(1 for f in fc["rows"] if f["noise"]),
                      "flagged": sum(1 for f in fc["rows"] if not f["noise"] and f["sev"] != "info")},
            "histograms": {"exec": x["histogram"], "net": n["histogram"], "files": fc["histogram"]},
            "audit_rate": audit.growth_rate(),
            "notes": con.execute("SELECT COUNT(*) FROM notes WHERE session_id=?", (sid,)).fetchone()[0]}


SEV_RANK = {"high": 0, "medium": 1, "info": 2}


def case_overview(con, sid):
    """What the case page shows above its sections: the session, verdict and coverage, every finding in one list
    (worst first), signal counts per section (background left out) and activity over time."""
    x = analysis.execution(con, sid)
    n = analysis.network(con, sid)
    if not x or not n:
        return {}
    fc = analysis.file_creations(con, sid) or {"rows": [], "total": 0, "histogram": None}
    iocs = analysis.indicators(con, sid) or []
    s = dict(x["session"], egress=qubes.display_egress(x["session"]["egress"]),
             egress_end=qubes.display_egress(x["session"]["egress_end"]))
    end = s["ended"] or util.now_ts()
    findings = [dict(f, kind=f.get("kind") or "exec", origin="noxy") for f in x["findings"]] + \
        [dict(f, kind="wire", origin=f.get("origin") or "noxy") for f in n["findings"]]
    findings.sort(key=lambda f: (f["origin"] != "noxy", SEV_RANK.get(f["sev"], 3), f.get("ts") or 0))
    sev = {"high": 0, "medium": 0, "info": 0}
    for f in findings:
        if f["origin"] == "noxy":
            sev[f["sev"]] = sev.get(f["sev"], 0) + 1
    in_dvms = sum(1 for f in findings if f["origin"] != "noxy")
    ing = {r["source"]: r["last_run"] for r in con.execute("SELECT source, last_run FROM ingest WHERE session_id=?", (sid,))}
    counts = {
        "processes": sum(1 for p in x["processes"] if not p["noise"]),
        "connections": sum(1 for c in x["connections"] if not c["noise"]),
        "files": sum(1 for f in fc["rows"] if not f["noise"]),
        "network": sum(1 for f in n["flows"] if f["public"] and not f.get("benign")),
        "indicators": sum(1 for i in iocs if not i["benign"]),
        "notes": con.execute("SELECT COUNT(*) FROM notes WHERE session_id=?", (sid,)).fetchone()[0],
        "pinned": con.execute("SELECT COUNT(*) FROM pins WHERE session_id=?", (sid,)).fetchone()[0],
    }
    background = {
        "processes": sum(1 for p in x["processes"] if p["noise"]),
        "files": sum(1 for f in fc["rows"] if f["noise"]),
    }
    return {"session": s, "duration": end - s["started"], "refreshed": max(ing.values()) if ing else None,
            "verdict": analysis.overall_verdict(x, n), "coverage": x["coverage"], "findings": findings, "severity": sev,
            "disposable_findings": in_dvms, "disposables": n.get("disposables", []),
            "counts": counts, "background": background,
            "histograms": {"exec": x["histogram"], "net": n["histogram"], "files": fc["histogram"]}}


def warm(sid):
    """Work out a case's analyses in the background, so opening it later is quick (closed cases never change)."""
    def run():
        con = db.connect()
        try:
            case_overview(con, sid)
        except Exception as e:                       # a warm-up must never break anything
            sys.stderr.write(f"noxy: warming case {sid} failed: {e!r}\n")
        finally:
            con.close()
    threading.Thread(target=run, daemon=True, name=f"warm-{sid}").start()


def heartbeat(app):
    pid, started = os.getpid(), util.now_ts()
    last_hk = 0
    while True:
        try:
            con = db.connect()
            con.execute("INSERT INTO self_pids(pid, started, last_seen, role) VALUES(?,?,?, 'server') "
                        "ON CONFLICT(pid, started) DO UPDATE SET last_seen=excluded.last_seen",
                        (pid, started, util.now_ts()))
            con.commit()
            control.capture_watch(con, app.cap_state)
            control.egress_watch(con, app.cap_state)
            if time.time() - last_hk > 3600:
                r = control.prune(app.cfg)
                if r["deleted"]:
                    control.log(con, "auto", "prune", f"retention: delete captures older than {app.cfg['pcap_retention_days']} "
                                f"days or beyond {app.cfg['pcap_max_gb']} GB", 0,
                                f"deleted {len(r['deleted'])} files, freed {util.human_bytes(r['freed'])}", python=True)
                last_hk = time.time()
            con.close()
        except Exception as e:                       # the heartbeat must survive anything
            sys.stderr.write(f"noxy: heartbeat failed: {e!r}\n")
        time.sleep(30)


def ti_job(con, kind, value):
    r = con.execute("SELECT id, state, action, mode, detail, created, finished FROM ti_jobs WHERE kind=? AND value=? "
                    "ORDER BY id DESC LIMIT 1", (kind, value)).fetchone()
    return dict(r) if r else None


def serve(port=util.DEFAULT_PORT):
    db.init()
    app = App(port)
    Handler.app = app
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError as e:
        sys.exit(f"Cannot listen on 127.0.0.1:{port}: {e}. Is noxy already running? (systemctl --user status noxy)")
    httpd.daemon_threads = True
    threading.Thread(target=heartbeat, args=(app,), daemon=True).start()
    ti.start_worker()
    con = db.connect()
    last = con.execute("SELECT id FROM sessions WHERE ended IS NOT NULL ORDER BY ended DESC LIMIT 1").fetchone()
    con.close()
    if last:
        warm(last["id"])                             # the case you are most likely to open first
    print(f"noxy {VERSION} running at http://127.0.0.1:{port}/  (Ctrl+C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
