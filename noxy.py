#!/usr/bin/env python3
"""
noxy: lab companion for Qubes OS. Standard library only. All times UTC.

    sudo python3 noxy.py setup lab           one-time: auditd rules, capture service, noxy group (then log out/in)
    sudo python3 noxy.py setup sysmon        optional: Sysmon for Linux for file creation anywhere
    sudo python3 noxy.py setup sysmon-check  Qubes: check at every boot that Sysmon records, restart it if not
    python3 noxy.py setup remnux             the REMnux image (capture paused) and your container shortcuts
    python3 noxy.py setup service            start noxy at login (systemd user service)
    python3 noxy.py serve                    run in the foreground instead
    python3 noxy.py status                   lab status in the terminal
    python3 noxy.py session start NAME [--at 15m]   open a session (optionally backdated)
    python3 noxy.py session note TEXT        add a timestamped note to the open session
    python3 noxy.py refresh                  read audit log and captures into the open session
    python3 noxy.py report [--session N]     verdict and findings in the terminal
    python3 noxy.py session end              close the open session
    python3 noxy.py session purge            delete all sessions and notes (raw logs untouched)
    sudo python3 noxy.py wipe [sysmon ...]   delete collected logs (all four by default); `wipe snapshot` before a snapshot
    sudo python3 noxy.py vpn install F...    install Proton WireGuard configs (plain VM only; on Qubes the exit is set in dom0)
    sudo python3 noxy.py vpn on [us] | off   Proton with a kill switch; `vpn status` without sudo (plain VM only)
    python3 noxy.py export [--format F]      export a case: pdf (default), csv, json, all, or tuning (scrubbed, for tuning)
    python3 noxy.py backup [--dest DIR]      the whole database in one zip (captures excluded)
    python3 noxy.py import FILE.zip          restore a backup (current database is kept as a backup)
    python3 noxy.py capture start|stop|restart   control the capture service (a stop is recorded as a coverage gap)
    python3 noxy.py open URL [--ua ID]       Qubes: open a URL in a new disposable, optionally as Windows Firefox (--list)
    python3 noxy.py remnux [CASE] [--print]  the REMnux container in a case folder, in a new terminal
    python3 noxy.py ti status|key|lookup|submit|cancel   threat intel (VirusTotal): queue, key, manual lookups
    python3 noxy.py disk                     disk usage of the lab and noxy's sources
    python3 noxy.py log                      commands noxy has run (command log)

Web UI: http://127.0.0.1:8669/
"""
import argparse
import os
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))

from noxy import VERSION, analysis, backup, control, db, ingest, launch, qubes, report, sessions, setup, status, ti, util, vpn, wipe  # noqa: E402


def say(msg=""):
    print(msg, flush=True)


def need_session(con, sid):
    if sid:
        return sessions.get(con, sid)
    s = sessions.current(con)
    if not s:
        sys.exit("No open session. Start one with: python3 noxy.py session start NAME (or pass --session N)")
    return s


def cmd_status(_a):
    st = status.checks()
    marks = {"ok": "[ ok ]", "warn": "[warn]", "fail": "[FAIL]", "info": "[info]"}
    say(f"noxy {VERSION} lab status, {util.iso(util.now_ts())}\n")
    for c in st["checks"]:
        say(f"  {marks[c['state']]} {c['label']:<22} {util.safe_text(c['detail'], 120)}")
        if c["hint"] and c["state"] in ("warn", "fail", "info"):
            say(f"         -> {c['hint']}")
    s = st["summary"]
    say(f"\n{s['ok']} ok, {s['warn']} warn, {s['fail']} fail")


def cmd_vpn(a):
    if qubes.is_qubes():
        q = qubes.name()
        sys.exit(f"On Qubes, noxy's exit is set in dom0, not in this qube:\n"
                 f"  switch exit:  {qubes.dom0('exit', q)}\n"
                 f"  offline:      {qubes.dom0('offline', q)}\n"
                 f"Current egress: {status.egress()['label']}")
    if a.action == "install":
        if not a.args:
            sys.exit("Give the .conf files: sudo python3 noxy.py vpn install ~/Downloads/*.conf")
        vpn.install(a.args, keep=a.keep)
    elif a.action == "on":
        sys.exit(vpn.on(a.args[0] if a.args else None))
    elif a.action == "off":
        sys.exit(vpn.off())
    else:
        sys.exit(vpn.status_text())


def cmd_session(a):
    db.init()
    con = db.connect()
    try:
        if a.action == "start":
            sid = sessions.start(con, " ".join(a.text) or "session", a.at)
            s = sessions.get(con, sid)
            say(f"Session {sid} '{s['name']}' started {util.iso(s['started'])} (egress: {s['egress']})")
        elif a.action == "note":
            s = need_session(con, a.session)
            sessions.add_note(con, s["id"], " ".join(a.text))
            say(f"Noted in session {s['id']}.")
        elif a.action == "end":
            s = need_session(con, a.session)
            ingest.refresh(con, s["id"])
            sessions.end(con, s["id"])
            say(f"Session {s['id']} closed. Run `python3 noxy.py report --session {s['id']}` or open the web UI.")
        elif a.action == "purge":
            n = con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            if not a.yes:
                if input(f'Delete all {n} sessions with their evidence and notes, and the command log? Type "delete all": ').strip() != "delete all":
                    sys.exit("Nothing deleted.")
            say(f"Deleted {sessions.purge(con)} sessions. Raw logs are not touched: sudo python3 noxy.py wipe")
        elif a.action == "list":
            for s in sessions.listing(con):
                state = "open" if not s["ended"] else (s["verdict"] or "closed")
                say(f"  {s['id']:>4}  {s['started_iso']}  {int(s['duration'] // 60):>5} min  {state:<10}  {s['name']}")
    except sessions.SessionError as e:
        sys.exit(str(e))
    finally:
        con.close()


def cmd_refresh(a):
    db.init()
    con = db.connect()
    try:
        s = need_session(con, a.session)
        out = ingest.refresh(con, s["id"])
        au, pc = out["audit"], out["pcap"]
        say(f"Session {s['id']} refreshed.")
        say("  audit:   " + (au.get("error") or f"{au['parsed']} events parsed, {au['added']} new"))
        say("  capture: " + (pc.get("error") or f"{len(pc['files'])} files, {pc['packets']} packets"
                             + (f", {len(pc['errors'])} errors" if pc["errors"] else "")))
        say(f"  verdict: {out['verdict']['title']}")
    finally:
        con.close()


def cmd_report(a):
    db.init()
    con = db.connect()
    try:
        s = need_session(con, a.session)
        x = analysis.execution(con, s["id"])
        n = analysis.network(con, s["id"])
        say(f"Session {s['id']} '{util.safe_text(s['name'])}'  {util.iso(s['started'])} -> {util.iso(s['ended']) or 'open'}")
        say(f"Verdict: {x['verdict']['title']}\n  {x['verdict']['text']}")
        say(f"Coverage: {x['coverage']['text']}\n")
        allf = sorted(x["findings"] + n["findings"], key=lambda f: (analysis.SEV_ORDER[f["sev"]], f["ts"] or 0))
        if not allf:
            say("No findings.")
        for f in allf:
            say(f"  [{f['sev'].upper():6}] {util.iso(f['ts']) or '-':20}  {f['what']}")
            say(f"           {util.safe_text(f['evidence'], 200)}")
    finally:
        con.close()


def cmd_backup(a):
    db.init()
    r = backup.export(a.dest)
    say(f"Backed up {r['sessions']} sessions to {r['path']}\nSHA-256 {r['sha256']}")


def cmd_export(a):
    """Export one case: the open session, the one given with --session, or the most recent one."""
    db.init()
    con = db.connect()
    try:
        if a.session:
            s = sessions.get(con, a.session)
        else:
            s = sessions.current(con)
            if not s:
                r = con.execute("SELECT * FROM sessions ORDER BY started DESC LIMIT 1").fetchone()
                s = dict(r) if r else None
        if not s:
            sys.exit("No sessions yet. Start one with: python3 noxy.py session start NAME")
        if s["ended"] is None:
            ingest.refresh(con, s["id"])
        fmts = ["pdf", "csv", "json"] if a.format == "all" else [a.format]
        say(f"Case {s['id']} '{util.safe_text(s['name'], 80)}'")
        for f in fmts:
            r = report.export(con, s["id"], f, a.dest)
            say(f"  {f:7} {r['path']}  ({util.human_bytes(r['size'])}, {r['rows']} rows, {r['background']} background)")
            say(f"          SHA-256 {r['sha256']}")
        if "tuning" in fmts:
            say("Scrubbed for sharing (user, home, qube and case names replaced; notes left out). Share tuning sessions only.")
        if qubes.is_qubes():
            say("To move a file out: qvm-copy <file> (dom0 asks for the destination).")
    except sessions.SessionError as e:
        sys.exit(str(e))
    finally:
        con.close()


def server_up(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def cmd_import(a):
    if server_up(a.port):
        sys.exit("noxy is running. Stop it first: systemctl --user stop noxy (start it again afterwards).")
    try:
        r = backup.import_(a.file)
    except (ValueError, OSError) as e:
        sys.exit(f"Import refused: {e}")
    say(f"Imported {r['sessions']} sessions." + (f" Previous database kept at {r['previous']}" if r["previous"] else ""))


def cmd_capture(a):
    db.init()
    con = db.connect()
    try:
        control.capture(con, a.verb, source="cli")
        say(f"capture: {a.verb} done (systemctl {a.verb} noxy-capture.service)")
    except control.ControlError as e:
        sys.exit(str(e))
    finally:
        con.close()


def cmd_disk(_a):
    db.init()
    con = db.connect()
    try:
        d = control.disk(con)
    finally:
        con.close()
    hb = util.human_bytes
    say("File systems:")
    for f in d["filesystems"]:
        say(f"  {f['label']:<12} {hb(f['free']):>10} free of {hb(f['total']):>10}  ({f['path']})")
    a, c = d["audit"], d["captures"]
    say(f"Audit log:    {hb(a['size'])} of {hb(a['cap'])} in {a['files']} files; oldest record {util.iso(a['earliest']) or '-'}")
    say(f"Captures:     {hb(c['size'])} in {c['files']} files; oldest {util.iso(c['oldest']) or '-'}")
    say(f"Database:     {hb(d['database']['size'])}  ({d['database']['path']})")
    say(f"Exports:      {hb(d['exports']['size'])} in {d['exports']['files']} files; backups {hb(d['backups']['size'])}")


def cmd_ti(a):
    """Threat intel from the terminal. Lookups run in the worker inside `noxy.py serve`; this queues and reports."""
    db.init()
    con = db.connect()
    try:
        if a.action == "key":
            import getpass
            k = getpass.getpass("VirusTotal API key (empty removes it; not echoed): ")
            try:
                hint = ti.set_key(k)
            except ValueError as e:
                sys.exit(str(e))
            control.log(con, "cli", "threat intel", "set VirusTotal API key" if hint else "remove VirusTotal API key", 0,
                        f"key {hint}" if hint else "removed", python=True)
            con.commit()
            say(f"Key saved ({hint}), in {ti.key_path()} (mode 0600)." if hint else "Key removed.")
            return
        if a.action in ("lookup", "submit"):
            if not a.value:
                sys.exit(f"Usage: python3 noxy.py ti {a.action} VALUE")
            if not ti.get_key():
                sys.exit("No VirusTotal API key yet: python3 noxy.py ti key")
            cur = sessions.current(con)
            sid = cur["id"] if cur else None
            try:
                if a.action == "submit":
                    if not a.yes:
                        say("Submitting makes VirusTotal fetch the page from its servers and shows the URL to its users.")
                        say("That can burn a one-time link or warn whoever runs the page. Only for URLs without victim data.")
                        if input("Submit? [y/N] ").strip().lower() != "y":
                            sys.exit("Not submitted.")
                    ti.submit_url(con, a.value, sid)
                    say("Queued for submission; noxy looks it up again 2 minutes after VirusTotal accepts it.")
                else:
                    kind, value = ti.classify(a.value)
                    if kind == "domain" and not a.as_entered:
                        value = ti.domain_key(value)
                    mode = "full" if a.full else (ti.settings()["url_lookup"] if kind == "url" else None)
                    ti.enqueue(con, kind, value, sid, "manual", mode=mode, force=a.refresh)
                    say(f"Queued: {kind} {value}" + (f" (by {'full URL' if mode == 'full' else 'hash'})" if kind == "url" else ""))
            except ValueError as e:
                sys.exit(str(e))
            con.commit()
            st = ti.status(con)
            say(f"{len(st['queue'])} in the queue. The worker runs inside noxy.py serve: results show in the web UI and in "
                "python3 noxy.py ti status.")
            return
        if a.action == "cancel":
            n = ti.cancel(con)
            con.commit()
            say(f"Cancelled {n} waiting lookup(s).")
            return
        st = ti.status(con)
        cfg = st["settings"]
        say(f"Threat intel (VirusTotal): {'on' if cfg['enabled'] else 'off'}, automatic lookups "
            f"{'on' if cfg['auto'] else 'off'}, URLs looked up by {'full URL' if cfg['url_lookup'] == 'full' else 'hash'}")
        say(f"  key:    {st['key'] or 'not set (python3 noxy.py ti key)'}")
        say(f"  budget: {st['used_today']}/{cfg['per_day']} today (00:00 UTC reset), {st['used_minute']}/{cfg['per_minute']} this minute"
            + (f"; {st['wait_reason']}" if st["wait_reason"] else ""))
        hb = con.execute("SELECT MAX(last_seen) FROM self_pids WHERE role='server'").fetchone()[0]
        running = hb and util.now_ts() - hb < 120
        say(f"  worker: {'running in noxy.py serve' if running else 'not running (start noxy: lookups wait until then)'}")
        say(f"  queue:  {len(st['queue'])}")
        for j in st["queue"][:20]:
            eta = f"~{util.iso(j['eta'])}" if j.get("eta") else j["state"]
            say(f"    {j['action']:<7} {j['kind']:<6} {util.safe_text(j['value'], 90)}  ({j['source']}, {eta})")
        if st["recent"]:
            say("  recent:")
            for j in st["recent"][:10]:
                res = ti.get_result(con, j["kind"], j["value"])
                v = res["verdict"] if res else j["state"]
                say(f"    {j['kind']:<6} {util.safe_text(j['value'], 70):<70} {v:<10} {util.safe_text(j['detail'] or '', 60)}")
    finally:
        con.close()


def cmd_open(a):
    """Open a URL in a new disposable, as the web UI does, logged in the command log (so the case's traffic tree
    roots the disposable at this URL)."""
    if a.list or not a.url:
        say("User agents (--ua ID); without --ua the disposable's own Firefox opens it (qvm-open-in-dvm):")
        for u in launch.user_agents():
            say(f"  {u['id']:<14} {u['label']}")
            say(f"  {'':<14} {u['ua']}")
        if not a.url:
            say("\nExample: python3 noxy.py open https://example.com/ --ua win-ff160")
        return
    db.init()
    con = db.connect()
    if a.ua:
        say("Starting a disposable and waiting for Firefox (usually 10 to 30 s) ...")
    held = []
    try:
        r = launch.open_in_dvm(con, a.url, a.ua, source="cli", hold=lambda p, rec: held.append((p, rec)))
        con.commit()
        s = sessions.current(con)
    except launch.LaunchError as e:
        con.commit()
        sys.exit(str(e))
    finally:
        con.close()
    if not r["ua"]:
        say(f"Opening {r['url']} in a new disposable (its own Firefox).")
    elif r["state"] == "opened":
        say(f"Firefox is open in the disposable with {r['url']}, as {r['ua']['label']}.")
    else:
        say(f"The disposable is still starting; Firefox should appear with {r['url']}, as {r['ua']['label']}.")
    say(f"Its traffic is recorded in case '{s['name']}'." if s else
        "No case is open: noxy still captures the traffic, but no case will show it. Start one first next time.")
    if not held:
        return
    p, rec = held[0]
    say("Waiting for you to close Firefox: its downloads come back then, to " + r["downloads_to"] + ". "
        "Ctrl+C stops waiting (the disposable's downloads are then lost).")
    try:
        rows = launch.wait_for_call(p, rec)
    except KeyboardInterrupt:
        say("\nStopped waiting. Downloads from this disposable will not arrive.")
        return
    got = [x for x in rows if x["file"]]
    if not rows:
        say("Firefox closed. Nothing was downloaded.")
    for x in rows:
        say(f"  {x['status']:<10} {util.safe_text(x['name'], 80) or '-'}" + (f"  {x['size']} bytes  sha256 {x['sha256']}" if x["file"] else ""))
    if got:
        say(f"{len(got)} file(s) in {r['downloads_to']}. Never run them; analyse them in REMnux.")


def cmd_remnux(a):
    """The REMnux container in a case folder, in a new terminal: the same command as the case header's button."""
    db.init()
    con = db.connect()
    try:
        name, folder = a.case, None
        if name and ("/" in name or name.startswith("~")):
            folder = launch.case_folder_from_path(name)
            if folder is None:
                sys.exit(f"{name} is not a case folder: give a folder under ~/cases/, a case name or a case id.")
            name = folder.name
        if name and name.isdigit():
            try:
                name = sessions.get(con, int(name))["name"]
            except sessions.SessionError:
                pass
        if not name:
            cur = sessions.current(con)
            name = cur["name"] if cur else "scratch"
        plan = launch.remnux_plan(name, folder=folder)
        if a.print:
            say(plan["text"])
            return
        try:
            launch.remnux_terminal(con, name, source="cli", folder=folder)
        except launch.LaunchError as e:
            sys.exit(f"{e}\nThe command, to run yourself:\n  {plan['text']}")
        finally:
            con.commit()
        say(f"REMnux opened in a new terminal, in {plan['folder']} (/root/files in the container).")
    finally:
        con.close()


def cmd_log(_a):
    db.init()
    con = db.connect()
    try:
        for r in reversed(control.command_log(con, 100)):
            say(f"  {util.iso(r['ts'])}  {r['source']:<4} exit {r['exit']}  {util.safe_text(r['command'], 160)}")
    finally:
        con.close()


def main():
    ap = argparse.ArgumentParser(prog="noxy.py", description="noxy analysis-lab companion. All times UTC.")
    ap.add_argument("--version", action="version", version=f"noxy {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("serve", help="run the web UI in the foreground")
    p.add_argument("--port", type=int, default=util.DEFAULT_PORT)
    p.set_defaults(fn=lambda a: __import__("noxy.server", fromlist=["serve"]).serve(a.port))

    p = sub.add_parser("setup", help="lab setup (sudo) or the user service")
    p.add_argument("what", choices=["lab", "service", "sysmon", "sysmon-check", "remnux"])
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--remove", action="store_true", help="service: remove it")
    p.add_argument("--user", help="lab: the account that will use noxy (default: the one running sudo)")
    p.add_argument("--port", type=int, default=util.DEFAULT_PORT)
    p.set_defaults(fn=lambda a: setup.lab(a.dry_run, a.user, a.port) if a.what == "lab"
                   else setup.sysmon_setup(a.dry_run) if a.what == "sysmon"
                   else setup.sysmon_check_setup(a.dry_run) if a.what == "sysmon-check"
                   else setup.remnux_setup(a.dry_run) if a.what == "remnux"
                   else setup.service(a.dry_run, a.remove, a.port))

    p = sub.add_parser("remnux", help="the REMnux container in a case folder, in a new terminal")
    p.add_argument("case", nargs="?", help="case name, id or folder under ~/cases (default: the open case, else scratch)")
    p.add_argument("--print", action="store_true", help="print the podman command instead of opening it")
    p.set_defaults(fn=cmd_remnux)

    p = sub.add_parser("status", help="lab status")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("session", help="start, note, end or list sessions")
    p.add_argument("action", choices=["start", "note", "end", "list", "purge"])
    p.add_argument("--yes", action="store_true", help="purge: don't ask")
    p.add_argument("text", nargs="*")
    p.add_argument("--at", help="start: backdate, e.g. 15m, 2h or '2026-11-07 09:00' (UTC)")
    p.add_argument("--session", type=int)
    p.set_defaults(fn=cmd_session)

    p = sub.add_parser("refresh", help="read audit log and captures into the session")
    p.add_argument("--session", type=int)
    p.set_defaults(fn=cmd_refresh)

    p = sub.add_parser("report", help="verdict and findings in the terminal")
    p.add_argument("--session", type=int)
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("export", help="export a case as PDF, CSV or JSON, or a scrubbed tuning bundle")
    p.add_argument("--session", type=int, help="default: the open session, else the most recent one")
    p.add_argument("--format", choices=["pdf", "csv", "json", "all", "tuning"], default="pdf",
                   help="all = pdf, csv and json; tuning = everything incl. background, scrubbed for sharing")
    p.add_argument("--dest", help="default: data/exports")
    p.set_defaults(fn=cmd_export)

    p = sub.add_parser("backup", help="the whole database in one zip (captures excluded)")
    p.add_argument("--dest")
    p.set_defaults(fn=cmd_backup)

    p = sub.add_parser("import", help="restore a backup")
    p.add_argument("file")
    p.add_argument("--port", type=int, default=util.DEFAULT_PORT)
    p.set_defaults(fn=cmd_import)

    p = sub.add_parser("capture", help="start, stop or restart the capture service")
    p.add_argument("verb", choices=["start", "stop", "restart"])
    p.set_defaults(fn=cmd_capture)

    p = sub.add_parser("vpn", help="Proton VPN with a kill switch: install, on, off, status (sudo, except status)")
    p.add_argument("action", choices=["install", "on", "off", "status"])
    p.add_argument("args", nargs="*", help="install: the .conf files; on: the config name (e.g. us)")
    p.add_argument("--keep", action="store_true", help="install: don't shred the original files")
    p.set_defaults(fn=cmd_vpn)

    p = sub.add_parser("wipe", help="delete collected logs and start fresh (sudo); targets: audit captures sysmon journal "
                       "noxy history temp, 'all' (default: the four logs) or 'snapshot' (everything)")
    p.add_argument("targets", nargs="*", help="audit, captures, sysmon, journal, noxy, history, temp, all, snapshot")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--poweroff", action="store_true", help="shut the VM down afterwards (for a clean snapshot)")
    p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p.add_argument("--keep-journal", action="store_true", help="leave the system journal alone")
    p.set_defaults(fn=lambda a: sys.exit(wipe.run(a.dry_run, a.yes, a.keep_journal, targets=a.targets, poweroff=a.poweroff)))

    p = sub.add_parser("open", help="Qubes: open a URL in a new disposable, optionally with a Windows Firefox user agent")
    p.add_argument("url", nargs="?", help="http or https URL (a bare domain becomes https://domain/)")
    p.add_argument("--ua", metavar="ID", help="user agent id (see --list); default: the disposable's own Firefox")
    p.add_argument("--list", action="store_true", help="list the user agents")
    p.set_defaults(fn=cmd_open)

    p = sub.add_parser("ti", help="threat intel (VirusTotal): status, API key, manual lookups and submissions")
    p.add_argument("action", nargs="?", default="status", choices=["status", "key", "lookup", "submit", "cancel"])
    p.add_argument("value", nargs="?", help="URL, domain, public IP or file hash (defanged is fine)")
    p.add_argument("--full", action="store_true", help="look a URL up by its full URL instead of its hash")
    p.add_argument("--refresh", action="store_true", help="look it up again even if noxy has a recent result")
    p.add_argument("--as-entered", action="store_true", help="look a subdomain up as typed, not its registered domain")
    p.add_argument("--yes", action="store_true", help="submit without the question")
    p.set_defaults(fn=cmd_ti)

    p = sub.add_parser("disk", help="disk usage of the lab and noxy's sources")
    p.set_defaults(fn=cmd_disk)

    p = sub.add_parser("log", help="commands noxy has run")
    p.set_defaults(fn=cmd_log)

    a = ap.parse_args()
    if os.geteuid() == 0 and a.cmd not in ("setup", "wipe", "vpn"):
        sys.exit("Run noxy as your own account, not as root (only `setup`, `wipe` and `vpn` need sudo).")
    a.fn(a)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:                          # output piped into head/less and closed early
        sys.stderr.close()
    except KeyboardInterrupt:
        sys.exit(130)
