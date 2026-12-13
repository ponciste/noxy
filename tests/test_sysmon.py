"""0.3.0: Sysmon for Linux file creation: parser, ingest, classification, noise rules, API, setup text."""
import json
import re
import time

import fixtures
from base import LabCase
from noxy import analysis, commands, db, ingest, sessions, setup, status, sysmon, util
from test_server import ServerBase


def _line(ts, image, path, pid=4242):
    return fixtures._sysmon_line(ts, pid, image, path)


class ParserTests(LabCase):
    def test_parse_line(self):
        ev = sysmon.parse_line(_line(self.t0, "/usr/bin/node", "/tmp/<b>x</b>&\"q\".sh"))
        self.assertEqual(ev["path"], "/tmp/<b>x</b>&\"q\".sh", "XML entities decoded back to the real name")
        self.assertEqual(ev["image"], "/usr/bin/node")
        self.assertEqual(ev["pid"], 4242)
        self.assertEqual(ev["user"], "analyst")
        self.assertAlmostEqual(ev["ts"], self.t0, delta=0.01)

    def test_ignores_other_events_and_garbage(self):
        self.assertIsNone(sysmon.parse_line("Nov 07 sysmon: <Event><System><EventID>1</EventID></System></Event>"))
        self.assertIsNone(sysmon.parse_line("random syslog line"))
        self.assertIsNone(sysmon.parse_line(_line(self.t0, "/x", "/y").replace("UtcTime\">", "UtcTime\">garbage")
                                            .replace("CreationUtcTime\">", "CreationUtcTime\">garbage")))
        self.assertIsNone(sysmon.parse_line(_line(self.t0, "/x", "/tmp/" + "a" * 20000)), "over-long lines refused")
        hostile = _line(self.t0, "/x", "/tmp/a").replace("</Event>", "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]>&e;</Event>")
        self.assertEqual(sysmon.parse_line(hostile)["path"], "/tmp/a", "no XML parser: entities and DTDs mean nothing")

    def test_control_characters_escaped(self):
        ev = sysmon.parse_line(_line(self.t0, "/usr/bin/node", "/tmp/\x1b[31mred‮"))
        self.assertNotIn("\x1b", ev["path"])
        self.assertNotIn("‮", ev["path"])

    def test_log_files_order(self):
        d = sysmon.LOG.parent
        d.mkdir(parents=True)
        for name in ("sysmon.log", "sysmon.log.1", "sysmon.log.2", "sysmon.log.backup", "other.log"):
            (d / name).write_text("x\n")
        self.assertEqual([f.name for f in sysmon.log_files()], ["sysmon.log.2", "sysmon.log.1", "sysmon.log"])


class FileAnalysisTests(LabCase):
    def setUp(self):
        super().setUp()
        sysmon.LOG.parent.mkdir(parents=True)
        sysmon.LOG.write_text(fixtures.sysmon_log(self.t0, bulk=50))
        self.write_evidence()
        self.con = db.connect()
        self.sid = sessions.start(self.con, "s", None, "")
        self.con.execute("UPDATE sessions SET started=? WHERE id=?", (self.t0 - 5, self.sid))
        self.con.commit()

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def test_ingest_idempotent_and_windowed(self):
        a = ingest.refresh(self.con, self.sid, home=self.home)["files"]
        b = ingest.refresh(self.con, self.sid, home=self.home)["files"]
        self.assertGreater(a["added"], 0)
        self.assertEqual(b["added"], 0)
        paths = [r[0] for r in self.con.execute("SELECT path FROM files WHERE session_id=?", (self.sid,))]
        self.assertNotIn("/tmp/before-the-session", paths)

    def test_classification_and_noise(self):
        ingest.refresh(self.con, self.sid, home=self.home)
        fc = analysis.file_creations(self.con, self.sid)
        by = {r["path"]: r for r in fc["rows"]}
        h = fixtures.HOME
        self.assertEqual(by[f"{h}/.cache/mozilla/firefox/abc.default/cache2/entries/0A1B"]["noise"], "browser")
        self.assertIsNone(by[f"{h}/Downloads/lure-demo.zip"]["noise"], "downloads stay visible")
        self.assertEqual(by[f"{h}/Downloads/lure-demo.zip"]["why"], "download")
        self.assertEqual(by[f"{h}/.local/share/recently-used.xbel"]["noise"], "desktop")
        self.assertEqual(by[f"{h}/.config/Code/User/globalStorage/state.vscdb-journal"]["noise"], "vscode-internal")
        self.assertEqual(by["/tmp/.x/update.sh"]["sev"], "high")
        self.assertEqual(by["/tmp/.x/payload"]["sev"], "high", "no extension in a temp folder from node")
        self.assertEqual(by[f"{h}/.config/autostart/update.desktop"]["sev"], "high")
        self.assertEqual(by[f"{fixtures.REPO}/node_modules/express/index.js"]["sev"], "info")
        self.assertEqual(by["/tmp/<b>evil</b>&\"q\".txt"]["sev"], "medium")
        whats = {f["what"] for f in fc["findings"]}
        self.assertIn("script or binary dropped in a temp folder by node", whats)
        dropped = [f for f in fc["findings"] if f["what"].startswith("script or binary")][0]
        self.assertIn("and 1 more in the same folder", dropped["evidence"], "one finding per folder, not per file")
        self.assertEqual(fc["total"], len(fc["rows"]))

    def test_never_noise_for_interpreters(self):
        self.assertIsNone(analysis.file_noise({"pid": 1, "ts": 0, "image": "/usr/bin/python3.12",
                                               "path": "/home/analyst/.local/share/recently-used.xbel"}, {}))
        self.assertEqual(analysis.file_noise({"pid": 77, "ts": 100, "image": "/usr/bin/python3.12",
                                              "path": "/tmp/x"}, {77: [(90, 110)]}), "noxy")
        self.assertIsNone(analysis.file_noise({"pid": 77, "ts": 5000, "image": "/usr/bin/python3.12",
                                               "path": "/tmp/x"}, {77: [(90, 110)]}), "a reused pid is not hidden")
        self.assertEqual(analysis.file_noise({"pid": 1, "ts": 0, "image": "/usr/bin/tcpdump",
                                              "path": str(util.PCAP_DIR) + "/lab-1.pcap"}, {}), "noxy")

    def test_file_findings_reach_exec_and_stats(self):
        ingest.refresh(self.con, self.sid, home=self.home)
        x = analysis.execution(self.con, self.sid)
        self.assertTrue(any(f["kind"] == "file" for f in x["findings"]))
        self.assertGreater(x["counts"]["files"], 50)

    def test_missing_log_is_a_note_not_a_gap(self):
        sysmon.LOG.unlink()
        out = ingest.refresh(self.con, self.sid, home=self.home)
        self.assertIn("not watched", out["files"]["error"])
        cov = analysis.execution(self.con, self.sid)["coverage"]
        self.assertTrue(any("not watched" in n for n in cov["notes"]))
        self.assertNotIn("setup sysmon", cov["text"])


class FilesApiTests(ServerBase):
    def test_files_route(self):
        sysmon.LOG.parent.mkdir(parents=True)
        sysmon.LOG.write_text(fixtures.sysmon_log(self.t0))
        st, _, raw = self.req("POST", "/api/sessions", {"name": "s", "at": "20m"})
        sid = json.loads(raw)["id"]
        self.req("POST", f"/api/sessions/{sid}/refresh", {})
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/files")
        d = json.loads(raw)
        self.assertEqual(st, 200)
        self.assertGreater(d["total"], 5)
        self.assertTrue(d["findings"])
        st, _, raw = self.req("GET", f"/api/sessions/{sid}/stats")
        self.assertGreater(json.loads(raw)["files"]["flagged"], 0)
        self.assertEqual(self.req("GET", f"/api/sessions/{sid}/files", token=False)[0], 403)


class SetupAndStatusTests(LabCase):
    def test_config_and_rsyslog_text(self):
        x = sysmon.CONFIG_XML
        self.assertIn('<FileCreate onmatch="exclude">', x)
        for ev in ("ProcessCreate", "NetworkConnect", "FileDelete"):
            self.assertIn(f'<{ev} onmatch="include"/>', x, "everything but file creation is off")
        self.assertIn('<FileCreate onmatch="include">', x)
        self.assertIn('condition="begin with">/tmp/<', x)
        self.assertIn('condition="contains">/.cache/mozilla/<', x, "browser cache skipped at the source")
        import xml.dom.minidom
        xml.dom.minidom.parseString(x)
        r = setup.RSYSLOG.format(log="/var/log/noxy/sysmon.log")
        # 0.3.1 bug: rsyslog rejected dirCreateMode="2750" (modes need a leading 0) and with it the whole rule
        for mode in re.findall(r'[Mm]ode="([^"]*)"', r):
            self.assertRegex(mode, r"^0[0-7]{3,4}$")
        self.assertNotIn("dirCreateMode", r)
        self.assertIn('file="/var/log/noxy/sysmon.log"', r)
        self.assertIn("stop", r)
        self.assertIn("fileCreateMode=\"0640\"", r)
        lr = setup.LOGROTATE.format(log="/var/log/noxy/sysmon.log", owner="syslog", group="noxy")
        self.assertIn("rotate 9", lr)
        self.assertIn("su syslog noxy", lr)

    def test_existing_microsoft_repo_detected(self):
        d = self.tmp / "apt" / "sources.list.d"
        d.mkdir(parents=True)
        (self.tmp / "apt" / "sources.list").write_text("deb http://archive.ubuntu.com/ubuntu noble main\n")
        roots = (str(self.tmp / "apt" / "sources.list"), str(d))
        self.assertEqual(setup.ms_repo_sources("24.04", roots), [])
        (d / "microsoft.list").write_text("# deb https://packages.microsoft.com/ubuntu/24.04/prod noble main\n")
        self.assertEqual(setup.ms_repo_sources("24.04", roots), [], "commented lines do not count")
        (d / "microsoft-prod.sources").write_text("Types: deb\nURIs: https://packages.microsoft.com/ubuntu/24.04/prod\nSuites: noble\n")
        (d / "powershell.list").write_text("deb [arch=amd64 signed-by=/etc/apt/keyrings/microsoft.gpg] "
                                           "https://packages.microsoft.com/ubuntu/24.04/prod noble main\n")
        self.assertEqual(len(setup.ms_repo_sources("24.04", roots)), 2)
        self.assertEqual(setup.ms_repo_sources("22.04", roots), [])

    def test_status_check_present(self):
        ids = {c["id"]: c for c in status.checks(self.home)["checks"]}
        self.assertIn("sysmon", ids)
        self.assertIn(ids["sysmon"]["state"], ("info", "warn", "ok"))

    def test_files_recipes(self):
        rs = commands.recipes("files", {"id": 1, "started": self.t0, "ended": None})[0]["recipes"]
        self.assertTrue(any("sysmon" in r["cmd"] for r in rs))
        self.assertTrue(any(time.strftime("%Y-%m-%d", time.gmtime(self.t0)) in r["cmd"] for r in rs))
