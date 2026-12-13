"""0.2.0: controls, command log, capture gaps, disk, public IP, terminal recipes."""
import io
import json
import os
import time
from unittest import mock

from base import LabCase
from noxy import analysis, commands, control, db, ingest, sessions, util


class ControlTests(LabCase):
    def test_prune_respects_age_and_recent_hour(self):
        now = time.time()
        for name, age_h in (("old.pcap", 24 * 10), ("recent.pcap", 0.2), ("mid.pcap", 30)):
            p = util.PCAP_DIR / name
            p.write_bytes(b"x" * 1000)
            os.utime(p, (now - age_h * 3600, now - age_h * 3600))
        r = control.prune({"pcap_retention_days": 7, "pcap_max_gb": 5})
        self.assertEqual(r["deleted"], ["old.pcap"])
        r = control.prune({"pcap_retention_days": 7, "pcap_max_gb": 0})
        self.assertEqual(r["deleted"], ["mid.pcap"], "size cap deletes oldest first, never the last hour")

    def test_command_log_and_logged_actions(self):
        con = db.connect()
        control.prune_logged(con, {"pcap_retention_days": 7, "pcap_max_gb": 5})
        control.vacuum(con)
        log = control.command_log(con)
        self.assertEqual([r["action"] for r in log], ["vacuum", "prune"])
        self.assertTrue(all(r["python"] == 1 for r in log))
        self.assertIn("VACUUM", log[0]["command"])

    def test_capture_gap_makes_coverage_incomplete(self):
        self.write_evidence(malicious=False, pcap=False)
        con = db.connect()
        sid = sessions.start(con, "gap", at=self.t0 - 10)
        con.execute("INSERT INTO lab_events(ts, kind, detail) VALUES(?, 'capture_down', 'test')", (self.t0 + 50,))
        con.execute("INSERT INTO lab_events(ts, kind, detail) VALUES(?, 'capture_up', 'test')", (self.t0 + 80,))
        con.commit()
        ingest.refresh(con, sid, home=self.home)
        x = analysis.execution(con, sid)
        self.assertEqual(x["coverage"]["state"], "gaps")
        self.assertIn("capture was down", x["coverage"]["text"])
        self.assertEqual(x["verdict"]["level"], "unknown", "a capture stop means noxy can't say nothing ran")
        self.assertEqual(control.capture_gaps(con, self.t0 - 10, self.t0 + 40), [])

    def test_open_gap_runs_to_now(self):
        con = db.connect()
        con.execute("INSERT INTO lab_events(ts, kind) VALUES(?, 'capture_down')", (self.t0,))
        con.commit()
        gaps = control.capture_gaps(con, self.t0 - 100, None)
        self.assertEqual(len(gaps), 1)
        self.assertGreater(gaps[0][1], self.t0 + 800)

    def test_capture_control_records_and_reports(self):
        con = db.connect()
        with mock.patch.object(util, "run", return_value=(0, "")) as run:
            control.capture(con, "stop", "test")
            self.assertEqual(run.call_args[0][0], ["systemctl", "--no-ask-password", "stop", "noxy-capture.service"])
        self.assertEqual(con.execute("SELECT kind FROM lab_events").fetchone()[0], "capture_down")
        with mock.patch.object(util, "run", return_value=(1, "Interactive authentication required.")):
            with self.assertRaises(control.ControlError) as cm:
                control.capture(con, "start", "test")
        self.assertIn("polkit", str(cm.exception))
        with self.assertRaises(control.ControlError):
            control.capture(con, "rm -rf /", "test")

    def test_noxy_service_needs_systemd(self):
        con = db.connect()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("INVOCATION_ID", None)
            with self.assertRaises(control.ControlError):
                control.noxy_service(con, "restart")

    def test_disk(self):
        self.write_evidence()
        con = db.connect()
        d = control.disk(con)
        self.assertTrue(d["filesystems"])
        self.assertGreater(d["audit"]["size"], 0)
        self.assertEqual(d["captures"]["files"], 1)
        self.assertIsNotNone(d["audit"]["earliest"])

    def test_public_ip(self):
        con = db.connect()
        pip = control.PublicIP()
        resp = mock.MagicMock()
        resp.__enter__.return_value = io.BytesIO(b"81.2.69.160")
        with mock.patch.object(control.status, "egress", return_value={"mode": "home", "iface": "ens33", "label": "home"}), \
                mock.patch.object(control.urllib.request, "urlopen", return_value=resp) as uo:
            r = pip.get(con)
            self.assertEqual(r["ip"], "81.2.69.160")
            pip.get(con)
            self.assertEqual(uo.call_count, 1, "cached for 10 minutes")
        bad = mock.MagicMock()
        bad.__enter__.return_value = io.BytesIO(b"<html>evil</html>")
        with mock.patch.object(control.status, "egress", return_value={"mode": "vpn", "iface": "proton", "label": "vpn"}), \
                mock.patch.object(control.urllib.request, "urlopen", return_value=bad):
            r = pip.get(con)
        self.assertIsNone(r["ip"], "egress changed, looked up again, rejected a non-IP answer")
        self.assertIn("unexpected", r["error"])
        with mock.patch.object(control.status, "egress", return_value={"mode": "offline", "iface": None, "label": "offline"}), \
                mock.patch.object(control.urllib.request, "urlopen") as uo:
            pip.get(con, force=True)
            uo.assert_not_called()
        self.assertEqual(sum(1 for r in control.command_log(con) if r["action"] == "publicip"), 2)


class RecipeTests(LabCase):
    def test_all_topics_render_and_fill_session(self):
        con = db.connect()
        # two hours ago on a whole minute: a fixed date stops working once it is more than 7 days old (backdate limit)
        start = (int(time.time()) - 7200) // 60 * 60
        sid = sessions.start(con, "x", at=start)
        s = sessions.get(con, sid)
        pcap = time.strftime("lab-%Y%m%dT%H%M%SZ.pcap", time.gmtime(start))
        topics = commands.recipes("all", s, [pcap])
        self.assertEqual({t["topic"] for t in topics}, set(commands.TITLES) - {"egress"})
        flat = [r for t in topics for r in t["recipes"]]
        self.assertTrue(all(r["cmd"] and r["parts"] and r["safety"] for r in flat))
        exec_cmds = " ".join(r["cmd"] for r in commands.recipes("exec", s)[0]["recipes"])
        self.assertIn(time.strftime("-ts %m/%d/%Y %H:%M:%S", time.gmtime(start)), exec_cmds)
        net = commands.recipes("net", s, [pcap])[0]["recipes"]
        self.assertIn(pcap, net[0]["cmd"])
        self.assertTrue(all("sudo" not in r["cmd"] for r in net), "tshark recipes never use sudo")
        self.assertTrue(all(r["safety"] == commands.HOSTILE for r in net if "tshark" in r["cmd"]))
        with self.assertRaises(KeyError):
            commands.recipes("nope")
