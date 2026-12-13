"""Start fresh: `noxy.py wipe` (root, CLI only) and deleting all sessions."""
import json
import os
from unittest import mock

from base import LabCase
from noxy import db, sessions, sysmon, util, wipe
from test_server import ServerBase


class WipeTests(LabCase):
    def setUp(self):
        super().setUp()
        self._wl = wipe.WIPES_LOG
        wipe.WIPES_LOG = self.tmp / "wipes.log"
        (util.AUDIT_DIR / "audit.log").write_text("current\n")
        for n in (1, 2):
            (util.AUDIT_DIR / f"audit.log.{n}").write_text("old\n" * 100)
        for n in range(3):
            (util.PCAP_DIR / f"lab-2026110{n}T000000Z.pcap").write_bytes(b"x" * 1000)
        (util.PCAP_DIR / "keep.txt").write_text("not a capture")
        sysmon.LOG.parent.mkdir(parents=True)
        sysmon.LOG.write_text("event\n" * 50)
        (sysmon.LOG.parent / "sysmon.log.1").write_text("old\n")
        self.calls = []

    def tearDown(self):
        wipe.WIPES_LOG = self._wl
        super().tearDown()

    def fake_run(self, cmd, timeout=30, env=None):
        self.calls.append(cmd)
        if cmd[:2] == ["auditctl", "--signal"]:            # auditd rotates: the live log becomes .1, .2 -> .3
            for n in (2, 1):
                p = util.AUDIT_DIR / f"audit.log.{n}"
                if p.exists():
                    p.rename(util.AUDIT_DIR / f"audit.log.{n + 1}")
            (util.AUDIT_DIR / "audit.log").rename(util.AUDIT_DIR / "audit.log.1")
            (util.AUDIT_DIR / "audit.log").write_text("")
        return 0, ""

    def test_plan_sizes(self):
        items = {i["key"]: i for i in wipe.plan()}
        self.assertEqual(len(items["audit"]["files"]), 3)
        self.assertEqual(items["captures"]["size"], 3000)
        self.assertNotIn("keep.txt", [f.name for f in items["captures"]["files"]])
        self.assertEqual(len(items["sysmon"]["files"]), 2)

    def test_requires_root(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        with self.assertRaises(SystemExit):
            wipe.run(yes=True, say=lambda *_: None)

    def test_dry_run_changes_nothing(self):
        wipe.run(dry=True, say=lambda *_: None)
        self.assertEqual(len(list(util.PCAP_DIR.glob("*.pcap"))), 3)
        self.assertTrue((util.AUDIT_DIR / "audit.log.1").exists())

    def test_refuses_with_open_session(self):
        db.init()
        con = db.connect()
        sessions.start(con, "busy", None, "")
        con.close()
        with mock.patch.object(wipe.os, "geteuid", return_value=0), mock.patch.object(wipe.util, "run", self.fake_run):
            with self.assertRaises(SystemExit) as cm:
                wipe.run(yes=True, say=lambda *_: None)
        self.assertIn("busy", str(cm.exception))
        self.assertEqual(len(list(util.PCAP_DIR.glob("*.pcap"))), 3, "nothing deleted")

    def test_wipe(self):
        out = []
        with mock.patch.object(wipe.os, "geteuid", return_value=0), mock.patch.object(wipe.util, "run", self.fake_run), \
                mock.patch.object(wipe.time, "sleep"), mock.patch.object(wipe.os, "chown"):
            self.assertEqual(wipe.run(yes=True, say=out.append), 0)
        self.assertEqual(list(util.PCAP_DIR.glob("*.pcap")), [])
        self.assertTrue((util.PCAP_DIR / "keep.txt").exists(), "only capture files are deleted")
        self.assertEqual(sorted(p.name for p in util.AUDIT_DIR.iterdir()), ["audit.log"])
        self.assertEqual(sysmon.LOG.read_text(), "", "emptied in place, the file stays for rsyslog")
        self.assertFalse((sysmon.LOG.parent / "sysmon.log.1").exists())
        self.assertIn(["journalctl", "--vacuum-time=1s"], self.calls)
        self.assertIsNotNone(wipe.last_wipe())
        self.assertIn("wipe by", wipe.WIPES_LOG.read_text())

    def test_keep_journal_and_no_rotation(self):
        def no_rotate(cmd, timeout=30, env=None):
            self.calls.append(cmd)
            return (1, "unsupported") if cmd[0] in ("auditctl",) else (0, "")
        for n in (1, 2):
            (util.AUDIT_DIR / f"audit.log.{n}").unlink()
        with mock.patch.object(wipe.os, "geteuid", return_value=0), mock.patch.object(wipe.util, "run", no_rotate), \
                mock.patch.object(wipe.time, "sleep"), mock.patch.object(wipe.os, "chown"):
            wipe.run(yes=True, keep_journal=True, say=lambda *_: None)
        self.assertEqual((util.AUDIT_DIR / "audit.log").read_text(), "", "no rotation: the live log is emptied")
        self.assertFalse(any(c[0] == "journalctl" for c in self.calls))


class TargetTests(WipeTests):
    def run_wipe(self, targets, user=None):
        out = []
        with mock.patch.object(wipe.os, "geteuid", return_value=0), mock.patch.object(wipe.util, "run", self.fake_run), \
                mock.patch.object(wipe.time, "sleep"), mock.patch.object(wipe.os, "chown"), \
                mock.patch.object(wipe, "_user", return_value=user):
            wipe.run(yes=True, targets=targets, say=out.append)
        return "\n".join(out)

    def test_resolve(self):
        self.assertEqual(wipe.resolve([]), list(wipe.LOGS))
        self.assertEqual(wipe.resolve(["sysmon", "audit"]), ["audit", "sysmon"])
        self.assertEqual(wipe.resolve(["snapshot"]), list(wipe.TARGETS))
        with self.assertRaises(ValueError):
            wipe.resolve(["etc"])

    def test_only_sysmon(self):
        self.run_wipe(["sysmon"])
        self.assertEqual(sysmon.LOG.read_text(), "")
        self.assertEqual(len(list(util.PCAP_DIR.glob("*.pcap"))), 3, "captures untouched")
        self.assertTrue((util.AUDIT_DIR / "audit.log.1").exists(), "audit untouched")
        self.assertFalse(any(c[0] in ("journalctl", "auditctl") for c in self.calls))

    def test_snapshot_history_temp_noxy(self):
        import types
        home = self.tmp / "h"
        (home / ".local/share").mkdir(parents=True)
        (home / ".bash_history").write_text("curl evil\n")
        (home / ".local/share/recently-used.xbel").write_text("<xbel/>")
        tmpd = self.tmp / "tmpdir"
        tmpd.mkdir()
        (tmpd / "noxy-test.sh").write_text("x")
        (tmpd / "dropdir").mkdir()
        (tmpd / ".X11-unix").mkdir()
        (util.DATA / "exports").mkdir(parents=True, exist_ok=True)
        (util.DATA / "exports" / "noxy-export.zip").write_text("x")
        user = types.SimpleNamespace(pw_name="analyst", pw_dir=str(home), pw_uid=os.getuid())
        with mock.patch.object(wipe, "TEMP_DIRS", (tmpd,)), mock.patch.object(wipe, "ROOT_HOME", self.tmp / "roothome"):
            self.run_wipe(["snapshot"], user)
        self.assertEqual((home / ".bash_history").read_text(), "")
        self.assertEqual(sorted(p.name for p in tmpd.iterdir()), [".X11-unix"], "hidden system entries kept")
        self.assertEqual(list((util.DATA / "exports").iterdir()), [])
        self.assertTrue(any(c[:3] == ["runuser", "-u", "analyst"] and "purge" in c for c in self.calls),
                        "sessions purged as the user, never as root")


class PurgeApiTests(ServerBase):
    def test_delete_all_sessions(self):
        st, _, raw = self.req("POST", "/api/sessions", {"name": "a", "at": "20m"})
        sid = json.loads(raw)["id"]
        self.assertEqual(self.req("DELETE", "/api/sessions", {"confirm": "delete all"})[0], 409, "open session")
        self.req("POST", f"/api/sessions/{sid}/end", {})
        self.assertEqual(self.req("DELETE", "/api/sessions", {})[0], 400)
        self.assertEqual(self.req("DELETE", "/api/sessions", {"confirm": "delete all"}, origin="http://evil.example")[0], 403)
        st, _, raw = self.req("DELETE", "/api/sessions", {"confirm": "delete all"})
        self.assertEqual((st, json.loads(raw)["deleted"]), (200, 1))
        self.assertEqual(json.loads(self.req("GET", "/api/sessions")[2])["sessions"], [])
        self.assertIn("wipe", json.loads(self.req("GET", "/api/disk")[2]))
