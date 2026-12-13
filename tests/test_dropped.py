"""Automatic copies of dropped files into ~/cases/<case>/dropped/."""
import csv
import hashlib
import os
import stat
import time

from base import LabCase
from noxy import db, dropped, launch, sessions, util


class DroppedTests(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()
        self.sid = sessions.start(self.con, "Phish: Invoice #4471", at=util.iso(self.t0))
        self.t = self.t0 + 1
        self.out = self.home / "cases" / "phish-invoice-4471" / "dropped"
        self.drop = self.tmp / "victim"
        self.drop.mkdir()

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def created(self, path, image="/usr/bin/node", pid=4242):
        self.t += 0.5
        self.con.execute("INSERT INTO files(session_id, ts, pid, image, path, user) VALUES(?,?,?,?,?,?)",
                         (self.sid, self.t, pid, image, str(path), "user"))

    def run_copy(self):
        return dropped.copy_new(self.con, self.sid, self.home)

    def manifest(self):
        with open(self.out / dropped.MANIFEST, newline="") as f:
            return list(csv.DictReader(f))

    def copy_of(self, path):
        return self.out / dropped.safe_rel(path)

    def test_copies_a_dropped_file_private_and_not_executable(self):
        f = self.drop / "update.sh"
        f.write_text("#!/bin/sh\necho hostile\n")
        f.chmod(0o755)
        self.created(f)
        r = self.run_copy()
        self.assertEqual(r["copied"], 1)
        c = self.copy_of(f)
        self.assertEqual(c.read_text(), f.read_text())
        self.assertEqual(stat.S_IMODE(c.stat().st_mode), 0o600, "no execute bit, owner only")
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
        m = self.manifest()
        self.assertEqual(m[0]["status"], "copied")
        self.assertEqual(m[0]["sha256"], hashlib.sha256(f.read_bytes()).hexdigest())
        self.assertEqual(m[0]["process"], "node")
        self.assertTrue(m[0]["copy"].startswith("dropped/"))

    def test_runs_once_per_file_then_again_when_it_changes(self):
        f = self.drop / "stage2.bin"
        f.write_bytes(b"A" * 10)
        self.created(f)
        self.assertEqual(self.run_copy()["copied"], 1)
        self.assertEqual(self.run_copy()["copied"], 0, "unchanged: no second copy")
        f.write_bytes(b"B" * 20)
        os.utime(f, (time.time() + 5, time.time() + 5))
        self.assertEqual(self.run_copy()["copied"], 1)
        self.assertEqual(self.copy_of(f).read_bytes(), b"B" * 20)
        self.assertEqual([r["status"] for r in self.manifest()], ["copied", "copied again (changed)"])

    def test_copy_stays_when_the_original_is_deleted(self):
        f = self.drop / "gone.js"
        f.write_text("x")
        self.created(f)
        self.run_copy()
        f.unlink()
        self.assertEqual(self.run_copy()["copied"], 0)
        self.assertTrue(self.copy_of(f).exists())
        self.assertEqual(len(self.manifest()), 1)

    def test_gone_before_copy_is_recorded_once(self):
        self.created(self.drop / "never-there.tmp")
        self.run_copy()
        self.run_copy()
        m = self.manifest()
        self.assertEqual([r["status"] for r in m], ["gone before copy"])
        self.assertEqual(m[0]["sha256"], "")

    def test_symlink_is_not_followed(self):
        secret = self.tmp / "secret.txt"
        secret.write_text("not for the case")
        link = self.drop / "link.txt"
        link.symlink_to(secret)
        self.created(link)
        self.assertEqual(self.run_copy()["copied"], 0)
        self.assertFalse(self.copy_of(link).exists())
        self.assertEqual(self.manifest()[0]["status"], "symlink, not followed")

    def test_fifo_is_never_opened_for_reading(self):
        fifo = self.drop / "pipe"
        os.mkfifo(fifo)
        self.created(fifo)
        self.assertEqual(self.run_copy()["copied"], 0, "and it returns: no blocking open")
        self.assertEqual(self.manifest()[0]["status"], "not a regular file")

    def test_too_large_is_listed_not_copied(self):
        f = self.drop / "big.iso"
        f.write_bytes(b"x" * 64)
        self.created(f)
        old = dropped.MAX_FILE
        dropped.MAX_FILE = 32
        try:
            self.run_copy()
        finally:
            dropped.MAX_FILE = old
        self.assertFalse(self.copy_of(f).exists())
        self.assertEqual(self.manifest()[0]["status"], "too large")

    def test_case_limit(self):
        a, b = self.drop / "a.bin", self.drop / "b.bin"
        a.write_bytes(b"x" * 40)
        b.write_bytes(b"y" * 40)
        self.created(a)
        self.created(b)
        old = dropped.MAX_CASE
        dropped.MAX_CASE = 40
        try:
            r = self.run_copy()
        finally:
            dropped.MAX_CASE = old
        self.assertEqual(r["copied"], 1)
        self.assertTrue(self.manifest()[1]["status"].startswith("case limit reached"))

    def test_skips_background_noxy_and_case_folders(self):
        own = self.home / "cases" / "phish-invoice-4471" / "notes.txt"
        own.parent.mkdir(parents=True)
        own.write_text("mine")
        other = self.home / "cases" / "older-case" / "x.bin"
        other.parent.mkdir(parents=True)
        other.write_text("old")
        data = util.DATA / "noxy.db-journal"
        data.write_text("j")
        self.created(own)
        self.created(other)
        self.created(data)
        self.created("relative/path")
        self.assertEqual(self.run_copy(), {"enabled": True, "copied": 0, "listed": 0, "folder": str(self.out)})
        self.assertFalse((self.out / dropped.MANIFEST).exists())

    def test_hostile_names_are_sanitised_and_stay_inside(self):
        self.assertEqual(dropped.safe_rel("/tmp/../../etc/passwd").parts[:3], ("tmp", "_..", "_.."))
        self.assertEqual(str(dropped.safe_rel("/a/b\nc\x1b[31m")), "a/b_c_[31m")
        self.assertEqual(str(dropped.safe_rel("/MANIFEST.csv")), "_MANIFEST.csv")
        f = self.drop / "evil\nname.txt"
        f.write_text("x")
        self.created(f)
        self.run_copy()
        self.assertTrue((self.out / dropped.safe_rel(f)).exists())

    def test_refuses_to_write_through_a_planted_symlink(self):
        f = self.drop / "x.txt"
        f.write_text("x")
        target = self.tmp / "elsewhere"
        target.mkdir()
        rel = dropped.safe_rel(f)
        self.out.mkdir(parents=True)
        (self.out / rel.parts[0]).symlink_to(target)
        self.created(f)
        self.run_copy()
        self.assertEqual(list(target.iterdir()), [])
        self.assertTrue(self.manifest()[0]["status"].startswith("refused"))

    def test_switch_off_and_closed_case(self):
        f = self.drop / "a.txt"
        f.write_text("x")
        self.created(f)
        dropped.set_enabled(False)
        self.assertFalse(dropped.enabled())
        self.assertEqual(self.run_copy()["copied"], 0)
        dropped.set_enabled(True)
        sessions.end(self.con, self.sid)
        self.assertEqual(self.run_copy()["copied"], 0, "a closed case is never touched")
        self.assertFalse(self.out.exists())

    def test_status_reaches_the_files_route_data(self):
        f = self.drop / "a.txt"
        f.write_text("x")
        self.created(f)
        self.run_copy()
        self.assertEqual(dropped.status_map(self.con, self.sid)[str(f)]["status"], "copied")

    def test_case_folder_is_shared_with_remnux(self):
        self.assertEqual(launch.case_folder("Phish: Invoice #4471", self.home), self.out.parent)

    def test_export_shows_copy_status_and_hash(self):
        from noxy import report
        f = self.drop / "a.txt"
        f.write_text("x")
        self.created(f)
        self.run_copy()
        m = report.model(self.con, self.sid)
        sec = next(s for s in m["sections"] if s["id"] == "files")
        row = next(r for r in sec["rows"] if r["path"] == str(f))
        self.assertEqual(row["copy"], "copied")
        self.assertIn("copied to the case folder", sec["note"])
        plain = report._plain_rows(sec, sec["rows"])
        self.assertEqual(plain[0]["sha256"], hashlib.sha256(b"x").hexdigest())
        report.to_pdf(m)

    def test_copies_are_never_findings(self):
        from noxy import analysis
        f = self.drop / "stage2.sh"
        f.write_text("#!/bin/sh\n")
        self.created(f)
        self.run_copy()
        own = self.home / "cases" / "phish-invoice-4471" / "triage.py"
        own.write_text("print(1)\n")
        paths = [r["path"] for r in analysis.new_files(self.home, self.t0, time.time())]
        self.assertFalse([p for p in paths if "/dropped/" in p], paths)
        self.assertIn(str(own), paths, "your own work in the case folder still counts")
