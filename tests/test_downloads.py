"""Downloads from disposables (0.19.0): the service's framing, noxy's receiver (caps, names, hashes, folders), the
reader thread after "opening", the files API and the exports. Synthetic bytes only."""
import base64
import hashlib
import importlib.util
import io
import os
import stat
import time
from pathlib import Path
from unittest import mock

from base import LabCase
from noxy import db, downloads, launch, report, sessions

SERVICE_PATH = Path(__file__).resolve().parent.parent / "hardening" / "noxy_openurl.py"
URL = "https://lure.example/get?id=someone"


def load_service():
    spec = importlib.util.spec_from_file_location("noxy_openurl_dl", SERVICE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def frame(name, data, sha=None, size=None):
    b64 = base64.urlsafe_b64encode(name.encode()).decode()
    return (f"noxy.OpenURL: download {len(data) if size is None else size} "
            f"{sha or hashlib.sha256(data).hexdigest()} {b64}\n").encode() + data


class Base(LabCase):
    def setUp(self):
        super().setUp()
        self.con = db.connect()
        self.sid = sessions.start(self.con, "Case 19", at=self.t0)
        self.con.commit()

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def receive(self, payload, sid="case"):
        rec = downloads.Receiver(self.sid if sid == "case" else sid, "Case 19", URL, "win-ff153esr", self.home)
        stream = io.BytesIO(payload)
        while True:
            line = stream.readline(4096)
            if not line:
                break
            if downloads.is_frame(line) and not rec.handle(stream, line):
                break
        return rec

    @property
    def folder(self):
        return self.home / "cases" / "case-19" / "downloads"


class ServiceSideTests(LabCase):
    def setUp(self):
        super().setUp()
        self.svc = load_service()
        self.dir = self.tmp / "dl"
        self.dir.mkdir()

    def test_regular_files_framed_links_and_partials_skipped(self):
        (self.dir / "invoice.exe").write_bytes(b"MZ" + b"\0" * 100)
        (self.dir / "half.zip.part").write_bytes(b"x")
        os.symlink("/etc/passwd", self.dir / "link")
        out = io.BytesIO()
        self.svc.send_downloads(self.dir, out)
        data = out.getvalue()
        self.assertTrue(data.startswith(b"noxy.OpenURL: download 102 "))
        self.assertIn(hashlib.sha256(b"MZ" + b"\0" * 100).hexdigest().encode(), data)
        self.assertTrue(data.endswith(b"noxy.OpenURL: done 1\n"))
        self.assertNotIn(b"root:", data, "a symlink is never followed")

    def test_caps_skip_with_a_reason(self):
        (self.dir / "big.iso").write_bytes(b"x" * 10)
        with mock.patch.object(self.svc, "MAX_FILE", 5):
            out = io.BytesIO()
            self.svc.send_downloads(self.dir, out)
        self.assertIn(b" too-large\n", out.getvalue())
        self.assertTrue(out.getvalue().endswith(b"done 0\n"))

    def test_prefs_save_and_never_open(self):
        js = self.svc.user_prefs("", self.dir)
        self.assertIn(f'user_pref("browser.download.dir", "{self.dir}");', js)
        self.assertIn('user_pref("browser.download.always_ask_before_handling_new_types", false);', js)
        self.assertIn('user_pref("browser.download.forbid_open_with", true);', js)
        self.assertNotIn("browser.download.dir", self.svc.user_prefs(""), "only when a folder is given")

    def test_round_trip_through_the_receiver(self):
        (self.dir / "a.bin").write_bytes(b"one")
        (self.dir / "b.bin").write_bytes(b"two")
        out = io.BytesIO()
        self.svc.send_downloads(self.dir, out)
        con = db.connect()
        sid = sessions.start(con, "rt", at=self.t0)
        con.commit()
        rec = downloads.Receiver(sid, "rt", URL, None, self.home)
        stream = io.BytesIO(out.getvalue())
        while True:
            line = stream.readline(4096)
            if not line or (downloads.is_frame(line) and not rec.handle(stream, line)):
                break
        self.assertEqual([r["status"] for r in rec.rows], ["received", "received"])
        got = self.home / "cases" / "rt" / "downloads"
        self.assertEqual((got / "a.bin").read_bytes(), b"one")
        con.close()


class ReceiverTests(Base):
    def test_received_private_and_listed(self):
        rec = self.receive(frame("invoice.exe", b"MZpayload") + b"noxy.OpenURL: done 1\n")
        f = self.folder / "invoice.exe"
        self.assertEqual(f.read_bytes(), b"MZpayload")
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode), 0o700)
        self.assertEqual(rec.rows[0]["status"], "received")
        manifest = (self.folder / "MANIFEST.csv").read_text()
        self.assertIn(hashlib.sha256(b"MZpayload").hexdigest(), manifest)
        case = downloads.for_case(self.con, self.sid)
        self.assertEqual(case["rows"][0]["file"], "downloads/invoice.exe")
        self.assertEqual(case["bytes"], 9)
        log = self.con.execute("SELECT command, exit FROM command_log ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(log["exit"], 0)
        self.assertIn("invoice.exe", log["command"])

    def test_hash_mismatch_kept_and_marked(self):
        rec = self.receive(frame("x.js", b"alert(1)", sha="0" * 64))
        self.assertTrue(rec.rows[0]["status"].startswith("hash mismatch"))
        self.assertTrue((self.folder / "x.js").exists())

    def test_cut_off_removed(self):
        rec = self.receive(frame("cut.zip", b"abc", size=10))
        self.assertEqual(rec.rows[0]["status"], "cut off (removed)")
        self.assertFalse((self.folder / "cut.zip").exists())
        self.assertTrue(rec.stopped)

    def test_over_the_file_cap_stops_without_writing(self):
        with mock.patch.object(downloads, "MAX_FILE", 4):
            rec = self.receive(frame("big.bin", b"12345") + frame("next.bin", b"1"))
        self.assertIn("transfer stopped", rec.rows[0]["status"])
        self.assertFalse((self.folder / "next.bin").exists(), "nothing is read after a stop")

    def test_too_many_files_and_disposable_total(self):
        with mock.patch.object(downloads, "MAX_FILES", 1):
            rec = self.receive(frame("a", b"1") + frame("b", b"2"))
        self.assertEqual(rec.files, 1)
        self.assertIn("more than 1 files", rec.stopped)
        with mock.patch.object(downloads, "MAX_CALL", 3):
            rec = self.receive(frame("c", b"12") + frame("d", b"34"))
        self.assertIn("from one disposable", rec.stopped)

    def test_case_limit(self):
        self.receive(frame("first", b"12345"))
        with mock.patch.object(downloads, "MAX_CASE", 6):
            rec = self.receive(frame("second", b"12"))
        self.assertIn("case limit", rec.stopped)

    def test_hostile_names_stay_in_the_folder(self):
        names = ["../../.bashrc", "a/b\\c", ".hidden", "MANIFEST.csv", "x\x1b[31m.txt", "."]
        payload = b"".join(frame(n, b"z") for n in names)
        self.receive(payload)
        made = sorted(p.name for p in self.folder.iterdir())
        for p in made:
            self.assertFalse(p.startswith(".") and p != "MANIFEST.csv")
        self.assertNotIn(".bashrc", os.listdir(self.home))
        self.assertEqual(len(made), len(names) + 1, "every name kept, plus the manifest")
        self.assertIn("_MANIFEST.csv", made)
        self.assertTrue(all("\x1b" not in p for p in made))

    def test_same_name_gets_a_number(self):
        self.receive(frame("doc.pdf", b"1") + frame("doc.pdf", b"2"))
        self.assertEqual((self.folder / "doc.pdf").read_bytes(), b"1")
        self.assertEqual((self.folder / "doc-1.pdf").read_bytes(), b"2")

    def test_planted_symlink_refused(self):
        case = self.home / "cases" / "case-19"
        case.mkdir(parents=True)
        os.symlink(self.tmp, case / "downloads")
        rec = self.receive(frame("a.exe", b"1"))
        self.assertIn("not a real folder", rec.stopped)
        self.assertFalse((self.tmp / "a.exe").exists())

    def test_garbage_and_skips(self):
        name = base64.urlsafe_b64encode(b"huge.iso").decode()
        rec = self.receive(f"noxy.OpenURL: skipped 999999999 {name} too-large\n".encode() + b"noxy.OpenURL: download x y z\n")
        self.assertEqual(rec.rows[0]["status"], "skipped in the disposable: too-large")
        self.assertEqual(rec.rows[0]["name"], "huge.iso")
        self.assertIn("not a download frame", rec.stopped)

    def test_no_case_open_goes_to_scratch(self):
        sessions.end(self.con, self.sid)
        self.con.commit()
        rec = downloads.receiver_for_open(self.con, URL, None)
        self.assertIsNone(rec.sid)
        self.assertTrue(str(rec.dest).endswith("cases/scratch/downloads"))


class ReaderThreadTests(Base):
    def test_downloads_after_opening_reach_the_case(self):
        class P:
            def __init__(self, data):
                self.stdout, self.stderr = io.BufferedReader(io.BytesIO(data)), io.BytesIO(b"")

            def wait(self, timeout=None):
                return 0

        data = b"noxy.OpenURL: opening with user agent X\n" + frame("drop.exe", b"MZ") + b"noxy.OpenURL: done 1\n"
        rec = downloads.Receiver(self.sid, "Case 19", URL, "win-ff153esr", self.home)
        state, _ = launch._await_service(P(data), 5, rec)
        self.assertEqual(state, "opened")
        for _ in range(50):
            if (self.folder / "drop.exe").exists() and rec.rows:
                break
            time.sleep(0.05)
        self.assertEqual((self.folder / "drop.exe").read_bytes(), b"MZ")


class ApiAndExportTests(Base):
    def test_files_api_and_exports(self):
        self.receive(frame("drop.exe", b"MZ"))
        from noxy import server
        m = report.model(self.con, self.sid)
        sec = {s["id"]: s for s in m["sections"]}["downloads"]
        self.assertEqual(sec["rows"][0]["name"], "drop.exe")
        self.assertEqual(sec["rows"][0]["url"], "https://lure.example/get?...", "query strings stay out")
        self.assertIn("sha256", sec["extra"])
        tuning = report.to_tuning(m, self.home)
        self.assertNotIn(b"drop.exe", tuning if isinstance(tuning, bytes) else str(tuning).encode())
        self.assertTrue(hasattr(server, "downloads"))


class HomeScanTests(Base):
    def test_downloads_are_never_findings(self):
        from noxy import analysis
        self.receive(frame("stage2.sh", b"#!/bin/sh\n"))
        paths = [r["path"] for r in analysis.new_files(self.home, self.t0, time.time())]
        self.assertFalse([p for p in paths if "/downloads/" in p], paths)


class EndToEndTests(Base):
    def test_open_in_dvm_then_download_arrives(self):
        os.environ["NOXY_PROFILE"] = "qubes"
        sha = hashlib.sha256(b"MZ").hexdigest()
        b64 = base64.urlsafe_b64encode(b"setup.exe").decode()
        fake = self.tmp / "qrexec-client-vm"
        fake.write_text("#!/bin/sh\ncat > /dev/null\nprintf 'noxy.OpenURL: opening with user agent X\\n'\nsleep 0.3\n"
                        f"printf 'noxy.OpenURL: download 2 {sha} {b64}\\nMZnoxy.OpenURL: done 1\\n'\n")
        fake.chmod(0o755)
        with mock.patch.object(launch.shutil, "which", return_value=str(fake)):
            r = launch.open_in_dvm(self.con, URL, "win-ff153esr", source="cli", wait=10)
        self.assertEqual(r["state"], "opened")
        target = self.folder / "setup.exe"
        for _ in range(100):
            if target.exists() and downloads.for_case(self.con, self.sid)["rows"]:
                break
            time.sleep(0.05)
        self.assertEqual(target.read_bytes(), b"MZ")
        self.assertEqual(downloads.for_case(self.con, self.sid)["rows"][0]["status"], "received")


class CliTests(LabCase):
    @__import__("unittest").skipIf(os.geteuid() == 0, "noxy refuses to run as root")
    def test_cli_waits_for_firefox_and_reports_the_download(self):
        """0.19.0 lost CLI downloads: the process exited after "opening" and took the reader with it."""
        import subprocess
        import sys
        sha = hashlib.sha256(b"MZ").hexdigest()
        b64 = base64.urlsafe_b64encode(b"setup.exe").decode()
        bindir = self.tmp / "bin"
        bindir.mkdir()
        fake = bindir / "qrexec-client-vm"
        fake.write_text("#!/bin/sh\ncat > /dev/null\nprintf 'noxy.OpenURL: opening with user agent X\\n'\nsleep 1\n"
                        f"printf 'noxy.OpenURL: download 2 {sha} {b64}\\nMZnoxy.OpenURL: done 1\\n'\n")
        fake.chmod(0o755)
        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, NOXY_PROFILE="qubes", NOXY_DATA=str(self.tmp / "data"), HOME=str(self.home),
                   PATH=f"{bindir}:{os.environ.get('PATH', '')}")
        run = lambda *args: subprocess.run([sys.executable, str(root / "noxy.py"), *args], env=env,  # noqa: E731
                                           capture_output=True, text=True, timeout=60)
        self.assertEqual(run("session", "start", "download-test").returncode, 0)
        r = run("open", URL, "--ua", "win-ff153esr")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Waiting for you to close Firefox", r.stdout)
        self.assertIn("received", r.stdout)
        got = self.home / "cases" / "download-test" / "downloads" / "setup.exe"
        self.assertEqual(got.read_bytes(), b"MZ")
