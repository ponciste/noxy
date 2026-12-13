"""0.20.0: the Sysmon boot check (script, rc.local, lab line, test file hidden) and the REMnux setup and CLI."""
import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

from base import LabCase
from noxy import analysis, control, launch, qubes, setup, status, sysmon
from test_qubes import QubesCase

ROOT = Path(__file__).resolve().parents[1]


class ProbeScriptTests(LabCase):
    def test_script_sees_its_file_and_writes_ok(self):
        log = self.tmp / "sysmon.log"
        log.write_text("")
        state = self.tmp / "run" / "sysmon-probe.json"
        with mock.patch.object(sysmon, "LOG", log), mock.patch.object(sysmon, "PROBE_STATE", state):
            script = self.tmp / "probe"
            script.write_text(sysmon.probe_script())
        stop = threading.Event()

        def fake_sysmon():                            # a Sysmon that logs the probe file as soon as it appears
            while not stop.is_set():
                for name in os.listdir("/tmp"):
                    if name.startswith(".noxy-sysmon-probe-") and name not in log.read_text():
                        with open(log, "a") as f:
                            f.write(f'<Data Name="TargetFilename">/tmp/{name}</Data>\n')
                time.sleep(0.1)

        t = threading.Thread(target=fake_sysmon, daemon=True)
        t.start()
        try:
            r = subprocess.run([sys.executable, "-I", str(script), "--now"], capture_output=True, text=True, timeout=60)
        finally:
            stop.set()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("sysmon-check: ok", r.stdout)
        v = json.loads(state.read_text())
        self.assertEqual((v["result"], v["tries"]), ("ok", 1))
        self.assertFalse([n for n in os.listdir("/tmp") if n.startswith(".noxy-sysmon-probe-")], "test file removed")

    def test_script_restarts_sysmon_and_says_so(self):
        text = sysmon.probe_script()
        self.assertTrue(text.startswith("#!/usr/bin/python3 -I\n"))
        self.assertIn('["systemctl", "restart", "sysmon"]', text)
        self.assertIn("O_NOFOLLOW", text)
        compile(text, "probe", "exec")

    def test_probe_file_is_noxy_noise(self):
        f = {"image": "/usr/bin/python3", "pid": 4242, "ts": time.time(), "user": "root"}
        self.assertEqual(analysis.file_noise(dict(f, path="/tmp/.noxy-sysmon-probe-0123456789ab"), {}), "noxy")
        self.assertIsNone(analysis.file_noise(dict(f, path="/tmp/.noxy-sysmon-probe-evil.sh"), {}),
                          "only the exact shape is noxy's")
        self.assertIsNone(analysis.file_noise(dict(f, path="/tmp/x/.noxy-sysmon-probe-0123456789ab"), {}))


class SysmonCheckSetupTests(QubesCase):
    def run_setup(self, dry=False):
        probe = self.tmp / "rw" / "noxy-sysmon-probe"
        out = io.StringIO()
        with mock.patch.object(sysmon, "PROBE_PATH", probe), mock.patch.object(setup.os, "geteuid", return_value=0), \
                contextlib.redirect_stdout(out):
            setup.sysmon_check_setup(dry, now=False)
        return probe, out.getvalue()

    def test_installs_and_replaces_the_old_restart_line(self):
        qubes.RC_LOCAL.write_text("#!/bin/sh\ntimedatectl set-timezone Etc/UTC\nsystemctl restart sysmon\n")
        probe, out = self.run_setup()
        self.assertEqual(oct(probe.stat().st_mode & 0o777), "0o755")
        self.assertIn("secrets.token_hex", probe.read_text())
        rc = qubes.RC_LOCAL.read_text()
        self.assertIn("timedatectl set-timezone Etc/UTC", rc, "the rest of rc.local stays")
        self.assertNotIn("systemctl restart sysmon", rc)
        self.assertEqual(rc.count(sysmon.PROBE_RC_LINE), 1)
        self.assertIn("old `systemctl restart sysmon` line goes", out)
        self.run_setup()
        self.assertEqual(qubes.RC_LOCAL.read_text().count(sysmon.PROBE_RC_LINE), 1, "idempotent")

    def test_dry_run_changes_nothing(self):
        qubes.RC_LOCAL.write_text("#!/bin/sh\n")
        probe, out = self.run_setup(dry=True)
        self.assertFalse(probe.exists())
        self.assertEqual(qubes.RC_LOCAL.read_text(), "#!/bin/sh\n")
        self.assertIn("[dry run]", out)

    def test_refuses_outside_qubes(self):
        os.environ["NOXY_PROFILE"] = "plain"
        with self.assertRaises(SystemExit):
            setup.sysmon_check_setup(True, now=False)


class SysmonLabLineTests(QubesCase):
    def setUp(self):
        super().setUp()
        self.healthy()

    def line(self, probe, installed=True):
        log = self.tmp / "sysmon.log"
        log.write_text("")
        probe_path = self.tmp / "probe"
        if installed:
            probe_path.write_text("x")
        elif probe_path.exists():
            probe_path.unlink()
        with mock.patch.object(sysmon, "running", return_value=True), mock.patch.object(sysmon, "LOG", log), \
                mock.patch.object(sysmon, "read_probe", return_value=probe), mock.patch.object(sysmon, "PROBE_PATH", probe_path):
            return self.by_id(status.checks(self.home))["sysmon"]

    def test_states(self):
        self.assertEqual(self.line({"result": "ok", "tries": 1, "ts": 1})["state"], "ok")
        c = self.line({"result": "restarted", "tries": 2, "ts": 1})
        self.assertEqual(c["state"], "ok")
        self.assertIn("restarted", c["detail"])
        c = self.line({"result": "blind", "tries": 3, "ts": 1})
        self.assertEqual(c["state"], "fail")
        self.assertIn("systemctl restart sysmon", c["hint"])
        c = self.line(None, installed=False)
        self.assertEqual(c["state"], "warn")
        self.assertIn("setup sysmon-check", c["hint"])
        c = self.line(None, installed=True)
        self.assertEqual(c["state"], "warn")
        self.assertIn("not checked this boot", c["detail"])

    def test_read_probe_rejects_junk(self):
        state = self.tmp / "state.json"
        with mock.patch.object(sysmon, "PROBE_STATE", state):
            self.assertIsNone(sysmon.read_probe())
            state.write_text('{"result": "<script>"}')
            self.assertIsNone(sysmon.read_probe())
            state.write_text('{"result": "ok", "tries": 1, "ts": 2}')
            self.assertEqual(sysmon.read_probe()["result"], "ok")


class RemnuxSetupTests(LabCase):
    def run_setup(self, image_present=True, bashrc=None):
        if bashrc is not None:
            (self.home / ".bashrc").write_text(bashrc)
        calls = []
        out = io.StringIO()
        with mock.patch.object(setup.os, "geteuid", return_value=1000), \
                mock.patch.object(setup.shutil, "which", return_value="/usr/bin/podman"), \
                mock.patch.object(setup.util, "run", return_value=(0 if image_present else 1, "")), \
                mock.patch.object(control, "capture", side_effect=lambda con, verb, src: calls.append(("capture", verb))), \
                mock.patch.object(setup.subprocess, "run", side_effect=lambda cmd, **kw: calls.append(tuple(cmd)) or mock.Mock(returncode=0)), \
                contextlib.redirect_stdout(out):
            setup.remnux_setup(False, home=self.home)
        return calls, out.getvalue()

    @property
    def rc(self):
        return self.home / launch.RC_FILE

    def test_writes_your_shortcuts_once(self):
        calls, out = self.run_setup()
        self.assertEqual(calls, [], "image present: nothing pulled, capture untouched")
        text = self.rc.read_text()
        self.assertIn("start-ghidra()", text)
        self.assertIn("alias ll='ls -la'", text)
        self.rc.write_text("# mine\n")
        self.run_setup()
        self.assertEqual(self.rc.read_text(), "# mine\n", "never overwritten")

    def test_pull_pauses_the_capture(self):
        calls, out = self.run_setup(image_present=False)
        self.assertEqual(calls, [("capture", "stop"), ("podman", "pull", launch.REMNUX_IMAGE), ("capture", "start")])

    def test_old_bashrc_function_is_flagged(self):
        _, out = self.run_setup(bashrc='remnux() {\n  podman run -u remnux ...\n}\n')
        self.assertIn("defines its own remnux() function", out)
        _, out = self.run_setup(bashrc="alias x=y\n")
        self.assertNotIn("remnux() function", out)

    def test_refuses_root(self):
        with mock.patch.object(setup.os, "geteuid", return_value=0):
            with self.assertRaises(SystemExit):
                setup.remnux_setup(False, home=self.home)


class RemnuxCliTests(LabCase):
    def test_print_uses_the_open_case(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("noxy_main", ROOT / "noxy.py")
        main = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(main)
        from noxy import db, sessions
        con = db.connect()
        sessions.start(con, "Phish 7", at=self.t0)
        con.commit()
        sid = sessions.current(con)["id"]
        con.close()
        for case, folder in ((None, "phish-7"), (str(sid), "phish-7"), ("other case", "other-case")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main.cmd_remnux(argparse.Namespace(case=case, print=True))
            self.assertIn(f"{self.home}/cases/{folder}:/root/files:Z", out.getvalue())
            self.assertIn("-u 0", out.getvalue())


class RemnuxFolderTests(LabCase):
    def test_folder_under_cases(self):
        home = self.home
        self.assertEqual(launch.case_folder_from_path(f"{home}/cases/phish-7/", home), home / "cases" / "phish-7")
        self.assertEqual(launch.case_folder_from_path("~/cases/phish-7", home), home / "cases" / "phish-7")
        self.assertEqual(launch.case_folder_from_path(f"{home}/cases/phish-7/dropped/tmp", home), home / "cases" / "phish-7")
        for bad in (str(home), f"{home}/cases", f"{home}/cases/../.ssh", "/etc", "~/Downloads"):
            self.assertIsNone(launch.case_folder_from_path(bad, home), bad)
        p = launch.remnux_plan("ignored", home, home / "cases" / "phish-7")
        self.assertIn(f"{home}/cases/phish-7:/root/files:Z", p["command"])

    def test_cli_with_a_folder(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("noxy_main2", ROOT / "noxy.py")
        main = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(main)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(launch.Path, "home", return_value=self.home):
            main.cmd_remnux(argparse.Namespace(case=f"{self.home}/cases/invoice-9/", print=True))
        self.assertIn(f"{self.home}/cases/invoice-9:/root/files:Z", out.getvalue())
        with mock.patch.object(launch.Path, "home", return_value=self.home), self.assertRaises(SystemExit):
            main.cmd_remnux(argparse.Namespace(case="/etc", print=True))

    def test_current_function_gets_the_alias_hint_not_the_warning(self):
        fn = ('remnux() {\n  local case="${1:-$HOME/cases/scratch}"; mkdir -p "$case"\n'
              '  podman run --rm -it -u 0 -e DISPLAY="$DISPLAY" \\\n    -v "$case":/root/files:Z -w /root/files \\\n'
              '    docker.io/remnux/remnux-distro:noble bash --rcfile /root/.noxy-rc\n}\n')
        _, out = RemnuxSetupTests.run_setup(self, bashrc=fn)
        self.assertNotIn("cannot write", out)
        self.assertIn("alias remnux='python3 ~/noxy/noxy.py remnux'", out)
