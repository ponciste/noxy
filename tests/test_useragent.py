"""0.12.0: open a URL in a disposable with a chosen user agent (noxy side and the noxy.OpenURL service)."""
import contextlib
import importlib.util
import io
import json
import os
import re
import time
from pathlib import Path
from unittest import mock

from base import ROOT, LabCase
from noxy import analysis, db, launch, sessions, util
from test_server import ServerBase

SERVICE_PATH = ROOT / "hardening" / "noxy_openurl.py"


def load_service():
    spec = importlib.util.spec_from_file_location("noxy_openurl", SERVICE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_config(cfg):
    util.DATA.mkdir(parents=True, exist_ok=True)
    (util.DATA / "config.json").write_text(json.dumps(cfg))


class UserAgentListTests(LabCase):
    def test_defaults_are_real_windows_firefox(self):
        uas = launch.user_agents()
        self.assertEqual([u["id"] for u in uas], ["win-ff160", "win-ff159", "win-ff153esr"])
        for u in uas:
            self.assertTrue(launch.UA_OK.match(u["ua"]), u)
            self.assertRegex(u["ua"], r"^Mozilla/5\.0 \(Windows NT 10\.0; Win64; x64; rv:(\d+)\.0\) Gecko/20100101 Firefox/\1\.0$")

    def test_config_replaces_the_list_and_bad_entries_are_dropped(self):
        write_config({"user_agents": [
            {"id": "win-ff161", "label": "Firefox 161", "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"},
            {"id": "Bad Id", "ua": "Mozilla/5.0 (X)"},
            {"id": "quote", "ua": 'Mozilla/5.0 (Windows"); evil'},
            {"id": "win-ff161", "ua": "Mozilla/5.0 (dup)"},
            "not a dict"]})
        self.assertEqual([u["id"] for u in launch.user_agents()], ["win-ff161"])

    def test_config_with_nothing_valid_keeps_the_defaults(self):
        write_config({"user_agents": [{"id": "x", "ua": "curl/8"}]})
        self.assertEqual(len(launch.user_agents()), 3)

    def test_unknown_id(self):
        with self.assertRaises(launch.LaunchError):
            launch.find_ua("win-ff999")

    def test_same_pattern_on_both_sides(self):
        self.assertEqual(launch.UA_OK.pattern, load_service().UA_OK.pattern)
        self.assertEqual(launch.URL_OK.pattern, load_service().URL_OK.pattern)

    def test_template_name(self):
        self.assertEqual(launch.dvm_template(), "noxy-sketchy")
        write_config({"disposable_template": "x; rm -rf /"})
        with self.assertRaises(launch.LaunchError):
            launch.dvm_template()


class OpenWithUserAgentTests(LabCase):
    def setUp(self):
        super().setUp()
        os.environ["NOXY_PROFILE"] = "qubes"
        self.con = db.connect()

    def tearDown(self):
        self.con.close()
        super().tearDown()

    def fake(self, body):
        """A stand-in qrexec-client-vm: a shell script that records its arguments and stdin, then acts out body."""
        path = self.tmp / "qrexec-client-vm"
        path.write_text(f"#!/bin/sh\necho \"$@\" > {self.tmp}/args\ncat > {self.tmp}/stdin\n{body}\n")
        path.chmod(0o755)
        return mock.patch.object(launch.shutil, "which", return_value=str(path))

    def last_log(self):
        return self.con.execute("SELECT source, command, exit, output FROM command_log ORDER BY id DESC LIMIT 1").fetchone()

    def test_opened(self):
        with self.fake('echo "noxy.OpenURL: opening with user agent X"; sleep 1'):
            r = launch.open_in_dvm(self.con, "https://evil.example/a?x=$(id)", "win-ff153esr", source="cli", wait=10)
        self.assertEqual(r["state"], "opened")
        self.assertEqual((self.tmp / "args").read_text().strip(), "@dispvm:noxy-sketchy noxy.OpenURL")
        self.assertEqual((self.tmp / "stdin").read_text(),
                         "https://evil.example/a?x=$(id)\n" + launch.find_ua("win-ff153esr")["ua"] + "\n")
        src, cmd, code, out = self.last_log()
        self.assertEqual((src, code), ("cli", 0))
        self.assertEqual(cmd, "qrexec-client-vm @dispvm:noxy-sketchy noxy.OpenURL https://evil.example/a?x=$(id) "
                              "(user agent win-ff153esr)")
        self.assertIn("Firefox/153.0", out)

    def test_service_refusal_is_reported(self):
        with self.fake('echo "noxy.OpenURL: error: runs only in a disposable"; exit 1'):
            with self.assertRaises(launch.LaunchError) as cm:
                launch.open_in_dvm(self.con, "https://x.example/", "win-ff160", wait=10)
        self.assertIn("runs only in a disposable", str(cm.exception))
        self.assertEqual(self.last_log()[2], 1)

    def test_service_missing_in_the_template(self):
        with self.fake("exit 127"):
            with self.assertRaises(launch.LaunchError) as cm:
                launch.open_in_dvm(self.con, "https://x.example/", "win-ff160", wait=10)
        self.assertIn("not installed in the disposables' template", str(cm.exception))
        self.assertIn("debian-13-noxy", self.last_log()[3])

    def test_policy_refusal(self):
        with self.fake('echo "Request refused" >&2; exit 126'):
            with self.assertRaises(launch.LaunchError) as cm:
                launch.open_in_dvm(self.con, "https://x.example/", "win-ff160", wait=10)
        self.assertIn("30-noxy.policy", str(cm.exception))
        self.assertIn("Request refused", str(cm.exception))

    def test_still_starting_is_not_an_error(self):
        with self.fake("sleep 3"):
            r = launch.open_in_dvm(self.con, "https://x.example/", "win-ff160", wait=1)
        self.assertEqual(r["state"], "starting")
        self.assertEqual(self.last_log()[2], 0)

    def test_without_ua_stays_qvm_open_in_dvm(self):
        with mock.patch.object(launch.shutil, "which", return_value="/usr/bin/qvm-open-in-dvm"), \
                mock.patch.object(launch.subprocess, "Popen") as popen:
            launch.open_in_dvm(self.con, "https://x.example/", "")
        self.assertEqual(popen.call_args[0][0], ["/usr/bin/qvm-open-in-dvm", "https://x.example/"])
        self.assertEqual(popen.call_args[1]["stdin"], launch.subprocess.DEVNULL)

    def test_bad_ua_or_url_starts_nothing(self):
        with mock.patch.object(launch.shutil, "which", return_value="/usr/bin/qrexec-client-vm"), \
                mock.patch.object(launch.subprocess, "Popen") as popen:
            with self.assertRaises(launch.LaunchError):
                launch.open_in_dvm(self.con, "https://x.example/", "nope")
            with self.assertRaises(launch.LaunchError):
                launch.open_in_dvm(self.con, "file:///etc/passwd", "win-ff160")
        popen.assert_not_called()

    def test_tree_roots_the_disposable_at_the_logged_url_with_its_ua(self):
        sid = sessions.start(self.con, "ua case", at=util.iso(time.time() - 600))
        with self.fake('echo "noxy.OpenURL: opening"'):
            launch.open_in_dvm(self.con, "https://lure.example/x", "win-ff160", wait=10)
        opens = analysis.logged_opens(self.con, sid)
        self.assertEqual([(o["url"], o["ua"]) for o in opens], [("https://lure.example/x", "win-ff160")])
        t = opens[0]["ts"]
        n = {"disposables": ["dvm 9.209"], "connections": [
            {"origin": "dvm 9.209", "public": True, "ts": t + 3, "last": t + 9, "name": "lure.example",
             "dst": "93.184.215.14", "dport": 443, "bytes_out": 900, "bytes_in": 40000, "count": 1}]}
        tree = analysis.traffic_tree(n, {"processes": [], "connections": []}, opens)
        root = tree[0]
        self.assertEqual((root["url"], root["ua"]), ("https://lure.example/x", "win-ff160"))


class ServiceTests(LabCase):
    def setUp(self):
        super().setUp()
        self.svc = load_service()
        self.quiet = contextlib.ExitStack()
        self.quiet.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.quiet.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.quiet.enter_context(mock.patch.object(self.svc.tempfile, "mkdtemp",
                                                   side_effect=lambda prefix="": str(self.tmp / "fftmp")))

    def tearDown(self):
        self.quiet.close()
        super().tearDown()

    def test_input_checks(self):
        ua = launch.USER_AGENTS[0]["ua"]
        self.assertEqual(self.svc.read_input(f"https://x.example/\n{ua}\n".encode()), ("https://x.example/", ua))
        self.assertEqual(self.svc.read_input(b"https://x.example/\n\n"), ("https://x.example/", ""))
        for bad in (b"file:///etc/passwd\n", b"https://x.example/\nMozilla/5.0 (Win\"); pwn\n", b"\n", b"https://a b/\n"):
            with self.assertRaises(SystemExit, msg=bad):
                self.svc.read_input(bad)

    def test_windows_prefs(self):
        js = self.svc.user_prefs(launch.USER_AGENTS[0]["ua"])
        self.assertIn('user_pref("general.useragent.override", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) '
                      'Gecko/20100101 Firefox/160.0");', js)
        self.assertIn('user_pref("general.platform.override", "Win32");', js)
        self.assertIn('user_pref("general.oscpu.override", "Windows NT 10.0; Win64; x64");', js)
        self.assertIn('user_pref("browser.aboutwelcome.enabled", false);', js)
        self.assertNotIn("useragent", self.svc.user_prefs(""), "as is: no override")

    def test_disposable_check(self):
        # values seen on Qubes 4.3 (2026-11-18): a disposable says AppVM for /qubes-vm-type, "none" for persistence
        cases = [({"/qubes-vm-persistence": "none", "/qubes-vm-type": "AppVM", "/name": "disp7127"}, True),
                 ({"/qubes-vm-persistence": "rw-only", "/qubes-vm-type": "AppVM", "/name": "noxy"}, False),
                 ({"/qubes-vm-persistence": "rw-only", "/name": "disp42"}, False),
                 ({"/name": "disp7127"}, True),
                 ({"/name": "noxy"}, False),
                 ({}, False)]
        for values, expected in cases:
            with mock.patch.object(self.svc, "qdb", side_effect=lambda k: values.get(k, "")):
                self.assertEqual(self.svc.is_disposable(), expected, values)

    def test_refuses_outside_a_disposable_and_says_so_on_stdout(self):
        out = io.StringIO()
        with mock.patch.object(self.svc, "is_disposable", return_value=False), \
                mock.patch.object(self.svc.os, "execve") as ex, contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit):
                self.svc.main()
        ex.assert_not_called()
        self.assertTrue(out.getvalue().startswith("noxy.OpenURL: error: runs only in a disposable"))

    def test_copies_the_default_profile_and_launches_firefox(self):
        home = self.home
        prof = home / ".mozilla" / "firefox" / "abc.default-esr"
        prof.mkdir(parents=True)
        (prof / "prefs.js").write_text('user_pref("x", 1);\n')
        (prof / "lock").write_text("")
        (home / ".mozilla" / "firefox" / "profiles.ini").write_text(
            "[Install1234]\nDefault=abc.default-esr\n\n[Profile0]\nName=default-esr\nIsRelative=1\nPath=abc.default-esr\n")
        self.assertEqual(self.svc.default_profile(home), prof)
        ua = launch.USER_AGENTS[2]["ua"]
        stdin = mock.Mock()
        stdin.buffer.read.return_value = f"https://lure.example/\n{ua}\n".encode()
        out = io.BytesIO()
        stdout = mock.Mock(buffer=out)
        with mock.patch.object(self.svc, "is_disposable", return_value=True), \
                mock.patch.object(self.svc.shutil, "which", side_effect=lambda b: "/usr/bin/firefox-esr" if b == "firefox-esr" else None), \
                mock.patch.object(self.svc.sys, "stdin", stdin), mock.patch.object(self.svc.Path, "home", return_value=home), \
                mock.patch.object(self.svc.sys, "stdout", stdout), mock.patch("builtins.print"), \
                mock.patch.object(self.svc.subprocess, "run") as run:
            self.svc.main()
        argv = run.call_args[0][0]
        kw = run.call_args[1]
        self.assertEqual(argv[0], "/usr/bin/firefox-esr")
        self.assertEqual(argv[:4], ["/usr/bin/firefox-esr", "--no-remote", "--new-instance", "--profile"])
        self.assertEqual(argv[-1], "https://lure.example/")
        self.assertEqual(kw["stdout"], self.svc.subprocess.DEVNULL, "Firefox never writes to the qrexec stream")
        p = Path(argv[4])
        self.assertTrue(str(p).startswith(str(self.tmp)))
        self.assertTrue((p / "prefs.js").exists(), "your noxy-sketchy settings come along")
        self.assertFalse((p / "lock").exists())
        user_js = (p / "user.js").read_text()
        self.assertIn("Firefox/153.0", user_js)
        self.assertIn('"browser.download.dir"', user_js)
        self.assertIn('user_pref("browser.download.forbid_open_with", true);', user_js)
        self.assertIn("DISPLAY", kw["env"])
        self.assertEqual(out.getvalue(), b"noxy.OpenURL: done 0\n", "no downloads: just the closing line")

    def test_installed_name_and_policy_documented(self):
        text = SERVICE_PATH.read_text()
        self.assertTrue(text.startswith("#!/usr/bin/python3 -I\n"))
        self.assertIn("/etc/qubes-rpc/noxy.OpenURL", text)
        self.assertIn("noxy.OpenURL  *  noxy  @dispvm:noxy-sketchy  allow", text)


class UserAgentRouteTests(ServerBase):
    def test_routes(self):
        st, _, raw = self.req("GET", "/api/user-agents")
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertEqual(d["template"], "noxy-sketchy")
        self.assertEqual(len(d["user_agents"]), 3)
        st, _, raw = self.req("POST", "/api/open-dvm", {"url": "https://x.example/", "ua": "win-ff160", "confirm": True})
        self.assertEqual(st, 400, "plain profile: refused")
        self.assertEqual(self.req("GET", "/api/user-agents", token=False)[0], 403)
